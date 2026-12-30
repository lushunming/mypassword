use crate::core::{self, strip_secrets, ItemData, Vault, ITEM_LOGIN};
use crate::{platform, SharedState, PORT};
use serde_json::{json, Value};
use std::io::Read;
use std::sync::{Arc, Mutex};
use tiny_http::{Header, Method, Response, Server, StatusCode};

fn key_array(shared: &Arc<Mutex<SharedState>>) -> Option<[u8; 32]> {
    let guard = shared.lock().ok()?;
    let key = guard.key.as_ref()?;
    if key.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(key);
    Some(out)
}

fn header_value(request: &tiny_http::Request, name: &str) -> Option<String> {
    for header in request.headers() {
        if header.field.as_str().as_str().eq_ignore_ascii_case(name) {
            return Some(header.value.as_str().to_string());
        }
    }
    None
}

fn cors_header() -> Header {
    Header::from_bytes("Access-Control-Allow-Origin", "*").unwrap()
}

fn content_type(value: &str) -> Header {
    Header::from_bytes("Content-Type", value).unwrap()
}

fn respond_json(request: tiny_http::Request, value: impl serde::Serialize) {
    let body = serde_json::to_string(&value).unwrap_or_else(|_| "{}".into());
    let response = Response::from_string(body)
        .with_status_code(StatusCode(200))
        .with_header(content_type("application/json"))
        .with_header(cors_header());
    let _ = request.respond(response);
}

fn respond_error(request: tiny_http::Request, err: core::AppError) {
    respond_json(
        request,
        json!({ "error": err.code, "errorMessage": err.message }),
    );
}

fn respond_not_found(request: tiny_http::Request) {
    let response = Response::empty(StatusCode(404)).with_header(cors_header());
    let _ = request.respond(response);
}

fn parse_body(body: &str) -> Result<Value, core::AppError> {
    if body.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(body).map_err(|e| core::bad_request(format!("Invalid JSON: {e}")))
}

fn decode_item(body: &str) -> Result<ItemData, core::AppError> {
    let value = parse_body(body)?;
    let item = value
        .get("item")
        .ok_or_else(|| core::bad_field("Missing fields."))?;
    serde_json::from_value(item.clone()).map_err(|e| core::bad_request(format!("Invalid item: {e}")))
}

fn info_value(vault: &Vault, extension: Option<&core::Extension>) -> Value {
    let mut data = json!({
        "database": vault.path,
        "initialized": vault.initialized,
        "locked": false,
        "appVersion": 1,
        "dataVersion": vault.data_version(),
    });
    data["locked"] = json!(true);
    if let Some(ext) = extension {
        data["caller"] = serde_json::to_value(ext).unwrap_or(Value::Null);
    }
    json!({ "data": data })
}

pub fn start(path: String, shared: Arc<Mutex<SharedState>>) {
    let server = match Server::http(format!("127.0.0.1:{PORT}")) {
        Ok(s) => s,
        Err(_) => return,
    };
    std::thread::spawn(move || {
        for request in server.incoming_requests() {
            handle(request, &path, &shared);
        }
    });
}

fn handle(mut request: tiny_http::Request, path: &str, shared: &Arc<Mutex<SharedState>>) {
    let method = request.method().clone();
    if method == Method::Options {
        let response = Response::empty(StatusCode(204))
            .with_header(cors_header())
            .with_header(Header::from_bytes("Access-Control-Allow-Methods", "GET, POST, OPTIONS").unwrap())
            .with_header(Header::from_bytes(
                "Access-Control-Allow-Headers",
                "Content-Type, X-Extension-Id, X-Extension-Timestamp, X-Extension-Signature",
            ).unwrap());
        let _ = request.respond(response);
        return;
    }

    let raw_url = request.url().to_string();
    let (url_path, query) = raw_url.split_once('?').unwrap_or((raw_url.as_str(), ""));
    let mut body = String::new();
    if method == Method::Post {
        let _ = request.as_reader().read_to_string(&mut body);
    }

    if url_path == "/health" {
        respond_json(request, json!({ "ok": true }));
        return;
    }
    if url_path == "/activate" {
        if let Ok(mut guard) = shared.lock() {
            guard.activate = true;
        }
        platform::activate_window();
        respond_json(request, json!({}));
        return;
    }

    let vault = match Vault::open(path) {
        Ok(v) => v,
        Err(e) => {
            respond_error(request, e);
            return;
        }
    };

    let extension = vault.validate_extension(
        header_value(&request, "X-Extension-Id").as_deref().unwrap_or(""),
        header_value(&request, "X-Extension-Timestamp").as_deref().unwrap_or(""),
        header_value(&request, "X-Extension-Signature").as_deref().unwrap_or(""),
    );
    if extension.is_none() && !url_path.starts_with("/oauth/") && url_path != "/info" && url_path != "/pair" {
        respond_error(
            request,
            core::AppError { code: "UNKNOWN_EXTENSION", message: "Unknown extension.".into() },
        );
        return;
    }
    let extension_ref = extension.as_ref();
    let key_result: Result<[u8; 32], core::AppError> = key_array(shared).ok_or_else(|| {
        core::AppError { code: "VAULT_LOCKED", message: "Vault is locked.".into() }
    });

    match (method.clone(), url_path) {
        (Method::Post, "/info") => {
            let mut value = info_value(&vault, extension_ref);
            value["data"]["locked"] = json!(key_array(shared).is_none());
            respond_json(request, value);
        }
        (Method::Post, "/pair") => {
            if key_result.is_err() {
                respond_error(request, key_result.err().unwrap());
                return;
            }
            let value = match parse_body(&body) {
                Ok(v) => v,
                Err(e) => { respond_error(request, e); return; }
            };
            let name = value.get("name").and_then(Value::as_str).unwrap_or("").to_string();
            let device = value.get("device").and_then(Value::as_str).unwrap_or("").to_string();
            match vault.save_extension_request(&name, &device) {
                Ok(config) => {
                    let id = config.id;
                    let seed = config.seed.clone();
                    if let Ok(mut guard) = shared.lock() {
                        guard.pending_pair = Some(config);
                        guard.pair_revision += 1;
                    }
                    respond_json(request, json!({ "data": { "id": id, "seed": seed } }));
                }
                Err(e) => respond_error(request, e),
            }
        }
        (Method::Get, "/items/list") => {
            let key = match key_result { Ok(k) => k, Err(e) => { respond_error(request, e); return; } };
            let item_type: i32 = query.split('&').find_map(|p| {
                let (k, v) = p.split_once('=')?;
                if k == "type" { v.parse().ok() } else { None }
            }).unwrap_or(0);
            match vault.get_items(&key) {
                Ok(items) => {
                    let out: Vec<ItemData> = items
                        .into_iter()
                        .filter(|i| item_type == 0 || i.item_type == item_type)
                        .map(|mut i| { strip_secrets(&mut i, false); i })
                        .collect();
                    respond_json(request, json!({ "items": out }));
                }
                Err(e) => respond_error(request, e),
            }
        }
        (Method::Post, "/items/create") => {
            let key = match key_result { Ok(k) => k, Err(e) => { respond_error(request, e); return; } };
            match decode_item(&body).and_then(|item| vault.create_item(&key, item.item_type, item.data)) {
                Ok(item) => {
                    if let Ok(mut guard) = shared.lock() { guard.revision += 1; }
                    respond_json(request, json!({ "item": item }));
                }
                Err(e) => respond_error(request, e),
            }
        }
        (Method::Post, "/vault/lock") => {
            if let Ok(mut guard) = shared.lock() {
                guard.key = None;
                guard.revision += 1;
            }
            let mut value = info_value(&vault, extension_ref);
            value["data"]["locked"] = json!(true);
            respond_json(request, value);
        }
        (Method::Post, "/vault/unlock") => {
            let value = match parse_body(&body) {
                Ok(v) => v,
                Err(e) => { respond_error(request, e); return; }
            };
            let password = value.get("password").and_then(Value::as_str).unwrap_or("");
            if password.chars().count() < core::PASSWORD_MIN_LENGTH {
                respond_error(request, core::AppError { code: "BAD_PASSWORD", message: "Bad password.".into() });
                return;
            }
            match vault.unlock(password) {
                Ok(Some(key)) => {
                    if let Ok(mut guard) = shared.lock() {
                        guard.key = Some(key);
                        guard.last_active = Some(std::time::Instant::now());
                        guard.revision += 1;
                    }
                    let mut value = info_value(&vault, None);
                    value["data"]["locked"] = json!(false);
                    respond_json(request, value);
                }
                Ok(None) => respond_error(request, core::AppError { code: "BAD_PASSWORD", message: "Bad password.".into() }),
                Err(e) => respond_error(request, e),
            }
        }
        (Method::Get, _) if url_path.starts_with("/items/") && url_path.ends_with("/get") => {
            let key = match key_result { Ok(k) => k, Err(e) => { respond_error(request, e); return; } };
            let id = url_path.split('/').nth(2).and_then(|s| s.parse::<i64>().ok());
            match id {
                Some(id) => match vault.get_item(&key, id) {
                    Ok(Some(mut item)) => {
                        strip_secrets(&mut item, true);
                        respond_json(request, json!({ "item": item }));
                    }
                    Ok(None) => respond_error(request, core::not_found(format!("Item not found: {id}"))),
                    Err(e) => respond_error(request, e),
                },
                None => respond_not_found(request),
            }
        }
        (Method::Post, _) if url_path.starts_with("/items/") && url_path.ends_with("/update") => {
            let key = match key_result { Ok(k) => k, Err(e) => { respond_error(request, e); return; } };
            let id = url_path.split('/').nth(2).and_then(|s| s.parse::<i64>().ok());
            match id {
                Some(id) => match decode_item(&body).and_then(|item| vault.update_item(&key, id, item.item_type, item.data)) {
                    Ok(item) => {
                        if let Ok(mut guard) = shared.lock() { guard.revision += 1; }
                        respond_json(request, json!({ "item": item }));
                    }
                    Err(e) => respond_error(request, e),
                },
                None => respond_not_found(request),
            }
        }
        (Method::Post, _) if url_path.starts_with("/items/") && url_path.ends_with("/copy") => {
            let key = match key_result { Ok(k) => k, Err(e) => { respond_error(request, e); return; } };
            let id = url_path.split('/').nth(2).and_then(|s| s.parse::<i64>().ok());
            match id.and_then(|id| vault.get_item(&key, id).ok().flatten()) {
                Some(item) if item.item_type == ITEM_LOGIN && !item.password().is_empty() => {
                    if let Ok(mut guard) = shared.lock() {
                        guard.copy_text = Some(item.password());
                    }
                    respond_json(request, json!({}));
                }
                _ => respond_error(request, core::AppError { code: "NO_PASSWORD", message: "No password found.".into() }),
            }
        }
        (Method::Post, "/passkeys/add") => {
            let key = match key_result { Ok(k) => k, Err(e) => { respond_error(request, e); return; } };
            let value = match parse_body(&body) { Ok(v) => v, Err(e) => { respond_error(request, e); return; } };
            let id = value.get("itemId").and_then(Value::as_i64).unwrap_or(0);
            let origin = value.get("origin").and_then(Value::as_str).unwrap_or("");
            let options = value.get("options").cloned().unwrap_or(Value::Null);
            match vault.get_item(&key, id) {
                Ok(Some(mut item)) => {
                    match core::passkey_register(&mut item, origin, &options) {
                        Ok(response) => match vault.update_item(&key, id, ITEM_LOGIN, item.data) {
                            Ok(_) => {
                                if let Ok(mut guard) = shared.lock() { guard.revision += 1; }
                                respond_json(request, response);
                            }
                            Err(e) => respond_error(request, e),
                        },
                        Err(e) => respond_error(request, e),
                    }
                }
                Ok(None) => respond_error(request, core::not_found(format!("Login item not found: {id}"))),
                Err(e) => respond_error(request, e),
            }
        }
        (Method::Post, "/passkeys/login") => {
            let key = match key_result { Ok(k) => k, Err(e) => { respond_error(request, e); return; } };
            let value = match parse_body(&body) { Ok(v) => v, Err(e) => { respond_error(request, e); return; } };
            let id = value.get("itemId").and_then(Value::as_i64).unwrap_or(0);
            let origin = value.get("origin").and_then(Value::as_str).unwrap_or("");
            let options = value.get("options").cloned().unwrap_or(Value::Null);
            match vault.get_item(&key, id) {
                Ok(Some(item)) => match core::passkey_login(&item, origin, &options) {
                    Ok(response) => respond_json(request, response),
                    Err(e) => respond_error(request, e),
                },
                Ok(None) => respond_error(request, core::not_found(format!("Login item not found: {id}"))),
                Err(e) => respond_error(request, e),
            }
        }
        (Method::Post, "/totps/get") => {
            let key = match key_result { Ok(k) => k, Err(e) => { respond_error(request, e); return; } };
            let value = match parse_body(&body) { Ok(v) => v, Err(e) => { respond_error(request, e); return; } };
            let id = value.get("itemId").and_then(Value::as_i64).unwrap_or(0);
            match vault.get_item(&key, id) {
                Ok(Some(item)) => {
                    let totp = item.data.get("totp").cloned().unwrap_or(Value::Null);
                    let secret = totp.get("secret").and_then(Value::as_str).unwrap_or("");
                    let alg = totp.get("algorithm").and_then(Value::as_str).unwrap_or("SHA1");
                    let digits = totp.get("digits").and_then(Value::as_u64).unwrap_or(6) as u32;
                    let period = totp.get("period").and_then(Value::as_u64).unwrap_or(30) as u32;
                    match core::totp_code(secret, alg, digits, period) {
                        Ok(code) => respond_json(request, json!({ "data": code })),
                        Err(e) => respond_error(request, e),
                    }
                }
                Ok(None) => respond_error(request, core::not_found(format!("Login item not found: {id}"))),
                Err(e) => respond_error(request, e),
            }
        }
        (Method::Post, "/totps/add") => {
            let key = match key_result { Ok(k) => k, Err(e) => { respond_error(request, e); return; } };
            let value = match parse_body(&body) { Ok(v) => v, Err(e) => { respond_error(request, e); return; } };
            let id = value.get("itemId").and_then(Value::as_i64).unwrap_or(0);
            let uri = value.get("uri").and_then(Value::as_str).unwrap_or("");
            let parsed = match core::parse_totp_uri(uri) { Ok(v) => v, Err(e) => { respond_error(request, e); return; } };
            match vault.get_item(&key, id) {
                Ok(Some(mut item)) if item.item_type == ITEM_LOGIN => {
                    if item.data.get("totp").is_some() {
                        respond_error(request, core::bad_request(format!("Login item already has TOTP: {id}")));
                        return;
                    }
                    if let Some(obj) = item.data.as_object_mut() {
                        obj.insert("totp".into(), json!({
                            "secret": parsed.0, "algorithm": parsed.1, "digits": parsed.2, "period": parsed.3
                        }));
                    }
                    match vault.update_item(&key, id, ITEM_LOGIN, item.data) {
                        Ok(mut updated) => {
                            strip_secrets(&mut updated, false);
                            if let Ok(mut guard) = shared.lock() { guard.revision += 1; }
                            respond_json(request, json!({ "item": updated }));
                        }
                        Err(e) => respond_error(request, e),
                    }
                }
                Ok(_) => respond_error(request, core::not_found(format!("Login item not found: {id}"))),
                Err(e) => respond_error(request, e),
            }
        }
        _ => respond_not_found(request),
    }
}
