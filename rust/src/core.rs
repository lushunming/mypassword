use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::fmt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub const PBE_ITERATIONS: u32 = 1_000_000;
pub const PASSWORD_MIN_LENGTH: usize = 8;
pub const ITEM_LOGIN: i32 = 1;
pub const ITEM_NOTE: i32 = 2;
pub const ITEM_IDENTITY: i32 = 3;

pub const SETTING_AUTO_LOCK: &str = "auto_lock";
pub const SETTING_CLEAR_CLIPBOARD: &str = "clear_clipboard";
pub const SETTING_KEEP_TRAY: &str = "keep_tray_icon";
pub const SETTING_THEME: &str = "theme";
pub const SETTING_LANGUAGE: &str = "language";
#[derive(Debug, Clone)]
pub struct AppError {
    pub code: &'static str,
    pub message: String,
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for AppError {}

pub type Result<T> = std::result::Result<T, AppError>;

pub fn bad_request(msg: impl Into<String>) -> AppError {
    AppError { code: "BAD_REQUEST", message: msg.into() }
}

pub fn bad_field(msg: impl Into<String>) -> AppError {
    AppError { code: "BAD_FIELD", message: msg.into() }
}

pub fn not_found(msg: impl Into<String>) -> AppError {
    AppError { code: "DATA_NOT_FOUND", message: msg.into() }
}

fn db_err(e: impl fmt::Display) -> AppError {
    AppError { code: "INTERNAL_ERROR", message: e.to_string() }
}

pub fn now_millis() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    OsRng.fill_bytes(&mut buf);
    buf
}

pub fn b64(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn b64_decode(value: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value.trim_end_matches('=')).map_err(|e| bad_request(format!("invalid base64url: {e}")))
}

pub fn SHA256(data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

pub fn derive_pbe(password: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut key);
    key
}

pub fn encrypt(plain: &[u8], key: &[u8; 32], iv: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(db_err)?;
    if iv.len() != 12 {
        return Err(bad_request("invalid AES IV length"));
    }
    cipher.encrypt(Nonce::from_slice(iv), plain).map_err(|_| bad_request("encryption failed"))
}

pub fn decrypt(ciphertext: &[u8], key: &[u8; 32], iv: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(db_err)?;
    if iv.len() != 12 {
        return Err(bad_request("invalid AES IV length"));
    }
    cipher.decrypt(Nonce::from_slice(iv), ciphertext).map_err(|_| AppError { code: "BAD_PASSWORD", message: "decryption failed".into() })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemData {
    pub id: i64,
    pub favorite: bool,
    pub deleted: bool,
    pub updated_at: i64,
    pub item_type: i32,
    pub data: Value,
}

impl ItemData {
    pub fn title(&self) -> String {
        let key = match self.item_type {
            ITEM_LOGIN => "title",
            ITEM_NOTE => "title",
            ITEM_IDENTITY => "name",
            _ => "title",
        };
        self.str_field(key)
    }

    pub fn username(&self) -> String {
        match self.item_type {
            ITEM_LOGIN => self.str_field("username"),
            ITEM_NOTE => String::new(),
            ITEM_IDENTITY => self.str_field("email"),
            _ => String::new(),
        }
    }

    pub fn password(&self) -> String {
        if self.item_type == ITEM_LOGIN {
            self.str_field("password")
        } else {
            String::new()
        }
    }

    pub fn str_field(&self, key: &str) -> String {
        self.data.get(key).and_then(Value::as_str).unwrap_or("").to_string()
    }

    pub fn web_sites(&self) -> Vec<String> {
        self.data
            .get("websites")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default()
    }
}

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature as P256Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Extension {
    pub id: i64,
    pub name: String,
    pub device: String,
}

#[derive(Debug, Clone)]
pub struct ExtensionConfig {
    pub id: i64,
    pub approve: bool,
    pub seed: String,
    pub name: String,
    pub device: String,
}

pub fn strip_secrets(item: &mut ItemData, keep_password: bool) {
    if item.item_type != ITEM_LOGIN {
        return;
    }
    let Some(obj) = item.data.as_object_mut() else { return };
    if !keep_password {
        obj.insert("password".into(), Value::String(String::new()));
    }
    if let Some(passkey) = obj.get_mut("passkey").and_then(Value::as_object_mut) {
        passkey.remove("b64PrivKey");
    }
    if let Some(totp) = obj.get_mut("totp").and_then(Value::as_object_mut) {
        totp.remove("secret");
    }
}

pub fn parse_totp_uri(uri: &str) -> Result<(String, String, u32, u32)> {
    let parsed = url::Url::parse(uri).map_err(|_| bad_request(format!("Not an otpauth URI: {uri}")))?;
    if !parsed.scheme().eq_ignore_ascii_case("otpauth") {
        return Err(bad_request(format!("Not an otpauth URI: {uri}")));
    }
    let query: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
    let secret = query.get("secret").cloned().unwrap_or_default().trim().replace(' ', "").to_uppercase();
    if secret.is_empty() {
        return Err(bad_request("Missing secret in OTP URI"));
    }
    let algorithm = query.get("algorithm").cloned().unwrap_or_else(|| "SHA1".into()).to_uppercase();
    let digits: u32 = query.get("digits").and_then(|v| v.parse().ok()).unwrap_or(6);
    let period: u32 = query.get("period").and_then(|v| v.parse().ok()).unwrap_or(30);
    Ok((secret, algorithm, digits, period))
}

pub fn totp_code(secret: &str, algorithm: &str, digits: u32, period: u32) -> Result<String> {
    let key = data_encoding::BASE32_NOPAD
        .decode(secret.trim().replace(' ', "").to_uppercase().as_bytes())
        .map_err(|e| bad_request(format!("Invalid base32 secret: {e}")))?;
    let period = if period == 0 { 30 } else { period };
    let counter = (now_millis() / 1000).max(0) as u64 / period as u64;
    let message = counter.to_be_bytes();
    let digest: Vec<u8> = match algorithm.to_uppercase().as_str() {
        "SHA256" => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).map_err(db_err)?;
            mac.update(&message);
            mac.finalize().into_bytes().to_vec()
        }
        "SHA512" => {
            let mut mac = <Hmac<sha2::Sha512> as Mac>::new_from_slice(&key).map_err(db_err)?;
            mac.update(&message);
            mac.finalize().into_bytes().to_vec()
        }
        _ => {
            let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&key).map_err(db_err)?;
            mac.update(&message);
            mac.finalize().into_bytes().to_vec()
        }
    };
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    if offset + 3 >= digest.len() {
        return Err(bad_request("TOTP offset out of range"));
    }
    let code = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | digest[offset + 3] as u32;
    let digits = digits.clamp(1, 9);
    let modulus = 10u32.pow(digits);
    Ok(format!("{:0width$}", code % modulus, width = digits as usize))
}

fn validate_origin(origin: &str, rp_id: &str) -> Result<()> {
    let parsed = url::Url::parse(origin).map_err(|_| bad_request(format!("Invalid origin: {origin}")))?;
    let host = parsed.host_str().ok_or_else(|| bad_request(format!("Invalid origin: {origin}")))?;
    let host = host.to_lowercase();
    let rp = rp_id.trim().to_lowercase();
    if host != rp && !host.ends_with(&format!(".{rp}")) {
        return Err(bad_request(format!("Origin host '{host}' does not match rp.id '{rp_id}'.")));
    }
    Ok(())
}

fn ptr_header(major: u8, value: u64, out: &mut Vec<u8>) {
    if value < 24 {
        out.push((major << 5) | value as u8);
    } else if value < 1 << 8 {
        out.extend_from_slice(&[(major << 5) | 24, value as u8]);
    } else if value < 1 << 16 {
        out.extend_from_slice(&[(major << 5) | 25, (value >> 8) as u8, value as u8]);
    } else {
        out.extend_from_slice(&[(major << 5) | 26, (value >> 24) as u8, (value >> 16) as u8, (value >> 8) as u8, value as u8]);
    }
}

fn cbor_map(out: &mut Vec<u8>, len: usize) { ptr_header(5, len as u64, out); }
fn cbor_text(out: &mut Vec<u8>, text: &str) { ptr_header(3, text.len() as u64, out); out.extend_from_slice(text.as_bytes()); }
fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) { ptr_header(2, bytes.len() as u64, out); out.extend_from_slice(bytes); }
fn cbor_int(out: &mut Vec<u8>, value: i64) {
    if value >= 0 { ptr_header(0, value as u64, out); }
    else { ptr_header(1, (-1 - value) as u64, out); }
}

pub fn passkey_register(item: &mut ItemData, origin: &str, options: &Value) -> Result<Value> {
    if item.item_type != ITEM_LOGIN {
        return Err(not_found("Login item not found."));
    }
    let obj = item.data.as_object_mut().ok_or_else(|| bad_request("Invalid item data."))?;
    if obj.get("passkey").is_some() {
        return Err(bad_request("Login item already has a passkey."));
    }
    let rp = options.get("rp").and_then(Value::as_object).ok_or_else(|| bad_request("Missing passkey options."))?;
    let user = options.get("user").and_then(Value::as_object).ok_or_else(|| bad_request("Missing passkey options."))?;
    let rp_id = rp.get("id").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if rp_id.is_empty() { return Err(bad_field("Invalid rpId")); }
    let origin = origin.trim();
    if origin.is_empty() { return Err(bad_field("Invalid origin")); }
    validate_origin(origin, &rp_id)?;
    let params = options.get("pubKeyCredParams").and_then(Value::as_array);
    let has_es256 = params.map(|a| a.iter().any(|p| p.get("alg").and_then(Value::as_i64) == Some(-7))).unwrap_or(false);
    if !has_es256 { return Err(bad_request("RP does not accept ES256.")); }

    let signing_key = SigningKey::random(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let encoded = verifying_key.to_encoded_point(false);
    let raw_pub = encoded.as_bytes();
    if raw_pub.len() != 65 { return Err(bad_request("unexpected P-256 public key length")); }
    let pkcs8 = signing_key.to_pkcs8_der().map_err(db_err)?;
    let spki = verifying_key.to_public_key_der().map_err(db_err)?;
    let credential_id = random_bytes(16);

    let mut cose = Vec::new();
    cbor_map(&mut cose, 5);
    cbor_int(&mut cose, 1); cbor_int(&mut cose, 2);
    cbor_int(&mut cose, 3); cbor_int(&mut cose, -7);
    cbor_int(&mut cose, -1); cbor_int(&mut cose, 1);
    cbor_int(&mut cose, -2); cbor_bytes(&mut cose, &raw_pub[1..33]);
    cbor_int(&mut cose, -3); cbor_bytes(&mut cose, &raw_pub[33..65]);

    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&SHA256(rp_id.as_bytes()));
    auth_data.push(0x01 | 0x04 | 0x40);
    auth_data.extend_from_slice(&[0, 0, 0, 0]);
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&credential_id);
    auth_data.extend_from_slice(&cose);

    let challenge = options.get("challenge").and_then(Value::as_str).unwrap_or("");
    let client_data = json!({"type":"webauthn.create","challenge":challenge,"origin":origin,"crossOrigin":false});
    let client_json = serde_json::to_vec(&client_data).map_err(db_err)?;

    let mut attestation = Vec::new();
    cbor_map(&mut attestation, 3);
    cbor_text(&mut attestation, "fmt"); cbor_text(&mut attestation, "none");
    cbor_text(&mut attestation, "attStmt"); cbor_map(&mut attestation, 0);
    cbor_text(&mut attestation, "authData"); cbor_bytes(&mut attestation, &auth_data);

    let passkey = json!({
        "relyingPartyId": rp_id,
        "relyingPartyName": rp.get("name").and_then(Value::as_str).unwrap_or(""),
        "b64UserId": user.get("id").and_then(Value::as_str).unwrap_or(""),
        "username": user.get("name").and_then(Value::as_str).unwrap_or(""),
        "displayName": user.get("displayName").and_then(Value::as_str).unwrap_or(""),
        "alg": -7,
        "b64CredentialId": b64(&credential_id),
        "b64PubKey": b64(raw_pub),
        "b64PrivKey": b64(pkcs8.as_bytes()),
        "createdAt": now_millis(),
    });
    obj.insert("passkey".into(), passkey);

    let id = b64(&credential_id);
    Ok(json!({
        "id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": b64(&client_json),
            "authenticatorData": b64(&auth_data),
            "publicKey": b64(spki.as_bytes()),
            "publicKeyAlgorithm": -7,
            "attestationObject": b64(&attestation),
            "transports": ["internal"]
        },
        "clientExtensionResults": {}
    }))
}

pub fn passkey_login(item: &ItemData, origin: &str, options: &Value) -> Result<Value> {
    if item.item_type != ITEM_LOGIN {
        return Err(not_found("Login item not found."));
    }
    let passkey = item.data.get("passkey").and_then(Value::as_object).ok_or_else(|| not_found("Login item has no passkey."))?;
    let rp_id = options.get("rpId").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if rp_id.is_empty() { return Err(bad_field("Invalid rpId")); }
    let origin = origin.trim();
    if origin.is_empty() { return Err(bad_field("Invalid origin")); }
    validate_origin(origin, &rp_id)?;
    let stored_rp = passkey.get("relyingPartyId").and_then(Value::as_str).unwrap_or("");
    if !rp_id.eq_ignore_ascii_case(stored_rp) {
        return Err(bad_request(format!("RP id mismatch: stored='{stored_rp}' requested='{rp_id}'")));
    }
    let credential_id = b64_decode(passkey.get("b64CredentialId").and_then(Value::as_str).unwrap_or(""))?;
    if let Some(allow) = options.get("allowCredentials").and_then(Value::as_array) {
        if !allow.is_empty() {
            let found = allow.iter().any(|c| {
                c.get("id").and_then(Value::as_str).and_then(|v| b64_decode(v).ok()).map(|v| v == credential_id).unwrap_or(false)
            });
            if !found { return Err(not_found("Stored passkey not listed in allowCredentials.")); }
        }
    }
    let priv_text = passkey.get("b64PrivKey").and_then(Value::as_str).ok_or_else(|| not_found("Passkey private key is missing."))?;
    let pkcs8 = b64_decode(priv_text)?;
    let signing_key = SigningKey::from_pkcs8_der(&pkcs8).map_err(|e| bad_request(format!("PKCS#8 import failed: {e}")))?;
    let challenge = options.get("challenge").and_then(Value::as_str).unwrap_or("");
    let client_data = json!({"type":"webauthn.get","challenge":challenge,"origin":origin,"crossOrigin":false});
    let client_json = serde_json::to_vec(&client_data).map_err(db_err)?;
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&SHA256(rp_id.as_bytes()));
    auth_data.push(0x01 | 0x04);
    auth_data.extend_from_slice(&[0, 0, 0, 0]);
    let mut to_sign = auth_data.clone();
    to_sign.extend_from_slice(&SHA256(&client_json));
    let signature: P256Signature = signing_key.sign(&to_sign);
    let sig_der = signature.to_der();
    let id = b64(&credential_id);
    let user_handle = passkey.get("b64UserId").and_then(Value::as_str).filter(|s| !s.is_empty());
    let mut response = json!({
        "id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": b64(&client_json),
            "authenticatorData": b64(&auth_data),
            "signature": b64(sig_der.as_bytes())
        },
        "clientExtensionResults": {}
    });
    if let Some(handle) = user_handle { response["response"]["userHandle"] = json!(handle); }
    Ok(response)
}

#[derive(Debug, Clone)]
pub struct VaultConfig {
    pub iterations: u32,
    pub salt: Vec<u8>,
    pub encrypted_dek: Vec<u8>,
    pub iv: Vec<u8>,
}

pub struct Vault {
    pub conn: Connection,
    pub path: String,
    pub initialized: bool,
}

const INIT_SQL: &str = include_str!("init.sql");

pub fn default_vault_path() -> String {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".to_string());
    let dir = PathBuf::from(&home).join(".mypassword");
    let _ = std::fs::create_dir_all(&dir);
    let pointer = dir.join("vault.path");
    if let Ok(text) = std::fs::read_to_string(&pointer) {
        let value = text.trim();
        if !value.is_empty() {
            let p = PathBuf::from(value);
            if p.is_absolute() {
                return p.to_string_lossy().to_string();
            }
            return PathBuf::from(&home).join(p).to_string_lossy().to_string();
        }
    }
    let default_path = PathBuf::from(&home).join("mypassword.db");
    default_path.to_string_lossy().to_string()
}

impl Vault {
    pub fn open(path: &str) -> Result<Self> {
        if let Some(parent) = PathBuf::from(path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let conn = Connection::open(path).map_err(db_err)?;
        let has_schema: bool = conn
            .query_row("SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='VaultVersion'", [], |r| r.get(0))
            .map_err(db_err)?;
        if !has_schema {
            conn.execute_batch(INIT_SQL).map_err(db_err)?;
        }
        let initialized: bool = conn
            .query_row("SELECT COUNT(*) > 0 FROM VaultConfig WHERE id = 1", [], |r| r.get(0))
            .map_err(db_err)?;
        Ok(Self { conn, path: path.to_string(), initialized })
    }

    fn config(&self) -> Result<Option<VaultConfig>> {
        self.conn
            .query_row(
                "SELECT pbe_iterations, b64_pbe_salt, b64_encrypted_dek, b64_encrypted_dek_iv FROM VaultConfig WHERE id = 1",
                [],
                |r| {
                    let it: i64 = r.get(0)?;
                    let salt: String = r.get(1)?;
                    let dek: String = r.get(2)?;
                    let iv: String = r.get(3)?;
                    Ok((it as u32, salt, dek, iv))
                },
            )
            .optional()
            .map_err(db_err)?
            .map(|(it, salt, dek, iv)| {
                Ok(VaultConfig {
                    iterations: it,
                    salt: b64_decode(&salt)?,
                    encrypted_dek: b64_decode(&dek)?,
                    iv: b64_decode(&iv)?,
                })
            })
            .transpose()
    }

    pub fn init(&mut self, password: &str) -> Result<Vec<u8>> {
        if self.initialized {
            return Err(bad_request("Vault already initialized."));
        }
        if password.chars().count() < PASSWORD_MIN_LENGTH {
            return Err(bad_request("Password too short."));
        }
        let dek = random_bytes(32);
        let salt = random_bytes(32);
        let iv = random_bytes(12);
        let pbe = derive_pbe(password, &salt, PBE_ITERATIONS);
        let encrypted = encrypt(&dek, &pbe, &iv)?;
        self.conn
            .execute(
                "INSERT INTO VaultConfig (id, pbe_iterations, b64_pbe_salt, b64_encrypted_dek, b64_encrypted_dek_iv) VALUES (1, ?, ?, ?, ?)",
                params![PBE_ITERATIONS as i64, b64(&salt), b64(&encrypted), b64(&iv)],
            )
            .map_err(db_err)?;
        self.initialized = true;
        Ok(dek)
    }

    pub fn unlock(&self, password: &str) -> Result<Option<Vec<u8>>> {
        let config = match self.config()? {
            Some(c) => c,
            None => return Ok(None),
        };
        let pbe = derive_pbe(password, &config.salt, config.iterations);
        match decrypt(&config.encrypted_dek, &pbe, &config.iv) {
            Ok(dek) if dek.len() == 32 => Ok(Some(dek)),
            _ => Ok(None),
        }
    }

    pub fn change_password(&mut self, old: &str, new: &str) -> Result<bool> {
        if new.chars().count() < PASSWORD_MIN_LENGTH {
            return Err(bad_request("Password too short."));
        }
        let dek = match self.unlock(old)? {
            Some(k) => k,
            None => return Ok(false),
        };
        let salt = random_bytes(32);
        let iv = random_bytes(12);
        let pbe = derive_pbe(new, &salt, PBE_ITERATIONS);
        let encrypted = encrypt(&dek, &pbe, &iv)?;
        self.conn
            .execute(
                "UPDATE VaultConfig SET pbe_iterations=?, b64_pbe_salt=?, b64_encrypted_dek=?, b64_encrypted_dek_iv=? WHERE id=1",
                params![PBE_ITERATIONS as i64, b64(&salt), b64(&encrypted), b64(&iv)],
            )
            .map_err(db_err)?;
        Ok(true)
    }

    pub fn save_pointer(&self) -> Result<()> {
        let home = std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .unwrap_or_else(|_| ".".into());
        let dir = PathBuf::from(home).join(".mypassword");
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("vault.path"), self.path.as_bytes()).map_err(db_err)
    }

    pub fn get_setting(&self, key: &str, fallback: &str) -> String {
        self.conn
            .query_row("SELECT setting_value FROM VaultSetting WHERE setting_key = ?", [key], |r| r.get::<_, String>(0))
            .optional()
            .ok()
            .flatten()
            .unwrap_or_else(|| fallback.to_string())
    }

    pub fn get_setting_int(&self, key: &str, fallback: i64) -> i64 {
        self.get_setting(key, &fallback.to_string()).parse().unwrap_or(fallback)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO VaultSetting (setting_key, setting_value) VALUES (?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value",
                params![key, value],
            )
            .map_err(db_err)?;
        Ok(())
    }

    pub fn data_version(&self) -> i64 {
        self.conn.query_row("SELECT version FROM VaultVersion WHERE id=1", [], |r| r.get(0)).unwrap_or(0)
    }

    fn inc_version(&self) -> Result<()> {
        self.conn.execute("UPDATE VaultVersion SET version = version + 1 WHERE id=1", []).map_err(db_err)?;
        Ok(())
    }

    fn decrypt_row(&self, row: &rusqlite::Row<'_>, key: &[u8; 32]) -> rusqlite::Result<ItemData> {
        let id: i64 = row.get(0)?;
        let fav: i64 = row.get(1)?;
        let del: i64 = row.get(2)?;
        let item_type: i32 = row.get(3)?;
        let data: String = row.get(4)?;
        let iv: String = row.get(5)?;
        let updated: i64 = row.get::<_, Option<i64>>(6)?.unwrap_or(0);
        let ciphertext = b64_decode(&data).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        let iv_bytes = b64_decode(&iv).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        let plain = decrypt(&ciphertext, key, &iv_bytes)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        let value: Value = serde_json::from_slice(&plain)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        Ok(ItemData { id, favorite: fav != 0, deleted: del != 0, updated_at: updated, item_type, data: value })
    }

    pub fn get_items(&self, key: &[u8; 32]) -> Result<Vec<ItemData>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, favorite, deleted, item_type, b64_encrypted_data, b64_encrypted_data_iv, updated_at FROM Item ORDER BY id")
            .map_err(db_err)?;
        let rows = stmt.query_map([], |row| self.decrypt_row(row, key)).map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    pub fn get_item(&self, key: &[u8; 32], id: i64) -> Result<Option<ItemData>> {
        self.conn
            .query_row(
                "SELECT id, favorite, deleted, item_type, b64_encrypted_data, b64_encrypted_data_iv, updated_at FROM Item WHERE id = ?",
                [id],
                |row| self.decrypt_row(row, key),
            )
            .optional()
            .map_err(db_err)
    }

    fn encrypt_fields(&self, key: &[u8; 32], _item_type: i32, data: &Value) -> Result<(String, String)> {
        let plain = serde_json::to_vec(data).map_err(db_err)?;
        let iv = random_bytes(12);
        let encrypted = encrypt(&plain, key, &iv)?;
        Ok((b64(&encrypted), b64(&iv)))
    }

    fn next_id(&self) -> i64 {
        let max: i64 = self.conn.query_row("SELECT COALESCE(MAX(id), 0) FROM Item", [], |r| r.get(0)).unwrap_or(0);
        let now = now_millis();
        if now > max { now } else { max + 1 }
    }

    pub fn create_item(&self, key: &[u8; 32], item_type: i32, data: Value) -> Result<ItemData> {
        let id = self.next_id();
        let now = now_millis();
        let (enc, iv) = self.encrypt_fields(key, item_type, &data)?;
        self.conn
            .execute(
                "INSERT INTO Item (id, favorite, deleted, item_type, b64_encrypted_data, b64_encrypted_data_iv, updated_at) VALUES (?, 0, 0, ?, ?, ?, ?)",
                params![id, item_type, enc, iv, now],
            )
            .map_err(db_err)?;
        self.inc_version()?;
        Ok(ItemData { id, favorite: false, deleted: false, updated_at: now, item_type, data })
    }

    pub fn update_item(&self, key: &[u8; 32], id: i64, item_type: i32, data: Value) -> Result<ItemData> {
        let existing = self.get_item(key, id)?.ok_or_else(|| not_found(format!("Item not found: {id}")))?;
        if existing.item_type != item_type {
            return Err(bad_field(format!("Item type not match: {item_type}")));
        }
        let now = now_millis();
        let (enc, iv) = self.encrypt_fields(key, item_type, &data)?;
        self.conn
            .execute(
                "INSERT INTO ItemHistory (hid, rid, b64_encrypted_data, b64_encrypted_data_iv, updated_at) SELECT ?, id, b64_encrypted_data, b64_encrypted_data_iv, updated_at FROM Item WHERE id = ?",
                params![now, id],
            )
            .map_err(db_err)?;
        self.conn
            .execute(
                "UPDATE Item SET b64_encrypted_data=?, b64_encrypted_data_iv=?, updated_at=? WHERE id=?",
                params![enc, iv, now, id],
            )
            .map_err(db_err)?;
        self.inc_version()?;
        Ok(ItemData { id, favorite: existing.favorite, deleted: existing.deleted, updated_at: now, item_type, data })
    }

    pub fn set_deleted(&self, id: i64, deleted: bool) -> Result<()> {
        self.conn
            .execute("UPDATE Item SET deleted=?, updated_at=? WHERE id=?", params![if deleted { 1 } else { 0 }, now_millis(), id])
            .map_err(db_err)?;
        self.inc_version()?;
        Ok(())
    }

    pub fn set_favorite(&self, id: i64, favorite: bool) -> Result<()> {
        self.conn
            .execute("UPDATE Item SET favorite=? WHERE id=?", params![if favorite { 1 } else { 0 }, id])
            .map_err(db_err)?;
        Ok(())
    }

    pub fn get_extension(&self, id: i64) -> Option<ExtensionConfig> {
        self.conn
            .query_row(
                "SELECT id, approve, seed, name, device FROM ExtensionConfig WHERE id = ?",
                [id],
                |r| {
                    Ok(ExtensionConfig {
                        id: r.get(0)?,
                        approve: r.get::<_, i64>(1)? != 0,
                        seed: r.get(2)?,
                        name: r.get(3)?,
                        device: r.get(4)?,
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn get_extensions(&self) -> Vec<ExtensionConfig> {
        let mut out = Vec::new();
        if let Ok(mut stmt) = self.conn.prepare("SELECT id, approve, seed, name, device FROM ExtensionConfig ORDER BY id") {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok(ExtensionConfig {
                    id: r.get(0)?,
                    approve: r.get::<_, i64>(1)? != 0,
                    seed: r.get(2)?,
                    name: r.get(3)?,
                    device: r.get(4)?,
                })
            }) {
                for row in rows.flatten() { out.push(row); }
            }
        }
        out
    }

    pub fn save_extension_request(&self, name: &str, device: &str) -> Result<ExtensionConfig> {
        let name = name.trim();
        let device = device.trim();
        if name.is_empty() {
            return Err(bad_field("Invalid name"));
        }
        if device.is_empty() {
            return Err(bad_field("Invalid device"));
        }
        let max_id: i64 = self.conn.query_row("SELECT COALESCE(MAX(id), 0) FROM ExtensionConfig", [], |r| r.get(0)).unwrap_or(0);
        let id = if now_millis() > max_id { now_millis() } else { max_id + 1 };
        let alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let seed: String = random_bytes(16).iter().map(|b| alphabet[(*b as usize) % alphabet.len()] as char).collect();
        self.conn
            .execute(
                "INSERT INTO ExtensionConfig (id, approve, seed, name, device) VALUES (?, 0, ?, ?, ?)",
                params![id, seed, name, device],
            )
            .map_err(db_err)?;
        Ok(ExtensionConfig { id, approve: false, seed, name: name.to_string(), device: device.to_string() })
    }

    pub fn approve_extension(&self, id: i64, approve: bool) -> Result<()> {
        if self.get_extension(id).is_none() {
            return Err(not_found("Extension request not found."));
        }
        if approve {
            self.conn.execute("UPDATE ExtensionConfig SET approve=1 WHERE id=?", [id]).map_err(db_err)?;
        } else {
            self.conn.execute("DELETE FROM ExtensionConfig WHERE id=?", [id]).map_err(db_err)?;
        }
        Ok(())
    }

    pub fn validate_extension(&self, id: &str, timestamp: &str, signature: &str) -> Option<Extension> {
        let id: i64 = id.trim().parse().ok()?;
        let ts: i64 = timestamp.trim().parse().ok()?;
        if (ts - now_millis()).abs() > 30_000 {
            return None;
        }
        let config = self.get_extension(id)?;
        if !config.approve {
            return None;
        }
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(config.seed.as_bytes()).ok()?;
        mac.update(timestamp.as_bytes());
        let expected = hex::encode(mac.finalize().into_bytes());
        if signature.trim().to_lowercase() != expected {
            return None;
        }
        Some(Extension { id: config.id, name: config.name, device: config.device })
    }

    pub fn insert_sample_data(&self, key: &[u8; 32]) -> Result<()> {
        self.create_item(key, ITEM_LOGIN, json!({
            "title":"MyPassword","username":"example@puppylab.org","password":"my-password-for-test-1",
            "websites":["https://mypassword.puppylab.org/login.html"]
        }))?;
        self.create_item(key, ITEM_LOGIN, json!({
            "title":"MyPassword","username":"test@puppylab.org","password":"my-password-for-test-2",
            "websites":["https://mypassword.puppylab.org/login.html"]
        }))?;
        self.create_item(key, ITEM_NOTE, json!({
            "title":"Wi-Fi Password","content":"SSID: Home-5G\nPassword: 12345678"
        }))?;
        self.create_item(key, ITEM_NOTE, json!({
            "title":"Software License","content":"MyPassword is a free, open source desktop password manager.\nSource: https://github.com/michaelliao/mypassword\nLicense: GPLv3"
        }))?;
        self.create_item(key, ITEM_IDENTITY, json!({
            "name":"Simpson","email":"ChunkyLover53@aol.com","passport_number":"E-1234567890",
            "identity_number":"ID-1234567890","mobiles":["+1 123456789"],"address":"742 Evergreen Terrace, Springfield","zip_code":"58008"
        }))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_reference_vectors() {
        let salt = b"32byte-salt-01234567890123456789";
        let pbe = derive_pbe("HelloMyPassword", salt, 1000);
        assert_eq!(b64(&pbe), "tIN93XrCsToiIhqiV6egL57-mB4Eg6aiMsShYFYRmeA");

        let key: [u8; 32] = *b"32byte-skey-01234567890123456789";
        let iv = b"12byte-iv-xx";
        let encrypted = encrypt(b"Hello MyPassword!", &key, iv).unwrap();
        assert_eq!(b64(&encrypted), "2WxvtMZ1RYliSGQ71IklDjmWkqvil25zk7Wp_-tv6M7O");
        let plain = decrypt(&encrypted, &key, iv).unwrap();
        assert_eq!(plain, b"Hello MyPassword!");
    }

    #[test]
    fn passkey_register_and_login() {
        let mut item = ItemData {
            id: 1, favorite: false, deleted: false, updated_at: 0, item_type: ITEM_LOGIN,
            data: json!({"title":"Example","username":"alice","password":"secret"}),
        };
        let add_options = json!({
            "challenge":"Y2hhbGxlbmdl",
            "rp":{"id":"example.com","name":"Example"},
            "user":{"id":"dXNlcg","name":"alice","displayName":"Alice"},
            "pubKeyCredParams":[{"alg":-7,"type":"public-key"}]
        });
        let response = passkey_register(&mut item, "https://example.com", &add_options).unwrap();
        assert!(response.get("id").is_some());
        assert!(response.get("response").unwrap().get("publicKey").is_some());
        assert!(item.data.get("passkey").is_some());
        let credential_id = response["id"].as_str().unwrap();
        let login_options = json!({
            "challenge":"Y2hhbGxlbmdl", "rpId":"example.com",
            "allowCredentials":[{"id":credential_id}]
        });
        let assertion = passkey_login(&item, "https://example.com", &login_options).unwrap();
        assert!(assertion["response"]["signature"].as_str().unwrap().len() > 20);
    }

    #[test]
    fn extension_authorization() {
        let path = std::env::temp_dir().join(format!("mypassword-rust-ext-{}.db", now_millis()));
        let path_str = path.to_string_lossy().to_string();
        let mut vault = Vault::open(&path_str).unwrap();
        let _ = vault.init("password").unwrap();
        let config = vault.save_extension_request("Chrome", "PC").unwrap();
        let ts = now_millis().to_string();
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(config.seed.as_bytes()).unwrap();
        mac.update(ts.as_bytes());
        let signature = hex::encode(mac.finalize().into_bytes());
        assert!(vault.validate_extension(&config.id.to_string(), &ts, &signature).is_none());
        vault.approve_extension(config.id, true).unwrap();
        assert!(vault.validate_extension(&config.id.to_string(), &ts, &signature).is_some());
        vault.approve_extension(config.id, false).unwrap();
        assert!(vault.validate_extension(&config.id.to_string(), &ts, &signature).is_none());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn vault_lifecycle_and_item_crud() {
        let path = std::env::temp_dir().join(format!("mypassword-rust-{}.db", now_millis()));
        let path_str = path.to_string_lossy().to_string();
        let mut vault = Vault::open(&path_str).unwrap();
        assert!(!vault.initialized);
        let key_vec = vault.init("password").unwrap();
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_vec);
        assert!(vault.initialized);
        assert!(vault.unlock("password").unwrap().is_some());
        assert!(vault.unlock("wrong").unwrap().is_none());

        let item = vault
            .create_item(&key, ITEM_LOGIN, json!({"title":"GitHub","username":"alice","password":"s3cret"}))
            .unwrap();
        let items = vault.get_items(&key).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title(), "GitHub");
        assert_eq!(items[0].password(), "s3cret");

        let updated = vault
            .update_item(&key, item.id, ITEM_LOGIN, json!({"title":"GitHub","username":"alice","password":"new-secret"}))
            .unwrap();
        assert_eq!(updated.password(), "new-secret");
        vault.set_deleted(item.id, true).unwrap();
        assert!(vault.get_item(&key, item.id).unwrap().unwrap().deleted);
        vault.set_deleted(item.id, false).unwrap();
        assert!(!vault.get_item(&key, item.id).unwrap().unwrap().deleted);

        vault.set_setting("auto_lock", "15").unwrap();
        assert_eq!(vault.get_setting("auto_lock", "10"), "15");
        let _ = std::fs::remove_file(path);
    }
}
