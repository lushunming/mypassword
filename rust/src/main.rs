#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod core;
mod http;
mod platform;

use crate::core::{
    random_bytes, ExtensionConfig, ItemData, Vault, ITEM_IDENTITY, ITEM_LOGIN, ITEM_NOTE,
    PASSWORD_MIN_LENGTH, SETTING_AUTO_LOCK, SETTING_CLEAR_CLIPBOARD, SETTING_KEEP_TRAY,
};
use cpui::{App as CpuiApp, AppControl, Bitmap, Options, Ui, Waker, Window};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(crate) const PORT: u16 = 27432;

pub(crate) struct SharedState {
    pub key: Option<Vec<u8>>,
    pub revision: u64,
    pub pending_pair: Option<ExtensionConfig>,
    pub pair_revision: u64,
    pub activate: bool,
    pub tray_action: Option<String>,
    pub copy_text: Option<String>,
    pub last_active: Option<Instant>,
    pub clipboard_until: Option<Instant>,
    pub clipboard_value: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    Unlock,
    Init,
    Locate,
    Vault,
    Edit,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Favorite,
    Trash,
}

struct App {
    vault: Vault,
    path_input: String,
    tray_ok: bool,
    hide_to_tray: bool,
    waker: Option<Waker>,
    shared: Arc<Mutex<SharedState>>,
    seen_revision: u64,
    pair_revision: u64,
    screen: Screen,
    password: String,
    password2: String,
    error: String,
    info: String,
    items: Vec<ItemData>,
    selected_id: i64,
    query: String,
    filter: Filter,
    type_filter: i32,
    show_password: bool,
    draft_id: i64,
    draft_type: i32,
    draft_title: String,
    draft_username: String,
    draft_password: String,
    draft_content: String,
    draft_email: String,
    draft_address: String,
    draft_website: String,
    draft_note: String,
    draft_totp_secret: String,
    draft_totp_issuer: String,
    draft_passport: String,
    draft_identity_number: String,
    draft_tax: String,
    draft_mobiles: String,
    draft_telephones: String,
    draft_zip: String,
    auto_lock: String,
    clear_clipboard: String,
    keep_tray: bool,
    old_password: String,
    new_password: String,
    new_password2: String,
    gen_length: String,
    gen_style: usize,
    gen_result: String,
    started: std::time::Instant,
}

impl App {
    fn new() -> Self {
        let path = core::default_vault_path();
        let vault = Vault::open(&path).unwrap_or_else(|_| Vault::open("mypassword.db").unwrap());
        let screen = if vault.initialized { Screen::Unlock } else { Screen::Init };
        let auto_lock = vault.get_setting(SETTING_AUTO_LOCK, "10");
        let clear_clipboard = vault.get_setting(SETTING_CLEAR_CLIPBOARD, "1");
        let keep_tray = vault.get_setting_int(SETTING_KEEP_TRAY, 1) != 0;
        Self {
            path_input: path,
            vault,
            tray_ok: false,
            hide_to_tray: false,
            waker: None,
            shared: Arc::new(Mutex::new(SharedState {
                key: None,
                revision: 0,
                pending_pair: None,
                pair_revision: 0,
                activate: false,
                tray_action: None,
                copy_text: None,
                last_active: None,
                clipboard_until: None,
                clipboard_value: None,
            })),
            seen_revision: 0,
            pair_revision: 0,
            screen,
            password: String::new(),
            password2: String::new(),
            error: String::new(),
            info: String::new(),
            items: Vec::new(),
            selected_id: 0,
            query: String::new(),
            filter: Filter::All,
            type_filter: 0,
            show_password: false,
            draft_id: 0,
            draft_type: ITEM_LOGIN,
            draft_title: String::new(),
            draft_username: String::new(),
            draft_password: String::new(),
            draft_content: String::new(),
            draft_email: String::new(),
            draft_address: String::new(),
            draft_website: String::new(),
            draft_note: String::new(),
            draft_totp_secret: String::new(),
            draft_totp_issuer: String::new(),
            draft_passport: String::new(),
            draft_identity_number: String::new(),
            draft_tax: String::new(),
            draft_mobiles: String::new(),
            draft_telephones: String::new(),
            draft_zip: String::new(),
            auto_lock,
            clear_clipboard,
            keep_tray,
            old_password: String::new(),
            new_password: String::new(),
            new_password2: String::new(),
            gen_length: "20".into(),
            gen_style: 3,
            gen_result: String::new(),
            started: std::time::Instant::now(),
        }
    }

    fn switch_vault(&mut self, path: &str) {
        let path = path.trim();
        if path.is_empty() {
            self.error = "请输入密码库路径。".into();
            return;
        }
        match Vault::open(path) {
            Ok(vault) => {
                let target = vault.path.clone();
                let _ = vault.save_pointer();
                let initialized = vault.initialized;
                self.auto_lock = vault.get_setting(SETTING_AUTO_LOCK, "10");
                self.clear_clipboard = vault.get_setting(SETTING_CLEAR_CLIPBOARD, "1");
                self.keep_tray = vault.get_setting_int(SETTING_KEEP_TRAY, 1) != 0;
                self.vault = vault;
                self.path_input = target.clone();
                self.items.clear();
                self.selected_id = 0;
                if let Ok(mut g) = self.shared.lock() {
                    g.key = None;
                    g.revision += 1;
                }
                self.seen_revision = self.shared.lock().map(|g| g.revision).unwrap_or(0);
                self.password.clear();
                self.password2.clear();
                self.error.clear();
                self.info = format!("已切换密码库：{target}");
                self.screen = if initialized { Screen::Unlock } else { Screen::Init };
            }
            Err(e) => self.error = e.to_string(),
        }
    }

    fn key_array(&self) -> Option<[u8; 32]> {
        let guard = self.shared.lock().ok()?;
        let k = guard.key.as_ref()?;
        if k.len() == 32 {
            let mut a = [0u8; 32];
            a.copy_from_slice(k);
            Some(a)
        } else {
            None
        }
    }

    fn load_items(&mut self) {
        let Some(key) = self.key_array() else { return };
        match self.vault.get_items(&key) {
            Ok(items) => {
                if self.selected_id == 0 {
                    self.selected_id = items.iter().find(|i| !i.deleted).map(|i| i.id).unwrap_or(0);
                }
                self.items = items;
            }
            Err(e) => self.error = e.to_string(),
        }
    }

    fn filtered(&self) -> Vec<ItemData> {
        let q = self.query.trim().to_lowercase();
        self.items
            .iter()
            .filter(|item| {
                let filter_ok = match self.filter {
                    Filter::Trash => item.deleted,
                    Filter::Favorite => !item.deleted && item.favorite,
                    Filter::All => !item.deleted,
                };
                let query_ok = q.is_empty()
                    || item.title().to_lowercase().contains(&q)
                    || item.username().to_lowercase().contains(&q)
                    || item.str_field("memo").to_lowercase().contains(&q);
                let type_ok = self.type_filter == 0 || item.item_type == self.type_filter;
                filter_ok && type_ok && query_ok
            })
            .cloned()
            .collect()
    }

    fn selected_item(&self) -> Option<ItemData> {
        self.items.iter().find(|i| i.id == self.selected_id).cloned()
    }

    fn begin_new(&mut self, item_type: i32) {
        self.draft_id = 0;
        self.draft_type = item_type;
        self.draft_title.clear();
        self.draft_username.clear();
        self.draft_password.clear();
        self.draft_content.clear();
        self.draft_email.clear();
        self.draft_address.clear();
        self.draft_website.clear();
        self.draft_note.clear();
        self.draft_totp_secret.clear();
        self.draft_totp_issuer.clear();
        self.draft_passport.clear();
        self.draft_identity_number.clear();
        self.draft_tax.clear();
        self.draft_mobiles.clear();
        self.draft_telephones.clear();
        self.draft_zip.clear();
        self.error.clear();
        self.screen = Screen::Edit;
    }

    fn begin_edit(&mut self) {
        let Some(item) = self.selected_item() else { return };
        self.draft_id = item.id;
        self.draft_type = item.item_type;
        self.draft_title = if item.item_type == ITEM_IDENTITY { item.str_field("name") } else { item.title() };
        self.draft_username = item.str_field("username");
        self.draft_password = item.str_field("password");
        self.draft_content = item.str_field("content");
        self.draft_email = item.str_field("email");
        self.draft_address = item.str_field("address");
        self.draft_website = item.web_sites().first().cloned().unwrap_or_default();
        self.draft_note = item.str_field("memo");
        self.draft_totp_secret = item.data.pointer("/totp/secret").and_then(Value::as_str).unwrap_or("").to_string();
        self.draft_totp_issuer = item.data.pointer("/totp/issuer").and_then(Value::as_str).unwrap_or("").to_string();
        self.draft_passport = item.str_field("passport_number");
        self.draft_identity_number = item.str_field("identity_number");
        self.draft_tax = item.str_field("tax_number");
        self.draft_mobiles = item.data.get("mobiles").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default();
        self.draft_telephones = item.data.get("telephones").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default();
        self.draft_zip = item.str_field("zip_code");
        self.error.clear();
        self.screen = Screen::Edit;
    }

    fn save_item(&mut self) {
        let Some(key) = self.key_array() else { return };
        let mut data = if self.draft_id != 0 {
            self.items.iter().find(|i| i.id == self.draft_id).map(|i| i.data.clone()).unwrap_or_else(|| json!({}))
        } else {
            json!({})
        };
        let obj = data.as_object_mut().unwrap();
        match self.draft_type {
            ITEM_LOGIN => {
                if self.draft_title.trim().is_empty() {
                    self.error = "标题不能为空。".into();
                    return;
                }
                obj.insert("title".into(), json!(self.draft_title));
                obj.insert("username".into(), json!(self.draft_username));
                obj.insert("password".into(), json!(self.draft_password));
                if !self.draft_website.trim().is_empty() {
                    obj.insert("websites".into(), json!([self.draft_website.trim()]));
                }
                obj.insert("memo".into(), json!(self.draft_note));
                if !self.draft_totp_secret.trim().is_empty() {
                    obj.insert("totp".into(), json!({
                        "secret": self.draft_totp_secret.trim().replace(' ', "").to_uppercase(),
                        "issuer": self.draft_totp_issuer.trim(),
                        "algorithm": "SHA1", "digits": 6, "period": 30
                    }));
                } else {
                    obj.remove("totp");
                }
            }
            ITEM_NOTE => {
                if self.draft_title.trim().is_empty() {
                    self.error = "标题不能为空。".into();
                    return;
                }
                obj.insert("title".into(), json!(self.draft_title));
                obj.insert("content".into(), json!(self.draft_content));
            }
            ITEM_IDENTITY => {
                if self.draft_title.trim().is_empty() {
                    self.error = "姓名不能为空。".into();
                    return;
                }
                obj.insert("name".into(), json!(self.draft_title));
                obj.insert("email".into(), json!(self.draft_email));
                obj.insert("address".into(), json!(self.draft_address));
                obj.insert("passport_number".into(), json!(self.draft_passport));
                obj.insert("identity_number".into(), json!(self.draft_identity_number));
                obj.insert("tax_number".into(), json!(self.draft_tax));
                obj.insert("mobiles".into(), json!(self.draft_mobiles.split(',').map(str::trim).filter(|s| !s.is_empty()).collect::<Vec<_>>()));
                obj.insert("telephones".into(), json!(self.draft_telephones.split(',').map(str::trim).filter(|s| !s.is_empty()).collect::<Vec<_>>()));
                obj.insert("zip_code".into(), json!(self.draft_zip));
                obj.insert("memo".into(), json!(self.draft_note));
            }
            _ => {}
        }
        let result = if self.draft_id == 0 {
            self.vault.create_item(&key, self.draft_type, data)
        } else {
            self.vault.update_item(&key, self.draft_id, self.draft_type, data)
        };
        match result {
            Ok(item) => {
                self.selected_id = item.id;
                self.screen = Screen::Vault;
                self.error.clear();
                self.info = "条目已保存".into();
                self.load_items();
            }
            Err(e) => self.error = e.to_string(),
        }
    }

    fn save_settings(&mut self) {
        let _ = self.vault.set_setting(SETTING_AUTO_LOCK, self.auto_lock.trim());
        let _ = self.vault.set_setting(SETTING_CLEAR_CLIPBOARD, self.clear_clipboard.trim());
        let _ = self.vault.set_setting(SETTING_KEEP_TRAY, if self.keep_tray { "1" } else { "0" });
        self.info = "设置已保存".into();
        self.error.clear();
    }

    fn generate_password(&mut self) {
        let len: usize = self.gen_length.trim().parse().unwrap_or(16).clamp(4, 100);
        let pools: [&[u8]; 4] = [
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
            b"0123456789",
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789?!@#$%&*()-_+=[]{}<>:;,.",
        ];
        let pool = pools[self.gen_style.min(3)];
        let bytes = random_bytes(len);
        let value: String = bytes.iter().map(|b| pool[(*b as usize) % pool.len()] as char).collect();
        self.gen_result = value;
    }

    fn change_master_password(&mut self) {
        if self.new_password.chars().count() < PASSWORD_MIN_LENGTH {
            self.error = format!("密码至少需要 {PASSWORD_MIN_LENGTH} 个字符。");
        } else if self.new_password != self.new_password2 {
            self.error = "两次输入的密码不一致。".into();
        } else {
            match self.vault.change_password(&self.old_password, &self.new_password) {
                Ok(true) => {
                    self.old_password.clear();
                    self.new_password.clear();
                    self.new_password2.clear();
                    self.info = "主密码已修改".into();
                    self.error.clear();
                }
                Ok(false) => self.error = "当前密码不正确。".into(),
                Err(e) => self.error = e.to_string(),
            }
        }
    }
}

impl CpuiApp for App {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        let tray_action = self.shared.lock().ok().and_then(|mut g| g.tray_action.take());
        if let Some(action) = tray_action {
            match action.as_str() {
                "lock" => {
                    if let Ok(mut g) = self.shared.lock() {
                        g.key = None;
                        g.revision += 1;
                    }
                    self.items.clear();
                    self.password.clear();
                    self.screen = Screen::Unlock;
                }
                "settings" => self.screen = Screen::Settings,
                "quit" => {
                    ui.quit();
                    return;
                }
                _ => {}
            }
        }
        let auto_minutes = self.vault.get_setting_int(SETTING_AUTO_LOCK, 10);
        let auto_locked = if auto_minutes > 0 {
            self.shared
                .lock()
                .ok()
                .map(|mut g| {
                    if g.key.is_some() && g.last_active.map(|t| t.elapsed() >= Duration::from_secs(auto_minutes as u64 * 60)).unwrap_or(false) {
                        g.key = None;
                        g.revision += 1;
                        true
                    } else {
                        false
                    }
                })
                .unwrap_or(false)
        } else {
            false
        };
        if auto_locked {
            self.screen = Screen::Unlock;
            self.items.clear();
            self.password.clear();
            self.info = "已自动锁定".into();
        }
        let pending = self.shared.lock().ok().and_then(|g| g.pending_pair.clone());
        if let Some(config) = pending {
            self.pair_page(ui, &config);
            return;
        }
        let (copy, revision, has_key) = self
            .shared
            .lock()
            .map(|mut g| (g.copy_text.take(), g.revision, g.key.is_some()))
            .unwrap_or((None, self.seen_revision, self.key_array().is_some()));
        if let Some(text) = copy {
            ui.copy_text(text.clone());
            let minutes = self.vault.get_setting_int(SETTING_CLEAR_CLIPBOARD, 1);
            if let Ok(mut g) = self.shared.lock() {
                g.clipboard_value = Some(text);
                g.clipboard_until = if minutes > 0 { Some(Instant::now() + Duration::from_secs(minutes as u64 * 60)) } else { None };
            }
        }
        let clear_value = self.shared.lock().ok().and_then(|g| {
            if let (Some(until), Some(value)) = (g.clipboard_until, g.clipboard_value.as_ref()) {
                if Instant::now() >= until { Some(value.clone()) } else { None }
            } else { None }
        });
        if let Some(value) = clear_value {
            if ui.clipboard_text().as_deref() == Some(value.as_str()) {
                ui.copy_text("");
            }
            if let Ok(mut g) = self.shared.lock() {
                g.clipboard_until = None;
                g.clipboard_value = None;
            }
        }
        if revision != self.seen_revision {
            self.seen_revision = revision;
            if has_key {
                self.load_items();
                if self.screen == Screen::Unlock {
                    self.screen = Screen::Vault;
                }
            } else if self.screen == Screen::Vault {
                self.screen = Screen::Unlock;
            }
        }
        let _ = self.started.elapsed().as_secs();
        ui.request_repaint_after(Duration::from_secs(1));
        match self.screen {
            Screen::Unlock => self.unlock_page(ui),
            Screen::Init => self.init_page(ui),
            Screen::Locate => self.locate_page(ui),
            Screen::Vault => self.vault_page(ui),
            Screen::Edit => self.edit_page(ui),
            Screen::Settings => self.settings_page(ui),
        }
    }

    fn close_requested(&mut self, _window: Window) -> bool {
        if self.keep_tray && self.tray_ok {
            self.hide_to_tray = true;
            if let Some(waker) = &self.waker {
                waker.wake();
            }
            false
        } else {
            true
        }
    }

    fn update(&mut self, app: &mut AppControl<'_>) {
        self.waker = Some(app.waker());
        if self.hide_to_tray {
            app.hide_window(Window::MAIN);
            self.hide_to_tray = false;
        }
        let activate = self
            .shared
            .lock()
            .ok()
            .map(|mut g| std::mem::replace(&mut g.activate, false))
            .unwrap_or(false);
        if activate {
            app.focus_window(Window::MAIN);
        }
        if app.windows().is_empty() {
            app.quit();
        }
    }
}

impl App {
    fn pair_page(&mut self, ui: &mut Ui<'_>, config: &ExtensionConfig) {
        ui.column().fill().p(24).items_center().justify_center().children(|ui| {
            ui.card().w(500).children(|ui| {
                ui.title("浏览器扩展配对");
                ui.text("一个浏览器扩展请求访问此密码库。").muted();
                ui.text(format!("名称：{}", config.name));
                ui.text(format!("设备：{}", config.device));
                ui.text("仅当你本人发起了此配对请求时才批准。").text_sm().muted();
                ui.row().gap(8).children(|ui| {
                    if ui.button("批准").primary().clicked() {
                        let _ = self.vault.approve_extension(config.id, true);
                        if let Ok(mut g) = self.shared.lock() {
                            g.pending_pair = None;
                            g.pair_revision += 1;
                        }
                        self.info = "扩展已配对".into();
                        if self.key_array().is_some() {
                            self.screen = Screen::Vault;
                            self.load_items();
                        }
                    }
                    if ui.button("拒绝").outline().clicked() {
                        let _ = self.vault.approve_extension(config.id, false);
                        if let Ok(mut g) = self.shared.lock() {
                            g.pending_pair = None;
                            g.pair_revision += 1;
                        }
                        self.info = "已拒绝扩展配对".into();
                    }
                });
            });
        });
    }
}

impl App {
    fn unlock_page(&mut self, ui: &mut Ui<'_>) {
        ui.column().fill().p(24).items_center().justify_center().children(|ui| {
            ui.card().w(420).max_w(520).children(|ui| {
                ui.title("MyPassword");
                ui.text("Rust + CPUI · 本地加密密码库").muted();
                ui.text("主密码").text_sm().muted();
                let submitted = ui.text_input(&mut self.password).password().placeholder("输入主密码").w_fill().response().changed();
                let _ = submitted;
                let danger = ui.theme().danger;
                if !self.error.is_empty() {
                    ui.text(&self.error).text_color(danger);
                }
                if ui.button("解锁").primary().w_fill().clicked() {
                    match self.vault.unlock(&self.password) {
                        Ok(Some(key)) => {
                            if let Ok(mut shared) = self.shared.lock() {
                                shared.key = Some(key.clone());
                                shared.last_active = Some(Instant::now());
                                shared.revision += 1;
                            }
                            self.password.clear();
                            self.error.clear();
                            self.screen = Screen::Vault;
                            self.load_items();
                        }
                        Ok(None) => self.error = "主密码不正确。".into(),
                        Err(e) => self.error = e.to_string(),
                    }
                }
                if ui.button("更换密码库").outline().w_fill().clicked() {
                    self.path_input = self.vault.path.clone();
                    self.error.clear();
                    self.screen = Screen::Locate;
                }
                ui.text(format!("密码库：{}", self.vault.path)).text_sm().muted();
            });
        });
    }

    fn locate_page(&mut self, ui: &mut Ui<'_>) {
        ui.column().fill().p(24).items_center().justify_center().children(|ui| {
            ui.card().w(620).max_w(760).children(|ui| {
                ui.title("定位或切换密码库");
                ui.text("输入已有密码库路径，或输入新路径创建密码库。").muted();
                ui.text("密码库路径").text_sm().muted();
                ui.text_input(&mut self.path_input).w_fill();
                if !self.error.is_empty() {
                    let danger = ui.theme().danger;
                    ui.text(&self.error).text_color(danger);
                }
                if !self.info.is_empty() {
                    ui.text(&self.info).muted();
                }
                ui.row().gap(8).children(|ui| {
                    if ui.button("打开 / 切换").primary().clicked() {
                        let path = self.path_input.clone();
                        self.switch_vault(&path);
                    }
                    if ui.button("使用默认路径").outline().clicked() {
                        self.path_input = core::default_vault_path();
                    }
                    if ui.button("取消").ghost().clicked() {
                        self.error.clear();
                        self.screen = if self.vault.initialized { Screen::Unlock } else { Screen::Init };
                    }
                });
            });
        });
    }

    fn init_page(&mut self, ui: &mut Ui<'_>) {
        ui.column().fill().p(24).items_center().justify_center().children(|ui| {
            ui.card().w(440).children(|ui| {
                ui.title("创建密码库");
                ui.text("至少 8 个字符，遗失后无法找回。").muted();
                ui.text("主密码").text_sm().muted();
                ui.text_input(&mut self.password).password().placeholder("主密码").w_fill();
                ui.text("确认主密码").text_sm().muted();
                ui.text_input(&mut self.password2).password().placeholder("再次输入主密码").w_fill();
                let danger = ui.theme().danger;
                if !self.error.is_empty() {
                    ui.text(&self.error).text_color(danger);
                }
                if ui.button("创建密码库").primary().w_fill().clicked() {
                    if self.password.chars().count() < PASSWORD_MIN_LENGTH {
                        self.error = "密码至少需要 8 个字符。".into();
                    } else if self.password != self.password2 {
                        self.error = "两次输入的密码不一致。".into();
                    } else {
                        match self.vault.init(&self.password) {
                            Ok(key) => {
                                let mut key_array = [0u8; 32];
                                key_array.copy_from_slice(&key[..32]);
                                let _ = self.vault.insert_sample_data(&key_array);
                                let _ = self.vault.save_pointer();
                                if let Ok(mut shared) = self.shared.lock() {
                                    shared.key = Some(key.clone());
                                    shared.last_active = Some(Instant::now());
                                    shared.revision += 1;
                                }
                                self.password.clear();
                                self.password2.clear();
                                self.error.clear();
                                self.screen = Screen::Vault;
                                self.load_items();
                            }
                            Err(e) => self.error = e.to_string(),
                        }
                    }
                }
            });
        });
    }

    fn vault_page(&mut self, ui: &mut Ui<'_>) {
        ui.row().fill().gap(12).children(|ui| {
            ui.card().w(200).h_fill().children(|ui| self.sidebar(ui));
            ui.card().w(340).h_fill().children(|ui| self.list_pane(ui));
            ui.card().fill().h_fill().children(|ui| self.detail_pane(ui));
        });
    }

    fn sidebar(&mut self, ui: &mut Ui<'_>) {
        ui.title("MyPassword");
        ui.text("本地加密密码库").text_sm().muted();
        ui.separator();
        let filters = [(Filter::All, "全部条目"), (Filter::Favorite, "收藏"), (Filter::Trash, "回收站")];
        for (filter, label) in filters {
            let clicked = if self.filter == filter {
                ui.button(label).primary().w_fill().clicked()
            } else {
                ui.button(label).ghost().w_fill().clicked()
            };
            if clicked {
                self.filter = filter;
            }
        }
        ui.separator();
        ui.text("类型").text_sm().muted();
        for (t, label) in [(ITEM_LOGIN, "登录"), (ITEM_NOTE, "笔记"), (ITEM_IDENTITY, "身份")] {
            let clicked = if self.type_filter == t {
                ui.button(label).primary().w_fill().clicked()
            } else {
                ui.button(label).ghost().w_fill().clicked()
            };
            if clicked {
                self.type_filter = if self.type_filter == t { 0 } else { t };
            }
        }
        ui.separator();
        ui.text("操作").text_sm().muted();
        if ui.button("新建条目").w_fill().clicked() {
            self.begin_new(ITEM_LOGIN);
        }
        if ui.button("设置").w_fill().clicked() {
            self.screen = Screen::Settings;
            self.error.clear();
        }
        if ui.button("锁定").outline().w_fill().clicked() {
            if let Ok(mut shared) = self.shared.lock() {
                shared.key = None;
                shared.revision += 1;
            }
            self.items.clear();
            self.password.clear();
            self.screen = Screen::Unlock;
        }
        ui.spacer();
        if !self.info.is_empty() {
            ui.text(&self.info).text_sm().muted();
        }
        ui.text(format!("库：{}", self.vault.path)).text_sm().muted();
    }

    fn list_pane(&mut self, ui: &mut Ui<'_>) {
        ui.text_input(&mut self.query).placeholder("搜索标题、用户名或备注").w_fill();
        let items = self.filtered();
        ui.text(format!("共 {} 个条目", items.len())).text_sm().muted();
        ui.scroll().h_fill().children(|ui| {
            if items.is_empty() {
                ui.text("没有匹配的条目。").muted();
            }
            for item in items {
                let selected = item.id == self.selected_id;
                let label = format!("{}  ·  {}", item.title(), item.username());
                let clicked = if selected {
                    ui.button(label).primary().w_fill().clicked()
                } else {
                    ui.button(label).ghost().w_fill().clicked()
                };
                if clicked {
                    self.selected_id = item.id;
                    self.show_password = false;
                }
            }
        });
    }

    fn detail_pane(&mut self, ui: &mut Ui<'_>) {
        let Some(item) = self.selected_item() else {
            ui.text("选择或新建一个条目。").muted();
            return;
        };
        ui.row().w_fill().justify_between().children(|ui| {
            ui.title(item.title());
            if item.favorite {
                if ui.button("★ 已收藏").ghost().clicked() {
                    let _ = self.vault.set_favorite(item.id, false);
                    self.load_items();
                }
            } else if ui.button("☆ 收藏").ghost().clicked() {
                let _ = self.vault.set_favorite(item.id, true);
                self.load_items();
            }
        });
        ui.text(item.username()).muted();
        ui.separator();
        match item.item_type {
            ITEM_LOGIN => {
                ui.text("密码").text_sm().muted();
                ui.row().gap(8).children(|ui| {
                    let value = if self.show_password { item.password() } else { "••••••••••••".into() };
                    ui.text(value).mono();
                    if ui.button(if self.show_password { "隐藏" } else { "显示" }).ghost().clicked() {
                        self.show_password = !self.show_password;
                    }
                    if ui.button("复制").ghost().clicked() {
                        ui.copy_text(item.password());
                        self.info = "已复制密码".into();
                    }
                    if ui.button("复制用户名").ghost().clicked() {
                        ui.copy_text(item.username());
                        self.info = "已复制用户名".into();
                    }
                });
                if let Some(totp) = item.data.get("totp") {
                    let secret = totp.get("secret").and_then(Value::as_str).unwrap_or("");
                    let alg = totp.get("algorithm").and_then(Value::as_str).unwrap_or("SHA1");
                    let digits = totp.get("digits").and_then(Value::as_u64).unwrap_or(6) as u32;
                    let period = totp.get("period").and_then(Value::as_u64).unwrap_or(30) as u32;
                    if !secret.is_empty() {
                        ui.text("两步验证").text_sm().muted();
                        match core::totp_code(secret, alg, digits, period) {
                            Ok(code) => ui.row().gap(8).children(|ui| {
                                ui.text(&code).text_size(26).font_bold().mono();
                                if ui.button("复制验证码").ghost().clicked() {
                                    ui.copy_text(code.clone());
                                    self.info = "已复制验证码".into();
                                }
                            }),
                            Err(e) => { ui.text(e.to_string()).muted(); }
                        }
                    }
                }
                if !item.web_sites().is_empty() {
                    ui.text("网站").text_sm().muted();
                    for site in item.web_sites() {
                        ui.text(site);
                    }
                }
                if !item.str_field("memo").is_empty() {
                    ui.text("备注").text_sm().muted();
                    ui.text(item.str_field("memo"));
                }
            }
            ITEM_NOTE => {
                ui.text("内容").text_sm().muted();
                ui.text(item.str_field("content"));
            }
            ITEM_IDENTITY => {
                for (label, key) in [("邮箱", "email"), ("手机", "mobiles"), ("地址", "address")] {
                    let value = item.data.get(key).map(|v| match v {
                        Value::String(s) => s.clone(),
                        Value::Array(a) => a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "),
                        _ => String::new(),
                    }).unwrap_or_default();
                    if !value.is_empty() {
                        ui.text(label).text_sm().muted();
                        ui.text(value);
                    }
                }
            }
            _ => {}
        }
        ui.separator();
        ui.row().gap(8).children(|ui| {
            if ui.button("编辑").primary().clicked() {
                self.begin_edit();
            }
            if item.deleted {
                if ui.button("恢复").outline().clicked() {
                    let _ = self.vault.set_deleted(item.id, false);
                    self.info = "已恢复".into();
                    self.load_items();
                }
            } else if ui.button("移入回收站").outline().clicked() {
                let _ = self.vault.set_deleted(item.id, true);
                self.info = "已移入回收站".into();
                self.load_items();
            }
        });
    }

    fn edit_page(&mut self, ui: &mut Ui<'_>) {
        ui.column().fill().p(24).items_center().children(|ui| {
            ui.card().w(620).max_w(760).children(|ui| {
                ui.title(if self.draft_id == 0 { "新建条目" } else { "编辑条目" });
                if self.draft_id == 0 {
                    ui.row().gap(8).children(|ui| {
                        for (t, label) in [(ITEM_LOGIN, "登录"), (ITEM_NOTE, "笔记"), (ITEM_IDENTITY, "身份")] {
                            let clicked = if self.draft_type == t { ui.button(label).primary().clicked() } else { ui.button(label).ghost().clicked() };
                            if clicked {
                                self.draft_type = t;
                            }
                        }
                    });
                }
                if !self.error.is_empty() {
                    let danger = ui.theme().danger;
                    ui.text(&self.error).text_color(danger);
                }
                ui.text(if self.draft_type == ITEM_IDENTITY { "姓名" } else { "标题" }).text_sm().muted();
                ui.text_input(&mut self.draft_title).w_fill();
                match self.draft_type {
                    ITEM_LOGIN => {
                        ui.text("用户名").text_sm().muted();
                        ui.text_input(&mut self.draft_username).w_fill();
                        ui.text("密码").text_sm().muted();
                        ui.text_input(&mut self.draft_password).password().revealable().w_fill();
                        ui.row().gap(8).children(|ui| {
                            if ui.button("生成密码").outline().clicked() {
                                self.generate_password();
                                self.draft_password = self.gen_result.clone();
                            }
                            if ui.button("复制密码").ghost().clicked() {
                                ui.copy_text(self.draft_password.clone());
                            }
                        });
                        ui.text("网站").text_sm().muted();
                        ui.text_input(&mut self.draft_website).placeholder("https://example.com").w_fill();
                        ui.text("备注").text_sm().muted();
                        ui.textarea(&mut self.draft_note).w_fill();
                        ui.text("TOTP 密钥").text_sm().muted();
                        ui.text_input(&mut self.draft_totp_secret).placeholder("JBSWY3DPEHPK3PXP").w_fill();
                        ui.text("TOTP 发行方").text_sm().muted();
                        ui.text_input(&mut self.draft_totp_issuer).w_fill();
                    }
                    ITEM_NOTE => {
                        ui.text("内容").text_sm().muted();
                        ui.textarea(&mut self.draft_content).w_fill();
                    }
                    ITEM_IDENTITY => {
                        ui.text("邮箱").text_sm().muted();
                        ui.text_input(&mut self.draft_email).w_fill();
                        ui.text("护照号").text_sm().muted();
                        ui.text_input(&mut self.draft_passport).w_fill();
                        ui.text("身份证号").text_sm().muted();
                        ui.text_input(&mut self.draft_identity_number).w_fill();
                        ui.text("税号").text_sm().muted();
                        ui.text_input(&mut self.draft_tax).w_fill();
                        ui.text("手机（逗号分隔）").text_sm().muted();
                        ui.text_input(&mut self.draft_mobiles).w_fill();
                        ui.text("电话（逗号分隔）").text_sm().muted();
                        ui.text_input(&mut self.draft_telephones).w_fill();
                        ui.text("地址").text_sm().muted();
                        ui.text_input(&mut self.draft_address).w_fill();
                        ui.text("邮编").text_sm().muted();
                        ui.text_input(&mut self.draft_zip).w_fill();
                        ui.text("备注").text_sm().muted();
                        ui.textarea(&mut self.draft_note).w_fill();
                    }
                    _ => {}
                }
                ui.row().gap(8).children(|ui| {
                    if ui.button("保存").primary().clicked() {
                        self.save_item();
                    }
                    if ui.button("取消").outline().clicked() {
                        self.screen = Screen::Vault;
                        self.error.clear();
                    }
                });
                ui.text("机密写入磁盘前会先加密。").text_sm().muted();
            });
        });
    }

    fn settings_page(&mut self, ui: &mut Ui<'_>) {
        ui.column().fill().p(24).items_center().children(|ui| {
            ui.card().w(720).max_w(820).children(|ui| {
                ui.row().w_fill().justify_between().children(|ui| {
                    ui.title("设置");
                    if ui.button("返回").outline().clicked() {
                        self.screen = Screen::Vault;
                        self.error.clear();
                    }
                });
                if !self.info.is_empty() {
                    ui.text(&self.info).muted();
                }
                if ui.collapsible("常规").children(|ui| {
                    ui.text("自动锁定分钟数（0 = 不锁定）").text_sm().muted();
                    ui.text_input(&mut self.auto_lock).w(160);
                    ui.text("剪贴板清除分钟数（0 = 不清除）").text_sm().muted();
                    ui.text_input(&mut self.clear_clipboard).w(160);
                    ui.checkbox(&mut self.keep_tray, "保留托盘图标并关闭到托盘");
                    if ui.button("保存设置").primary().clicked() {
                        self.save_settings();
                    }
                }).is_none() {}
                if ui.collapsible("安全").children(|ui| {
                    ui.text("修改主密码").font_semibold();
                    ui.text("当前密码").text_sm().muted();
                    ui.text_input(&mut self.old_password).password().w_fill();
                    ui.text("新密码").text_sm().muted();
                    ui.text_input(&mut self.new_password).password().w_fill();
                    ui.text("确认新密码").text_sm().muted();
                    ui.text_input(&mut self.new_password2).password().w_fill();
                    if !self.error.is_empty() {
                        let danger = ui.theme().danger;
                        ui.text(&self.error).text_color(danger);
                    }
                    if ui.button("修改密码").primary().clicked() {
                        self.change_master_password();
                    }
                }).is_none() {}
                if ui.collapsible("密码生成器").children(|ui| {
                    ui.text("长度").text_sm().muted();
                    ui.text_input(&mut self.gen_length).w(100);
                    let styles = ["字母+数字", "仅字母", "仅数字", "含符号"];
                    ui.select(&mut self.gen_style, &[(0, styles[0]), (1, styles[1]), (2, styles[2]), (3, styles[3])]);
                    if ui.button("生成密码").primary().clicked() {
                        self.generate_password();
                    }
                    if !self.gen_result.is_empty() {
                        ui.row().gap(8).children(|ui| {
                            ui.text(&self.gen_result).mono();
                            if ui.button("复制").ghost().clicked() {
                                ui.copy_text(self.gen_result.clone());
                            }
                        });
                    }
                }).is_none() {}
                if ui.collapsible("密码库路径").children(|ui| {
                    ui.text(format!("当前：{}", self.vault.path)).text_sm().muted();
                    ui.text_input(&mut self.path_input).w_fill();
                    ui.row().gap(8).children(|ui| {
                        if ui.button("打开 / 切换").primary().clicked() {
                            let path = self.path_input.clone();
                            self.switch_vault(&path);
                        }
                        if ui.button("使用默认路径").outline().clicked() {
                            self.path_input = core::default_vault_path();
                        }
                    });
                }).is_none() {}
                if ui.collapsible("浏览器扩展").children(|ui| {
                    ui.text("已配对的扩展可通过 127.0.0.1:27432 访问密码库。").text_sm().muted();
                    let extensions = self.vault.get_extensions();
                    if extensions.is_empty() {
                        ui.text("尚未配对任何扩展。").muted();
                    }
                    for ext in extensions {
                        ui.row().w_fill().gap(8).children(|ui| {
                            ui.text(format!("{} · {}", ext.name, ext.device));
                            ui.text(if ext.approve { "已配对" } else { "待批准" }).text_sm().muted();
                            if ext.approve {
                                if ui.button("解除配对").outline().clicked() {
                                    let _ = self.vault.approve_extension(ext.id, false);
                                    self.info = "已解除配对".into();
                                }
                            } else {
                                if ui.button("批准").primary().clicked() {
                                    let _ = self.vault.approve_extension(ext.id, true);
                                    self.info = "已批准扩展".into();
                                }
                                if ui.button("拒绝").outline().clicked() {
                                    let _ = self.vault.approve_extension(ext.id, false);
                                    self.info = "已拒绝扩展".into();
                                }
                            }
                        });
                    }
                }).is_none() {}
                if ui.collapsible("关于").children(|ui| {
                    ui.text("MyPassword · Rust + CPUI").font_semibold();
                    ui.text("使用 Rust 与 CPUI 构建的原生密码管理器。").muted();
                    ui.text(format!("密码库：{}", self.vault.path)).text_sm().muted();
                    ui.text(format!("数据版本：{}", self.vault.data_version())).text_sm().muted();
                    ui.text("GPL-3.0").text_sm().muted();
                }).is_none() {}
            });
        });
    }
}

fn with_window_icon(options: Options, png: &[u8]) -> Options {
    match Bitmap::from_png(png) {
        Ok(icon) => options.icon(icon),
        Err(_) => options,
    }
}

fn main() -> Result<(), cpui::Error> {
    if !platform::acquire_single_instance() {
        return Ok(());
    }
    let mut app = App::new();
    if app.keep_tray {
        app.tray_ok = platform::start_tray(app.shared.clone());
    }
    http::start(app.vault.path.clone(), app.shared.clone());
    let options = with_window_icon(
        Options::new("MyPassword").size(1120, 720),
        include_bytes!("../icons/window.png"),
    );
    cpui::run(options, app)
}


