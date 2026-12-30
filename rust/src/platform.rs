use crate::SharedState;
use std::sync::{Arc, Mutex};

#[cfg(windows)]
mod win {
    use super::*;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{GetLastError, HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DispatchMessageW,
        FindWindowW, GetMessageW, LoadIconW, PostQuitMessage, RegisterClassExW, SetForegroundWindow,
        ShowWindow, TrackPopupMenu, TranslateMessage, HMENU, IDI_APPLICATION,
        MF_SEPARATOR, MF_STRING, MSG, SW_RESTORE, SW_SHOW, TPM_RETURNCMD, TPM_RIGHTBUTTON,
        SendMessageW, WM_APP, WM_COMMAND, WM_DESTROY, WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSEXW,
    };
    use windows_sys::Win32::System::Threading as threading;

    static SHARED: OnceLock<Arc<Mutex<SharedState>>> = OnceLock::new();
    static MUTEX: OnceLock<isize> = OnceLock::new();

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        unsafe {
        match msg {
            WM_COMMAND => {
                let id = (wparam & 0xffff) as usize;
                if let Some(shared) = SHARED.get() {
                    match id {
                        1 => activate_window(),
                        2 => {
                            if let Ok(mut g) = shared.lock() {
                                g.tray_action = Some("lock".into());
                            }
                            activate_window();
                        }
                        3 => {
                            if let Ok(mut g) = shared.lock() {
                                g.tray_action = Some("settings".into());
                            }
                            activate_window();
                        }
                        4 => {
                            if let Ok(mut g) = shared.lock() {
                                g.tray_action = Some("quit".into());
                            }
                            activate_window();
                        }
                        _ => {}
                    }
                }
                0
            }
            WM_APP if lparam == 2 => {
                let event = lparam as u32;
                if event == WM_LBUTTONUP {
                    activate_window();
                } else if event == WM_RBUTTONUP {
                    unsafe {
                        let popup: HMENU = CreatePopupMenu();
                        AppendMenuW(popup, MF_STRING, 1, wide("打开 MyPassword").as_ptr());
                        AppendMenuW(popup, MF_STRING, 2, wide("锁定").as_ptr());
                        AppendMenuW(popup, MF_SEPARATOR, 0, std::ptr::null());
                        AppendMenuW(popup, MF_STRING, 3, wide("设置").as_ptr());
                        AppendMenuW(popup, MF_SEPARATOR, 0, std::ptr::null());
                        AppendMenuW(popup, MF_STRING, 4, wide("退出").as_ptr());
                        let mut p: windows_sys::Win32::Foundation::POINT = std::mem::zeroed();
                        let _ = windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos(&mut p);
                        SetForegroundWindow(hwnd);
                        let cmd = TrackPopupMenu(popup, TPM_RIGHTBUTTON | TPM_RETURNCMD, p.x, p.y, 0, hwnd, std::ptr::null());
                        let _ = windows_sys::Win32::UI::WindowsAndMessaging::DestroyMenu(popup);
                        if cmd != 0 {
                            SendMessageW(hwnd, WM_COMMAND, cmd as WPARAM, 0);
                        }
                    }
                }
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
        }
    }

    pub fn acquire_single_instance() -> bool {
        unsafe {
            let name = wide("Local\\com.mypassword.desktop");
            let handle = threading::CreateMutexExW(std::ptr::null(), name.as_ptr(), 0, 0x1F0001);
            let err = GetLastError();
            if err == 183 {
                // ERROR_ALREADY_EXISTS
                activate_window();
                return false;
            }
            if !handle.is_null() {
                let _ = MUTEX.set(handle as isize);
            }
            true
        }
    }

    pub fn activate_window() {
        unsafe {
            let title = wide("MyPassword");
            let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
            if !hwnd.is_null() {
                ShowWindow(hwnd, SW_RESTORE);
                ShowWindow(hwnd, SW_SHOW);
                SetForegroundWindow(hwnd);
            }
        }
    }

    pub fn start_tray(shared: Arc<Mutex<SharedState>>) -> bool {
        let _ = SHARED.set(shared);
        let ok = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = ok.clone();
        std::thread::spawn(move || unsafe {
            let hinstance = windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(std::ptr::null());
            let class_name = wide("MyPasswordTrayWindow");
            let mut wc: WNDCLASSEXW = std::mem::zeroed();
            wc.cbSize = std::mem::size_of::<WNDCLASSEXW>() as u32;
            wc.lpfnWndProc = Some(wndproc);
            wc.hInstance = hinstance;
            wc.lpszClassName = class_name.as_ptr();
            let _ = RegisterClassExW(&wc);
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                wide("MyPasswordTrayWindow").as_ptr(),
                0,
                0,
                0,
                0,
                0,
                windows_sys::Win32::UI::WindowsAndMessaging::HWND_MESSAGE,
                std::ptr::null_mut(),
                hinstance,
                std::ptr::null_mut(),
            );
            if hwnd.is_null() {
                return;
            }
            let icon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            nid.uCallbackMessage = WM_APP + 2;
            nid.hIcon = icon;
            let tip = wide("MyPassword");
            for (i, ch) in tip.iter().take(127).enumerate() {
                nid.szTip[i] = *ch;
            }
            if Shell_NotifyIconW(NIM_ADD, &nid) == 0 {
                return;
            }
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        });
        for _ in 0..50 {
            if ok.load(std::sync::atomic::Ordering::SeqCst) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;
    pub fn acquire_single_instance() -> bool { true }
    pub fn activate_window() {}
    pub fn start_tray(_shared: Arc<Mutex<SharedState>>) -> bool { false }
}

pub fn acquire_single_instance() -> bool { win::acquire_single_instance() }
pub fn activate_window() { win::activate_window() }
pub fn start_tray(shared: Arc<Mutex<SharedState>>) -> bool { win::start_tray(shared) }
