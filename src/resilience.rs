use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

pub const OPT_AUTOSTART_ON_BOOT: &str = "autostart-on-boot";
pub const OPT_CLOSE_TO_TRAY: &str = "close-to-tray";
pub const OPT_CRASH_RECOVERY: &str = "enable-crash-recovery";
pub const OPT_AUTO_RECONNECT: &str = "auto-reconnect-on-disconnect";
pub const OPT_REQUEST_GRACEFUL_EXIT: &str = "__request-graceful-exit";

#[derive(Debug, Clone)]
pub struct RestartRateLimiter {
    window: Duration,
    cooldown: Duration,
    max_restarts: usize,
    history: VecDeque<Instant>,
    last_restart: Option<Instant>,
}

impl Default for RestartRateLimiter {
    fn default() -> Self {
        Self::new(Duration::from_secs(60), Duration::from_secs(3), 5)
    }
}

impl RestartRateLimiter {
    pub fn new(window: Duration, cooldown: Duration, max_restarts: usize) -> Self {
        Self {
            window,
            cooldown,
            max_restarts,
            history: VecDeque::new(),
            last_restart: None,
        }
    }

    pub fn allow_now(&mut self) -> bool {
        self.allow_at(Instant::now())
    }

    pub fn allow_at(&mut self, now: Instant) -> bool {
        if let Some(prev) = self.last_restart {
            if now.saturating_duration_since(prev) < self.cooldown {
                return false;
            }
        }
        while let Some(&front) = self.history.front() {
            if now.saturating_duration_since(front) >= self.window {
                self.history.pop_front();
            } else {
                break;
            }
        }
        if self.history.len() >= self.max_restarts {
            return false;
        }
        self.history.push_back(now);
        self.last_restart = Some(now);
        true
    }
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use hbb_common::{config::LocalConfig, log};
    use std::{
        ptr::null_mut,
        sync::{
            atomic::{AtomicBool, Ordering},
            Mutex,
        },
    };
    use winapi::{
        shared::minwindef::FALSE,
        shared::minwindef::TRUE,
        um::{
            handleapi::CloseHandle,
            synchapi::{
                CreateEventW, CreateMutexW, OpenEventW, OpenMutexW, ResetEvent, SetEvent,
                WaitForSingleObject,
            },
            winbase::WAIT_OBJECT_0,
            winnt::{EVENT_MODIFY_STATE, HANDLE, SYNCHRONIZE},
            winuser::{FindWindowW, IsIconic, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW},
        },
    };
    use winreg::{enums::*, RegKey};

    const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const FLUTTER_WINDOW_CLASS: &str = "FLUTTER_RUNNER_WIN32_WINDOW";

    struct OwnedHandle(HANDLE);
    unsafe impl Send for OwnedHandle {}
    unsafe impl Sync for OwnedHandle {}

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    lazy_static::lazy_static! {
        static ref MAIN_MUTEX: Mutex<Option<OwnedHandle>> = Mutex::new(None);
        static ref TRAY_MUTEX: Mutex<Option<OwnedHandle>> = Mutex::new(None);
    }
    static MAIN_GUARDIAN_STARTED: AtomicBool = AtomicBool::new(false);
    static TRAY_GUARDIAN_STARTED: AtomicBool = AtomicBool::new(false);

    fn sanitize_name(raw: &str) -> String {
        let cleaned: String = raw
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if cleaned.is_empty() {
            "FengChaoRemote".to_string()
        } else {
            cleaned
        }
    }

    fn main_mutex_name() -> String {
        format!("Local\\{}_MainAliveMutex", sanitize_name(&crate::get_app_name()))
    }

    fn tray_mutex_name() -> String {
        format!("Local\\{}_TrayAliveMutex", sanitize_name(&crate::get_app_name()))
    }

    fn graceful_exit_event_name() -> String {
        format!(
            "Local\\{}_GracefulExitEvent",
            sanitize_name(&crate::get_app_name())
        )
    }

    fn create_named_mutex(name: &str) -> Option<OwnedHandle> {
        let wide = crate::platform::wide_string(name);
        let handle = unsafe { CreateMutexW(null_mut(), FALSE, wide.as_ptr()) };
        if handle.is_null() {
            None
        } else {
            Some(OwnedHandle(handle))
        }
    }

    fn is_named_mutex_alive(name: &str) -> bool {
        let wide = crate::platform::wide_string(name);
        let handle = unsafe { OpenMutexW(SYNCHRONIZE, FALSE, wide.as_ptr()) };
        if handle.is_null() {
            false
        } else {
            let _guard = OwnedHandle(handle);
            true
        }
    }

    fn create_manual_reset_event(name: &str) -> Option<OwnedHandle> {
        let wide = crate::platform::wide_string(name);
        let handle = unsafe { CreateEventW(null_mut(), TRUE, FALSE, wide.as_ptr()) };
        if handle.is_null() {
            None
        } else {
            Some(OwnedHandle(handle))
        }
    }

    pub fn signal_graceful_exit() {
        let name = graceful_exit_event_name();
        let wide = crate::platform::wide_string(&name);
        let handle = unsafe { OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, wide.as_ptr()) };
        if !handle.is_null() {
            let guard = OwnedHandle(handle);
            unsafe {
                SetEvent(guard.0);
            }
            return;
        }
        if let Some(guard) = create_manual_reset_event(&name) {
            unsafe {
                SetEvent(guard.0);
            }
        }
    }

    pub fn reset_graceful_exit() {
        let name = graceful_exit_event_name();
        let wide = crate::platform::wide_string(&name);
        let handle = unsafe { OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, wide.as_ptr()) };
        if !handle.is_null() {
            let guard = OwnedHandle(handle);
            unsafe {
                ResetEvent(guard.0);
            }
            return;
        }
        if let Some(guard) = create_manual_reset_event(&name) {
            unsafe {
                ResetEvent(guard.0);
            }
        }
    }

    pub fn is_graceful_exit_signaled() -> bool {
        let name = graceful_exit_event_name();
        let wide = crate::platform::wide_string(&name);
        let handle = unsafe { OpenEventW(SYNCHRONIZE, FALSE, wide.as_ptr()) };
        if handle.is_null() {
            return false;
        }
        let guard = OwnedHandle(handle);
        unsafe { WaitForSingleObject(guard.0, 0) == WAIT_OBJECT_0 }
    }

    pub fn is_user_autostart_enabled() -> bool {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok(run_key) = hkcu.open_subkey_with_flags(RUN_SUBKEY, KEY_READ) else {
            return false;
        };
        let app_name = crate::get_app_name();
        run_key
            .get_value::<String, _>(&app_name)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    }

    pub fn sync_user_autostart(enable: bool) -> bool {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok((run_key, _)) = hkcu.create_subkey(RUN_SUBKEY) else {
            return false;
        };
        let app_name = crate::get_app_name();
        if enable {
            let Ok(exe) = std::env::current_exe() else {
                return false;
            };
            let cmd = format!("\"{}\" --silent", exe.to_string_lossy());
            run_key.set_value(&app_name, &cmd).is_ok()
        } else {
            match run_key.delete_value(&app_name) {
                Ok(()) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(_) => false,
            }
        }
    }

    pub fn ensure_autostart_on_main_boot() {
        if LocalConfig::get_option(OPT_AUTOSTART_ON_BOOT) == "N" {
            return;
        }
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let exe_str = exe.to_string_lossy();
        if crate::common::is_setup(&exe_str) {
            return;
        }
        let temp_dir = std::env::temp_dir();
        if exe.starts_with(&temp_dir) {
            return;
        }
        if LocalConfig::get_option(OPT_AUTOSTART_ON_BOOT).is_empty() {
            LocalConfig::set_option(OPT_AUTOSTART_ON_BOOT.to_owned(), "Y".to_owned());
        }
        let _ = sync_user_autostart(true);
    }

    pub fn init_main_process_guardian() {
        if MAIN_GUARDIAN_STARTED
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        if let Some(mutex) = create_named_mutex(&main_mutex_name()) {
            *MAIN_MUTEX.lock().unwrap_or_else(|e| e.into_inner()) = Some(mutex);
        }
        reset_graceful_exit();

        let _ = std::thread::Builder::new()
            .name("fengchao-main-guardian".to_string())
            .spawn(move || {
                let mut tick: u32 = 0;
                loop {
                    std::thread::sleep(Duration::from_millis(500));
                    if is_graceful_exit_signaled() {
                        crate::portable_service::client::drop_portable_service_shared_memory();
                        std::process::exit(0);
                    }
                    tick = tick.wrapping_add(1);
                    if tick % 8 == 0 {
                        let crash_recovery = LocalConfig::get_option(OPT_CRASH_RECOVERY) != "N";
                        let hide_tray = crate::ui_interface::get_builtin_option(
                            hbb_common::config::keys::OPTION_HIDE_TRAY,
                        ) == "Y";
                        if crash_recovery
                            && !hide_tray
                            && !is_named_mutex_alive(&tray_mutex_name())
                            && !crate::check_process("--tray", true)
                        {
                            log::info!("Tray guardian missing; respawning --tray");
                            let _ = crate::run_me(vec!["--tray"]);
                        }
                    }
                }
            });
    }

    pub fn init_tray_process_guardian() {
        if TRAY_GUARDIAN_STARTED
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        if let Some(mutex) = create_named_mutex(&tray_mutex_name()) {
            *TRAY_MUTEX.lock().unwrap_or_else(|e| e.into_inner()) = Some(mutex);
        }
        let _ = create_manual_reset_event(&graceful_exit_event_name());

        let _ = std::thread::Builder::new()
            .name("fengchao-tray-guardian".to_string())
            .spawn(move || {
                let mut saw_main_alive = is_named_mutex_alive(&main_mutex_name());
                let mut limiter = RestartRateLimiter::default();
                loop {
                    std::thread::sleep(Duration::from_secs(3));
                    if is_graceful_exit_signaled() {
                        break;
                    }
                    let main_alive = is_named_mutex_alive(&main_mutex_name());
                    if main_alive {
                        saw_main_alive = true;
                        continue;
                    }
                    let should_guard = saw_main_alive
                        || !crate::platform::is_self_service_running()
                        || LocalConfig::get_option("enable-mcp-server") == "Y";
                    if should_guard
                        && LocalConfig::get_option(OPT_CRASH_RECOVERY) != "N"
                        && limiter.allow_now()
                    {
                        log::warn!(
                            "Main process disappeared unexpectedly; recovering in silent tray mode"
                        );
                        let _ = crate::run_me(vec!["--silent"]);
                    }
                }
            });
    }

    pub fn show_existing_main_window() -> bool {
        let class_wide = crate::platform::wide_string(FLUTTER_WINDOW_CLASS);
        let title_wide = crate::platform::wide_string(&crate::get_app_name());
        unsafe {
            let hwnd = FindWindowW(class_wide.as_ptr(), title_wide.as_ptr());
            if hwnd.is_null() {
                return false;
            }
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            } else {
                ShowWindow(hwnd, SW_SHOW);
            }
            SetForegroundWindow(hwnd);
            true
        }
    }
}

#[cfg(not(windows))]
mod win_impl {
    pub fn signal_graceful_exit() {}
    pub fn reset_graceful_exit() {}
    pub fn is_graceful_exit_signaled() -> bool {
        false
    }
    pub fn is_user_autostart_enabled() -> bool {
        false
    }
    pub fn sync_user_autostart(_enable: bool) -> bool {
        false
    }
    pub fn ensure_autostart_on_main_boot() {}
    pub fn init_main_process_guardian() {}
    pub fn init_tray_process_guardian() {}
    pub fn show_existing_main_window() -> bool {
        false
    }
}

pub use win_impl::{
    ensure_autostart_on_main_boot, init_main_process_guardian, init_tray_process_guardian,
    is_graceful_exit_signaled, is_user_autostart_enabled, reset_graceful_exit,
    show_existing_main_window, signal_graceful_exit, sync_user_autostart,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_restart_rate_limiter_cooldown_and_window() {
        let mut limiter =
            RestartRateLimiter::new(Duration::from_secs(60), Duration::from_secs(3), 5);
        let t0 = Instant::now();

        assert!(limiter.allow_at(t0));
        // Blocked within 3s cooldown
        assert!(!limiter.allow_at(t0 + Duration::from_secs(1)));
        assert!(!limiter.allow_at(t0 + Duration::from_secs(2)));

        // Allowed after cooldown up to max_restarts = 5
        assert!(limiter.allow_at(t0 + Duration::from_secs(3)));
        assert!(limiter.allow_at(t0 + Duration::from_secs(6)));
        assert!(limiter.allow_at(t0 + Duration::from_secs(9)));
        assert!(limiter.allow_at(t0 + Duration::from_secs(12)));

        // 6th attempt inside 60s window must be blocked
        assert!(!limiter.allow_at(t0 + Duration::from_secs(20)));
        assert!(!limiter.allow_at(t0 + Duration::from_secs(59)));

        // Once t0 expires at t0 + 60s, one slot frees up
        assert!(limiter.allow_at(t0 + Duration::from_secs(60)));
    }
}
