//! In-memory fake [`Desktop`] implementation for unit and CI testing without a display.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::{
    Capabilities, Desktop, DesktopApp, MediaAction, PlatformError, ServiceAction, SystemInfo,
    Window, WindowId,
};

#[derive(Debug, Default)]
pub struct FakeDesktopState {
    pub windows: Vec<Window>,
    pub apps: Vec<DesktopApp>,
    pub capabilities: Capabilities,
    pub focused_history: Vec<WindowId>,
    pub launched_history: Vec<String>,
    pub volume_history: Vec<u8>,
    pub media_history: Vec<MediaAction>,
    pub brightness_history: Vec<u8>,
    pub notifications: Vec<(String, Option<String>)>,
    pub screenshots: Vec<PathBuf>,
    pub typed_texts: Vec<String>,
    pub key_presses: Vec<Vec<String>>,
    pub service_actions: Vec<(String, ServiceAction)>,
    pub installed_packages: Vec<String>,
    pub fail_with: Option<String>,
}

/// Thread-safe fake desktop adapter for headless tests.
#[derive(Debug, Clone)]
pub struct FakeDesktop {
    state: Arc<Mutex<FakeDesktopState>>,
}

impl Default for FakeDesktop {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeDesktop {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(FakeDesktopState {
                windows: vec![
                    Window {
                        id: WindowId("0x1001".to_string()),
                        title: "Terminal".to_string(),
                        app_id: "foot".to_string(),
                        workspace: Some("1".to_string()),
                    },
                    Window {
                        id: WindowId("0x1002".to_string()),
                        title: "Docs".to_string(),
                        app_id: "chromium".to_string(),
                        workspace: Some("2".to_string()),
                    },
                ],
                apps: vec![
                    DesktopApp {
                        id: "foot".to_string(),
                        name: "Foot".to_string(),
                        terminal: false,
                        no_display: false,
                    },
                    DesktopApp {
                        id: "chromium".to_string(),
                        name: "Chromium".to_string(),
                        terminal: false,
                        no_display: false,
                    },
                ],
                capabilities: Capabilities {
                    desktop_name: "FakeDesktop (Test)".to_string(),
                    list_windows: true,
                    focus_window: true,
                    launch_app: true,
                    set_volume: true,
                    media_control: true,
                    set_brightness: true,
                    notify: true,
                    system_info: true,
                    screenshot: true,
                    type_text: true,
                    press_keys: true,
                    manage_service: true,
                    install_package: true,
                },
                ..Default::default()
            })),
        }
    }

    pub fn with_state<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut FakeDesktopState) -> R,
    {
        let mut guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        f(&mut guard)
    }

    pub fn snapshot(&self) -> (Vec<WindowId>, Vec<String>, Vec<u8>) {
        let guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        (
            guard.focused_history.clone(),
            guard.launched_history.clone(),
            guard.volume_history.clone(),
        )
    }
}

#[async_trait::async_trait]
impl Desktop for FakeDesktop {
    async fn list_windows(&self) -> Result<Vec<Window>, PlatformError> {
        let guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        if let Some(msg) = &guard.fail_with {
            return Err(PlatformError::ActionFailed(msg.clone()));
        }
        if !guard.capabilities.list_windows {
            return Err(PlatformError::Unsupported("list_windows".to_string()));
        }
        Ok(guard.windows.clone())
    }

    async fn focus_window(&self, id: &WindowId) -> Result<(), PlatformError> {
        let mut guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        if let Some(msg) = &guard.fail_with {
            return Err(PlatformError::ActionFailed(msg.clone()));
        }
        if !guard.capabilities.focus_window {
            return Err(PlatformError::Unsupported("focus_window".to_string()));
        }
        if !guard.windows.iter().any(|w| &w.id == id) {
            return Err(PlatformError::NotFound(format!("window {}", id.0)));
        }
        guard.focused_history.push(id.clone());
        Ok(())
    }

    async fn launch_app(&self, app_id: &str) -> Result<(), PlatformError> {
        let mut guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        if let Some(msg) = &guard.fail_with {
            return Err(PlatformError::ActionFailed(msg.clone()));
        }
        if !guard.capabilities.launch_app {
            return Err(PlatformError::Unsupported("launch_app".to_string()));
        }
        if !guard
            .apps
            .iter()
            .any(|a| a.id.eq_ignore_ascii_case(app_id) || a.name.eq_ignore_ascii_case(app_id))
        {
            return Err(PlatformError::NotFound(format!("app '{app_id}'")));
        }
        guard.launched_history.push(app_id.to_string());
        Ok(())
    }

    async fn set_volume(&self, percent: u8) -> Result<(), PlatformError> {
        if percent > 100 {
            return Err(PlatformError::InvalidArgument(format!(
                "percent must be 0..=100, got {percent}"
            )));
        }
        let mut guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        if let Some(msg) = &guard.fail_with {
            return Err(PlatformError::ActionFailed(msg.clone()));
        }
        if !guard.capabilities.set_volume {
            return Err(PlatformError::Unsupported("set_volume".to_string()));
        }
        guard.volume_history.push(percent);
        Ok(())
    }

    fn capabilities(&self) -> Capabilities {
        let guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        guard.capabilities.clone()
    }

    async fn list_apps(&self) -> Result<Vec<DesktopApp>, PlatformError> {
        let guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        Ok(guard.apps.clone())
    }

    async fn media_control(&self, action: MediaAction) -> Result<(), PlatformError> {
        let mut guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        if !guard.capabilities.media_control {
            return Err(PlatformError::Unsupported("media_control".to_string()));
        }
        guard.media_history.push(action);
        Ok(())
    }

    async fn set_brightness(&self, percent: u8) -> Result<(), PlatformError> {
        if percent > 100 {
            return Err(PlatformError::InvalidArgument(format!(
                "brightness percent must be 0..=100, got {percent}"
            )));
        }
        let mut guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        if !guard.capabilities.set_brightness {
            return Err(PlatformError::Unsupported("set_brightness".to_string()));
        }
        guard.brightness_history.push(percent);
        Ok(())
    }

    async fn notify(&self, summary: &str, body: Option<&str>) -> Result<(), PlatformError> {
        let mut guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        if !guard.capabilities.notify {
            return Err(PlatformError::Unsupported("notify".to_string()));
        }
        guard
            .notifications
            .push((summary.to_string(), body.map(ToString::to_string)));
        Ok(())
    }

    async fn system_info(&self) -> Result<SystemInfo, PlatformError> {
        let guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        if !guard.capabilities.system_info {
            return Err(PlatformError::Unsupported("system_info".to_string()));
        }
        Ok(SystemInfo {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            hostname: "fake-host".to_string(),
            kernel_release: "6.12.0-fake".to_string(),
            desktop: guard.capabilities.desktop_name.clone(),
            uptime_secs: Some(3600),
            load_average: Some([0.1, 0.2, 0.3]),
            total_memory_mb: Some(16384),
            available_memory_mb: Some(8192),
        })
    }

    async fn screenshot(&self, output_path: &Path) -> Result<(), PlatformError> {
        let mut guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        if !guard.capabilities.screenshot {
            return Err(PlatformError::Unsupported("screenshot".to_string()));
        }
        std::fs::write(output_path, b"PNG-FAKE")?;
        guard.screenshots.push(output_path.to_path_buf());
        Ok(())
    }

    async fn type_text(&self, text: &str) -> Result<(), PlatformError> {
        let mut guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        if !guard.capabilities.type_text {
            return Err(PlatformError::Unsupported("type_text".to_string()));
        }
        guard.typed_texts.push(text.to_string());
        Ok(())
    }

    async fn press_keys(&self, keys: &[String]) -> Result<(), PlatformError> {
        let mut guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        if !guard.capabilities.press_keys {
            return Err(PlatformError::Unsupported("press_keys".to_string()));
        }
        guard.key_presses.push(keys.to_vec());
        Ok(())
    }

    async fn manage_service(
        &self,
        service: &str,
        action: ServiceAction,
    ) -> Result<String, PlatformError> {
        let mut guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        if !guard.capabilities.manage_service {
            return Err(PlatformError::Unsupported("manage_service".to_string()));
        }
        guard.service_actions.push((service.to_string(), action));
        Ok(format!("{service}: {action:?} ok"))
    }

    async fn install_package(&self, package: &str) -> Result<String, PlatformError> {
        let mut guard = self.state.lock().expect("FakeDesktop mutex poisoned");
        if !guard.capabilities.install_package {
            return Err(PlatformError::Unsupported("install_package".to_string()));
        }
        guard.installed_packages.push(package.to_string());
        Ok(format!("installed {package}"))
    }
}
