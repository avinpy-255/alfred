//! Linux (Hyprland / Wayland) desktop adapter for Alfred.

pub mod dbus;
pub mod desktop_entry;
pub mod hyprland;
pub mod keyring;
pub mod system_tools;
pub mod volume;

use std::path::{Path, PathBuf};

use alfred_platform::{
    Capabilities, Desktop, DesktopApp, MediaAction, PlatformError, ServiceAction, SystemInfo,
    Window, WindowId,
};

/// Linux desktop backend targeting Hyprland, XDG `.desktop` entries, PipeWire (`wpctl`),
/// MPRIS/Notifications over D-Bus, `grim`, `wtype`, `brightnessctl`, and `systemctl --user`.
#[derive(Debug, Clone)]
pub struct HyprlandDesktop {
    hypr_socket: Option<PathBuf>,
    app_dirs: Vec<PathBuf>,
    wpctl_available: bool,
    allow_ydotool: bool,
}

impl Default for HyprlandDesktop {
    fn default() -> Self {
        Self::from_env()
    }
}

impl HyprlandDesktop {
    /// Constructs the adapter by discovering Hyprland IPC, XDG application dirs, and system utilities.
    pub fn from_env() -> Self {
        Self {
            hypr_socket: hyprland::discover_socket_path(),
            app_dirs: desktop_entry::default_application_dirs(),
            wpctl_available: volume::find_executable("wpctl").is_some(),
            allow_ydotool: false,
        }
    }

    pub fn with_ydotool_opt_in(mut self, allow: bool) -> Self {
        self.allow_ydotool = allow;
        self
    }

    /// Constructs the adapter with explicit paths (primarily for testing).
    pub fn with_paths(
        hypr_socket: Option<PathBuf>,
        app_dirs: Vec<PathBuf>,
        wpctl_available: bool,
    ) -> Self {
        Self {
            hypr_socket,
            app_dirs,
            wpctl_available,
            allow_ydotool: false,
        }
    }

    pub fn hypr_socket_path(&self) -> Option<&PathBuf> {
        self.hypr_socket.as_ref()
    }

    pub fn app_dirs(&self) -> &[PathBuf] {
        &self.app_dirs
    }
}

#[async_trait::async_trait]
impl Desktop for HyprlandDesktop {
    async fn list_windows(&self) -> Result<Vec<Window>, PlatformError> {
        let Some(sock) = &self.hypr_socket else {
            return Err(PlatformError::Unsupported(
                "Hyprland IPC socket not available".to_string(),
            ));
        };
        hyprland::list_windows(sock).await
    }

    async fn focus_window(&self, id: &WindowId) -> Result<(), PlatformError> {
        let Some(sock) = &self.hypr_socket else {
            return Err(PlatformError::Unsupported(
                "Hyprland IPC socket not available".to_string(),
            ));
        };
        hyprland::focus_window(sock, id).await
    }

    async fn launch_app(&self, app_id: &str) -> Result<(), PlatformError> {
        let entries = desktop_entry::scan_applications(&self.app_dirs);
        let entry = desktop_entry::resolve_app(&entries, app_id)?.clone();
        desktop_entry::launch_entry(&entry).await
    }

    async fn set_volume(&self, percent: u8) -> Result<(), PlatformError> {
        if !self.wpctl_available {
            return Err(PlatformError::Unsupported(
                "`wpctl` executable not found on PATH".to_string(),
            ));
        }
        volume::set_wpctl_volume(percent).await
    }

    fn capabilities(&self) -> Capabilities {
        let hypr_up = self.hypr_socket.as_ref().is_some_and(|p| p.exists());
        let has_app_dirs = self.app_dirs.iter().any(|d| d.is_dir());
        let has_dbus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some();
        let has_wtype = volume::find_executable("wtype").is_some();
        let has_ydotool = self.allow_ydotool && volume::find_executable("ydotool").is_some();

        Capabilities {
            desktop_name: if hypr_up {
                "Hyprland (Wayland)".to_string()
            } else {
                "Linux (no Hyprland IPC)".to_string()
            },
            list_windows: hypr_up,
            focus_window: hypr_up,
            launch_app: has_app_dirs,
            set_volume: self.wpctl_available,
            media_control: has_dbus,
            set_brightness: volume::find_executable("brightnessctl").is_some()
                && system_tools::has_backlight_device(),
            notify: has_dbus,
            system_info: true,
            screenshot: volume::find_executable("grim").is_some()
                && std::env::var_os("WAYLAND_DISPLAY").is_some(),
            type_text: has_wtype || has_ydotool,
            press_keys: has_wtype,
            manage_service: volume::find_executable("systemctl").is_some(),
            install_package: volume::find_executable("flatpak").is_some(),
        }
    }

    async fn list_apps(&self) -> Result<Vec<DesktopApp>, PlatformError> {
        let entries = desktop_entry::scan_applications(&self.app_dirs);
        Ok(entries
            .into_iter()
            .map(|e| DesktopApp {
                id: e.id,
                name: e.name,
                terminal: e.terminal,
                no_display: e.no_display,
            })
            .collect())
    }

    async fn media_control(&self, action: MediaAction) -> Result<(), PlatformError> {
        dbus::media_control(action).await
    }

    async fn set_brightness(&self, percent: u8) -> Result<(), PlatformError> {
        system_tools::set_brightness(percent).await
    }

    async fn notify(&self, summary: &str, body: Option<&str>) -> Result<(), PlatformError> {
        dbus::send_notification(summary, body).await
    }

    async fn system_info(&self) -> Result<SystemInfo, PlatformError> {
        let caps = self.capabilities();
        Ok(system_tools::read_system_info(&caps.desktop_name))
    }

    async fn screenshot(&self, output_path: &Path) -> Result<(), PlatformError> {
        system_tools::take_screenshot(output_path).await
    }

    async fn type_text(&self, text: &str) -> Result<(), PlatformError> {
        system_tools::type_text(text, self.allow_ydotool).await
    }

    async fn press_keys(&self, keys: &[String]) -> Result<(), PlatformError> {
        system_tools::press_keys(keys, self.allow_ydotool).await
    }

    async fn manage_service(
        &self,
        service: &str,
        action: ServiceAction,
    ) -> Result<String, PlatformError> {
        system_tools::manage_user_service(service, action).await
    }

    async fn install_package(&self, package: &str) -> Result<String, PlatformError> {
        system_tools::install_user_package(package).await
    }
}
