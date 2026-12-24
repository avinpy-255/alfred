//! Platform abstraction traits and shared types for Alfred.
//!
//! This crate intentionally contains no OS-specific dependencies so that
//! `alfred-core` can compile identically across Linux and Windows.

pub mod fake;
pub mod secrets;

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Opaque platform identifier for an open desktop window.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WindowId(pub String);

impl std::fmt::Display for WindowId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Representation of a desktop window visible to the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub id: WindowId,
    pub title: String,
    pub app_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
}

/// Summary of an installed desktop application entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopApp {
    pub id: String,
    pub name: String,
    pub terminal: bool,
    pub no_display: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaAction {
    Play,
    Pause,
    PlayPause,
    Next,
    Previous,
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Status,
    Start,
    Stop,
    Restart,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SystemInfo {
    pub os: String,
    pub arch: String,
    pub hostname: String,
    pub kernel_release: String,
    pub desktop: String,
    pub uptime_secs: Option<u64>,
    pub load_average: Option<[f64; 3]>,
    pub total_memory_mb: Option<u64>,
    pub available_memory_mb: Option<u64>,
}

/// Runtime capabilities exposed by the active desktop adapter.
///
/// Tools absent from [`Capabilities`] must not be offered to the LLM.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub desktop_name: String,
    pub list_windows: bool,
    pub focus_window: bool,
    pub launch_app: bool,
    pub set_volume: bool,
    pub media_control: bool,
    pub set_brightness: bool,
    pub notify: bool,
    pub system_info: bool,
    pub screenshot: bool,
    pub type_text: bool,
    pub press_keys: bool,
    pub manage_service: bool,
    pub install_package: bool,
}

impl Capabilities {
    /// Returns true if the given built-in tool name is supported by
    /// the current platform adapter.
    pub fn supports_tool(&self, tool_name: &str) -> bool {
        match tool_name {
            "list_windows" => self.list_windows,
            "focus_window" => self.focus_window,
            "open_app" => self.launch_app,
            "set_volume" => self.set_volume,
            "media_control" => self.media_control,
            "set_brightness" => self.set_brightness,
            "notify" => self.notify,
            "system_info" => self.system_info,
            "screenshot" => self.screenshot,
            "type_text" => self.type_text,
            "press_keys" => self.press_keys,
            "manage_service" => self.manage_service,
            "install_package" => self.install_package,
            _ => true,
        }
    }
}

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("unsupported on current desktop: {0}")]
    Unsupported(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("platform action failed: {0}")]
    ActionFailed(String),

    #[error("platform I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Cross-platform desktop control trait implemented per OS/compositor.
#[async_trait::async_trait]
pub trait Desktop: Send + Sync {
    async fn list_windows(&self) -> Result<Vec<Window>, PlatformError>;

    async fn focus_window(&self, id: &WindowId) -> Result<(), PlatformError>;

    async fn launch_app(&self, app_id: &str) -> Result<(), PlatformError>;

    async fn set_volume(&self, percent: u8) -> Result<(), PlatformError>;

    fn capabilities(&self) -> Capabilities;

    /// Lists installed desktop applications when supported by the backend.
    async fn list_apps(&self) -> Result<Vec<DesktopApp>, PlatformError> {
        Ok(Vec::new())
    }

    async fn media_control(&self, _action: MediaAction) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("media_control".to_string()))
    }

    async fn set_brightness(&self, _percent: u8) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("set_brightness".to_string()))
    }

    async fn notify(&self, _summary: &str, _body: Option<&str>) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("notify".to_string()))
    }

    async fn system_info(&self) -> Result<SystemInfo, PlatformError> {
        Err(PlatformError::Unsupported("system_info".to_string()))
    }

    async fn screenshot(&self, _output_path: &Path) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("screenshot".to_string()))
    }

    async fn type_text(&self, _text: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("type_text".to_string()))
    }

    async fn press_keys(&self, _keys: &[String]) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("press_keys".to_string()))
    }

    async fn manage_service(
        &self,
        _service: &str,
        _action: ServiceAction,
    ) -> Result<String, PlatformError> {
        Err(PlatformError::Unsupported("manage_service".to_string()))
    }

    async fn install_package(&self, _package: &str) -> Result<String, PlatformError> {
        Err(PlatformError::Unsupported("install_package".to_string()))
    }
}
