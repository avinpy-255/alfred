//! Windows desktop backend placeholder for v0.5.
//!
//! Planned implementation uses Win32 and UI Automation via the `windows` crate
//! with named pipes for daemon IPC.

use alfred_platform::{Capabilities, Desktop, PlatformError, Window, WindowId};

/// Placeholder Windows desktop adapter (v0.5 milestone).
#[derive(Debug, Default, Clone)]
pub struct WindowsDesktop;

#[async_trait::async_trait]
impl Desktop for WindowsDesktop {
    async fn list_windows(&self) -> Result<Vec<Window>, PlatformError> {
        Err(PlatformError::Unsupported(
            "Windows backend is scheduled for v0.5".to_string(),
        ))
    }

    async fn focus_window(&self, _id: &WindowId) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "Windows backend is scheduled for v0.5".to_string(),
        ))
    }

    async fn launch_app(&self, _app_id: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "Windows backend is scheduled for v0.5".to_string(),
        ))
    }

    async fn set_volume(&self, _percent: u8) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "Windows backend is scheduled for v0.5".to_string(),
        ))
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            desktop_name: "Windows (planned v0.5)".to_string(),
            ..Default::default()
        }
    }
}
