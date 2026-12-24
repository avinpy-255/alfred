//! Hyprland Unix domain socket IPC client (`$XDG_RUNTIME_DIR/hypr/$HYPRLAND_INSTANCE_SIGNATURE/.socket.sock`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use alfred_platform::{PlatformError, Window, WindowId};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const IPC_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
struct HyprWorkspace {
    #[serde(default)]
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HyprClient {
    address: String,
    #[serde(default)]
    mapped: bool,
    #[serde(default)]
    title: String,
    #[serde(default)]
    class: String,
    #[serde(default)]
    initial_class: String,
    #[serde(default)]
    workspace: Option<HyprWorkspace>,
}

/// Discovers the active Hyprland `.socket.sock` path from environment variables.
pub fn discover_socket_path() -> Option<PathBuf> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")?;
    let sig = std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE")?;
    if runtime.is_empty() || sig.is_empty() {
        return None;
    }
    let path = PathBuf::from(runtime)
        .join("hypr")
        .join(sig)
        .join(".socket.sock");
    if path.exists() { Some(path) } else { None }
}

/// Validates that a Hyprland window address is strictly hexadecimal (`0x...`)
/// so untrusted IDs cannot inject extra IPC commands.
pub fn is_valid_hypr_address(addr: &str) -> bool {
    let Some(hex_part) = addr.strip_prefix("0x") else {
        return false;
    };
    !hex_part.is_empty() && hex_part.len() <= 16 && hex_part.chars().all(|c| c.is_ascii_hexdigit())
}

async fn send_ipc(socket_path: &Path, command: &str) -> Result<String, PlatformError> {
    tokio::time::timeout(IPC_TIMEOUT, async move {
        let mut stream = UnixStream::connect(socket_path).await?;
        stream.write_all(command.as_bytes()).await?;
        stream.shutdown().await?;
        let mut buf = Vec::with_capacity(4096);
        stream.read_to_end(&mut buf).await?;
        String::from_utf8(buf).map_err(|e| {
            PlatformError::ActionFailed(format!("invalid UTF-8 from Hyprland IPC: {e}"))
        })
    })
    .await
    .map_err(|_| PlatformError::ActionFailed("Hyprland IPC request timed out".to_string()))?
}

pub async fn list_windows(socket_path: &Path) -> Result<Vec<Window>, PlatformError> {
    let raw = send_ipc(socket_path, "j/clients").await?;
    let clients: Vec<HyprClient> = serde_json::from_str(&raw).map_err(|e| {
        PlatformError::ActionFailed(format!("failed to parse Hyprland clients JSON: {e}"))
    })?;

    let windows = clients
        .into_iter()
        .filter(|c| c.mapped && !c.address.is_empty())
        .map(|c| {
            let app_id = if !c.class.trim().is_empty() {
                c.class
            } else {
                c.initial_class
            };
            Window {
                id: WindowId(c.address),
                title: c.title,
                app_id,
                workspace: c.workspace.and_then(|w| {
                    let trimmed = w.name.trim().to_string();
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed)
                    }
                }),
            }
        })
        .collect();

    Ok(windows)
}

pub async fn focus_window(socket_path: &Path, id: &WindowId) -> Result<(), PlatformError> {
    if !is_valid_hypr_address(&id.0) {
        return Err(PlatformError::InvalidArgument(format!(
            "invalid Hyprland window address '{}'; expected hex address like 0x5609...",
            id.0
        )));
    }
    // Hyprland >=0.56 uses Lua IPC (`hl.dsp.focus`); older Hyprland uses `dispatch focuswindow`.
    let classic_cmd = format!("dispatch focuswindow address:{}", id.0);
    let reply = send_ipc(socket_path, &classic_cmd).await?;
    if reply.trim().starts_with("ok") {
        return Ok(());
    }

    let lua_cmd = format!(
        "eval hl.dispatch(hl.dsp.focus({{window=\"address:{}\"}}))",
        id.0
    );
    let lua_reply = send_ipc(socket_path, &lua_cmd).await?;
    if lua_reply.trim().starts_with("ok") {
        Ok(())
    } else {
        Err(PlatformError::ActionFailed(format!(
            "Hyprland focuswindow failed: {} / {}",
            reply.trim(),
            lua_reply.trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_hypr_addresses() {
        assert!(is_valid_hypr_address("0x5609452a1e40"));
        assert!(is_valid_hypr_address("0x1a2b"));
        assert!(!is_valid_hypr_address(""));
        assert!(!is_valid_hypr_address("5609452a1e40"));
        assert!(!is_valid_hypr_address("0x"));
        assert!(!is_valid_hypr_address("0x123; exec kitty"));
        assert!(!is_valid_hypr_address("0x123\ndispatch exit"));
    }
}
