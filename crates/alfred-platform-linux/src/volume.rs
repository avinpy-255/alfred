//! Audio output volume control via PipeWire (`wpctl`).

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use alfred_platform::PlatformError;

const WPCTL_TIMEOUT: Duration = Duration::from_secs(5);

pub fn find_executable(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub async fn set_wpctl_volume(percent: u8) -> Result<(), PlatformError> {
    if percent > 100 {
        return Err(PlatformError::InvalidArgument(format!(
            "volume percent must be 0..=100, got {percent}"
        )));
    }
    let ratio = format!("{:.2}", f64::from(percent) / 100.0);
    let output = tokio::time::timeout(
        WPCTL_TIMEOUT,
        tokio::process::Command::new("wpctl")
            .args(["set-volume", "@DEFAULT_AUDIO_SINK@", &ratio])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .map_err(|_| PlatformError::ActionFailed("`wpctl` timed out".to_string()))??;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(PlatformError::ActionFailed(format!(
            "`wpctl set-volume` exited with {}: {}",
            output.status, stderr
        )))
    }
}
