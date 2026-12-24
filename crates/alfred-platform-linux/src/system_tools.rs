//! Additional Linux desktop & system operations: brightness, screenshots, typing,
//! system info, systemd user services, and unprivileged package installs.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use alfred_platform::{PlatformError, ServiceAction, SystemInfo};

use crate::volume::find_executable;

const CMD_TIMEOUT: Duration = Duration::from_secs(10);

pub fn has_backlight_device() -> bool {
    std::fs::read_dir("/sys/class/backlight")
        .map(|mut d| d.next().is_some())
        .unwrap_or(false)
}

pub async fn set_brightness(percent: u8) -> Result<(), PlatformError> {
    if percent > 100 {
        return Err(PlatformError::InvalidArgument(format!(
            "brightness percent must be 0..=100, got {percent}"
        )));
    }
    if find_executable("brightnessctl").is_none() {
        return Err(PlatformError::Unsupported(
            "`brightnessctl` not found on PATH".to_string(),
        ));
    }
    let val = format!("{percent}%");
    let output = tokio::time::timeout(
        CMD_TIMEOUT,
        tokio::process::Command::new("brightnessctl")
            .args(["set", &val])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .map_err(|_| PlatformError::ActionFailed("`brightnessctl` timed out".to_string()))??;

    if output.status.success() {
        Ok(())
    } else {
        Err(PlatformError::ActionFailed(format!(
            "brightnessctl failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

pub async fn take_screenshot(output_path: &Path) -> Result<(), PlatformError> {
    if find_executable("grim").is_none() {
        return Err(PlatformError::Unsupported(
            "`grim` not found on PATH".to_string(),
        ));
    }
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let output = tokio::time::timeout(
        CMD_TIMEOUT,
        tokio::process::Command::new("grim")
            .arg(output_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .map_err(|_| PlatformError::ActionFailed("`grim` timed out".to_string()))??;

    if output.status.success() {
        Ok(())
    } else {
        Err(PlatformError::ActionFailed(format!(
            "grim failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

pub async fn type_text(text: &str, allow_ydotool: bool) -> Result<(), PlatformError> {
    if text.contains('\0') {
        return Err(PlatformError::InvalidArgument(
            "text must not contain NUL bytes".to_string(),
        ));
    }
    if find_executable("wtype").is_some() {
        let output = tokio::time::timeout(
            CMD_TIMEOUT,
            tokio::process::Command::new("wtype")
                .args(["--", text])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output(),
        )
        .await
        .map_err(|_| PlatformError::ActionFailed("`wtype` timed out".to_string()))??;

        if output.status.success() {
            return Ok(());
        }
        return Err(PlatformError::ActionFailed(format!(
            "wtype failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    if allow_ydotool && find_executable("ydotool").is_some() {
        let output = tokio::time::timeout(
            CMD_TIMEOUT,
            tokio::process::Command::new("ydotool")
                .args(["type", "--", text])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output(),
        )
        .await
        .map_err(|_| PlatformError::ActionFailed("`ydotool` timed out".to_string()))??;

        if output.status.success() {
            return Ok(());
        }
        return Err(PlatformError::ActionFailed(format!(
            "ydotool failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    Err(PlatformError::Unsupported(
        "`wtype` not found (and `ydotool` requires explicit user opt-in)".to_string(),
    ))
}

pub async fn press_keys(keys: &[String], allow_ydotool: bool) -> Result<(), PlatformError> {
    if keys.is_empty() {
        return Err(PlatformError::InvalidArgument(
            "keys list cannot be empty".to_string(),
        ));
    }
    for k in keys {
        if k.trim().is_empty() || k.contains('\0') {
            return Err(PlatformError::InvalidArgument(
                "key names must be non-empty and contain no NUL bytes".to_string(),
            ));
        }
    }

    if find_executable("wtype").is_some() {
        let args = build_wtype_key_args(keys);
        let output = tokio::time::timeout(
            CMD_TIMEOUT,
            tokio::process::Command::new("wtype")
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output(),
        )
        .await
        .map_err(|_| PlatformError::ActionFailed("`wtype` timed out".to_string()))??;

        if output.status.success() {
            return Ok(());
        }
        return Err(PlatformError::ActionFailed(format!(
            "wtype press_keys failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    let _ = allow_ydotool;
    Err(PlatformError::Unsupported(
        "`wtype` not found on PATH".to_string(),
    ))
}

pub fn build_wtype_key_args(keys: &[String]) -> Vec<String> {
    let mut modifiers = Vec::new();
    let mut regular = Vec::new();
    for raw in keys {
        let k = raw.trim();
        match k.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => modifiers.push("ctrl"),
            "shift" => modifiers.push("shift"),
            "alt" | "mod1" => modifiers.push("alt"),
            "super" | "logo" | "meta" | "mod4" | "win" => modifiers.push("logo"),
            _ => regular.push(k.to_string()),
        }
    }
    let mut args = Vec::new();
    for m in &modifiers {
        args.push("-M".to_string());
        args.push((*m).to_string());
    }
    for k in &regular {
        args.push("-k".to_string());
        args.push(k.clone());
    }
    for m in modifiers.iter().rev() {
        args.push("-m".to_string());
        args.push((*m).to_string());
    }
    args
}

pub fn read_system_info(desktop_name: &str) -> SystemInfo {
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let kernel_release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let uptime_secs = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|v| v as u64);

    let load_average = std::fs::read_to_string("/proc/loadavg").ok().and_then(|s| {
        let mut parts = s.split_whitespace();
        let a = parts.next()?.parse::<f64>().ok()?;
        let b = parts.next()?.parse::<f64>().ok()?;
        let c = parts.next()?.parse::<f64>().ok()?;
        Some([a, b, c])
    });

    let (total_memory_mb, available_memory_mb) = parse_proc_meminfo();

    SystemInfo {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        hostname,
        kernel_release,
        desktop: desktop_name.to_string(),
        uptime_secs,
        load_average,
        total_memory_mb,
        available_memory_mb,
    }
}

fn parse_proc_meminfo() -> (Option<u64>, Option<u64>) {
    let Ok(raw) = std::fs::read_to_string("/proc/meminfo") else {
        return (None, None);
    };
    let mut total = None;
    let mut avail = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = parse_kb_line(rest).map(|kb| kb / 1024);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = parse_kb_line(rest).map(|kb| kb / 1024);
        }
    }
    (total, avail)
}

fn parse_kb_line(rest: &str) -> Option<u64> {
    rest.split_whitespace().next()?.parse::<u64>().ok()
}

pub fn validate_unit_or_package_name(name: &str) -> Result<&str, PlatformError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(PlatformError::InvalidArgument(format!(
            "invalid name '{name}'"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-' | ':' | '+'))
    {
        return Err(PlatformError::InvalidArgument(format!(
            "name '{name}' contains unsupported characters"
        )));
    }
    Ok(trimmed)
}

pub async fn manage_user_service(
    service: &str,
    action: ServiceAction,
) -> Result<String, PlatformError> {
    let unit = validate_unit_or_package_name(service)?;
    if find_executable("systemctl").is_none() {
        return Err(PlatformError::Unsupported(
            "`systemctl` not found on PATH".to_string(),
        ));
    }
    let verb = match action {
        ServiceAction::Status => "status",
        ServiceAction::Start => "start",
        ServiceAction::Stop => "stop",
        ServiceAction::Restart => "restart",
    };

    let output = tokio::time::timeout(
        CMD_TIMEOUT,
        tokio::process::Command::new("systemctl")
            .args(["--user", "--no-pager", verb, unit])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .map_err(|_| PlatformError::ActionFailed("`systemctl --user` timed out".to_string()))??;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if output.status.success() {
        Ok(if stdout.is_empty() {
            format!("systemctl --user {verb} {unit}: ok")
        } else {
            stdout
        })
    } else {
        Err(PlatformError::ActionFailed(format!(
            "systemctl --user {verb} {unit} exited with {}: {}",
            output.status,
            if stderr.is_empty() { &stdout } else { &stderr }
        )))
    }
}

pub async fn install_user_package(package: &str) -> Result<String, PlatformError> {
    let pkg = validate_unit_or_package_name(package)?;
    if find_executable("flatpak").is_some() {
        let output = tokio::time::timeout(
            Duration::from_secs(60),
            tokio::process::Command::new("flatpak")
                .args(["install", "--user", "--noninteractive", "-y", pkg])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output(),
        )
        .await
        .map_err(|_| PlatformError::ActionFailed("`flatpak install` timed out".to_string()))??;

        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).trim().to_string());
        }
        return Err(PlatformError::ActionFailed(format!(
            "flatpak user install failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    Err(PlatformError::Unsupported(
        "unprivileged package install requires `flatpak --user` (root package managers via sudo/pkexec are blocked in v0.x)"
            .to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_wtype_modifier_chord_args() {
        let args = build_wtype_key_args(&["ctrl".into(), "shift".into(), "t".into()]);
        assert_eq!(
            args,
            vec![
                "-M", "ctrl", "-M", "shift", "-k", "t", "-m", "shift", "-m", "ctrl"
            ]
        );
    }

    #[test]
    fn rejects_flag_injection_in_unit_names() {
        assert!(validate_unit_or_package_name("--version").is_err());
        assert!(validate_unit_or_package_name("foo;rm").is_err());
        assert!(validate_unit_or_package_name("alfredd.service").is_ok());
    }
}
