//! Extended desktop & system tools from ALFRED_SPEC.md section 7:
//! `media_control`, `set_brightness`, `notify`, `system_info`, `screenshot`,
//! `type_text`, `press_keys`, `manage_service`, `install_package`.

use std::path::PathBuf;

use alfred_platform::{MediaAction, ServiceAction};
use chrono::Utc;
use schemars::{JsonSchema, schema_for};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Risk, Tool, ToolContext, ToolError, ToolOutput, de_u8_lenient};

fn schema_value<T: JsonSchema>() -> Value {
    serde_json::to_value(schema_for!(T)).unwrap_or_else(|_| json!({"type": "object"}))
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T, ToolError> {
    serde_json::from_value::<T>(args)
        .map_err(|e| ToolError::InvalidArgs(format!("argument validation failed: {e}")))
}

// ---------------------------------------------------------------------------
// media_control
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MediaActionArg {
    Play,
    Pause,
    PlayPause,
    Next,
    Previous,
    Stop,
}

impl From<MediaActionArg> for MediaAction {
    fn from(value: MediaActionArg) -> Self {
        match value {
            MediaActionArg::Play => Self::Play,
            MediaActionArg::Pause => Self::Pause,
            MediaActionArg::PlayPause => Self::PlayPause,
            MediaActionArg::Next => Self::Next,
            MediaActionArg::Previous => Self::Previous,
            MediaActionArg::Stop => Self::Stop,
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MediaControlArgs {
    /// MPRIS media playback action.
    pub action: MediaActionArg,
}

pub struct MediaControlTool;

#[async_trait::async_trait]
impl Tool for MediaControlTool {
    fn name(&self) -> &'static str {
        "media_control"
    }

    fn description(&self) -> &'static str {
        "Control active desktop media playback (play, pause, play_pause, next, previous, stop) over MPRIS."
    }

    fn schema(&self) -> Value {
        schema_value::<MediaControlArgs>()
    }

    fn validate(&self, args: &Value) -> Result<(), ToolError> {
        let _: MediaControlArgs = parse_args(args.clone())?;
        Ok(())
    }

    fn risk(&self, _args: &Value) -> Risk {
        Risk::Low
    }

    fn preview(&self, args: &Value) -> String {
        let act = args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("<action>");
        format!("Media playback: {act}")
    }

    async fn run(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let parsed: MediaControlArgs = parse_args(args)?;
        let action: MediaAction = parsed.action.into();
        tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(ToolError::Cancelled),
            res = ctx.desktop.media_control(action) => res?,
        }
        Ok(ToolOutput::trusted(
            json!({"status": "ok", "action": action}).to_string(),
        ))
    }
}

// ---------------------------------------------------------------------------
// set_brightness
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetBrightnessArgs {
    /// Display backlight percentage from 0 to 100 inclusive.
    #[schemars(range(min = 0, max = 100))]
    #[serde(deserialize_with = "de_u8_lenient")]
    pub percent: u8,
}

pub struct SetBrightnessTool;

#[async_trait::async_trait]
impl Tool for SetBrightnessTool {
    fn name(&self) -> &'static str {
        "set_brightness"
    }

    fn description(&self) -> &'static str {
        "Set the screen backlight brightness percentage (0 to 100)."
    }

    fn schema(&self) -> Value {
        schema_value::<SetBrightnessArgs>()
    }

    fn validate(&self, args: &Value) -> Result<(), ToolError> {
        let parsed: SetBrightnessArgs = parse_args(args.clone())?;
        if parsed.percent > 100 {
            return Err(ToolError::InvalidArgs(format!(
                "percent must be 0..=100, got {}",
                parsed.percent
            )));
        }
        Ok(())
    }

    fn risk(&self, _args: &Value) -> Risk {
        Risk::Low
    }

    fn preview(&self, args: &Value) -> String {
        match args.get("percent").and_then(|v| v.as_u64()) {
            Some(p) => format!("Set display brightness to {p}%"),
            None => "Set display brightness".to_string(),
        }
    }

    async fn run(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let parsed: SetBrightnessArgs = parse_args(args)?;
        if parsed.percent > 100 {
            return Err(ToolError::InvalidArgs(
                "percent must be 0..=100".to_string(),
            ));
        }
        tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(ToolError::Cancelled),
            res = ctx.desktop.set_brightness(parsed.percent) => res?,
        }
        Ok(ToolOutput::trusted(
            json!({"status": "ok", "brightness_percent": parsed.percent}).to_string(),
        ))
    }
}

// ---------------------------------------------------------------------------
// notify
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NotifyArgs {
    /// Short notification title/summary.
    pub summary: String,
    /// Optional detailed notification body.
    #[serde(default)]
    pub body: Option<String>,
}

pub struct NotifyTool;

#[async_trait::async_trait]
impl Tool for NotifyTool {
    fn name(&self) -> &'static str {
        "notify"
    }

    fn description(&self) -> &'static str {
        "Send a desktop notification to the user."
    }

    fn schema(&self) -> Value {
        schema_value::<NotifyArgs>()
    }

    fn validate(&self, args: &Value) -> Result<(), ToolError> {
        let parsed: NotifyArgs = parse_args(args.clone())?;
        if parsed.summary.trim().is_empty() {
            return Err(ToolError::InvalidArgs(
                "summary cannot be empty".to_string(),
            ));
        }
        Ok(())
    }

    fn risk(&self, _args: &Value) -> Risk {
        Risk::Low
    }

    fn preview(&self, args: &Value) -> String {
        let summary = args
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or("<summary>");
        format!("Show desktop notification: {summary:?}")
    }

    async fn run(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let parsed: NotifyArgs = parse_args(args)?;
        tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(ToolError::Cancelled),
            res = ctx.desktop.notify(parsed.summary.trim(), parsed.body.as_deref()) => res?,
        }
        Ok(ToolOutput::trusted(json!({"status": "sent"}).to_string()))
    }
}

// ---------------------------------------------------------------------------
// system_info
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SystemInfoArgs {}

pub struct SystemInfoTool;

#[async_trait::async_trait]
impl Tool for SystemInfoTool {
    fn name(&self) -> &'static str {
        "system_info"
    }

    fn description(&self) -> &'static str {
        "Read basic OS, desktop, memory, load average, and uptime information."
    }

    fn schema(&self) -> Value {
        schema_value::<SystemInfoArgs>()
    }

    fn validate(&self, args: &Value) -> Result<(), ToolError> {
        if !args.is_null() {
            let _: SystemInfoArgs = parse_args(args.clone())?;
        }
        Ok(())
    }

    fn risk(&self, _args: &Value) -> Risk {
        Risk::ReadOnly
    }

    fn preview(&self, _args: &Value) -> String {
        "Read system status and hardware info".to_string()
    }

    async fn run(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        if !args.is_null() {
            let _: SystemInfoArgs = parse_args(args)?;
        }
        let info = tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(ToolError::Cancelled),
            res = ctx.desktop.system_info() => res?,
        };
        let text = serde_json::to_string_pretty(&info)
            .map_err(|e| ToolError::ExecutionFailed(e.to_string()))?;
        Ok(ToolOutput::trusted(text).capped(ctx.max_output_bytes))
    }
}

// ---------------------------------------------------------------------------
// screenshot
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScreenshotArgs {
    /// Optional destination PNG path inside allowed_roots.
    #[serde(default)]
    pub path: Option<String>,
}

pub struct ScreenshotTool;

#[async_trait::async_trait]
impl Tool for ScreenshotTool {
    fn name(&self) -> &'static str {
        "screenshot"
    }

    fn description(&self) -> &'static str {
        "Capture a desktop screenshot to an image file inside allowed directories."
    }

    fn schema(&self) -> Value {
        schema_value::<ScreenshotArgs>()
    }

    fn validate(&self, args: &Value) -> Result<(), ToolError> {
        let _: ScreenshotArgs = parse_args(args.clone())?;
        Ok(())
    }

    fn risk(&self, _args: &Value) -> Risk {
        Risk::Sensitive
    }

    fn preview(&self, args: &Value) -> String {
        let p = args
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("<allowed_roots>/alfred-screenshot-<timestamp>.png");
        format!("Take desktop screenshot and save to {p}")
    }

    async fn run(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let parsed: ScreenshotArgs = parse_args(args)?;
        let out_path: PathBuf = if let Some(ref raw) = parsed.path {
            ctx.path_guard
                .resolve_and_check(raw)
                .map_err(|e| ToolError::Blocked(e.to_string()))?
        } else {
            let root = ctx
                .path_guard
                .allowed_roots()
                .iter()
                .find(|r| r.is_dir())
                .or_else(|| ctx.path_guard.allowed_roots().first())
                .ok_or_else(|| {
                    ToolError::Blocked("no allowed_roots configured for screenshot".to_string())
                })?;
            let filename = format!(
                "alfred-screenshot-{}.png",
                Utc::now().format("%Y%m%d-%H%M%S")
            );
            ctx.path_guard
                .check_path(&root.join(filename))
                .map_err(|e| ToolError::Blocked(e.to_string()))?
        };

        tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(ToolError::Cancelled),
            res = ctx.desktop.screenshot(&out_path) => res?,
        }
        Ok(ToolOutput::trusted(
            json!({
                "status": "captured",
                "path": out_path.display().to_string(),
            })
            .to_string(),
        ))
    }
}

// ---------------------------------------------------------------------------
// type_text
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeTextArgs {
    /// Text string to type into the currently focused desktop window.
    pub text: String,
}

pub struct TypeTextTool;

#[async_trait::async_trait]
impl Tool for TypeTextTool {
    fn name(&self) -> &'static str {
        "type_text"
    }

    fn description(&self) -> &'static str {
        "Type text into the focused window (Dangerous: always requires user confirmation)."
    }

    fn schema(&self) -> Value {
        schema_value::<TypeTextArgs>()
    }

    fn validate(&self, args: &Value) -> Result<(), ToolError> {
        let parsed: TypeTextArgs = parse_args(args.clone())?;
        if parsed.text.is_empty() || parsed.text.contains('\0') {
            return Err(ToolError::InvalidArgs(
                "text must be non-empty without NUL bytes".to_string(),
            ));
        }
        Ok(())
    }

    fn risk(&self, _args: &Value) -> Risk {
        Risk::Dangerous
    }

    fn preview(&self, args: &Value) -> String {
        let text = args
            .get("text")
            .and_then(|v| v.as_str())
            .unwrap_or("<text>");
        format!("Type text into focused window: {text:?}")
    }

    async fn run(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let parsed: TypeTextArgs = parse_args(args)?;
        tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(ToolError::Cancelled),
            res = ctx.desktop.type_text(&parsed.text) => res?,
        }
        Ok(ToolOutput::trusted(
            json!({"status": "typed", "chars": parsed.text.chars().count()}).to_string(),
        ))
    }
}

// ---------------------------------------------------------------------------
// press_keys
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PressKeysArgs {
    /// Key chord to press (e.g. ["ctrl", "c"] or ["Return"]).
    pub keys: Vec<String>,
}

pub struct PressKeysTool;

#[async_trait::async_trait]
impl Tool for PressKeysTool {
    fn name(&self) -> &'static str {
        "press_keys"
    }

    fn description(&self) -> &'static str {
        "Send a key or modifier chord to the focused window (Dangerous: always requires confirmation)."
    }

    fn schema(&self) -> Value {
        schema_value::<PressKeysArgs>()
    }

    fn validate(&self, args: &Value) -> Result<(), ToolError> {
        let parsed: PressKeysArgs = parse_args(args.clone())?;
        if parsed.keys.is_empty() {
            return Err(ToolError::InvalidArgs("keys cannot be empty".to_string()));
        }
        Ok(())
    }

    fn risk(&self, _args: &Value) -> Risk {
        Risk::Dangerous
    }

    fn preview(&self, args: &Value) -> String {
        let keys = args
            .get("keys")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join("+")
            })
            .unwrap_or_else(|| "<keys>".to_string());
        format!("Press key chord: [{keys}]")
    }

    async fn run(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let parsed: PressKeysArgs = parse_args(args)?;
        tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(ToolError::Cancelled),
            res = ctx.desktop.press_keys(&parsed.keys) => res?,
        }
        Ok(ToolOutput::trusted(
            json!({"status": "pressed", "keys": parsed.keys}).to_string(),
        ))
    }
}

// ---------------------------------------------------------------------------
// manage_service
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServiceActionArg {
    Status,
    Start,
    Stop,
    Restart,
}

impl From<ServiceActionArg> for ServiceAction {
    fn from(value: ServiceActionArg) -> Self {
        match value {
            ServiceActionArg::Status => Self::Status,
            ServiceActionArg::Start => Self::Start,
            ServiceActionArg::Stop => Self::Stop,
            ServiceActionArg::Restart => Self::Restart,
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageServiceArgs {
    /// User systemd unit name (for example "pipewire.service").
    pub service: String,
    /// Action to perform on the user service.
    pub action: ServiceActionArg,
}

pub struct ManageServiceTool;

#[async_trait::async_trait]
impl Tool for ManageServiceTool {
    fn name(&self) -> &'static str {
        "manage_service"
    }

    fn description(&self) -> &'static str {
        "Inspect or control a user systemd service (`systemctl --user`)."
    }

    fn schema(&self) -> Value {
        schema_value::<ManageServiceArgs>()
    }

    fn validate(&self, args: &Value) -> Result<(), ToolError> {
        let parsed: ManageServiceArgs = parse_args(args.clone())?;
        if parsed.service.trim().is_empty() {
            return Err(ToolError::InvalidArgs(
                "service cannot be empty".to_string(),
            ));
        }
        Ok(())
    }

    fn risk(&self, _args: &Value) -> Risk {
        Risk::Dangerous
    }

    fn preview(&self, args: &Value) -> String {
        let svc = args
            .get("service")
            .and_then(|v| v.as_str())
            .unwrap_or("<service>");
        let act = args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("<action>");
        format!("Run `systemctl --user {act} {svc}`")
    }

    async fn run(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let parsed: ManageServiceArgs = parse_args(args)?;
        let action: ServiceAction = parsed.action.into();
        let out = tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(ToolError::Cancelled),
            res = ctx.desktop.manage_service(&parsed.service, action) => res?,
        };
        Ok(ToolOutput::external(
            json!({"status": "ok", "output": out}).to_string(),
            format!("systemctl output ({})", parsed.service),
        )
        .capped(ctx.max_output_bytes))
    }
}

// ---------------------------------------------------------------------------
// install_package
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstallPackageArgs {
    /// Package or Flatpak app ID to install without root privileges.
    pub package: String,
}

pub struct InstallPackageTool;

#[async_trait::async_trait]
impl Tool for InstallPackageTool {
    fn name(&self) -> &'static str {
        "install_package"
    }

    fn description(&self) -> &'static str {
        "Install an unprivileged user package (e.g. via `flatpak --user`)."
    }

    fn schema(&self) -> Value {
        schema_value::<InstallPackageArgs>()
    }

    fn validate(&self, args: &Value) -> Result<(), ToolError> {
        let parsed: InstallPackageArgs = parse_args(args.clone())?;
        if parsed.package.trim().is_empty() {
            return Err(ToolError::InvalidArgs(
                "package cannot be empty".to_string(),
            ));
        }
        Ok(())
    }

    fn risk(&self, _args: &Value) -> Risk {
        Risk::Dangerous
    }

    fn preview(&self, args: &Value) -> String {
        let pkg = args
            .get("package")
            .and_then(|v| v.as_str())
            .unwrap_or("<package>");
        format!("Install package '{pkg}' (unprivileged user scope)")
    }

    async fn run(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let parsed: InstallPackageArgs = parse_args(args)?;
        let out = tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(ToolError::Cancelled),
            res = ctx.desktop.install_package(&parsed.package) => res?,
        };
        Ok(ToolOutput::external(
            json!({"status": "ok", "output": out}).to_string(),
            format!("package install output ({})", parsed.package),
        )
        .capped(ctx.max_output_bytes))
    }
}
