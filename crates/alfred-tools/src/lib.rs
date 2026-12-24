//! Tool trait, registry, output capping, and all built-in desktop, file, and sandboxed tools.

pub mod builtin;
pub mod desktop_ext;
pub mod files;

use std::collections::HashMap;
use std::sync::Arc;

use alfred_platform::{Capabilities, Desktop, PlatformError};
use alfred_policy::PathGuard;
pub use alfred_policy::Risk;
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio_util::sync::CancellationToken;

/// Deserializes an `Option<usize>` from either an integer, a numeric string (e.g. `"100"`), or `null`.
pub(crate) fn de_opt_usize_lenient<'de, D>(deserializer: D) -> Result<Option<usize>, D::Error>
where
    D: Deserializer<'de>,
{
    let val: Option<Value> = Option::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|u| usize::try_from(u).ok())
            .map(Some)
            .ok_or_else(|| de::Error::custom("expected a non-negative integer")),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            trimmed
                .parse::<usize>()
                .map(Some)
                .map_err(|_| de::Error::custom(format!("expected integer, got string {s:?}")))
        }
        Some(other) => Err(de::Error::custom(format!(
            "expected integer or numeric string, got {other}"
        ))),
    }
}

/// Deserializes a `u8` from either an integer or a numeric string (e.g. `"50"`).
pub(crate) fn de_u8_lenient<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Number(n) => n
            .as_u64()
            .and_then(|u| u8::try_from(u).ok())
            .ok_or_else(|| de::Error::custom("expected an integer between 0 and 255")),
        Value::String(s) => s
            .trim()
            .parse::<u8>()
            .map_err(|_| de::Error::custom(format!("expected integer 0..=255, got {s:?}"))),
        other => Err(de::Error::custom(format!(
            "expected integer or numeric string, got {other}"
        ))),
    }
}

/// Deserializes an `Option<bool>` from either a boolean, `"true"`/`"false"`, or `null`.
pub(crate) fn de_opt_bool_lenient<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    let val: Option<Value> = Option::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(b)),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "" => Ok(None),
            "true" => Ok(Some(true)),
            "false" => Ok(Some(false)),
            _ => Err(de::Error::custom(format!("expected boolean, got {s:?}"))),
        },
        Some(other) => Err(de::Error::custom(format!("expected boolean, got {other}"))),
    }
}

/// Deserializes a `Vec<String>` treating `null` as an empty vector.
pub(crate) fn de_vec_string_or_null<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let val: Option<Vec<String>> = Option::deserialize(deserializer)?;
    Ok(val.unwrap_or_default())
}

/// Deserializes an `Option<usize>` from either an integer, a numeric string (e.g. `"100"`), or `null`.
pub(crate) fn de_opt_usize_lenient<'de, D>(deserializer: D) -> Result<Option<usize>, D::Error>
where
    D: Deserializer<'de>,
{
    let val: Option<Value> = Option::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|u| usize::try_from(u).ok())
            .map(Some)
            .ok_or_else(|| de::Error::custom("expected a non-negative integer")),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            trimmed
                .parse::<usize>()
                .map(Some)
                .map_err(|_| de::Error::custom(format!("expected integer, got string {s:?}")))
        }
        Some(other) => Err(de::Error::custom(format!(
            "expected integer or numeric string, got {other}"
        ))),
    }
}

/// Deserializes a `u8` from either an integer or a numeric string (e.g. `"50"`).
pub(crate) fn de_u8_lenient<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Number(n) => n
            .as_u64()
            .and_then(|u| u8::try_from(u).ok())
            .ok_or_else(|| de::Error::custom("expected an integer between 0 and 255")),
        Value::String(s) => s
            .trim()
            .parse::<u8>()
            .map_err(|_| de::Error::custom(format!("expected integer 0..=255, got {s:?}"))),
        other => Err(de::Error::custom(format!(
            "expected integer or numeric string, got {other}"
        ))),
    }
}

/// Deserializes an `Option<bool>` from either a boolean, `"true"`/`"false"`, or `null`.
pub(crate) fn de_opt_bool_lenient<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    let val: Option<Value> = Option::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(b)),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "" => Ok(None),
            "true" => Ok(Some(true)),
            "false" => Ok(Some(false)),
            _ => Err(de::Error::custom(format!("expected boolean, got {s:?}"))),
        },
        Some(other) => Err(de::Error::custom(format!(
            "expected boolean, got {other}"
        ))),
    }
}

/// Deserializes a `Vec<String>` treating `null` as an empty vector.
pub(crate) fn de_vec_string_or_null<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let val: Option<Vec<String>> = Option::deserialize(deserializer)?;
    Ok(val.unwrap_or_default())
}

pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub struct ToolContext {
    pub desktop: Arc<dyn Desktop>,
    pub path_guard: Arc<PathGuard>,
    pub cancel: CancellationToken,
    pub max_output_bytes: usize,
    pub sandbox_commands: bool,
    pub sandbox_allow_network: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolOutput {
    pub content: String,
    pub truncated: bool,
    /// Non-None when output contains external/untrusted content (window titles, filenames, file contents, command stdout, etc.).
    pub external_content_source: Option<String>,
}

impl ToolOutput {
    pub fn trusted(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            truncated: false,
            external_content_source: None,
        }
    }

    pub fn external(content: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            truncated: false,
            external_content_source: Some(source.into()),
        }
    }

    pub fn capped(mut self, max_bytes: usize) -> Self {
        let (content, truncated) = truncate_utf8(&self.content, max_bytes);
        self.content = content;
        self.truncated = self.truncated || truncated;
        self
    }
}

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("invalid tool arguments: {0}")]
    InvalidArgs(String),

    #[error("action blocked by policy: {0}")]
    Blocked(String),

    #[error("tool execution cancelled")]
    Cancelled,

    #[error("tool execution timed out")]
    TimedOut,

    #[error("tool failed: {0}")]
    ExecutionFailed(String),

    #[error(transparent)]
    Platform(#[from] PlatformError),
}

#[async_trait::async_trait]
pub trait Tool: Send + Sync {
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn schema(&self) -> Value;
    /// Validates tool arguments before policy evaluation or confirmation.
    fn validate(&self, _args: &Value) -> Result<(), ToolError> {
        Ok(())
    }
    /// Risk depends on the arguments, not only the tool.
    fn risk(&self, args: &Value) -> Risk;
    /// Exact, human-readable action shown when confirming.
    fn preview(&self, args: &Value) -> String;
    async fn run(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError>;
}

#[derive(Debug, Clone)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

#[derive(Default)]
pub struct ToolRegistry {
    tools: HashMap<String, Arc<dyn Tool>>,
    order: Vec<String>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the six v0.1 tools specified in ALFRED_SPEC.md section 7.
    pub fn with_v01_tools() -> Self {
        let mut reg = Self::new();
        reg.register(Arc::new(builtin::ListWindowsTool));
        reg.register(Arc::new(builtin::FocusWindowTool));
        reg.register(Arc::new(builtin::OpenAppTool));
        reg.register(Arc::new(builtin::SetVolumeTool));
        reg.register(Arc::new(builtin::SearchFilesTool));
        reg.register(Arc::new(builtin::RunCommandTool));
        reg
    }

    /// Registers all v0.1 + v0.4 desktop, file, and system tools specified in ALFRED_SPEC.md section 7.
    pub fn with_all_tools() -> Self {
        let mut reg = Self::with_v01_tools();
        reg.register(Arc::new(desktop_ext::MediaControlTool));
        reg.register(Arc::new(desktop_ext::SetBrightnessTool));
        reg.register(Arc::new(desktop_ext::NotifyTool));
        reg.register(Arc::new(desktop_ext::SystemInfoTool));
        reg.register(Arc::new(files::ReadFileTool));
        reg.register(Arc::new(files::WriteFileTool));
        reg.register(Arc::new(files::MoveFileTool));
        reg.register(Arc::new(files::TrashFileTool));
        reg.register(Arc::new(desktop_ext::ScreenshotTool));
        reg.register(Arc::new(desktop_ext::TypeTextTool));
        reg.register(Arc::new(desktop_ext::PressKeysTool));
        reg.register(Arc::new(desktop_ext::ManageServiceTool));
        reg.register(Arc::new(desktop_ext::InstallPackageTool));
        reg
    }

    pub fn register(&mut self, tool: Arc<dyn Tool>) {
        let name = tool.name().to_string();
        if !self.tools.contains_key(&name) {
            self.order.push(name.clone());
        }
        self.tools.insert(name, tool);
    }

    /// Returns tool specs supported by the current desktop `Capabilities`.
    /// Tools missing from `capabilities` are omitted.
    pub fn specs_for(&self, caps: &Capabilities) -> Vec<ToolSpec> {
        self.order
            .iter()
            .filter(|name| caps.supports_tool(name))
            .filter_map(|name| self.tools.get(name))
            .map(|t| ToolSpec {
                name: t.name().to_string(),
                description: t.description().to_string(),
                parameters: t.schema(),
            })
            .collect()
    }

    /// Fetches a tool by name only if supported by `caps`.
    pub fn get_for(&self, name: &str, caps: &Capabilities) -> Option<Arc<dyn Tool>> {
        if !caps.supports_tool(name) {
            return None;
        }
        self.tools.get(name).cloned()
    }

    pub fn get_any(&self, name: &str) -> Option<Arc<dyn Tool>> {
        self.tools.get(name).cloned()
    }
}

/// Truncates `s` to at most `max_bytes` on a valid UTF-8 boundary, appending a suffix if truncated.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    const SUFFIX: &str = "\n...[truncated]";
    if max_bytes <= SUFFIX.len() {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        return (s[..end].to_string(), true);
    }
    let budget = max_bytes - SUFFIX.len();
    let mut end = budget;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + SUFFIX.len());
    out.push_str(&s[..end]);
    out.push_str(SUFFIX);
    (out, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_utf8_safely_within_budget() {
        let s = "hello 😀 world!".repeat(2000);
        let (out, truncated) = truncate_utf8(&s, DEFAULT_MAX_OUTPUT_BYTES);
        assert!(truncated);
        assert!(out.len() <= DEFAULT_MAX_OUTPUT_BYTES);
        assert!(out.ends_with("...[truncated]"));
    }

    #[test]
    fn hides_tools_missing_from_capabilities() {
        let reg = ToolRegistry::with_all_tools();
        let caps = Capabilities {
            desktop_name: "Headless".to_string(),
            ..Default::default()
        };
        let specs = reg.specs_for(&caps);
        let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "search_files",
                "run_command",
                "read_file",
                "write_file",
                "move_file",
                "trash_file"
            ]
        );
        assert!(reg.get_for("list_windows", &caps).is_none());
        assert!(reg.get_for("media_control", &caps).is_none());
    }
}
