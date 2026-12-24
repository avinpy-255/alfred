//! Configuration loading and validation (`~/.config/alfred/config.toml`).

use std::path::{Path, PathBuf};

use alfred_llm::{LlmConfig, ToolMode, is_remote_endpoint};
use alfred_policy::PolicyConfig;
use alfred_remote::RemoteConfig;
use alfred_tools::DEFAULT_MAX_OUTPUT_BYTES;
use alfred_voice::VoiceConfig;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("failed to parse config TOML: {0}")]
    Parse(#[from] toml::de::Error),

    #[error(
        "API keys must come from the environment (`api_key_env`) or system keyring, never config.toml"
    )]
    InlineApiKeyForbidden,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmSection {
    #[serde(default = "default_base_url")]
    pub base_url: String,
    #[serde(default = "default_model")]
    pub model: String,
    #[serde(default = "default_api_key_env")]
    pub api_key_env: String,
    #[serde(default)]
    pub tool_mode: ToolMode,
    #[serde(default = "default_llm_timeout")]
    pub timeout_secs: u64,
}

fn default_base_url() -> String {
    "http://localhost:8000/v1".to_string()
}
fn default_model() -> String {
    "nvidia/nemotron".to_string()
}
fn default_api_key_env() -> String {
    "ALFRED_API_KEY".to_string()
}
fn default_llm_timeout() -> u64 {
    60
}

impl Default for LlmSection {
    fn default() -> Self {
        Self {
            base_url: default_base_url(),
            model: default_model(),
            api_key_env: default_api_key_env(),
            tool_mode: ToolMode::Auto,
            timeout_secs: default_llm_timeout(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSection {
    #[serde(default = "default_max_steps")]
    pub max_steps: usize,
    #[serde(default = "default_tool_timeout_secs")]
    pub tool_timeout_secs: u64,
    #[serde(default = "default_max_output_bytes")]
    pub max_tool_output_bytes: usize,
    #[serde(default = "default_max_malformed_retries")]
    pub max_malformed_retries: usize,
}

fn default_max_steps() -> usize {
    10
}
fn default_tool_timeout_secs() -> u64 {
    30
}
fn default_max_output_bytes() -> usize {
    DEFAULT_MAX_OUTPUT_BYTES
}
fn default_max_malformed_retries() -> usize {
    1
}

impl Default for AgentSection {
    fn default() -> Self {
        Self {
            max_steps: default_max_steps(),
            tool_timeout_secs: default_tool_timeout_secs(),
            max_tool_output_bytes: default_max_output_bytes(),
            max_malformed_retries: default_max_malformed_retries(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AlfredConfig {
    #[serde(default)]
    pub llm: LlmSection,
    #[serde(default)]
    pub agent: AgentSection,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub voice: VoiceConfig,
    #[serde(default)]
    pub remote: RemoteConfig,
}

impl AlfredConfig {
    pub fn default_config_path() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("alfred").join("config.toml"))
    }

    pub fn default_socket_path() -> PathBuf {
        if let Some(runtime) = dirs::runtime_dir() {
            return runtime.join("alfred.sock");
        }
        std::env::temp_dir().join("alfred.sock")
    }

    /// Loads config from `default_config_path()` if it exists, or returns defaults,
    /// then applies explicit runtime environment overrides (`ALFRED_LLM_BASE_URL`, `ALFRED_LLM_MODEL`).
    pub fn load_default() -> Result<(Self, Option<PathBuf>), ConfigError> {
        let path = Self::default_config_path();
        let mut cfg = match path {
            Some(ref p) if p.exists() => Self::load_from_path(p)?,
            _ => Self::default(),
        };
        cfg.apply_env_overrides();
        Ok((cfg, path))
    }

    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&raw)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let val: toml::Value = toml::from_str(raw)?;
        if let Some(llm_table) = val.get("llm").and_then(|v| v.as_table())
            && llm_table.contains_key("api_key")
        {
            return Err(ConfigError::InlineApiKeyForbidden);
        }
        let cfg: Self = toml::from_str(raw)?;
        Ok(cfg)
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(url) = std::env::var("ALFRED_LLM_BASE_URL") {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                self.llm.base_url = trimmed.to_string();
            }
        }
        if let Ok(model) = std::env::var("ALFRED_LLM_MODEL") {
            let trimmed = model.trim();
            if !trimmed.is_empty() {
                self.llm.model = trimmed.to_string();
            }
        }
    }

    pub fn resolve_api_key(&self) -> Option<String> {
        let env_name = self.llm.api_key_env.trim();
        if env_name.is_empty() {
            return None;
        }
        std::env::var(env_name)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    pub fn to_llm_config(&self) -> LlmConfig {
        LlmConfig {
            base_url: self.llm.base_url.clone(),
            model: self.llm.model.clone(),
            api_key: self.resolve_api_key(),
            tool_mode: self.llm.tool_mode,
            timeout_secs: self.llm.timeout_secs,
        }
    }

    pub fn is_remote_llm(&self) -> bool {
        is_remote_endpoint(&self.llm.base_url)
    }

    pub fn sample_toml() -> &'static str {
        r#"# Alfred configuration (~/.config/alfred/config.toml)
# API keys must come from environment variables (never store keys in this file).

[llm]
base_url = "http://localhost:8000/v1"
model = "your-nemotron-model-id"
api_key_env = "ALFRED_API_KEY"
tool_mode = "auto" # auto | native | json_fallback

[agent]
max_steps = 10
tool_timeout_secs = 30
max_tool_output_bytes = 16384
max_malformed_retries = 1

[policy]
allowed_roots = ["~/Documents", "~/Downloads", "~/Projects"]
auto_allow = ["list_windows", "search_files", "open_app", "set_volume", "media_control", "set_brightness", "notify", "system_info"]
allow_phone_dangerous_approval = false
retention_days = 30
sandbox_commands = true
sandbox_allow_network = false
allow_ydotool = false

[voice]
enabled = false
stt_model = "base"
language = "auto"
debug_keep_audio = false

[voice.wake_word]
enabled = false
threshold = 0.5

[remote]
enabled = false
port = 8765
bind_addr = "0.0.0.0"
"#
    }

    pub fn write_sample_if_missing(path: &Path) -> Result<bool, ConfigError> {
        if path.exists() {
            return Ok(false);
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        std::fs::write(path, Self::sample_toml())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_inline_api_key_in_toml() {
        let bad = r#"
[llm]
base_url = "https://api.example.com/v1"
model = "nemotron"
api_key = "secret-key-not-allowed"
"#;
        let err = AlfredConfig::from_toml_str(bad).unwrap_err();
        assert!(matches!(err, ConfigError::InlineApiKeyForbidden));
    }

    #[test]
    fn parses_spec_sample_config() {
        let cfg = AlfredConfig::from_toml_str(AlfredConfig::sample_toml()).unwrap();
        assert_eq!(cfg.agent.max_steps, 10);
        assert_eq!(cfg.agent.tool_timeout_secs, 30);
        assert_eq!(cfg.policy.retention_days, 30);
        assert!(!cfg.voice.enabled);
        assert!(!cfg.remote.enabled);
    }
}
