//! Configuration loading, validation, and secure saving (`~/.config/alfred/config.toml`).

use std::fmt;
use std::path::{Path, PathBuf};

use alfred_llm::{LlmConfig, ToolMode, is_remote_endpoint};
use alfred_platform::secrets::{NoopSecretStore, SecretStore};
use alfred_policy::PolicyConfig;
use alfred_remote::RemoteConfig;
use alfred_tools::DEFAULT_MAX_OUTPUT_BYTES;
use alfred_voice::VoiceConfig;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const PLACEHOLDER_MODEL: &str = "your-nemotron-model-id";

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("failed to parse config TOML: {0}")]
    Parse(#[from] toml::de::Error),

    #[error("failed to serialize config TOML: {0}")]
    Serialize(#[from] toml::ser::Error),

    #[error(
        "API keys must come from the environment (`api_key_env`) or system keyring, never config.toml"
    )]
    InlineApiKeyForbidden,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiKeySource {
    Environment(String),
    Keyring(String),
    None,
}

impl fmt::Display for ApiKeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Environment(var) => write!(f, "env:{var}"),
            Self::Keyring(account) => write!(f, "keyring:{account}"),
            Self::None => f.write_str("none"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmSection {
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default = "default_base_url")]
    pub base_url: String,
    #[serde(default = "default_model")]
    pub model: String,
    #[serde(default = "default_api_key_env")]
    pub api_key_env: String,
    #[serde(default = "default_keyring_account")]
    pub keyring_account: String,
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
fn default_keyring_account() -> String {
    "default".to_string()
}
fn default_llm_timeout() -> u64 {
    60
}

impl Default for LlmSection {
    fn default() -> Self {
        Self {
            provider: None,
            base_url: default_base_url(),
            model: default_model(),
            api_key_env: default_api_key_env(),
            keyring_account: default_keyring_account(),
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

    /// Returns true if Alfred appears unconfigured (no config file yet, or still using placeholder model).
    pub fn needs_setup(&self, config_path: Option<&Path>) -> bool {
        let missing_file = config_path.is_none_or(|p| !p.exists());
        missing_file
            || self.llm.model.trim().is_empty()
            || self.llm.model.trim() == PLACEHOLDER_MODEL
    }

    /// Resolves API key from environment variable first, then the system keyring.
    pub fn resolve_api_key_with(&self, store: &dyn SecretStore) -> (Option<String>, ApiKeySource) {
        let env_name = self.llm.api_key_env.trim();
        if !env_name.is_empty()
            && let Ok(val) = std::env::var(env_name)
        {
            let trimmed = val.trim().to_string();
            if !trimmed.is_empty() {
                return (
                    Some(trimmed),
                    ApiKeySource::Environment(env_name.to_string()),
                );
            }
        }

        let account = self.llm.keyring_account.trim();
        if !account.is_empty()
            && let Ok(Some(secret)) = store.get_secret(account)
        {
            let trimmed = secret.trim().to_string();
            if !trimmed.is_empty() {
                return (Some(trimmed), ApiKeySource::Keyring(account.to_string()));
            }
        }

        (None, ApiKeySource::None)
    }

    pub fn resolve_api_key(&self) -> Option<String> {
        self.resolve_api_key_with(&NoopSecretStore).0
    }

    pub fn to_llm_config_with(&self, store: &dyn SecretStore) -> LlmConfig {
        let (api_key, _) = self.resolve_api_key_with(store);
        LlmConfig {
            base_url: self.llm.base_url.clone(),
            model: self.llm.model.clone(),
            api_key,
            tool_mode: self.llm.tool_mode,
            timeout_secs: self.llm.timeout_secs,
        }
    }

    pub fn to_llm_config(&self) -> LlmConfig {
        self.to_llm_config_with(&NoopSecretStore)
    }

    pub fn is_remote_llm(&self) -> bool {
        is_remote_endpoint(&self.llm.base_url)
    }

    /// Saves `[llm]` settings cleanly to `path` with `0600` permissions, preserving any
    /// existing `[agent]`, `[policy]`, `[voice]`, and `[remote]` sections, and never storing secrets.
    pub fn save_llm_settings(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            set_unix_mode(parent, 0o700)?;
        }

        let mut root_table: toml::Table = if path.exists() {
            let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
                path: path.to_path_buf(),
                source,
            })?;
            toml::from_str(&raw)?
        } else {
            let serialized = toml::to_string_pretty(self)?;
            toml::from_str(&serialized)?
        };

        let mut llm_table = toml::Table::new();
        if let Some(ref provider) = self.llm.provider {
            llm_table.insert(
                "provider".to_string(),
                toml::Value::String(provider.clone()),
            );
        }
        llm_table.insert(
            "base_url".to_string(),
            toml::Value::String(self.llm.base_url.clone()),
        );
        llm_table.insert(
            "model".to_string(),
            toml::Value::String(self.llm.model.clone()),
        );
        llm_table.insert(
            "api_key_env".to_string(),
            toml::Value::String(self.llm.api_key_env.clone()),
        );
        llm_table.insert(
            "keyring_account".to_string(),
            toml::Value::String(self.llm.keyring_account.clone()),
        );
        llm_table.insert(
            "tool_mode".to_string(),
            toml::Value::String(self.llm.tool_mode.to_string()),
        );
        llm_table.insert(
            "timeout_secs".to_string(),
            toml::Value::Integer(self.llm.timeout_secs as i64),
        );
        root_table.insert("llm".to_string(), toml::Value::Table(llm_table));

        let body = toml::to_string_pretty(&root_table)?;
        let header = "# Alfred configuration (~/.config/alfred/config.toml)\n\
                      # API keys are stored in the system keyring or environment, never in this file.\n\n";
        std::fs::write(path, format!("{header}{body}"))?;
        set_unix_mode(path, 0o600)?;
        Ok(())
    }

    pub fn sample_toml() -> &'static str {
        r#"# Alfred configuration (~/.config/alfred/config.toml)
# API keys must come from environment variables or the system keyring (never store keys in this file).

[llm]
base_url = "http://localhost:8000/v1"
model = "your-nemotron-model-id"
api_key_env = "ALFRED_API_KEY"
keyring_account = "default"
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
            set_unix_mode(parent, 0o700)?;
        }
        std::fs::write(path, Self::sample_toml())?;
        set_unix_mode(path, 0o600)?;
        Ok(true)
    }
}

fn set_unix_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alfred_platform::secrets::InMemorySecretStore;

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

    #[test]
    fn resolves_api_key_from_keyring_and_preserves_custom_policy_on_save() {
        let dir = std::env::temp_dir().join(format!("alfred_cfg_save_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");

        std::fs::write(
            &cfg_path,
            r#"
[llm]
base_url = "http://localhost:8000/v1"
model = "your-nemotron-model-id"

[policy]
allowed_roots = ["~/CustomFolder"]
retention_days = 90
"#,
        )
        .unwrap();

        let mut cfg = AlfredConfig::load_from_path(&cfg_path).unwrap();
        assert!(cfg.needs_setup(Some(&cfg_path)));

        let store = InMemorySecretStore::new();
        store.set_secret("nvidia-nim", "nvapi-secret-xyz").unwrap();

        cfg.llm.provider = Some("nvidia-nim".to_string());
        cfg.llm.base_url = "https://integrate.api.nvidia.com/v1".to_string();
        cfg.llm.model = "nvidia/llama-3.3-nemotron-super-49b-v1.5".to_string();
        cfg.llm.keyring_account = "nvidia-nim".to_string();
        cfg.llm.api_key_env = "ALFRED_NONEXISTENT_TEST_KEY".to_string();
        cfg.save_llm_settings(&cfg_path).unwrap();

        let reloaded = AlfredConfig::load_from_path(&cfg_path).unwrap();
        assert!(!reloaded.needs_setup(Some(&cfg_path)));
        assert_eq!(reloaded.policy.allowed_roots, vec!["~/CustomFolder"]);
        assert_eq!(reloaded.policy.retention_days, 90);
        let (key, src) = reloaded.resolve_api_key_with(&store);
        assert_eq!(key.as_deref(), Some("nvapi-secret-xyz"));
        assert_eq!(src, ApiKeySource::Keyring("nvidia-nim".to_string()));

        // Verify raw config file contains no secret
        let raw = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(!raw.contains("nvapi-secret-xyz"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
