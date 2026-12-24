//! Policy decision engine enforced in Rust before any tool executes.

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{PathGuard, Risk};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensitiveAllowRule {
    pub tool: String,
    pub path_prefix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default = "default_allowed_roots")]
    pub allowed_roots: Vec<String>,
    #[serde(default = "default_auto_allow")]
    pub auto_allow: Vec<String>,
    #[serde(default)]
    pub sensitive_allow_rules: Vec<SensitiveAllowRule>,
    #[serde(default)]
    pub allow_phone_dangerous_approval: bool,
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    #[serde(default = "default_true")]
    pub sandbox_commands: bool,
    #[serde(default)]
    pub sandbox_allow_network: bool,
    #[serde(default)]
    pub allow_ydotool: bool,
}

fn default_allowed_roots() -> Vec<String> {
    vec![
        "~/Documents".to_string(),
        "~/Downloads".to_string(),
        "~/Projects".to_string(),
    ]
}

fn default_auto_allow() -> Vec<String> {
    vec![
        "list_windows".to_string(),
        "search_files".to_string(),
        "open_app".to_string(),
        "set_volume".to_string(),
        "media_control".to_string(),
        "set_brightness".to_string(),
        "notify".to_string(),
        "system_info".to_string(),
    ]
}

fn default_retention_days() -> u32 {
    30
}

fn default_true() -> bool {
    true
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            allowed_roots: default_allowed_roots(),
            auto_allow: default_auto_allow(),
            sensitive_allow_rules: Vec::new(),
            allow_phone_dangerous_approval: false,
            retention_days: default_retention_days(),
            sandbox_commands: true,
            sandbox_allow_network: false,
            allow_ydotool: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Decision {
    Allow {
        reason: String,
    },
    AllowAndShow {
        reason: String,
    },
    Ask {
        reason: String,
        tainted_by: Vec<String>,
    },
    Deny {
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct PolicyEngine {
    auto_allow: HashSet<String>,
    sensitive_rules: Vec<SensitiveAllowRule>,
    allow_phone_dangerous: bool,
    path_guard: PathGuard,
}

impl PolicyEngine {
    pub fn from_config(config: &PolicyConfig) -> Self {
        Self {
            auto_allow: config.auto_allow.iter().cloned().collect(),
            sensitive_rules: config.sensitive_allow_rules.clone(),
            allow_phone_dangerous: config.allow_phone_dangerous_approval,
            path_guard: PathGuard::new(&config.allowed_roots),
        }
    }

    pub fn with_path_guard(config: &PolicyConfig, path_guard: PathGuard) -> Self {
        Self {
            auto_allow: config.auto_allow.iter().cloned().collect(),
            sensitive_rules: config.sensitive_allow_rules.clone(),
            allow_phone_dangerous: config.allow_phone_dangerous_approval,
            path_guard,
        }
    }

    pub fn path_guard(&self) -> &PathGuard {
        &self.path_guard
    }

    pub fn allow_phone_dangerous(&self) -> bool {
        self.allow_phone_dangerous
    }

    /// Evaluates whether a tool call can execute automatically, requires confirmation, or is denied.
    pub fn evaluate(
        &self,
        tool_name: &str,
        args: &Value,
        risk: Risk,
        tainted_sources: &[String],
    ) -> Decision {
        if tool_name == "run_command"
            && let Some(program) = args.get("program").and_then(|v| v.as_str())
            && is_blocked_privilege_escalation(program)
        {
            return Decision::Deny {
                reason: format!(
                    "program '{program}' is blocked in v0.x (`sudo` and `pkexec` are not permitted)"
                ),
            };
        }

        match risk {
            Risk::ReadOnly => Decision::Allow {
                reason: "ReadOnly tool allowed by policy".to_string(),
            },
            Risk::Low => {
                if self.auto_allow.contains(tool_name) {
                    Decision::AllowAndShow {
                        reason: format!("Low-risk tool '{tool_name}' auto-allowed (run and show)"),
                    }
                } else {
                    Decision::Ask {
                        reason: format!("Low-risk tool '{tool_name}' is not in auto_allow"),
                        tainted_by: Vec::new(),
                    }
                }
            }
            Risk::Sensitive => {
                if !tainted_sources.is_empty() {
                    return Decision::Ask {
                        reason: "Fresh confirmation required after reading external content"
                            .to_string(),
                        tainted_by: tainted_sources.to_vec(),
                    };
                }
                if self.matches_sensitive_rule(tool_name, args) {
                    Decision::AllowAndShow {
                        reason: format!("Matched sensitive allow rule for '{tool_name}'"),
                    }
                } else {
                    Decision::Ask {
                        reason: "Sensitive action requires confirmation".to_string(),
                        tainted_by: Vec::new(),
                    }
                }
            }
            Risk::Dangerous => Decision::Ask {
                reason: if tainted_sources.is_empty() {
                    "Dangerous action requires confirmation every time".to_string()
                } else {
                    "Dangerous action requires fresh confirmation (external content was read)"
                        .to_string()
                },
                tainted_by: tainted_sources.to_vec(),
            },
        }
    }

    fn matches_sensitive_rule(&self, tool_name: &str, args: &Value) -> bool {
        let mut raw_paths = Vec::new();
        if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
            raw_paths.push(p);
        } else if let (Some(from), Some(to)) = (
            args.get("from").and_then(|v| v.as_str()),
            args.get("to").and_then(|v| v.as_str()),
        ) {
            raw_paths.push(from);
            raw_paths.push(to);
        } else {
            return false;
        }

        let mut resolved_paths = Vec::with_capacity(raw_paths.len());
        for raw in raw_paths {
            let Ok(resolved) = self.path_guard.resolve_and_check(raw) else {
                return false;
            };
            resolved_paths.push(resolved);
        }

        resolved_paths.iter().all(|resolved| {
            self.sensitive_rules.iter().any(|rule| {
                rule.tool == tool_name
                    && self
                        .path_guard
                        .resolve_and_check(&rule.path_prefix)
                        .is_ok_and(|prefix| resolved == &prefix || resolved.starts_with(prefix))
            })
        })
    }
}

/// Checks whether a command executable targets `sudo` or `pkexec` (directly or via path/symlink).
pub fn is_blocked_privilege_escalation(program: &str) -> bool {
    let trimmed = program.trim();
    if is_sudo_or_pkexec_name(trimmed) {
        return true;
    }
    let p = Path::new(trimmed);
    if let Some(name) = p.file_name().and_then(|s| s.to_str())
        && is_sudo_or_pkexec_name(name)
    {
        return true;
    }
    if p.is_absolute() || trimmed.contains('/') {
        if let Ok(canon) = std::fs::canonicalize(p)
            && let Some(name) = canon.file_name().and_then(|s| s.to_str())
            && is_sudo_or_pkexec_name(name)
        {
            return true;
        }
    } else if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(trimmed);
            if candidate.is_file() {
                if let Ok(canon) = std::fs::canonicalize(&candidate)
                    && let Some(name) = canon.file_name().and_then(|s| s.to_str())
                    && is_sudo_or_pkexec_name(name)
                {
                    return true;
                }
                break;
            }
        }
    }
    false
}

fn is_sudo_or_pkexec_name(name: &str) -> bool {
    matches!(name, "sudo" | "pkexec")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn dangerous_cannot_be_auto_allowed_even_if_configured() {
        let mut cfg = PolicyConfig::default();
        cfg.auto_allow.push("run_command".to_string());
        let engine = PolicyEngine::from_config(&cfg);

        let d = engine.evaluate(
            "run_command",
            &json!({"program": "echo", "args": ["ok"]}),
            Risk::Dangerous,
            &[],
        );
        assert!(matches!(d, Decision::Ask { .. }));
    }

    #[test]
    fn blocks_sudo_and_pkexec() {
        let engine = PolicyEngine::from_config(&PolicyConfig::default());
        for prog in ["sudo", "/usr/bin/sudo", "pkexec", "/usr/bin/pkexec"] {
            let d = engine.evaluate(
                "run_command",
                &json!({"program": prog, "args": ["id"]}),
                Risk::Dangerous,
                &[],
            );
            assert!(
                matches!(d, Decision::Deny { .. }),
                "expected deny for {prog}"
            );
        }
    }

    #[test]
    fn external_content_taint_overrides_sensitive_auto_allow() {
        let base = std::env::temp_dir().join(format!("alfred_policy_taint_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let file = base.join("note.txt");
        std::fs::write(&file, "hello").unwrap();

        let cfg = PolicyConfig {
            allowed_roots: vec![base.to_string_lossy().into_owned()],
            auto_allow: vec![],
            sensitive_allow_rules: vec![SensitiveAllowRule {
                tool: "read_file".to_string(),
                path_prefix: base.to_string_lossy().into_owned(),
            }],
            allow_phone_dangerous_approval: false,
            retention_days: 30,
            sandbox_commands: true,
            sandbox_allow_network: false,
            allow_ydotool: false,
        };
        let guard = PathGuard::with_roots(vec![base.clone()], vec![]);
        let engine = PolicyEngine::with_path_guard(&cfg, guard);

        let untainted = engine.evaluate(
            "read_file",
            &json!({"path": file.to_string_lossy()}),
            Risk::Sensitive,
            &[],
        );
        assert!(matches!(untainted, Decision::AllowAndShow { .. }));

        let tainted = engine.evaluate(
            "read_file",
            &json!({"path": file.to_string_lossy()}),
            Risk::Sensitive,
            &["window titles (list_windows)".to_string()],
        );
        match tainted {
            Decision::Ask { tainted_by, .. } => {
                assert_eq!(tainted_by, vec!["window titles (list_windows)"]);
            }
            other => panic!("expected Ask when tainted, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
