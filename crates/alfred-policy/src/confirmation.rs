//! Single-use, argument-bound, 60-second expiring confirmation manager.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{PolicyError, Risk};

/// Spec section 8: confirmations expire after 60 seconds.
pub const CONFIRMATION_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientOrigin {
    LocalCli,
    LocalGui,
    Phone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMethod {
    KeyPressOrTap,
    Voice,
}

#[derive(Debug, Clone)]
pub struct PendingConfirmation {
    pub id: String,
    pub session_id: String,
    pub tool_name: String,
    pub args_hash: String,
    pub risk: Risk,
    pub preview: String,
    pub tainted_by: Vec<String>,
    pub created_at: Instant,
    pub expires_at: Instant,
}

#[derive(Debug, Default)]
pub struct ConfirmationManager {
    pending: HashMap<String, PendingConfirmation>,
}

impl ConfirmationManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new one-time confirmation bound to the exact tool name and arguments.
    pub fn create(
        &mut self,
        session_id: impl Into<String>,
        tool_name: impl Into<String>,
        args: &Value,
        risk: Risk,
        preview: impl Into<String>,
        tainted_by: Vec<String>,
    ) -> PendingConfirmation {
        self.create_at(
            session_id,
            tool_name,
            args,
            risk,
            preview,
            tainted_by,
            Instant::now(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_at(
        &mut self,
        session_id: impl Into<String>,
        tool_name: impl Into<String>,
        args: &Value,
        risk: Risk,
        preview: impl Into<String>,
        tainted_by: Vec<String>,
        now: Instant,
    ) -> PendingConfirmation {
        self.prune_expired_at(now);

        let tool_name = tool_name.into();
        let args_hash = canonical_args_hash(&tool_name, args);
        let mut raw_id = [0u8; 16];
        rand::rng().fill(&mut raw_id);
        let id = hex::encode(raw_id);

        let entry = PendingConfirmation {
            id: id.clone(),
            session_id: session_id.into(),
            tool_name,
            args_hash,
            risk,
            preview: preview.into(),
            tainted_by,
            created_at: now,
            expires_at: now + CONFIRMATION_TTL,
        };
        self.pending.insert(id, entry.clone());
        entry
    }

    /// Resolves a confirmation once, checking expiry, exact arguments, approval method, and origin.
    ///
    /// Consumes the confirmation token immediately so replay is impossible.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve(
        &mut self,
        id: &str,
        approved: bool,
        expected_tool: &str,
        expected_args: &Value,
        method: ApprovalMethod,
        origin: ClientOrigin,
        allow_phone_dangerous: bool,
    ) -> Result<bool, PolicyError> {
        self.resolve_at(
            id,
            approved,
            expected_tool,
            expected_args,
            method,
            origin,
            allow_phone_dangerous,
            Instant::now(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn resolve_at(
        &mut self,
        id: &str,
        approved: bool,
        expected_tool: &str,
        expected_args: &Value,
        method: ApprovalMethod,
        origin: ClientOrigin,
        allow_phone_dangerous: bool,
        now: Instant,
    ) -> Result<bool, PolicyError> {
        let Some(entry) = self.pending.remove(id) else {
            return Err(PolicyError::ConfirmationNotFound);
        };

        if now > entry.expires_at {
            return Err(PolicyError::ConfirmationExpired);
        }

        let expected_hash = canonical_args_hash(expected_tool, expected_args);
        if entry.tool_name != expected_tool || entry.args_hash != expected_hash {
            return Err(PolicyError::ConfirmationMismatch);
        }

        if !approved {
            return Ok(false);
        }

        if method == ApprovalMethod::Voice {
            return Err(PolicyError::VoiceApprovalForbidden);
        }

        if origin == ClientOrigin::Phone && entry.risk == Risk::Dangerous && !allow_phone_dangerous
        {
            return Err(PolicyError::PhoneDangerousForbidden);
        }

        Ok(true)
    }

    pub fn cancel_session(&mut self, session_id: &str) {
        self.pending.retain(|_, v| v.session_id != session_id);
    }

    pub fn discard(&mut self, id: &str) {
        self.pending.remove(id);
    }

    pub fn prune_expired_at(&mut self, now: Instant) {
        self.pending.retain(|_, v| now <= v.expires_at);
    }
}

/// Computes a deterministic SHA-256 hash of `(tool_name, canonical_json(args))`.
pub fn canonical_args_hash(tool_name: &str, args: &Value) -> String {
    let canonical = canonicalize_json(args);
    let encoded = serde_json::to_string(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(tool_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(encoded.as_bytes());
    hex::encode(hasher.finalize())
}

fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_json(v)))
                .collect();
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn confirmation_is_single_use_and_expires_after_60s() {
        let mut mgr = ConfirmationManager::new();
        let now = Instant::now();
        let args = json!({"program": "echo", "args": ["hi"]});
        let req = mgr.create_at(
            "s1",
            "run_command",
            &args,
            Risk::Dangerous,
            "echo hi",
            vec![],
            now,
        );

        // First use succeeds
        let ok = mgr
            .resolve_at(
                &req.id,
                true,
                "run_command",
                &args,
                ApprovalMethod::KeyPressOrTap,
                ClientOrigin::LocalCli,
                false,
                now + Duration::from_secs(10),
            )
            .unwrap();
        assert!(ok);

        // Replay must fail!
        let replay = mgr.resolve_at(
            &req.id,
            true,
            "run_command",
            &args,
            ApprovalMethod::KeyPressOrTap,
            ClientOrigin::LocalCli,
            false,
            now + Duration::from_secs(11),
        );
        assert!(matches!(replay, Err(PolicyError::ConfirmationNotFound)));

        // Expiry after 60s fails
        let req2 = mgr.create_at(
            "s1",
            "run_command",
            &args,
            Risk::Dangerous,
            "echo hi",
            vec![],
            now,
        );
        let expired = mgr.resolve_at(
            &req2.id,
            true,
            "run_command",
            &args,
            ApprovalMethod::KeyPressOrTap,
            ClientOrigin::LocalCli,
            false,
            now + Duration::from_secs(61),
        );
        assert!(matches!(expired, Err(PolicyError::ConfirmationExpired)));
    }

    #[test]
    fn rejects_mutated_args_voice_and_phone_dangerous() {
        let mut mgr = ConfirmationManager::new();
        let now = Instant::now();
        let args = json!({"program": "ls", "args": ["-la"]});

        // Mutated args
        let r1 = mgr.create_at(
            "s1",
            "run_command",
            &args,
            Risk::Dangerous,
            "ls -la",
            vec![],
            now,
        );
        let mutated = json!({"program": "rm", "args": ["-rf", "/"]});
        let err = mgr.resolve_at(
            &r1.id,
            true,
            "run_command",
            &mutated,
            ApprovalMethod::KeyPressOrTap,
            ClientOrigin::LocalCli,
            false,
            now,
        );
        assert!(matches!(err, Err(PolicyError::ConfirmationMismatch)));

        // Voice approval forbidden
        let r2 = mgr.create_at(
            "s1",
            "run_command",
            &args,
            Risk::Dangerous,
            "ls -la",
            vec![],
            now,
        );
        let err = mgr.resolve_at(
            &r2.id,
            true,
            "run_command",
            &args,
            ApprovalMethod::Voice,
            ClientOrigin::LocalCli,
            false,
            now,
        );
        assert!(matches!(err, Err(PolicyError::VoiceApprovalForbidden)));

        // Phone cannot approve Dangerous by default
        let r3 = mgr.create_at(
            "s1",
            "run_command",
            &args,
            Risk::Dangerous,
            "ls -la",
            vec![],
            now,
        );
        let err = mgr.resolve_at(
            &r3.id,
            true,
            "run_command",
            &args,
            ApprovalMethod::KeyPressOrTap,
            ClientOrigin::Phone,
            false,
            now,
        );
        assert!(matches!(err, Err(PolicyError::PhoneDangerousForbidden)));
    }
}
