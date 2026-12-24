//! Shared JSON-Lines IPC protocol between `alfredd` daemon and `alfred` CLI.

use alfred_llm::LlmDiagnostics;
use alfred_platform::Capabilities;
use alfred_policy::{ApprovalMethod, ClientOrigin, Risk, ToolCallRecord};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    NewSession,
    Ask {
        #[serde(default)]
        session_id: Option<String>,
        prompt: String,
        origin: ClientOrigin,
    },
    Confirm {
        confirmation_id: String,
        approved: bool,
        method: ApprovalMethod,
        origin: ClientOrigin,
    },
    Stop {
        #[serde(default)]
        session_id: Option<String>,
    },
    Status,
    Doctor,
    ListLog {
        #[serde(default = "default_log_limit")]
        limit: usize,
    },
    ListenStart,
    ListenStop {
        #[serde(default)]
        session_id: Option<String>,
    },
    CreatePairCode,
    ListPendingPairApprovals,
    ApprovePair {
        approval_id: String,
        accepted: bool,
    },
    ReloadConfig,
}

fn default_log_limit() -> usize {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPairSummary {
    pub approval_id: String,
    pub device_id: String,
    pub device_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub pid: u32,
    pub llm_base_url: String,
    pub llm_model: String,
    pub is_remote_llm: bool,
    pub desktop: Capabilities,
    pub active_sessions: usize,
    pub active_tasks: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheckReport {
    pub daemon_version: String,
    pub daemon_pid: u32,
    pub config_path: Option<String>,
    pub config_exists: bool,
    pub db_path: Option<String>,
    pub db_permissions_ok: bool,
    pub llm_base_url: String,
    pub llm_model: String,
    pub llm_api_key_present: bool,
    pub llm_api_key_source: String,
    pub llm_diagnostics: LlmDiagnostics,
    pub desktop: Capabilities,
    pub installed_apps_count: usize,
    pub bwrap_available: bool,
    pub voice_enabled: bool,
    pub voice_mic_available: bool,
    pub whisper_model_path: String,
    pub whisper_model_present: bool,
    pub piper_ready: bool,
    pub remote_enabled: bool,
    pub remote_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcEvent {
    Pong {
        version: String,
        pid: u32,
    },
    SessionCreated {
        session_id: String,
    },
    ListenStarted,
    Transcript {
        session_id: String,
        text: String,
    },
    PairCodeCreated {
        code: String,
        url: String,
        qr_terminal: String,
        expires_in_secs: u64,
    },
    PendingPairApprovals {
        approvals: Vec<PendingPairSummary>,
    },
    PairApproved {
        device_id: String,
        device_name: String,
        accepted: bool,
    },
    ConfigReloaded {
        model: String,
        base_url: String,
        api_key_source: String,
    },
    ReplyDelta {
        session_id: String,
        delta: String,
    },
    ToolActionShown {
        session_id: String,
        tool_name: String,
        risk: Risk,
        preview: String,
    },
    ConfirmRequest {
        session_id: String,
        confirmation_id: String,
        tool_name: String,
        risk: Risk,
        preview: String,
        args: Value,
        tainted_by: Vec<String>,
        expires_in_secs: u64,
    },
    ToolResult {
        session_id: String,
        tool_name: String,
        status: String,
        truncated: bool,
    },
    Done {
        session_id: String,
        final_reply: String,
    },
    Cancelled {
        session_id: String,
        reason: String,
    },
    StatusReport(DaemonStatus),
    DoctorReport(Box<DoctorCheckReport>),
    AuditLog {
        entries: Vec<ToolCallRecord>,
    },
    Error {
        message: String,
    },
}
