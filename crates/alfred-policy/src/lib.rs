//! Permissions, path safety, one-time confirmations, secret redaction, and SQLite audit storage.

pub mod confirmation;
pub mod engine;
pub mod path_guard;
pub mod redact;
pub mod risk;
pub mod store;

pub use confirmation::{
    ApprovalMethod, ClientOrigin, ConfirmationManager, PendingConfirmation, canonical_args_hash,
};
pub use engine::{Decision, PolicyConfig, PolicyEngine, SensitiveAllowRule};
pub use path_guard::PathGuard;
pub use redact::redact_secrets;
pub use risk::Risk;
pub use store::{AuditStore, DeviceRecord, MessageRecord, SessionRecord, ToolCallRecord};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("path denied by security policy: {0}")]
    DeniedPath(String),

    #[error("path is outside allowed roots: {0}")]
    OutsideAllowedRoots(String),

    #[error("invalid path: {0}")]
    InvalidPath(String),

    #[error("confirmation not found or already used")]
    ConfirmationNotFound,

    #[error("confirmation expired (60 s limit)")]
    ConfirmationExpired,

    #[error("confirmation argument mismatch")]
    ConfirmationMismatch,

    #[error("voice alone cannot approve actions; a key press or tap is required")]
    VoiceApprovalForbidden,

    #[error("phone clients cannot approve Dangerous actions unless enabled on the PC")]
    PhoneDangerousForbidden,

    #[error("storage error: {0}")]
    Storage(#[from] rusqlite::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
