//! Core OS-independent agent loop, brand identity, configuration, and IPC protocol for Alfred.

pub mod agent;
pub mod brand;
pub mod config;
pub mod ipc;
pub mod setup;

pub use agent::{AgentHandle, AgentRunner, AgentSession, ConfirmationReply};
pub use config::{AlfredConfig, ConfigError};
pub use ipc::{DaemonStatus, DoctorCheckReport, IpcEvent, IpcRequest};
