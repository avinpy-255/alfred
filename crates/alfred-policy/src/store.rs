//! SQLite audit & session store (`~/.local/share/alfred/alfred.db`, mode `0600`).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{Duration, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::PolicyError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
    pub title: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageRecord {
    pub id: i64,
    pub session_id: String,
    pub role: String,
    pub content: String,
    pub tool_call_id: Option<String>,
    pub tool_name: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallRecord {
    pub id: String,
    pub session_id: String,
    pub tool_name: String,
    pub arguments_json: String,
    pub risk: String,
    pub decision: String,
    pub decision_reason: String,
    pub result_status: String,
    pub output_preview: Option<String>,
    pub tainted_by: Option<String>,
    pub created_at: String,
    pub completed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub id: String,
    pub name: String,
    pub allow_dangerous: bool,
    pub created_at: String,
    pub last_seen_at: Option<String>,
    pub revoked_at: Option<String>,
}

/// Thread-safe SQLite store for sessions, messages, tool call audit logs, and paired devices.
#[derive(Clone)]
pub struct AuditStore {
    conn: Arc<Mutex<Connection>>,
    path: Option<PathBuf>,
}

impl std::fmt::Debug for AuditStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditStore")
            .field("path", &self.path)
            .finish()
    }
}

impl AuditStore {
    pub fn default_db_path() -> Option<PathBuf> {
        dirs::data_dir().map(|d| d.join("alfred").join("alfred.db"))
    }

    /// Opens or creates the SQLite database at `path` with strict `0700`/`0600` permissions on Unix.
    pub fn open(path: &Path) -> Result<Self, PolicyError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            set_unix_mode(parent, 0o700)?;
        }

        let conn = Connection::open(path)?;
        set_unix_mode(path, 0o600)?;

        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            path: Some(path.to_path_buf()),
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Opens an in-memory SQLite database for tests.
    pub fn open_in_memory() -> Result<Self, PolicyError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            path: None,
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn init_schema(&self) -> Result<(), PolicyError> {
        let conn = self.conn.lock().expect("AuditStore mutex poisoned");
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                title TEXT
            );

            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                tool_call_id TEXT,
                tool_name TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tool_calls (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                tool_name TEXT NOT NULL,
                arguments_json TEXT NOT NULL,
                risk TEXT NOT NULL,
                decision TEXT NOT NULL,
                decision_reason TEXT NOT NULL,
                result_status TEXT NOT NULL,
                output_preview TEXT,
                tainted_by TEXT,
                created_at TEXT NOT NULL,
                completed_at TEXT
            );

            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                allow_dangerous INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                last_seen_at TEXT,
                revoked_at TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id, id);
            CREATE INDEX IF NOT EXISTS idx_tool_calls_created ON tool_calls(created_at DESC);
            ",
        )?;
        Ok(())
    }

    pub fn create_session(&self, id: &str, title: Option<&str>) -> Result<(), PolicyError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("AuditStore mutex poisoned");
        conn.execute(
            "INSERT OR IGNORE INTO sessions (id, created_at, updated_at, title) VALUES (?1, ?2, ?3, ?4)",
            params![id, now, now, title],
        )?;
        Ok(())
    }

    pub fn append_message(
        &self,
        session_id: &str,
        role: &str,
        content: &str,
        tool_call_id: Option<&str>,
        tool_name: Option<&str>,
    ) -> Result<(), PolicyError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("AuditStore mutex poisoned");
        conn.execute(
            "INSERT INTO messages (session_id, role, content, tool_call_id, tool_name, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![session_id, role, content, tool_call_id, tool_name, now],
        )?;
        conn.execute(
            "UPDATE sessions SET updated_at = ?1 WHERE id = ?2",
            params![now, session_id],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_tool_call_start(
        &self,
        id: &str,
        session_id: &str,
        tool_name: &str,
        arguments_json: &str,
        risk: &str,
        decision: &str,
        decision_reason: &str,
        tainted_by: Option<&str>,
    ) -> Result<(), PolicyError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("AuditStore mutex poisoned");
        conn.execute(
            "INSERT INTO tool_calls (
                id, session_id, tool_name, arguments_json, risk, decision,
                decision_reason, result_status, output_preview, tainted_by, created_at, completed_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', NULL, ?8, ?9, NULL)",
            params![
                id,
                session_id,
                tool_name,
                arguments_json,
                risk,
                decision,
                decision_reason,
                tainted_by,
                now
            ],
        )?;
        Ok(())
    }

    pub fn update_tool_call_decision(
        &self,
        id: &str,
        decision: &str,
        decision_reason: &str,
    ) -> Result<(), PolicyError> {
        let conn = self.conn.lock().expect("AuditStore mutex poisoned");
        conn.execute(
            "UPDATE tool_calls SET decision = ?1, decision_reason = ?2 WHERE id = ?3",
            params![decision, decision_reason, id],
        )?;
        Ok(())
    }

    pub fn complete_tool_call(
        &self,
        id: &str,
        result_status: &str,
        output_preview: Option<&str>,
    ) -> Result<(), PolicyError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("AuditStore mutex poisoned");
        conn.execute(
            "UPDATE tool_calls SET result_status = ?1, output_preview = ?2, completed_at = ?3 WHERE id = ?4",
            params![result_status, output_preview, now, id],
        )?;
        Ok(())
    }

    pub fn recent_tool_calls(&self, limit: usize) -> Result<Vec<ToolCallRecord>, PolicyError> {
        let conn = self.conn.lock().expect("AuditStore mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, session_id, tool_name, arguments_json, risk, decision,
                    decision_reason, result_status, output_preview, tainted_by,
                    created_at, completed_at
             FROM tool_calls
             ORDER BY created_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(ToolCallRecord {
                id: row.get(0)?,
                session_id: row.get(1)?,
                tool_name: row.get(2)?,
                arguments_json: row.get(3)?,
                risk: row.get(4)?,
                decision: row.get(5)?,
                decision_reason: row.get(6)?,
                result_status: row.get(7)?,
                output_preview: row.get(8)?,
                tainted_by: row.get(9)?,
                created_at: row.get(10)?,
                completed_at: row.get(11)?,
            })
        })?;
        let mut records = Vec::new();
        for r in rows {
            records.push(r?);
        }
        Ok(records)
    }

    pub fn list_devices(&self) -> Result<Vec<DeviceRecord>, PolicyError> {
        let conn = self.conn.lock().expect("AuditStore mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, name, allow_dangerous, created_at, last_seen_at, revoked_at
             FROM devices ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(DeviceRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                allow_dangerous: row.get::<_, i64>(2)? != 0,
                created_at: row.get(3)?,
                last_seen_at: row.get(4)?,
                revoked_at: row.get(5)?,
            })
        })?;
        let mut devices = Vec::new();
        for d in rows {
            devices.push(d?);
        }
        Ok(devices)
    }

    pub fn revoke_device(&self, id: &str) -> Result<bool, PolicyError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("AuditStore mutex poisoned");
        let changed = conn.execute(
            "UPDATE devices SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
            params![now, id],
        )?;
        Ok(changed > 0)
    }

    pub fn register_device(
        &self,
        id: &str,
        name: &str,
        token_hash: &str,
        allow_dangerous: bool,
    ) -> Result<(), PolicyError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("AuditStore mutex poisoned");
        conn.execute(
            "INSERT INTO devices (id, name, token_hash, allow_dangerous, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, name, token_hash, i64::from(allow_dangerous), now],
        )?;
        Ok(())
    }

    pub fn verify_device_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<DeviceRecord>, PolicyError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("AuditStore mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, name, allow_dangerous, created_at, last_seen_at, revoked_at
             FROM devices
             WHERE token_hash = ?1 AND revoked_at IS NULL",
        )?;
        let mut rows = stmt.query(params![token_hash])?;
        if let Some(row) = rows.next()? {
            let rec = DeviceRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                allow_dangerous: row.get::<_, i64>(2)? != 0,
                created_at: row.get(3)?,
                last_seen_at: row.get(4)?,
                revoked_at: row.get(5)?,
            };
            drop(rows);
            drop(stmt);
            conn.execute(
                "UPDATE devices SET last_seen_at = ?1 WHERE id = ?2",
                params![now, rec.id],
            )?;
            return Ok(Some(rec));
        }
        Ok(None)
    }

    /// Prunes sessions and tool calls older than `retention_days`.
    pub fn prune_older_than(&self, retention_days: u32) -> Result<usize, PolicyError> {
        let cutoff = (Utc::now() - Duration::days(i64::from(retention_days))).to_rfc3339();
        let conn = self.conn.lock().expect("AuditStore mutex poisoned");
        let removed_calls = conn.execute(
            "DELETE FROM tool_calls WHERE created_at < ?1",
            params![cutoff],
        )?;
        let _ = conn.execute(
            "DELETE FROM sessions WHERE updated_at < ?1",
            params![cutoff],
        )?;
        Ok(removed_calls)
    }
}

/// Checks whether the database file has strict owner-only permissions (`0600`) on Unix.
pub fn verify_db_permissions(path: &Path) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
        Ok(mode == 0o600)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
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
    use super::*;

    #[test]
    fn records_and_queries_audit_entries() {
        let store = AuditStore::open_in_memory().unwrap();
        store.create_session("s1", Some("Test")).unwrap();
        store
            .append_message("s1", "user", "hello", None, None)
            .unwrap();
        store
            .record_tool_call_start(
                "tc1",
                "s1",
                "list_windows",
                "{}",
                "ReadOnly",
                "allow",
                "ReadOnly tool",
                None,
            )
            .unwrap();
        store
            .complete_tool_call("tc1", "ok", Some("2 windows"))
            .unwrap();

        let calls = store.recent_tool_calls(10).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].tool_name, "list_windows");
        assert_eq!(calls[0].result_status, "ok");
    }

    #[cfg(unix)]
    #[test]
    fn creates_db_file_with_0600_mode() {
        let dir = std::env::temp_dir().join(format!("alfred_db_perm_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("alfred.db");
        let _store = AuditStore::open(&db_path).unwrap();
        assert!(verify_db_permissions(&db_path).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
