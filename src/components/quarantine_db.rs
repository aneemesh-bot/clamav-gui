use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Metadata for a file that has been isolated in quarantine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantinedFile {
    pub id: i64,
    pub original_path: PathBuf,
    pub quarantine_path: PathBuf,
    pub sha256: String,
    pub signature_name: String,
    pub file_size: u64,
    pub quarantined_at: DateTime<Utc>,
}

/// Quarantine base directory.
pub const QUARANTINE_DIR: &str = "/var/lib/clamav-gui/quarantine";

/// SQLite schema for the quarantine database.
pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS quarantined_files (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    original_path   TEXT NOT NULL,
    quarantine_path TEXT NOT NULL,
    sha256          TEXT NOT NULL,
    signature_name  TEXT NOT NULL,
    file_size       INTEGER NOT NULL DEFAULT 0,
    quarantined_at  TEXT NOT NULL
);
"#;

/// Manager for the quarantine SQLite database.
///
/// The DB lives at `~/.local/share/clamav-gui/quarantine.db` for
/// metadata. Actual files are moved by the privileged daemon.
pub struct QuarantineDb {
    // TODO Phase 4: conn: rusqlite::Connection,
}

impl QuarantineDb {
    pub fn open() -> anyhow::Result<Self> {
        // TODO Phase 4: open DB, run SCHEMA migration
        tracing::info!("QuarantineDb::open() — TODO Phase 4");
        Ok(QuarantineDb {})
    }

    pub fn list_all(&self) -> anyhow::Result<Vec<QuarantinedFile>> {
        // TODO Phase 4
        Ok(Vec::new())
    }

    pub fn insert(&self, _file: &QuarantinedFile) -> anyhow::Result<()> {
        // TODO Phase 4
        Ok(())
    }

    pub fn delete(&self, _id: i64) -> anyhow::Result<()> {
        // TODO Phase 4
        Ok(())
    }
}
