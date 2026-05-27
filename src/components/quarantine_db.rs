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
/// The DB lives at `~/.local/share/clamav-gui/quarantine.db`.
/// rusqlite::Connection is !Send — keep this on the GTK main thread only.
pub struct QuarantineDb {
    conn: rusqlite::Connection,
}

impl QuarantineDb {
    pub fn open() -> anyhow::Result<Self> {
        let home = std::env::var("HOME")
            .map_err(|_| anyhow::anyhow!("HOME environment variable not set"))?;
        let dir = PathBuf::from(&home).join(".local/share/clamav-gui");
        std::fs::create_dir_all(&dir)?;
        let conn = rusqlite::Connection::open(dir.join("quarantine.db"))?;
        conn.execute_batch(SCHEMA)?;
        Ok(QuarantineDb { conn })
    }

    pub fn insert(&self, file: &QuarantinedFile) -> anyhow::Result<()> {
        self.conn.execute(
            "INSERT INTO quarantined_files \
             (original_path, quarantine_path, sha256, signature_name, file_size, quarantined_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                file.original_path.to_string_lossy().as_ref(),
                file.quarantine_path.to_string_lossy().as_ref(),
                &file.sha256,
                &file.signature_name,
                file.file_size as i64,
                file.quarantined_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn list_all(&self) -> anyhow::Result<Vec<QuarantinedFile>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, original_path, quarantine_path, sha256, \
             signature_name, file_size, quarantined_at \
             FROM quarantined_files ORDER BY quarantined_at DESC",
        )?;

        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?;

        let mut results = Vec::new();
        for row in rows {
            let (id, orig, qpath, sha256, sig, size, ts_str) = row?;
            let quarantined_at = chrono::DateTime::parse_from_rfc3339(&ts_str)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            results.push(QuarantinedFile {
                id,
                original_path: PathBuf::from(orig),
                quarantine_path: PathBuf::from(qpath),
                sha256,
                signature_name: sig,
                file_size: size as u64,
                quarantined_at,
            });
        }
        Ok(results)
    }

    pub fn delete(&self, id: i64) -> anyhow::Result<()> {
        self.conn.execute(
            "DELETE FROM quarantined_files WHERE id = ?1",
            rusqlite::params![id],
        )?;
        Ok(())
    }
}
