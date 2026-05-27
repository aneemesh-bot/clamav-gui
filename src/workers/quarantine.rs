use std::path::{Path, PathBuf};

use chrono::Utc;
use tokio::process::Command;

use crate::components::quarantine_db::{QuarantinedFile, QUARANTINE_DIR};

/// Move a threat file to the quarantine directory using pkexec.
/// Returns a QuarantinedFile with id=0 (the DB assigns the real id on insert).
pub async fn quarantine_file(
    original_path: &Path,
    signature_name: &str,
) -> Result<QuarantinedFile, String> {
    // Ensure the quarantine directory exists (requires root)
    let mkdir_out = Command::new("pkexec")
        .args(["mkdir", "-p", QUARANTINE_DIR])
        .output()
        .await
        .map_err(|e| format!("pkexec mkdir: {e}"))?;

    if !mkdir_out.status.success() {
        let code = mkdir_out.status.code().unwrap_or(-1);
        if code == 126 || code == 127 {
            return Err("Authentication cancelled".into());
        }
        // mkdir -p doesn't fail if the dir already exists, so any real failure is an error
        let stderr = String::from_utf8_lossy(&mkdir_out.stderr);
        return Err(format!("Cannot create quarantine directory: {}", stderr.trim()));
    }

    let filename = original_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".into());
    let timestamp = Utc::now().format("%Y%m%d_%H%M%S").to_string();
    let quarantine_filename = format!("{filename}_{timestamp}");
    let quarantine_path = PathBuf::from(QUARANTINE_DIR).join(&quarantine_filename);

    let mv_out = Command::new("pkexec")
        .args([
            "mv",
            "-f",
            &original_path.to_string_lossy(),
            &quarantine_path.to_string_lossy(),
        ])
        .output()
        .await
        .map_err(|e| format!("pkexec mv: {e}"))?;

    if !mv_out.status.success() {
        let code = mv_out.status.code().unwrap_or(-1);
        return Err(if code == 126 || code == 127 {
            "Authentication cancelled".into()
        } else {
            format!(
                "Move failed: {}",
                String::from_utf8_lossy(&mv_out.stderr).trim()
            )
        });
    }

    let file_size = tokio::fs::metadata(&quarantine_path)
        .await
        .map(|m| m.len())
        .unwrap_or(0);

    Ok(QuarantinedFile {
        id: 0,
        original_path: original_path.to_path_buf(),
        quarantine_path,
        sha256: String::new(),
        signature_name: signature_name.to_string(),
        file_size,
        quarantined_at: Utc::now(),
    })
}

/// Move a quarantined file back to its original path using pkexec.
pub async fn restore_quarantined(
    quarantine_path: &Path,
    original_path: &Path,
) -> Result<(), String> {
    // Ensure the destination's parent directory exists
    if let Some(parent) = original_path.parent() {
        let mkdir_out = Command::new("pkexec")
            .args(["mkdir", "-p", &parent.to_string_lossy()])
            .output()
            .await
            .map_err(|e| format!("pkexec mkdir: {e}"))?;
        if !mkdir_out.status.success() {
            let code = mkdir_out.status.code().unwrap_or(-1);
            if code == 126 || code == 127 {
                return Err("Authentication cancelled".into());
            }
        }
    }

    let mv_out = Command::new("pkexec")
        .args([
            "mv",
            "-f",
            &quarantine_path.to_string_lossy(),
            &original_path.to_string_lossy(),
        ])
        .output()
        .await
        .map_err(|e| format!("pkexec mv: {e}"))?;

    if mv_out.status.success() {
        Ok(())
    } else {
        let code = mv_out.status.code().unwrap_or(-1);
        Err(if code == 126 || code == 127 {
            "Authentication cancelled".into()
        } else {
            format!(
                "Restore failed: {}",
                String::from_utf8_lossy(&mv_out.stderr).trim()
            )
        })
    }
}

/// Delete a quarantined file using pkexec.
pub async fn delete_quarantined(quarantine_path: &Path) -> Result<(), String> {
    let out = Command::new("pkexec")
        .args(["rm", "-f", &quarantine_path.to_string_lossy()])
        .output()
        .await
        .map_err(|e| format!("pkexec rm: {e}"))?;

    if out.status.success() {
        Ok(())
    } else {
        let code = out.status.code().unwrap_or(-1);
        Err(if code == 126 || code == 127 {
            "Authentication cancelled".into()
        } else {
            format!(
                "Delete failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )
        })
    }
}
