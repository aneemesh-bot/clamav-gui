use tokio::process::Command;

use crate::components::state::{DaemonStatus, HealthStatus, SystemStatus};

/// Try each service name in order; return the first definitive answer.
///
/// Uses `systemctl show --property=LoadState,ActiveState` so we can tell
/// "unit not installed" (LoadState=not-found → skip) apart from "unit exists
/// but is stopped" (ActiveState=inactive → Stopped).  The old `is-active`
/// approach returned "inactive" for both cases, causing the loop to stop on
/// the first non-existent name and never reach the real service name.
async fn probe_service(names: &[&str]) -> DaemonStatus {
    for &name in names {
        let Ok(out) = Command::new("systemctl")
            .args(["show", "--property=LoadState,ActiveState", name])
            .output()
            .await
        else {
            return DaemonStatus::Unknown;
        };

        let text = String::from_utf8_lossy(&out.stdout);
        let load = text
            .lines()
            .find_map(|l| l.strip_prefix("LoadState="))
            .unwrap_or("");

        if matches!(load, "not-found" | "masked" | "") {
            continue;
        }

        let active = text
            .lines()
            .find_map(|l| l.strip_prefix("ActiveState="))
            .unwrap_or("");

        return match active {
            "active" | "activating" | "reloading" => DaemonStatus::Running,
            "inactive" | "deactivating" | "failed" => DaemonStatus::Stopped,
            other => {
                tracing::debug!("systemctl show {name}: ActiveState={other}");
                DaemonStatus::Unknown
            }
        };
    }
    DaemonStatus::Unknown
}

/// Parse DB version and last-updated date from `clamscan --version`.
/// Output format: "ClamAV 1.4.2/27492/Mon May 19 07:35:01 2025"
async fn read_db_info() -> (String, String) {
    let Ok(out) = Command::new("clamscan").arg("--version").output().await else {
        return ("—".into(), "—".into());
    };
    let line = String::from_utf8_lossy(&out.stdout);
    let parts: Vec<&str> = line.trim().splitn(3, '/').collect();
    let db_ver = parts.get(1).map(|s| s.to_string()).unwrap_or_else(|| "—".into());
    let updated = parts.get(2).map(|s| s.trim().to_string()).unwrap_or_else(|| "—".into());
    (db_ver, updated)
}

/// Full system status snapshot. Called once on startup then every 30 s.
pub async fn poll() -> SystemStatus {
    let (clamd, clamonacc, freshclam) = tokio::join!(
        probe_service(&["clamav", "clamav-daemon", "clamd"]),
        probe_service(&["clamonacc", "clamav-clamonacc"]),
        probe_service(&["clamav-freshclam", "clamav-freshclamd", "freshclamd"]),
    );

    let (db_version, last_updated) = read_db_info().await;

    let health = match (&clamd, &clamonacc) {
        (DaemonStatus::Running, DaemonStatus::Running) => HealthStatus::Secure,
        (DaemonStatus::Running, _) => HealthStatus::Warning,
        _ => HealthStatus::AtRisk,
    };

    SystemStatus {
        health,
        clamd,
        clamonacc,
        freshclam,
        db_version,
        total_signatures: "—".into(),
        last_updated,
        last_scan_files: "—".into(),
        last_scan_threats: "—".into(),
        last_scan_duration: "—".into(),
    }
}
