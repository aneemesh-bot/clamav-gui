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

/// Sum signature counts from ClamAV database files via `sigtool --info`.
async fn read_sig_count() -> String {
    let candidates = [
        "/var/lib/clamav/daily.cld",
        "/var/lib/clamav/daily.cvd",
        "/var/lib/clamav/main.cld",
        "/var/lib/clamav/main.cvd",
    ];
    let mut total: u64 = 0;
    let mut found_any = false;
    for path in &candidates {
        if !std::path::Path::new(path).exists() {
            continue;
        }
        let Ok(out) = Command::new("sigtool").args(["--info", path]).output().await else {
            continue;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let low = line.trim().to_lowercase();
            let rest = if let Some(r) = low.strip_prefix("signatures") {
                r
            } else if let Some(r) = low.strip_prefix("no. of sigs") {
                r
            } else {
                continue;
            };
            let val = rest.trim_start_matches(':').trim();
            if let Ok(n) = val.replace(',', "").parse::<u64>() {
                total += n;
                found_any = true;
                break;
            }
        }
    }
    if found_any { total.to_string() } else { "—".into() }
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

    let ((db_version, last_updated), total_signatures) =
        tokio::join!(read_db_info(), read_sig_count());

    let health = match (&clamd, &clamonacc) {
        (DaemonStatus::Running, DaemonStatus::Running) => HealthStatus::Secure,
        (DaemonStatus::Running, _) => HealthStatus::Warning,
        _ => HealthStatus::AtRisk,
    };

    let scan_rec = crate::workers::last_scan::load();

    SystemStatus {
        health,
        clamd,
        clamonacc,
        freshclam,
        db_version,
        total_signatures,
        last_updated,
        last_scan_files:    scan_rec.as_ref().map(|r| r.files.to_string())   .unwrap_or_else(|| "—".into()),
        last_scan_threats:  scan_rec.as_ref().map(|r| r.threats.to_string()) .unwrap_or_else(|| "—".into()),
        last_scan_duration: scan_rec.map(|r| r.duration)                     .unwrap_or_else(|| "—".into()),
    }
}
