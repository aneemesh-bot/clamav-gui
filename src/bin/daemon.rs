//! Privileged D-Bus service: `org.clamtalos.ClamAvOrchestrator`
//!
//! Install the D-Bus policy, Polkit policy, and service-activation files from
//! `data/` then run this binary as root (via D-Bus activation) to enable the
//! GUI to control ClamAV services without per-operation pkexec prompts.

use tokio::process::Command;

const DBUS_DEST: &str = "org.clamtalos.ClamAvOrchestrator";
const DBUS_PATH: &str = "/org/clamtalos/ClamAvOrchestrator";
const IFACE: &str = "org.clamtalos.ClamAvOrchestrator1";

const ACTION_SERVICES: &str = "org.clamtalos.clamav-gui.manage-services";
const ACTION_QUARANTINE: &str = "org.clamtalos.clamav-gui.quarantine";
const ACTION_CONFIG: &str = "org.clamtalos.clamav-gui.write-config";

// Source files for `restore_file` must live under this directory so the root
// daemon cannot be coaxed into relocating arbitrary system files. Must match
// `quarantine_db::QUARANTINE_DIR` (trailing slash enforces a real descendant).
const QUARANTINE_PREFIX: &str = "/var/lib/clamav-gui/quarantine/";

// ── Polkit helper ─────────────────────────────────────────────────────────────

async fn polkit_check(
    conn: &zbus::Connection,
    sender: &str,
    action_id: &str,
) -> zbus::fdo::Result<()> {
    let subject: (&str, std::collections::HashMap<&str, zbus::zvariant::Value<'_>>) = (
        "system-bus-name",
        std::collections::HashMap::from([("name", zbus::zvariant::Value::from(sender))]),
    );
    let details: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();

    let reply = conn
        .call_method(
            Some("org.freedesktop.PolicyKit1"),
            "/org/freedesktop/PolicyKit1/Authority",
            Some("org.freedesktop.PolicyKit1.Authority"),
            "CheckAuthorization",
            &(subject, action_id, details, 1u32, ""),
        )
        .await
        .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

    let (is_authorized, _, _): (bool, bool, std::collections::HashMap<String, String>) = reply
        .body()
        .deserialize()
        .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

    if is_authorized {
        Ok(())
    } else {
        Err(zbus::fdo::Error::AccessDenied("Polkit denied".into()))
    }
}

// ── Service name resolution ───────────────────────────────────────────────────

async fn resolve_service(candidates: &[&str]) -> Option<String> {
    for &name in candidates {
        let ok = Command::new("systemctl")
            .args(["cat", name])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            return Some(name.to_string());
        }
    }
    None
}

async fn systemctl(args: &[&str]) -> zbus::fdo::Result<()> {
    let out = Command::new("systemctl")
        .args(args)
        .output()
        .await
        .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr);
        Err(zbus::fdo::Error::Failed(msg.trim().to_string()))
    }
}

async fn service_is_active(candidates: &[&str]) -> bool {
    for &name in candidates {
        let out = Command::new("systemctl")
            .args(["is-active", name])
            .output()
            .await;
        if let Ok(o) = out {
            if o.stdout.starts_with(b"active") {
                return true;
            }
        }
    }
    false
}

// ── clamd.conf patch (runs as root — no pkexec needed) ───────────────────────

async fn ensure_clamonacc_config() -> zbus::fdo::Result<()> {
    let conf_path = "/etc/clamav/clamd.conf";
    let content = tokio::fs::read_to_string(conf_path).await.unwrap_or_default();
    let has_exclude = content.lines().any(|l| {
        let l = l.trim();
        !l.starts_with('#')
            && (l.starts_with("OnAccessExcludeUname ")
                || l.starts_with("OnAccessExcludeUID ")
                || l.starts_with("OnAccessExcludeRootUID "))
    });
    if has_exclude {
        return Ok(());
    }
    let to_append = "\n# Added by clamav-gui for on-access scanning\nOnAccessExcludeUname clamav\nOnAccessIncludePath /home\n";
    let mut new_content = content;
    new_content.push_str(to_append);
    tokio::fs::write(conf_path, new_content)
        .await
        .map_err(|e| zbus::fdo::Error::Failed(format!("Write clamd.conf: {e}")))?;
    Ok(())
}

// ── Path safety ───────────────────────────────────────────────────────────────

fn safe_path(path: &str) -> zbus::fdo::Result<()> {
    if !path.starts_with('/') || path.contains("..") {
        return Err(zbus::fdo::Error::InvalidArgs(
            "Path must be absolute and contain no '..'".into(),
        ));
    }
    Ok(())
}

// ── Interface implementation ──────────────────────────────────────────────────

struct ClamAvOrchestrator;

#[zbus::interface(name = "org.clamtalos.ClamAvOrchestrator1")]
impl ClamAvOrchestrator {
    async fn start_clamd(
        &self,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<()> {
        let sender = header
            .sender()
            .map(|n| n.to_string())
            .unwrap_or_default();
        polkit_check(conn, &sender, ACTION_SERVICES).await?;
        let name = resolve_service(&["clamav-daemon", "clamav", "clamd"])
            .await
            .ok_or_else(|| zbus::fdo::Error::Failed("clamd service not found".into()))?;
        systemctl(&["start", &name]).await
    }

    async fn stop_clamd(
        &self,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<()> {
        let sender = header
            .sender()
            .map(|n| n.to_string())
            .unwrap_or_default();
        polkit_check(conn, &sender, ACTION_SERVICES).await?;
        let name = resolve_service(&["clamav-daemon", "clamav", "clamd"])
            .await
            .ok_or_else(|| zbus::fdo::Error::Failed("clamd service not found".into()))?;
        systemctl(&["stop", &name]).await
    }

    async fn is_clamd_running(&self) -> bool {
        service_is_active(&["clamav-daemon", "clamav", "clamd"]).await
    }

    async fn start_clamonacc(
        &self,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<()> {
        let sender = header
            .sender()
            .map(|n| n.to_string())
            .unwrap_or_default();
        polkit_check(conn, &sender, ACTION_SERVICES).await?;
        ensure_clamonacc_config().await?;
        let name = resolve_service(&["clamonacc", "clamav-clamonacc"])
            .await
            .ok_or_else(|| zbus::fdo::Error::Failed("clamonacc service not found".into()))?;
        systemctl(&["start", &name]).await
    }

    async fn stop_clamonacc(
        &self,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<()> {
        let sender = header
            .sender()
            .map(|n| n.to_string())
            .unwrap_or_default();
        polkit_check(conn, &sender, ACTION_SERVICES).await?;
        let name = resolve_service(&["clamonacc", "clamav-clamonacc"])
            .await
            .ok_or_else(|| zbus::fdo::Error::Failed("clamonacc service not found".into()))?;
        systemctl(&["stop", &name]).await
    }

    async fn is_clamonacc_running(&self) -> bool {
        service_is_active(&["clamonacc", "clamav-clamonacc"]).await
    }

    async fn write_clamd_conf(
        &self,
        content: &str,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<()> {
        let sender = header
            .sender()
            .map(|n| n.to_string())
            .unwrap_or_default();
        polkit_check(conn, &sender, ACTION_CONFIG).await?;
        if content.len() > 1_048_576 {
            return Err(zbus::fdo::Error::InvalidArgs("Content too large".into()));
        }
        tokio::fs::write("/etc/clamav/clamd.conf", content)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(format!("write clamd.conf: {e}")))
    }

    async fn write_freshclam_conf(
        &self,
        content: &str,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<()> {
        let sender = header
            .sender()
            .map(|n| n.to_string())
            .unwrap_or_default();
        polkit_check(conn, &sender, ACTION_CONFIG).await?;
        if content.len() > 1_048_576 {
            return Err(zbus::fdo::Error::InvalidArgs("Content too large".into()));
        }
        tokio::fs::write("/etc/clamav/freshclam.conf", content)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(format!("write freshclam.conf: {e}")))
    }

    async fn append_whitelist(
        &self,
        sig_name: &str,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<()> {
        let sender = header
            .sender()
            .map(|n| n.to_string())
            .unwrap_or_default();
        polkit_check(conn, &sender, ACTION_QUARANTINE).await?;
        if sig_name.is_empty() || sig_name.contains(['\n', '\r']) {
            return Err(zbus::fdo::Error::InvalidArgs("Invalid signature name".into()));
        }
        let path = "/var/lib/clamav/clamav-gui.ign2";
        let existing = tokio::fs::read_to_string(path).await.unwrap_or_default();
        let new_content = format!("{existing}{sig_name}\n");
        tokio::fs::write(path, new_content)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(format!("write ign2: {e}")))
    }

    async fn restore_file(
        &self,
        quarantine_path: &str,
        original_path: &str,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<()> {
        safe_path(quarantine_path)?;
        safe_path(original_path)?;
        if !quarantine_path.starts_with(QUARANTINE_PREFIX) {
            return Err(zbus::fdo::Error::InvalidArgs(
                "quarantine_path must be inside the quarantine directory".into(),
            ));
        }
        let sender = header
            .sender()
            .map(|n| n.to_string())
            .unwrap_or_default();
        polkit_check(conn, &sender, ACTION_QUARANTINE).await?;

        // Ensure parent directory exists
        if let Some(parent) = std::path::Path::new(original_path).parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| zbus::fdo::Error::Failed(format!("mkdir: {e}")))?;
        }

        tokio::fs::rename(quarantine_path, original_path)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(format!("rename: {e}")))?;

        Ok(())
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("clamav_gui_daemon=debug,warn")
        .init();

    let _conn = zbus::connection::Builder::system()?
        .name(DBUS_DEST)?
        .serve_at(DBUS_PATH, ClamAvOrchestrator)?
        .build()
        .await?;

    tracing::info!("clamav-gui-daemon started on {DBUS_DEST}");

    let _ = IFACE; // suppress unused warning — used in D-Bus config files
    std::future::pending::<()>().await;
    Ok(())
}
