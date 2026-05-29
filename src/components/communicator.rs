/// D-Bus client layer for communicating with the privileged
/// `org.clamtalos.ClamAvOrchestrator` daemon on the system bus.
///
/// Callers obtain a connection via [`connect_daemon`] and create a
/// short-lived [`ClamAvOrchestratorProxy`] per operation; when the daemon is
/// absent they fall back to the `pkexec`-based workers.

/// zbus proxy for the privileged daemon on the system bus.
///
/// Use `connect_daemon()` to obtain an instance; returns `None` when the
/// daemon is not installed / not running.
#[zbus::proxy(
    interface = "org.clamtalos.ClamAvOrchestrator1",
    default_service = "org.clamtalos.ClamAvOrchestrator",
    default_path = "/org/clamtalos/ClamAvOrchestrator",
)]
pub trait ClamAvOrchestrator {
    async fn start_clamd(&self) -> zbus::Result<()>;
    async fn stop_clamd(&self) -> zbus::Result<()>;
    async fn is_clamd_running(&self) -> zbus::Result<bool>;
    async fn start_clamonacc(&self) -> zbus::Result<()>;
    async fn stop_clamonacc(&self) -> zbus::Result<()>;
    async fn is_clamonacc_running(&self) -> zbus::Result<bool>;
    async fn restore_file(&self, quarantine_path: &str, original_path: &str) -> zbus::Result<()>;
    async fn write_clamd_conf(&self, content: &str) -> zbus::Result<()>;
    async fn write_freshclam_conf(&self, content: &str) -> zbus::Result<()>;
    async fn append_whitelist(&self, sig_name: &str) -> zbus::Result<()>;
}

/// Try to connect to the system bus and confirm the daemon is running.
/// Returns the `Connection` so callers can create short-lived proxies per
/// operation; returns `None` when the daemon is not installed / not running
/// (callers fall back to the pkexec workers).
pub async fn connect_daemon() -> Option<zbus::Connection> {
    let conn = zbus::Connection::system().await.ok()?;
    // Check the well-known name is present without triggering D-Bus activation
    let dbus = zbus::fdo::DBusProxy::new(&conn).await.ok()?;
    let names = dbus.list_names().await.ok()?;
    let present = names
        .iter()
        .any(|n| n.as_str() == "org.clamtalos.ClamAvOrchestrator");
    if present { Some(conn) } else { None }
}
