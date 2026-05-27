/// D-Bus client layer for communicating with the privileged
/// `org.clamtalos.ClamAvOrchestrator` daemon on the system bus.
///
/// Phase 4 will implement the full zbus proxy. This module holds the
/// interface definition and a graceful-degradation stub.

// The D-Bus interface name and well-known name for the host daemon.
pub const DBUS_DEST: &str = "org.clamtalos.ClamAvOrchestrator";
pub const DBUS_PATH: &str = "/org/clamtalos/ClamAvOrchestrator";

/// Trait representing the operations the privileged orchestrator exposes.
///
/// Implementations:
///  - `DbusCommunicator` — real zbus client (Phase 4)
///  - `UnavailableCommunicator` — stub returned when the daemon is absent
pub trait Orchestrator: Send + Sync + 'static {
    /// Check whether the clamd systemd service is active.
    fn is_clamd_running(&self) -> bool;

    /// Start the clamd service (requires Polkit authorisation).
    fn start_clamd(&self) -> anyhow::Result<()>;

    /// Stop the clamd service.
    fn stop_clamd(&self) -> anyhow::Result<()>;

    /// Check whether clamonacc is active.
    fn is_clamonacc_running(&self) -> bool;

    /// Start the clamonacc on-access daemon.
    fn start_clamonacc(&self) -> anyhow::Result<()>;

    /// Stop the clamonacc daemon.
    fn stop_clamonacc(&self) -> anyhow::Result<()>;

    /// Move a file into quarantine atomically.
    fn quarantine_file(&self, path: &std::path::Path) -> anyhow::Result<std::path::PathBuf>;

    /// Restore a quarantined file to its original location.
    fn restore_file(&self, quarantine_path: &std::path::Path) -> anyhow::Result<()>;

    /// Write a new clamd.conf to /etc/clamav/clamd.conf.
    fn write_clamd_conf(&self, content: &str) -> anyhow::Result<()>;

    /// Write a new freshclam.conf to /etc/clamav/freshclam.conf.
    fn write_freshclam_conf(&self, content: &str) -> anyhow::Result<()>;
}

/// Stub returned when the privileged D-Bus daemon is not reachable.
///
/// All mutating operations log a warning and return an error.
/// Read operations return safe defaults so the UI can render.
pub struct UnavailableCommunicator;

impl Orchestrator for UnavailableCommunicator {
    fn is_clamd_running(&self) -> bool {
        false
    }

    fn start_clamd(&self) -> anyhow::Result<()> {
        tracing::warn!("{DBUS_DEST} not available — cannot start clamd");
        anyhow::bail!("Orchestrator daemon not available")
    }

    fn stop_clamd(&self) -> anyhow::Result<()> {
        anyhow::bail!("Orchestrator daemon not available")
    }

    fn is_clamonacc_running(&self) -> bool {
        false
    }

    fn start_clamonacc(&self) -> anyhow::Result<()> {
        anyhow::bail!("Orchestrator daemon not available")
    }

    fn stop_clamonacc(&self) -> anyhow::Result<()> {
        anyhow::bail!("Orchestrator daemon not available")
    }

    fn quarantine_file(&self, _path: &std::path::Path) -> anyhow::Result<std::path::PathBuf> {
        anyhow::bail!("Orchestrator daemon not available")
    }

    fn restore_file(&self, _quarantine_path: &std::path::Path) -> anyhow::Result<()> {
        anyhow::bail!("Orchestrator daemon not available")
    }

    fn write_clamd_conf(&self, _content: &str) -> anyhow::Result<()> {
        anyhow::bail!("Orchestrator daemon not available")
    }

    fn write_freshclam_conf(&self, _content: &str) -> anyhow::Result<()> {
        anyhow::bail!("Orchestrator daemon not available")
    }
}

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
