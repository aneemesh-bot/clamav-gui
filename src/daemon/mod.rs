/// Privileged orchestrator daemon (`clamav-gui-daemon`).
///
/// Installed as a systemd system service
/// (`/usr/lib/systemd/system/clamav-gui-daemon.service`) and started with
/// `systemctl enable --now clamav-gui-daemon`.
///
/// Exposes the `org.clamtalos.ClamAvOrchestrator` D-Bus service on the
/// system bus (policy: `data/org.clamtalos.ClamAvOrchestrator.conf`,
/// activation: `data/org.clamtalos.ClamAvOrchestrator.service`) and handles
/// all operations that require root:
///
/// - Starting/stopping clamd and clamonacc via systemd
/// - Writing /etc/clamav/*.conf (Polkit: `data/org.clamtalos.clamav-gui.policy`)
/// - Moving files into /var/lib/clamav-gui/quarantine/
///
/// The actual implementation is in `src/bin/daemon.rs`.
