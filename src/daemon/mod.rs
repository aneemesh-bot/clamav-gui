/// Host-side privileged daemon skeleton.
///
/// This module will become a separate binary (`clamav-gui-daemon`) in
/// Phase 4. It exposes the `org.clamtalos.ClamAvOrchestrator` D-Bus
/// service on the system bus and handles all operations requiring root:
///
/// - Starting/stopping clamd and clamonacc via systemd D-Bus
/// - Writing to /etc/clamav/*.conf (Polkit authorisation required)
/// - Moving files into /var/lib/clamav-gui/quarantine/
///
/// The daemon validates every path before acting (no path-traversal).
///
/// TODO Phase 4: implement with zbus `#[interface]` macro and Polkit
