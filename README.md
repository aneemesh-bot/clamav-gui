# ClamAV GUI

A GTK4/libadwaita graphical frontend for [ClamAV](https://www.clamav.net/) on Linux.
Manage the ClamAV daemon, run on-demand scans, configure real-time protection, and
review logs, all from a native GNOME-style interface.

<img width="1725" height="1155" alt="image" src="https://github.com/user-attachments/assets/62e8a92d-d9cd-4edb-8d0c-f5e71d2037a6" />


**License:** MIT

---

## Features

- Dashboard with live daemon status and signature database information
- On-demand scanning: Quick, Full System, and Custom path scans
- Real-time on-access protection via clamonacc with watched/excluded directory lists
- Service control (start, stop, restart) for clamd, clamonacc, and freshclam
- Quarantine manager with restore, whitelist, and delete operations
- Automated scan scheduling via user-level systemd timers
- In-app clamd and freshclam configuration editor
- Log viewer with systemd journal fallback when log files are not readable
- Privileged operations handled by a separate system daemon (no persistent root GUI process)

---

## System Requirements

**Runtime:**

| Package | Provides | Notes |
|---------|----------|-------|
| `clamav` | `clamd`, `clamdscan`, `freshclam` | Required for all scanning |
| `clamav` | `sigtool` | Required for signature count on the Overview page |
| `polkit` | `pkexec` | Required for elevated operations |
| `gtk4` | GTK4 runtime | Installed automatically as a package dependency |
| `libadwaita` | GNOME adaptive widgets | Installed automatically as a package dependency |

ClamAV GUI requires systemd as the init system. It reads and writes to the systemd
journal and manages services via `systemctl`.

**Minimum supported GTK version:** 4.10

---

## Installation

### Arch Linux (makepkg)

The package is not yet published to the AUR. Install it locally using `makepkg`:

```sh
git clone https://github.com/clamtalos/clamav-gui
cd clamav-gui
makepkg -si
```

`makepkg -si` builds both binaries, installs all files to their correct system
locations, and pulls in any missing dependencies via pacman automatically.

After installation, enable the privileged daemon:

```sh
sudo systemctl enable --now clamav-gui-daemon
```

Then launch **ClamAV GUI** from your application menu or run `clamav-gui`.

### Manual Installation from Source

See [Building from Source](#building-from-source) for compile instructions, then
install the files as follows:

```sh
# Binaries
sudo install -Dm755 target/release/clamav-gui          /usr/bin/clamav-gui
sudo install -Dm755 target/release/clamav-gui-daemon   /usr/lib/clamav-gui/clamav-gui-daemon

# systemd unit
sudo install -Dm644 data/clamav-gui-daemon.service \
    /usr/lib/systemd/system/clamav-gui-daemon.service

# D-Bus activation and system bus policy
sudo install -Dm644 data/org.clamtalos.ClamAvOrchestrator.service \
    /usr/share/dbus-1/system-services/org.clamtalos.ClamAvOrchestrator.service
sudo install -Dm644 data/org.clamtalos.ClamAvOrchestrator.conf \
    /usr/share/dbus-1/system.d/org.clamtalos.ClamAvOrchestrator.conf

# Polkit policy
sudo install -Dm644 data/org.clamtalos.clamav-gui.policy \
    /usr/share/polkit-1/actions/org.clamtalos.clamav-gui.policy

# Desktop entry
sudo install -Dm644 data/org.clamtalos.clamav-gui.desktop \
    /usr/share/applications/org.clamtalos.clamav-gui.desktop

# Reload systemd and enable the daemon
sudo systemctl daemon-reload
sudo systemctl enable --now clamav-gui-daemon
```

---

## First Run

On first launch the app checks whether `clamd`, `clamdscan`, and `freshclam` are
present in `PATH`. If any are missing, an onboarding screen displays installation
instructions for common distributions:

- **Arch Linux:** `sudo pacman -S clamav`
- **Debian / Ubuntu:** `sudo apt install clamav clamav-daemon`
- **Fedora / RHEL:** `sudo dnf install clamav clamd`

After installing ClamAV, click **Retry Detection**. Once all three components are
found, click **Launch ClamAV** to open the main interface.

---

## Usage Guide

### Overview

The Overview page is the main dashboard. It shows:

- **Daemon status cards** for the Scanner Daemon (clamd), Real-Time Protection
  (clamonacc), and Signature Updater (freshclam), each with a running/stopped/error
  indicator.
- **Signature database** version, total signature count, and last update timestamp.
- **Last scan summary** showing files scanned, threats found, and scan duration from
  the most recent completed scan.
- **Quick Scan** and **Update Signatures** shortcut buttons.

### Scanner

The Scanner tab runs on-demand virus scans.

**Scan types:**

| Button | Scope |
|--------|-------|
| Quick Scan | Home directory and common system binary paths |
| Full System Scan | Entire filesystem (requires Polkit authentication) |
| Custom Scan | A single directory you select via the file chooser |

All scans use `clamdscan --multiscan --recursive` for parallel, recursive scanning.
Quick and Full System scans run via `pkexec` for read access to protected paths.

**During a scan:**

- A progress bar and the current file being scanned are shown in real time.
- Detected threats appear in the results list with the infected file path and
  signature name. Each result has a **Quarantine** button.
- **Cancel Scan** sends a stop signal to the scan process and clears the UI. It is
  a mild cancel that does not kill elevated child processes.
- **Kill Scanner** performs a hard stop: it signals the worker, then runs a cleanup
  sequence that kills any orphaned root-owned `clamdscan` processes via `pkexec`.
  Use this if Cancel Scan does not stop a stuck scan.

If the scan worker exits with "Scan cancelled" unexpectedly (without user action),
the app will automatically restart the scan up to three times before giving up.

The Kill Scanner button is also available after a scan finishes to clean up any
lingering processes.

### Real-Time Protection

Configures `clamonacc` for on-access scanning.

- **On-Access Scanning** toggle starts or stops clamonacc.
- **Prevention Mode** blocks access to files flagged as infected (requires clamonacc
  to be running).
- **Watched Directories** lists paths that clamonacc actively monitors. Use the
  add/remove buttons to manage them.
- **Excluded Directories** lists paths that clamonacc skips. Useful for excluding
  build output or cache directories from scan overhead.

Changes are applied by saving the clamd configuration via the Settings tab and
restarting the daemon.

### Security Status

Shows the health of all three ClamAV services and provides direct service controls.

Each service row (clamd, clamonacc, freshclam) has **Start**, **Stop**, and
**Restart** buttons. A spinner appears while an operation is in progress and the
buttons are disabled until the operation completes. A health banner at the top
summarises the overall security posture.

A Recommendations section appears when the system is not fully secured, listing
the specific services that need attention.

### Logs

Displays log output from ClamAV and freshclam.

Use the source toggle buttons to switch between **All**, **clamav.log**, and
**freshclam.log** views. The search bar filters the displayed output.

If the log files under `/var/log/clamav/` are absent or not readable (common on
Arch Linux, where clamd logs to the systemd journal by default), the viewer
falls back automatically to `journalctl` output from the relevant service units.

Click **Refresh** to reload the current source.

### Quarantine

Lists all files that have been moved to quarantine after a scan.

Each entry shows the threat signature name, the original file path, and the date
it was quarantined. The toolbar provides four actions:

| Button | Effect |
|--------|--------|
| Refresh | Reload the quarantine database |
| Restore | Move the file back to its original path (requires Polkit authentication) |
| Whitelist | Add the signature to the ClamAV ignore list so it is not flagged again |
| Delete | Permanently remove the quarantined file |

### Scheduler

Configures automated scans using user-level systemd timer units.

Both **Quick Scan** and **Full System Scan** can be scheduled independently. For
each, choose a frequency (Daily, Weekly, or Monthly) and an hour of day. Click
**Save Schedule** to write the timer units.

### Settings

Edits the ClamAV daemon and updater configuration.

**Engine settings (clamd.conf):**

| Setting | Description |
|---------|-------------|
| Max File Size | Largest individual file submitted for scanning |
| Max Scan Size | Total data scanned per session |
| Max Recursion | Archive nesting depth limit |
| Max Files | Maximum files extracted from a single archive |
| Scan Archives | Toggle scanning inside compressed archives |
| Scan ELF / PE / OLE2 | Toggle scanning of Linux, Windows, and Office executables |
| Heuristic Alerts (HTML/PDF) | Enable heuristic detection for web and document files |

**Update settings (freshclam.conf):**

| Setting | Description |
|---------|-------------|
| Update Interval | Hours between automatic signature updates |
| Custom Mirror | Override the default database mirror URL |
| Proxy Host / Port | Route freshclam traffic through an HTTP proxy |

Click **Save Engine Settings** or **Save Update Settings** separately. Saving
requires Polkit authentication because both files live under `/etc/clamav/`.

---

## Building from Source

**Prerequisites:**

- Rust toolchain (stable, 1.75+): install via [rustup](https://rustup.rs/)
- GTK4 and libadwaita development headers:
  ```sh
  # Arch Linux
  sudo pacman -S gtk4 libadwaita

  # Debian / Ubuntu
  sudo apt install libgtk-4-dev libadwaita-1-dev

  # Fedora
  sudo dnf install gtk4-devel libadwaita-devel
  ```

**Build:**

```sh
git clone https://github.com/clamtalos/clamav-gui
cd clamav-gui
cargo build --release
```

Both binaries are written to `target/release/`:

- `target/release/clamav-gui` (the GUI application)
- `target/release/clamav-gui-daemon` (the privileged system daemon)

Follow the [Manual Installation](#manual-installation-from-source) steps above to
place them in the correct system locations.

---

## Project Structure

```
clamav-gui/
├── src/
│   ├── main.rs              # Application entry point
│   ├── app.rs               # Root AppModel, message routing
│   ├── bin/
│   │   └── daemon.rs        # clamav-gui-daemon binary (zbus D-Bus service)
│   ├── components/
│   │   ├── communicator.rs  # D-Bus client proxy for the daemon
│   │   ├── scan_engine.rs   # ScanType, ScanState, quick scan path list
│   │   └── state.rs         # SystemStatus, DaemonStatus, HealthStatus
│   ├── daemon/
│   │   └── mod.rs           # Module documentation for the daemon binary
│   ├── ui/                  # One file per tab (relm4 SimpleComponent)
│   │   ├── overview.rs
│   │   ├── scanner.rs
│   │   ├── realtime.rs
│   │   ├── security.rs
│   │   ├── logs.rs
│   │   ├── quarantine.rs
│   │   ├── scheduler.rs
│   │   ├── settings.rs
│   │   └── setup.rs
│   └── workers/             # Async background workers (tokio tasks)
│       ├── scanner.rs       # Scan execution, kill_orphan_scanners()
│       ├── service_control.rs # pkexec-based service management fallback
│       ├── status.rs        # Periodic system status polling
│       ├── last_scan.rs     # Persist/load last scan stats
│       ├── quarantine.rs    # SQLite quarantine database
│       ├── scheduler.rs     # User systemd timer management
│       ├── config_writer.rs # clamd.conf / freshclam.conf serialisation
│       ├── freshclam.rs     # Manual signature update runner
│       └── setup.rs         # ClamAV binary presence check
├── data/                    # Install-time data files
│   ├── clamav-gui-daemon.service          # systemd unit
│   ├── org.clamtalos.ClamAvOrchestrator.service  # D-Bus activation
│   ├── org.clamtalos.ClamAvOrchestrator.conf     # D-Bus system policy
│   ├── org.clamtalos.clamav-gui.policy           # Polkit actions
│   └── org.clamtalos.clamav-gui.desktop          # Desktop entry
├── PKGBUILD                 # Arch Linux / AUR build script
├── clamav-gui.install       # pacman post-install hooks
└── Cargo.toml
```

### Architecture Overview

The GUI process runs as the current user. All operations requiring root are
delegated to `clamav-gui-daemon`, a separate process running as a systemd system
service. The GUI communicates with the daemon over the D-Bus system bus via the
`org.clamtalos.ClamAvOrchestrator` interface. Polkit authorization is enforced
inside the daemon for every privileged call.

If the daemon is not running, the GUI falls back to invoking `pkexec` directly for
service control operations. Scanning never requires root; it runs `clamdscan` as
the current user, relying on the already-running `clamd` daemon for actual
file inspection.

**Key data paths:**

| Path | Purpose |
|------|---------|
| `~/.local/share/clamav-gui/quarantine.db` | SQLite quarantine records |
| `~/.local/share/clamav-gui/last-scan.json` | Last scan stats for the Overview |
| `~/.config/clamav-gui/scan_config.json` | Quick scan custom path list |
| `/var/lib/clamav-gui/quarantine/` | Quarantined file storage (daemon-managed) |

---

## Pending Work

- **Application icon:** The desktop entry currently falls back to the `security-medium`
  system icon. A proper SVG icon for `org.clamtalos.clamav-gui` needs to be added to
  `data/icons/` and installed to `/usr/share/icons/hicolor/scalable/apps/`.
- **AppStream metainfo:** An `org.clamtalos.clamav-gui.metainfo.xml` file is not yet
  written. It is required for GNOME Software / Discover listings.
- **PKGBUILD checksums:** `sha256sums=('SKIP')` in the PKGBUILD is a placeholder. The
  correct checksum must be set when a tagged release is published to the source URL.
- **aarch64 / other architectures:** The PKGBUILD currently targets `x86_64` only.
  Cross-compilation has not been tested.

---

## License

GPL-2.0. See [Cargo.toml](Cargo.toml) for the machine-readable license identifier.
