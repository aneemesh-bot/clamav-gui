use std::sync::atomic::Ordering;

use adw::prelude::*;
use relm4::prelude::*;

use crate::components::quarantine_db::QuarantinedFile;
use crate::components::scan_engine::{ScanState, ScanType};
use crate::components::state::DaemonStatus;
use crate::workers::scanner::CancelFlag;

/// A threat detected during a scan.
#[derive(Debug, Clone)]
pub struct ThreatEntry {
    pub path: String,
    pub name: String,
    pub action_done: bool,
}

/// Action to take on a detected threat.
#[derive(Debug, Clone)]
pub enum ThreatAction {
    Remove,
    Quarantine,
}

/// Output messages from the scanner component.
#[derive(Debug)]
pub enum ScannerOutput {
    FileQuarantined(QuarantinedFile),
    ScanComplete { files: u64, threats: u64, duration: String },
}

pub struct ScannerModel {
    scan_type: ScanType,
    state: ScanState,
    progress: f64,
    current_file: String,
    files_scanned: u64,
    threats_found: u64,
    clamd_running: bool,
    log_buffer: gtk::TextBuffer,
    cancel_flag: Option<CancelFlag>,
    log_view: Option<gtk::TextView>,
    // New fields
    total_files: Option<u64>,
    waiting_for_count: bool,
    threats: Vec<ThreatEntry>,
    quick_scan_paths_enabled: Vec<(String, bool)>,
    threat_list: Option<gtk::ListBox>,
    scan_started_at: Option<std::time::Instant>,
    user_cancelled: bool,
    restart_attempts: u8,
}

#[derive(Debug)]
pub enum ScannerMsg {
    StartQuick,
    StartFull,
    StartCustom(std::path::PathBuf),
    Cancel,
    SelectCustomPath,
    DaemonStatus(DaemonStatus),
    FileScanned(String),
    ThreatDetected(String),
    ScanComplete { files: u64, threats: u64 },
    ScanFailed(String),
    ThreatAction { idx: usize, action: ThreatAction },
    ThreatActionDone(usize),
    OpenQuickScanSettings,
    ShowScanInfo,
    QuickScanPathToggled { idx: usize, enabled: bool },
    ReadyToScan { scan_type: ScanType, cancel: CancelFlag, total: Option<u64> },
    QuarantineAll,
    RemoveAll,
    ClearResults,
    KillScanner,
}

#[relm4::component(pub)]
impl SimpleComponent for ScannerModel {
    type Init = ();
    type Input = ScannerMsg;
    type Output = ScannerOutput;

    view! {
        #[root]
        gtk::Box {
            set_orientation: gtk::Orientation::Vertical,
            set_hexpand: true,
            set_vexpand: true,
            set_margin_top: 24,
            set_margin_bottom: 24,
            set_margin_start: 24,
            set_margin_end: 24,
            set_spacing: 20,

            // ── Daemon-not-running banner ──────────────────────────────
            adw::StatusPage {
                set_icon_name: Some("process-stop-symbolic"),
                set_title: "Scanner Daemon Not Running",
                set_description: Some("clamd must be running before a scan can be started. Go to Security Status to start it."),
                set_vexpand: true,
                #[watch]
                set_visible: !model.clamd_running && model.state.is_idle(),
            },

            // ── Scan type buttons ──────────────────────────────────────
            gtk::Box {
                set_orientation: gtk::Orientation::Horizontal,
                set_spacing: 8,
                #[watch]
                set_visible: model.clamd_running || model.state.is_running() || model.state.is_finished(),

                // Quick Scan + settings gear
                gtk::Box {
                    set_orientation: gtk::Orientation::Horizontal,
                    set_spacing: 2,
                    set_hexpand: true,

                    gtk::Button {
                        set_label: "Quick Scan",
                        set_hexpand: true,
                        #[watch]
                        set_sensitive: model.clamd_running && !model.state.is_running(),
                        connect_clicked[sender] => move |_| {
                            sender.input(ScannerMsg::StartQuick);
                        }
                    },
                    gtk::Button {
                        set_icon_name: "emblem-system-symbolic",
                        set_tooltip_text: Some("Quick Scan Settings"),
                        add_css_class: "flat",
                        #[watch]
                        set_sensitive: !model.state.is_running(),
                        connect_clicked[sender] => move |_| {
                            sender.input(ScannerMsg::OpenQuickScanSettings);
                        }
                    },
                },

                gtk::Button {
                    set_label: "Full System Scan",
                    set_hexpand: true,
                    #[watch]
                    set_sensitive: model.clamd_running && !model.state.is_running(),
                    connect_clicked[sender] => move |_| {
                        sender.input(ScannerMsg::StartFull);
                    }
                },

                // Custom Scan + info button
                gtk::Box {
                    set_orientation: gtk::Orientation::Horizontal,
                    set_spacing: 2,
                    set_hexpand: true,

                    gtk::Button {
                        set_label: "Custom Scan\u{2026}",
                        set_hexpand: true,
                        #[watch]
                        set_sensitive: model.clamd_running && !model.state.is_running(),
                        connect_clicked[sender] => move |_| {
                            sender.input(ScannerMsg::SelectCustomPath);
                        }
                    },
                    gtk::Button {
                        set_icon_name: "dialog-question-symbolic",
                        set_tooltip_text: Some("About Scan Types"),
                        add_css_class: "flat",
                        connect_clicked[sender] => move |_| {
                            sender.input(ScannerMsg::ShowScanInfo);
                        }
                    },
                },
            },

            // ── Active scan progress ───────────────────────────────────
            gtk::Box {
                set_orientation: gtk::Orientation::Vertical,
                set_spacing: 8,
                #[watch]
                set_visible: model.state.is_running() || model.state.is_finished(),

                gtk::Label {
                    set_halign: gtk::Align::Start,
                    #[watch]
                    set_text: &format!("Scanning: {}", model.current_file),
                    add_css_class: "caption",
                    set_ellipsize: gtk::pango::EllipsizeMode::Middle,
                    set_max_width_chars: 80,
                },

                #[name = "progress_bar"]
                gtk::ProgressBar {
                    #[watch]
                    set_fraction: model.progress,
                    set_show_text: true,
                    set_pulse_step: 0.02,
                },

                gtk::Box {
                    set_orientation: gtk::Orientation::Horizontal,
                    set_spacing: 24,

                    gtk::Label {
                        #[watch]
                        set_text: &format!("Files scanned: {}", model.files_scanned),
                        add_css_class: "caption",
                    },
                    gtk::Label {
                        #[watch]
                        set_text: &format!("Threats found: {}", model.threats_found),
                        add_css_class: "caption",
                    },
                    gtk::Label {
                        #[watch]
                        set_text: &match model.total_files {
                            Some(t) => format!("Total: {t}"),
                            None if model.waiting_for_count => "Counting\u{2026}".to_string(),
                            None => String::new(),
                        },
                        add_css_class: "caption",
                        #[watch]
                        set_visible: model.state.is_running()
                            && (model.total_files.is_some() || model.waiting_for_count),
                    },
                },

                gtk::Box {
                    set_orientation: gtk::Orientation::Horizontal,
                    set_spacing: 8,
                    set_halign: gtk::Align::End,

                    gtk::Button {
                        set_label: "Kill Scanner",
                        add_css_class: "destructive-action",
                        #[watch]
                        set_visible: model.state.is_running() || model.state.is_finished(),
                        connect_clicked[sender] => move |_| {
                            sender.input(ScannerMsg::KillScanner);
                        }
                    },

                    gtk::Button {
                        set_label: "Cancel Scan",
                        #[watch]
                        set_visible: model.state.is_running(),
                        connect_clicked[sender] => move |_| {
                            sender.input(ScannerMsg::Cancel);
                        }
                    },

                    gtk::Button {
                        set_label: "Clear Results",
                        #[watch]
                        set_visible: model.state.is_finished(),
                        connect_clicked[sender] => move |_| {
                            sender.input(ScannerMsg::ClearResults);
                        }
                    },
                },
            },

            // ── Log output ─────────────────────────────────────────────
            gtk::Frame {
                set_vexpand: true,
                #[watch]
                set_visible: model.state.is_running() || model.state.is_finished(),

                gtk::ScrolledWindow {
                    set_vexpand: true,
                    set_policy: (gtk::PolicyType::Automatic, gtk::PolicyType::Automatic),

                    #[name = "log_view"]
                    gtk::TextView {
                        set_editable: false,
                        set_cursor_visible: false,
                        add_css_class: "scan-log",
                        set_monospace: true,
                        set_margin_all: 8,
                        set_buffer: Some(&model.log_buffer),
                    }
                }
            },

            // ── Threat actions ─────────────────────────────────────────
            gtk::Box {
                set_orientation: gtk::Orientation::Vertical,
                set_spacing: 8,
                #[watch]
                set_visible: model.state.is_finished() && !model.threats.is_empty(),

                gtk::Label {
                    set_label: "Detected Threats \u{2014} Choose an Action",
                    set_halign: gtk::Align::Start,
                    add_css_class: "heading",
                },

                gtk::Box {
                    set_orientation: gtk::Orientation::Horizontal,
                    set_spacing: 8,
                    set_halign: gtk::Align::End,

                    gtk::Button {
                        set_label: "Quarantine All",
                        #[watch]
                        set_sensitive: model.threats.iter().any(|t| !t.action_done),
                        connect_clicked[sender] => move |_| {
                            sender.input(ScannerMsg::QuarantineAll);
                        }
                    },

                    gtk::Button {
                        set_label: "Remove All",
                        add_css_class: "destructive-action",
                        #[watch]
                        set_sensitive: model.threats.iter().any(|t| !t.action_done),
                        connect_clicked[sender] => move |_| {
                            sender.input(ScannerMsg::RemoveAll);
                        }
                    },
                },

                gtk::ScrolledWindow {
                    set_vexpand: false,
                    set_min_content_height: 100,
                    set_max_content_height: 220,
                    set_policy: (gtk::PolicyType::Automatic, gtk::PolicyType::Automatic),

                    #[name = "threat_list"]
                    gtk::ListBox {
                        set_selection_mode: gtk::SelectionMode::None,
                        add_css_class: "boxed-list",
                    }
                }
            },

            // ── Idle placeholder ───────────────────────────────────────
            adw::StatusPage {
                set_icon_name: Some("folder-saved-search-symbolic"),
                set_title: "No Active Scan",
                set_description: Some("Choose a scan type above to begin."),
                set_vexpand: true,
                #[watch]
                set_visible: model.clamd_running && model.state.is_idle(),
            }
        }
    }

    fn init(_: Self::Init, _root: Self::Root, sender: ComponentSender<Self>) -> ComponentParts<Self> {
        let log_buffer = gtk::TextBuffer::new(None::<&gtk::TextTagTable>);
        let quick_scan_paths_enabled = ScannerModel::load_scan_config();
        let mut model = ScannerModel {
            scan_type: ScanType::Quick,
            state: ScanState::Idle,
            progress: 0.0,
            current_file: String::new(),
            files_scanned: 0,
            threats_found: 0,
            clamd_running: false,
            log_buffer,
            cancel_flag: None,
            log_view: None,
            total_files: None,
            waiting_for_count: false,
            threats: Vec::new(),
            quick_scan_paths_enabled,
            threat_list: None,
            scan_started_at: None,
            user_cancelled: false,
            restart_attempts: 0,
        };
        let widgets = view_output!();
        model.log_view = Some(widgets.log_view.clone());
        model.threat_list = Some(widgets.threat_list.clone());
        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>) {
        match msg {
            ScannerMsg::DaemonStatus(s) => {
                self.clamd_running = matches!(s, DaemonStatus::Running);
            }
            ScannerMsg::StartQuick => {
                self.restart_attempts = 0;
                let enabled_paths: Vec<std::path::PathBuf> = self.quick_scan_paths_enabled
                    .iter()
                    .filter(|(_, en)| *en)
                    .map(|(p, _)| std::path::PathBuf::from(p))
                    .collect();
                let scan_type = if enabled_paths.is_empty() {
                    ScanType::Quick
                } else {
                    ScanType::QuickWith(enabled_paths)
                };
                self.begin_scan(scan_type, sender);
            }
            ScannerMsg::StartFull => {
                self.restart_attempts = 0;
                self.begin_scan(ScanType::Full, sender);
            }
            ScannerMsg::StartCustom(path) => {
                self.restart_attempts = 0;
                self.begin_scan(ScanType::Custom(path), sender);
            }
            ScannerMsg::SelectCustomPath => {
                let parent = crate::app::ROOT_WINDOW.with(|rw| {
                    rw.borrow().as_ref().map(|w| w.clone().upcast::<gtk::Window>())
                });
                let dialog = gtk::FileDialog::new();
                dialog.set_title("Select Directory to Scan");
                dialog.set_modal(true);
                let sc = sender.clone();
                dialog.select_folder(
                    parent.as_ref(),
                    None::<&gtk::gio::Cancellable>,
                    move |result: Result<gtk::gio::File, gtk::glib::Error>| {
                        if let Ok(file) = result {
                            if let Some(path) = file.path() {
                                sc.input(ScannerMsg::StartCustom(path));
                            }
                        }
                    },
                );
            }
            ScannerMsg::Cancel => {
                self.user_cancelled = true;
                self.restart_attempts = 0;
                if let Some(flag) = &self.cancel_flag {
                    flag.store(true, Ordering::Relaxed);
                }
                self.cancel_flag = None;
                self.state = ScanState::Idle;
                self.progress = 0.0;
                self.current_file.clear();
                // Mild cancel: signals the worker to stop and kills only its
                // direct child process.  No elevated pkexec operations.
                // Use "Kill Scanner" for a hard stop with orphan cleanup.
            }
            ScannerMsg::FileScanned(path) => {
                self.files_scanned += 1;
                self.current_file = path;
                self.progress = match self.total_files {
                    Some(t) if t > 0 => (self.files_scanned as f64 / t as f64).min(0.99),
                    _ => 1.0 - (-(self.files_scanned as f64) / 500.0).exp(),
                };
            }
            ScannerMsg::ThreatDetected(line) => {
                self.threats_found += 1;
                let (path, name) = if let Some(pos) = line.rfind(": ") {
                    (line[..pos].to_string(), line[pos + 2..].to_string())
                } else {
                    (line.clone(), "Unknown".to_string())
                };
                self.threats.push(ThreatEntry { path, name, action_done: false });
                let log_line = format!("THREAT: {line}\n");
                self.log_buffer.insert_at_cursor(&log_line);
                self.scroll_log_to_end();
                self.rebuild_threat_list(&sender);
            }
            ScannerMsg::ScanComplete { files, threats } => {
                self.state = ScanState::Finished;
                self.files_scanned = files;
                self.threats_found = threats;
                self.progress = 1.0;
                self.cancel_flag = None;
                let summary = format!(
                    "\n\u{2500}\u{2500}\u{2500} Scan complete: {} file(s) scanned, {} threat(s) found \u{2500}\u{2500}\u{2500}\n",
                    files, threats
                );
                self.log_buffer.insert_at_cursor(&summary);
                self.scroll_log_to_end();
                self.rebuild_threat_list(&sender);
                let secs = self.scan_started_at
                    .take()
                    .map(|t| t.elapsed().as_secs())
                    .unwrap_or(0);
                let duration = if secs >= 60 {
                    format!("{}m {}s", secs / 60, secs % 60)
                } else {
                    format!("{secs}s")
                };
                let (f, t, d) = (files, threats, duration.clone());
                tokio::spawn(async move {
                    let _ = crate::workers::last_scan::save(f, t, &d).await;
                });
                sender.output(ScannerOutput::ScanComplete { files, threats, duration }).ok();
            }
            ScannerMsg::ScanFailed(err) => {
                self.cancel_flag = None;
                if err == "Scan cancelled" && !self.user_cancelled {
                    const MAX_RETRIES: u8 = 3;
                    self.restart_attempts += 1;
                    if self.restart_attempts <= MAX_RETRIES {
                        let msg = format!(
                            "\n[Auto-restart {}/{}] Scan cancelled unexpectedly — restarting\u{2026}\n",
                            self.restart_attempts, MAX_RETRIES
                        );
                        self.log_buffer.insert_at_cursor(&msg);
                        self.scroll_log_to_end();
                        let scan_type = self.scan_type.clone();
                        self.state = ScanState::Idle;
                        self.begin_scan(scan_type, sender);
                        return;
                    }
                    self.state = ScanState::Failed("Scan cancelled repeatedly".into());
                    self.log_buffer.insert_at_cursor(
                        "\n[Error] Scan cancelled repeatedly \u{2014} giving up after 3 attempts.\n",
                    );
                    self.scroll_log_to_end();
                    return;
                }
                self.state = ScanState::Failed(err.clone());
                let msg = format!("\n[Error] {err}\n");
                self.log_buffer.insert_at_cursor(&msg);
                self.scroll_log_to_end();
            }
            ScannerMsg::ThreatAction { idx, action } => {
                let Some(entry) = self.threats.get(idx).cloned() else { return };
                if entry.action_done { return; }
                match action {
                    ThreatAction::Remove => {
                        let path = entry.path.clone();
                        let sc = sender.clone();
                        tokio::spawn(async move {
                            let out = tokio::process::Command::new("pkexec")
                                .args(["rm", "-f", &path])
                                .output()
                                .await;
                            match out {
                                Ok(o) if o.status.success() => {
                                    sc.input(ScannerMsg::ThreatActionDone(idx));
                                }
                                Ok(o) => {
                                    let code = o.status.code().unwrap_or(-1);
                                    tracing::error!(
                                        "Remove failed (code {code}): {}",
                                        String::from_utf8_lossy(&o.stderr).trim()
                                    );
                                }
                                Err(e) => tracing::error!("pkexec rm: {e}"),
                            }
                        });
                    }
                    ThreatAction::Quarantine => {
                        let path = entry.path.clone();
                        let name = entry.name.clone();
                        let sc = sender.clone();
                        tokio::spawn(async move {
                            match crate::workers::quarantine::quarantine_file(
                                std::path::Path::new(&path),
                                &name,
                            )
                            .await
                            {
                                Ok(file) => {
                                    sc.input(ScannerMsg::ThreatActionDone(idx));
                                    sc.output(ScannerOutput::FileQuarantined(file)).ok();
                                }
                                Err(e) => tracing::error!("Quarantine failed: {e}"),
                            }
                        });
                    }
                }
            }
            ScannerMsg::ThreatActionDone(idx) => {
                if let Some(entry) = self.threats.get_mut(idx) {
                    entry.action_done = true;
                }
                self.rebuild_threat_list(&sender);
            }
            ScannerMsg::OpenQuickScanSettings => {
                let parent = crate::app::ROOT_WINDOW.with(|rw| {
                    rw.borrow().as_ref().map(|w| w.clone().upcast::<gtk::Window>())
                });

                let dialog = adw::PreferencesDialog::new();
                dialog.set_title("Quick Scan Paths");

                let page = adw::PreferencesPage::new();
                let group = adw::PreferencesGroup::new();
                group.set_title("Directories to Scan");
                group.set_description(Some("Toggle which directories are included in Quick Scan"));

                for (i, (path, enabled)) in self.quick_scan_paths_enabled.iter().enumerate() {
                    let row = adw::SwitchRow::new();
                    row.set_title(path.as_str());
                    row.set_active(*enabled);
                    let sc = sender.clone();
                    row.connect_active_notify(move |r| {
                        sc.input(ScannerMsg::QuickScanPathToggled {
                            idx: i,
                            enabled: r.is_active(),
                        });
                    });
                    group.add(&row);
                }

                page.add(&group);
                dialog.add(&page);

                if let Some(win) = &parent {
                    dialog.present(Some(win));
                } else {
                    dialog.present(None::<&gtk::Window>);
                }
            }
            ScannerMsg::ShowScanInfo => {
                let parent = crate::app::ROOT_WINDOW.with(|rw| {
                    rw.borrow().as_ref().map(|w| w.clone().upcast::<gtk::Window>())
                });

                let body = "Quick Scan \u{2014} Scans your home directory and common system paths \
(/usr/bin, /usr/sbin, /usr/local/bin, /opt). Fast; typically completes in seconds to minutes. \
Use the gear icon to customise which paths are included.\n\n\
Full System Scan \u{2014} Scans the entire filesystem from /. \
Requires elevated privileges (pkexec). Virtual filesystems (/proc, /sys, /dev, /run) are \
automatically excluded. May take many minutes on large systems.\n\n\
Custom Scan \u{2014} Choose any directory to scan. Runs as the current user.\n\n\
Tip: For faster scans, increase MaxThreads in clamd.conf.";

                let dialog = adw::AlertDialog::new(Some("Scan Types"), Some(body));
                dialog.add_response("ok", "OK");
                dialog.set_default_response(Some("ok"));

                if let Some(win) = &parent {
                    dialog.present(Some(win));
                } else {
                    dialog.present(None::<&gtk::Window>);
                }
            }
            ScannerMsg::QuickScanPathToggled { idx, enabled } => {
                if let Some(entry) = self.quick_scan_paths_enabled.get_mut(idx) {
                    entry.1 = enabled;
                }
                self.save_scan_config();
            }
            ScannerMsg::KillScanner => {
                // Hard stop: perform the same cancel signal as Cancel Scan,
                // then immediately force-kill all clamdscan/clamd orphans.
                if self.state.is_running() {
                    self.user_cancelled = true;
                    self.restart_attempts = 0;
                    if let Some(flag) = &self.cancel_flag {
                        flag.store(true, Ordering::Relaxed);
                    }
                    self.cancel_flag = None;
                    self.state = ScanState::Idle;
                    self.progress = 0.0;
                    self.current_file.clear();
                }
                tokio::spawn(async {
                    crate::workers::scanner::kill_orphan_scanners().await;
                });
            }
            ScannerMsg::ClearResults => {
                self.state = ScanState::Idle;
                self.progress = 0.0;
                self.current_file.clear();
                self.files_scanned = 0;
                self.threats_found = 0;
                self.threats.clear();
                self.total_files = None;
                self.log_buffer.set_text("");
                if let Some(lb) = &self.threat_list {
                    while let Some(row) = lb.row_at_index(0) {
                        lb.remove(&row);
                    }
                }
            }
            ScannerMsg::ReadyToScan { scan_type, cancel, total } => {
                if !self.state.is_running() {
                    return;
                }
                self.waiting_for_count = false;
                self.total_files = total;
                let s = sender.clone();
                tokio::spawn(async move {
                    crate::workers::scanner::run(scan_type, cancel, move |event| {
                        use crate::workers::scanner::Event;
                        match event {
                            Event::FileScanned(path) => s.input(ScannerMsg::FileScanned(path)),
                            Event::ThreatFound(line) => s.input(ScannerMsg::ThreatDetected(line)),
                            Event::ScanComplete { files, threats } => {
                                s.input(ScannerMsg::ScanComplete { files, threats });
                            }
                            Event::ScanFailed(e) => s.input(ScannerMsg::ScanFailed(e)),
                        }
                    })
                    .await;
                });
            }
            ScannerMsg::QuarantineAll => {
                let to_process: Vec<(usize, String, String)> = self
                    .threats
                    .iter()
                    .enumerate()
                    .filter(|(_, t)| !t.action_done)
                    .map(|(i, t)| (i, t.path.clone(), t.name.clone()))
                    .collect();
                if to_process.is_empty() {
                    return;
                }
                let sc = sender.clone();
                tokio::spawn(async move {
                    for (idx, path, name) in to_process {
                        match crate::workers::quarantine::quarantine_file(
                            std::path::Path::new(&path),
                            &name,
                        )
                        .await
                        {
                            Ok(file) => {
                                sc.input(ScannerMsg::ThreatActionDone(idx));
                                sc.output(ScannerOutput::FileQuarantined(file)).ok();
                            }
                            Err(e) => tracing::error!("Quarantine all \u{2013} {path}: {e}"),
                        }
                    }
                });
            }
            ScannerMsg::RemoveAll => {
                let to_remove: Vec<(usize, String)> = self
                    .threats
                    .iter()
                    .enumerate()
                    .filter(|(_, t)| !t.action_done)
                    .map(|(i, t)| (i, t.path.clone()))
                    .collect();
                if to_remove.is_empty() {
                    return;
                }
                let paths: Vec<String> = to_remove.iter().map(|(_, p)| p.clone()).collect();
                let indices: Vec<usize> = to_remove.iter().map(|(i, _)| *i).collect();
                let sc = sender.clone();
                tokio::spawn(async move {
                    let mut cmd = tokio::process::Command::new("pkexec");
                    cmd.arg("rm").arg("-f");
                    for p in &paths {
                        cmd.arg(p);
                    }
                    match cmd.output().await {
                        Ok(o) if o.status.success() => {
                            for idx in indices {
                                sc.input(ScannerMsg::ThreatActionDone(idx));
                            }
                        }
                        Ok(o) => {
                            let code = o.status.code().unwrap_or(-1);
                            tracing::error!(
                                "Remove all failed (code {code}): {}",
                                String::from_utf8_lossy(&o.stderr).trim()
                            );
                        }
                        Err(e) => tracing::error!("pkexec rm all: {e}"),
                    }
                });
            }
        }
    }
}

impl ScannerModel {
    fn begin_scan(&mut self, scan_type: ScanType, sender: ComponentSender<Self>) {
        if !self.clamd_running {
            tracing::warn!("Scan blocked: clamd is not running");
            return;
        }
        if self.state.is_running() {
            return;
        }

        self.state = ScanState::Running;
        self.progress = 0.0;
        self.current_file.clear();
        self.files_scanned = 0;
        self.threats_found = 0;
        self.threats.clear();
        self.total_files = None;
        self.waiting_for_count = true;
        self.scan_type = scan_type.clone();
        self.user_cancelled = false;
        self.scan_started_at = Some(std::time::Instant::now());
        // Preserve the log across auto-restarts so the history is visible
        if self.restart_attempts == 0 {
            self.log_buffer.set_text("");
        }

        let cancel = crate::workers::scanner::cancel_flag();
        self.cancel_flag = Some(cancel.clone());

        // Count files first (30-s cap for Full), then ReadyToScan starts the actual scan.
        // Sequential execution prevents parallel find+clamdscan I/O contention.
        let count_type = scan_type.clone();
        let cs = sender.clone();
        tokio::spawn(async move {
            let total = crate::workers::scanner::count_files(&count_type).await;
            cs.input(ScannerMsg::ReadyToScan { scan_type, cancel, total });
        });
    }

    fn scroll_log_to_end(&self) {
        if let Some(view) = &self.log_view {
            let buf = view.buffer();
            let mut end = buf.end_iter();
            view.scroll_to_iter(&mut end, 0.0, true, 0.0, 1.0);
        }
    }

    fn rebuild_threat_list(&self, sender: &ComponentSender<Self>) {
        let Some(lb) = &self.threat_list else { return };

        // Remove all existing rows
        while let Some(row) = lb.row_at_index(0) {
            lb.remove(&row);
        }

        for (idx, threat) in self.threats.iter().enumerate() {
            let row = gtk::ListBoxRow::new();
            row.set_activatable(false);

            let box_ = gtk::Box::new(gtk::Orientation::Horizontal, 12);
            box_.set_margin_top(8);
            box_.set_margin_bottom(8);
            box_.set_margin_start(12);
            box_.set_margin_end(12);

            let label_box = gtk::Box::new(gtk::Orientation::Vertical, 2);
            label_box.set_hexpand(true);

            let name_label = gtk::Label::new(Some(&threat.name));
            name_label.set_halign(gtk::Align::Start);
            name_label.add_css_class("error");

            let path_label = gtk::Label::new(Some(&threat.path));
            path_label.set_halign(gtk::Align::Start);
            path_label.add_css_class("caption");
            path_label.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
            path_label.set_max_width_chars(60);

            label_box.append(&name_label);
            label_box.append(&path_label);

            let btn_box = gtk::Box::new(gtk::Orientation::Horizontal, 4);

            if threat.action_done {
                let done_label = gtk::Label::new(Some("Done"));
                done_label.add_css_class("dim-label");
                btn_box.append(&done_label);
            } else {
                let quarantine_btn = gtk::Button::with_label("Quarantine");
                quarantine_btn.add_css_class("flat");
                let sc_q = sender.clone();
                quarantine_btn.connect_clicked(move |_| {
                    sc_q.input(ScannerMsg::ThreatAction {
                        idx,
                        action: ThreatAction::Quarantine,
                    });
                });

                let remove_btn = gtk::Button::with_label("Remove");
                remove_btn.add_css_class("destructive-action");
                remove_btn.add_css_class("flat");
                let sc_r = sender.clone();
                remove_btn.connect_clicked(move |_| {
                    sc_r.input(ScannerMsg::ThreatAction {
                        idx,
                        action: ThreatAction::Remove,
                    });
                });

                btn_box.append(&quarantine_btn);
                btn_box.append(&remove_btn);
            }

            box_.append(&label_box);
            box_.append(&btn_box);
            row.set_child(Some(&box_));
            lb.append(&row);
        }
    }

    fn load_scan_config() -> Vec<(String, bool)> {
        let saved = Self::read_config_file().unwrap_or_default();
        crate::components::scan_engine::quick_scan_paths()
            .into_iter()
            .map(|p| {
                let s = p.to_string_lossy().into_owned();
                let enabled = saved.get(&s).copied().unwrap_or(true);
                (s, enabled)
            })
            .collect()
    }

    fn save_scan_config(&self) {
        let map: std::collections::HashMap<String, bool> =
            self.quick_scan_paths_enabled.iter().cloned().collect();
        let Ok(json) = serde_json::to_string_pretty(&map) else { return };
        if let Some(config_path) = Self::config_path() {
            if let Some(dir) = config_path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(config_path, json);
        }
    }

    fn read_config_file() -> Option<std::collections::HashMap<String, bool>> {
        let path = Self::config_path()?;
        let contents = std::fs::read_to_string(path).ok()?;
        serde_json::from_str(&contents).ok()
    }

    fn config_path() -> Option<std::path::PathBuf> {
        let home = std::env::var("HOME").ok()?;
        Some(
            std::path::PathBuf::from(home)
                .join(".config/clamav-gui/scan_config.json"),
        )
    }
}
