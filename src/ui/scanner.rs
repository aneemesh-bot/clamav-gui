use std::sync::atomic::Ordering;

use adw::prelude::*;
use relm4::prelude::*;

use crate::components::scan_engine::{ScanState, ScanType};
use crate::components::state::DaemonStatus;
use crate::workers::scanner::CancelFlag;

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
}

#[relm4::component(pub)]
impl SimpleComponent for ScannerModel {
    type Init = ();
    type Input = ScannerMsg;
    type Output = ();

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
                set_spacing: 12,
                set_homogeneous: true,
                #[watch]
                set_visible: model.clamd_running || model.state.is_running() || model.state.is_finished(),

                gtk::Button {
                    set_label: "Quick Scan",
                    #[watch]
                    set_sensitive: model.clamd_running && !model.state.is_running(),
                    connect_clicked[sender] => move |_| {
                        sender.input(ScannerMsg::StartQuick);
                    }
                },
                gtk::Button {
                    set_label: "Full System Scan",
                    #[watch]
                    set_sensitive: model.clamd_running && !model.state.is_running(),
                    connect_clicked[sender] => move |_| {
                        sender.input(ScannerMsg::StartFull);
                    }
                },
                gtk::Button {
                    set_label: "Custom Scan…",
                    #[watch]
                    set_sensitive: model.clamd_running && !model.state.is_running(),
                    connect_clicked[sender] => move |_| {
                        sender.input(ScannerMsg::SelectCustomPath);
                    }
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
                },

                gtk::Button {
                    set_label: "Cancel Scan",
                    set_halign: gtk::Align::End,
                    add_css_class: "destructive-action",
                    #[watch]
                    set_visible: model.state.is_running(),
                    connect_clicked[sender] => move |_| {
                        sender.input(ScannerMsg::Cancel);
                    }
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
        };
        let widgets = view_output!();
        // Store the text view so update() can auto-scroll on new log lines.
        model.log_view = Some(widgets.log_view.clone());
        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>) {
        match msg {
            ScannerMsg::DaemonStatus(s) => {
                self.clamd_running = matches!(s, DaemonStatus::Running);
            }
            ScannerMsg::StartQuick => {
                self.begin_scan(ScanType::Quick, sender);
            }
            ScannerMsg::StartFull => {
                self.begin_scan(ScanType::Full, sender);
            }
            ScannerMsg::StartCustom(path) => {
                self.begin_scan(ScanType::Custom(path), sender);
            }
            ScannerMsg::SelectCustomPath => {
                // TODO Phase 3: open FileChooser portal, then emit StartCustom
                tracing::info!("Custom path selection: TODO Phase 3");
            }
            ScannerMsg::Cancel => {
                if let Some(flag) = &self.cancel_flag {
                    flag.store(true, Ordering::Relaxed);
                }
                self.cancel_flag = None;
                self.state = ScanState::Idle;
                self.progress = 0.0;
                self.current_file.clear();
            }
            ScannerMsg::FileScanned(path) => {
                self.files_scanned += 1;
                self.current_file = path;
                // Asymptotic progress: approaches 1.0 as files increase
                self.progress = 1.0 - (-(self.files_scanned as f64) / 500.0).exp();
            }
            ScannerMsg::ThreatDetected(line) => {
                self.threats_found += 1;
                let log_line = format!("THREAT: {line}\n");
                self.log_buffer.insert_at_cursor(&log_line);
                self.scroll_log_to_end();
            }
            ScannerMsg::ScanComplete { files, threats } => {
                self.state = ScanState::Finished;
                self.files_scanned = files;
                self.threats_found = threats;
                self.progress = 1.0;
                self.cancel_flag = None;
                let summary = format!(
                    "\n─── Scan complete: {} file(s) scanned, {} threat(s) found ───\n",
                    files, threats
                );
                self.log_buffer.insert_at_cursor(&summary);
                self.scroll_log_to_end();
            }
            ScannerMsg::ScanFailed(err) => {
                self.state = ScanState::Failed(err.clone());
                self.cancel_flag = None;
                let msg = format!("\n[Error] {err}\n");
                self.log_buffer.insert_at_cursor(&msg);
                self.scroll_log_to_end();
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
            return; // already running — guard against double-start
        }

        self.state = ScanState::Running;
        self.progress = 0.0;
        self.current_file.clear();
        self.log_buffer.set_text("");
        self.files_scanned = 0;
        self.threats_found = 0;
        self.scan_type = scan_type.clone();

        let cancel = crate::workers::scanner::cancel_flag();
        self.cancel_flag = Some(cancel.clone());

        tokio::spawn(async move {
            crate::workers::scanner::run(scan_type, cancel, move |event| {
                use crate::workers::scanner::Event;
                match event {
                    Event::FileScanned(path) => {
                        sender.input(ScannerMsg::FileScanned(path));
                    }
                    Event::ThreatFound(line) => {
                        sender.input(ScannerMsg::ThreatDetected(line));
                    }
                    Event::ScanComplete { files, threats } => {
                        sender.input(ScannerMsg::ScanComplete { files, threats });
                    }
                    Event::ScanFailed(e) => {
                        sender.input(ScannerMsg::ScanFailed(e));
                    }
                }
            })
            .await;
        });
    }

    fn scroll_log_to_end(&self) {
        if let Some(view) = &self.log_view {
            let buf = view.buffer();
            let mut end = buf.end_iter();
            view.scroll_to_iter(&mut end, 0.0, true, 0.0, 1.0);
        }
    }
}
