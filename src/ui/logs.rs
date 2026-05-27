use adw::prelude::*;
use relm4::prelude::*;

#[derive(Debug, Clone, PartialEq)]
pub enum LogSource {
    All,
    ClamAV,
    FreshClam,
}

pub struct LogsModel {
    source: LogSource,
    /// Shared buffer bound directly to the TextView in view!.
    /// Updating it here automatically refreshes the display.
    buffer: gtk::TextBuffer,
}

#[derive(Debug)]
pub enum LogsMsg {
    SwitchSource(LogSource),
    Refresh,
    ContentLoaded(String),
}

#[relm4::component(pub)]
impl SimpleComponent for LogsModel {
    type Init = ();
    type Input = LogsMsg;
    type Output = ();

    view! {
        #[root]
        gtk::Box {
            set_orientation: gtk::Orientation::Vertical,
            set_hexpand: true,
            set_vexpand: true,
            set_margin_all: 16,
            set_spacing: 12,

            // ── Toolbar ────────────────────────────────────────────────
            gtk::Box {
                set_orientation: gtk::Orientation::Horizontal,
                set_spacing: 8,

                gtk::ToggleButton {
                    set_label: "All",
                    set_active: true,
                    connect_toggled[sender] => move |btn| {
                        if btn.is_active() {
                            sender.input(LogsMsg::SwitchSource(LogSource::All));
                        }
                    }
                },
                gtk::ToggleButton {
                    set_label: "clamav.log",
                    connect_toggled[sender] => move |btn| {
                        if btn.is_active() {
                            sender.input(LogsMsg::SwitchSource(LogSource::ClamAV));
                        }
                    }
                },
                gtk::ToggleButton {
                    set_label: "freshclam.log",
                    connect_toggled[sender] => move |btn| {
                        if btn.is_active() {
                            sender.input(LogsMsg::SwitchSource(LogSource::FreshClam));
                        }
                    }
                },

                gtk::Separator { set_orientation: gtk::Orientation::Vertical },

                gtk::SearchEntry {
                    set_placeholder_text: Some("Filter…"),
                    set_hexpand: true,
                },

                gtk::Button {
                    set_icon_name: "view-refresh-symbolic",
                    set_tooltip_text: Some("Reload logs"),
                    connect_clicked[sender] => move |_| {
                        sender.input(LogsMsg::Refresh);
                    }
                },
            },

            // ── Log text view ──────────────────────────────────────────
            gtk::ScrolledWindow {
                set_vexpand: true,
                set_hexpand: true,

                gtk::TextView {
                    set_editable: false,
                    set_cursor_visible: false,
                    set_monospace: true,
                    add_css_class: "scan-log",
                    set_margin_all: 8,
                    set_wrap_mode: gtk::WrapMode::None,
                    // Bind to the shared buffer stored in the model
                    set_buffer: Some(&model.buffer),
                }
            },

            gtk::Label {
                set_text: "Logs read from /var/log/clamav/ or systemd journal",
                add_css_class: "caption",
                add_css_class: "dim-label",
                set_halign: gtk::Align::Start,
            }
        }
    }

    fn init(_: Self::Init, _root: Self::Root, sender: ComponentSender<Self>) -> ComponentParts<Self> {
        let buffer = gtk::TextBuffer::new(None);
        buffer.set_text("(loading…)");

        let model = LogsModel {
            source: LogSource::All,
            buffer,
        };
        let widgets = view_output!();
        sender.input(LogsMsg::Refresh);
        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>) {
        match msg {
            LogsMsg::SwitchSource(src) => {
                self.source = src;
                self.reload_logs(&sender);
            }
            LogsMsg::Refresh => {
                self.reload_logs(&sender);
            }
            LogsMsg::ContentLoaded(text) => {
                self.buffer.set_text(&text);
            }
        }
    }
}

impl LogsModel {
    fn reload_logs(&self, sender: &ComponentSender<Self>) {
        let source = self.source.clone();
        let sc = sender.clone();
        tokio::spawn(async move {
            let mut content = String::new();

            // Each entry: (file path to try first, journal service names to fall back to)
            let entries: &[(&str, &[&str])] = match source {
                LogSource::ClamAV => &[
                    ("/var/log/clamav/clamav.log", &["clamav", "clamav-daemon", "clamd"] as &[&str]),
                ],
                LogSource::FreshClam => &[
                    ("/var/log/clamav/freshclam.log", &["clamav-freshclam", "freshclamd"] as &[&str]),
                ],
                LogSource::All => &[
                    ("/var/log/clamav/clamav.log",    &["clamav", "clamav-daemon", "clamd"] as &[&str]),
                    ("/var/log/clamav/freshclam.log", &["clamav-freshclam", "freshclamd"] as &[&str]),
                ],
            };

            for (file_path, journal_services) in entries {
                match tokio::fs::read_to_string(file_path).await {
                    Ok(text) => {
                        content.push_str(&format!("=== {file_path} ===\n"));
                        content.push_str(&text);
                        content.push('\n');
                    }
                    Err(_) => {
                        let mut found = false;
                        for svc in *journal_services {
                            if let Ok(o) = tokio::process::Command::new("journalctl")
                                .args(["--no-pager", "--output=short-iso",
                                       &format!("-u{svc}"), "-n", "500"])
                                .output()
                                .await
                            {
                                let text = String::from_utf8_lossy(&o.stdout);
                                if !text.trim().is_empty() {
                                    content.push_str(&format!("=== {svc} (journal) ===\n"));
                                    content.push_str(&text);
                                    content.push('\n');
                                    found = true;
                                    break;
                                }
                            }
                        }
                        if !found {
                            content.push_str(&format!(
                                "=== {file_path} (no logs available) ===\n\n"
                            ));
                        }
                    }
                }
            }

            sc.input(LogsMsg::ContentLoaded(content));
        });
    }
}
