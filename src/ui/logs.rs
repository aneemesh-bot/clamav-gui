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
                set_text: "Logs read from /var/log/clamav/",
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

    fn update(&mut self, msg: Self::Input, _sender: ComponentSender<Self>) {
        match msg {
            LogsMsg::SwitchSource(src) => {
                self.source = src;
                self.reload_logs();
            }
            LogsMsg::Refresh => {
                self.reload_logs();
            }
        }
    }
}

impl LogsModel {
    fn reload_logs(&mut self) {
        // TODO Phase 2: async read with tokio; for now synchronous
        let paths: &[&str] = match self.source {
            LogSource::ClamAV => &["/var/log/clamav/clamav.log"],
            LogSource::FreshClam => &["/var/log/clamav/freshclam.log"],
            LogSource::All => &[
                "/var/log/clamav/clamav.log",
                "/var/log/clamav/freshclam.log",
            ],
        };
        let mut content = String::new();
        for path in paths {
            match std::fs::read_to_string(path) {
                Ok(text) => {
                    content.push_str(&format!("=== {} ===\n", path));
                    content.push_str(&text);
                    content.push('\n');
                }
                Err(e) => {
                    content.push_str(&format!("=== {} (cannot read: {}) ===\n\n", path, e));
                }
            }
        }
        self.buffer.set_text(&content);
    }
}
