use adw::prelude::*;
use relm4::prelude::*;

use crate::components::config_parser::ClamdConfig;

pub struct SettingsModel {
    clamd: ClamdConfig,
    update_interval_hours: u32,
    custom_mirror: String,
    proxy_host: String,
    proxy_port: u16,
}

#[derive(Debug)]
pub enum SettingsMsg {
    SaveClamdConfig,
    SaveFreshclamConfig,
    ResetDefaults,
}

#[relm4::component(pub)]
impl SimpleComponent for SettingsModel {
    type Init = ();
    type Input = SettingsMsg;
    type Output = ();

    view! {
        #[root]
        gtk::ScrolledWindow {
            set_hexpand: true,
            set_vexpand: true,
            set_policy: (gtk::PolicyType::Never, gtk::PolicyType::Automatic),

            adw::Clamp {
                set_maximum_size: 750,
                set_margin_top: 24,
                set_margin_bottom: 24,
                set_margin_start: 24,
                set_margin_end: 24,

                gtk::Box {
                    set_orientation: gtk::Orientation::Vertical,
                    set_spacing: 20,

                    // ── clamd.conf limits ──────────────────────────────
                    adw::PreferencesGroup {
                        set_title: "Scanner Engine (clamd.conf)",
                        set_description: Some("Changes require root — applied via privileged D-Bus service."),

                        adw::SpinRow {
                            set_title: "Max File Size (MB)",
                            set_subtitle: "Files larger than this are skipped",
                            set_adjustment: Some(&gtk::Adjustment::new(
                                model.clamd.max_file_size_mb as f64,
                                1.0, 4096.0, 1.0, 10.0, 0.0,
                            )),
                        },

                        adw::SpinRow {
                            set_title: "Max Scan Size (MB)",
                            set_subtitle: "Data scanned per file",
                            set_adjustment: Some(&gtk::Adjustment::new(
                                model.clamd.max_scan_size_mb as f64,
                                1.0, 4096.0, 1.0, 10.0, 0.0,
                            )),
                        },

                        adw::SpinRow {
                            set_title: "Max Recursion Depth",
                            set_subtitle: "Archive nesting limit",
                            set_adjustment: Some(&gtk::Adjustment::new(
                                model.clamd.max_recursion as f64,
                                1.0, 64.0, 1.0, 5.0, 0.0,
                            )),
                        },

                        adw::SpinRow {
                            set_title: "Max Files per Archive",
                            set_adjustment: Some(&gtk::Adjustment::new(
                                model.clamd.max_files as f64,
                                1.0, 100000.0, 100.0, 1000.0, 0.0,
                            )),
                        },
                    },

                    // ── File type toggles ──────────────────────────────
                    adw::PreferencesGroup {
                        set_title: "File Types to Scan",

                        adw::SwitchRow {
                            set_title: "Archives (ZIP, RAR, 7z…)",
                            #[watch]
                            set_active: model.clamd.scan_archives,
                        },
                        adw::SwitchRow {
                            set_title: "ELF Executables",
                            set_subtitle: "Linux native binaries",
                            #[watch]
                            set_active: model.clamd.scan_elf,
                        },
                        adw::SwitchRow {
                            set_title: "PE Executables",
                            set_subtitle: "Windows binaries (cross-infection risk)",
                            #[watch]
                            set_active: model.clamd.scan_pe,
                        },
                        adw::SwitchRow {
                            set_title: "OLE2 (Office Macros)",
                            #[watch]
                            set_active: model.clamd.scan_ole2,
                        },
                        adw::SwitchRow {
                            set_title: "HTML Heuristics",
                            #[watch]
                            set_active: model.clamd.heuristic_alerts_html,
                        },
                        adw::SwitchRow {
                            set_title: "PDF Heuristics",
                            #[watch]
                            set_active: model.clamd.heuristic_alerts_pdf,
                        },
                    },

                    gtk::Button {
                        set_label: "Save Engine Settings",
                        set_halign: gtk::Align::End,
                        add_css_class: "suggested-action",
                        connect_clicked[sender] => move |_| {
                            sender.input(SettingsMsg::SaveClamdConfig);
                        }
                    },

                    // ── freshclam.conf ─────────────────────────────────
                    adw::PreferencesGroup {
                        set_title: "Signature Updates (freshclam.conf)",

                        adw::SpinRow {
                            set_title: "Update Interval (hours)",
                            set_subtitle: "0 = manual only",
                            set_adjustment: Some(&gtk::Adjustment::new(
                                model.update_interval_hours as f64,
                                0.0, 168.0, 1.0, 6.0, 0.0,
                            )),
                        },

                        adw::EntryRow {
                            set_title: "Custom Mirror URL",
                            #[watch]
                            set_text: &model.custom_mirror,
                        },

                        adw::EntryRow {
                            set_title: "Proxy Host",
                            #[watch]
                            set_text: &model.proxy_host,
                        },

                        adw::SpinRow {
                            set_title: "Proxy Port",
                            set_adjustment: Some(&gtk::Adjustment::new(
                                model.proxy_port as f64,
                                0.0, 65535.0, 1.0, 100.0, 0.0,
                            )),
                        },
                    },

                    gtk::Button {
                        set_label: "Save Update Settings",
                        set_halign: gtk::Align::End,
                        add_css_class: "suggested-action",
                        connect_clicked[sender] => move |_| {
                            sender.input(SettingsMsg::SaveFreshclamConfig);
                        }
                    },
                }
            }
        }
    }

    fn init(_: Self::Init, _root: Self::Root, sender: ComponentSender<Self>) -> ComponentParts<Self> {
        let model = SettingsModel {
            clamd: ClamdConfig::default(),
            update_interval_hours: 12,
            custom_mirror: String::new(),
            proxy_host: String::new(),
            proxy_port: 0,
        };
        let widgets = view_output!();
        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, _sender: ComponentSender<Self>) {
        match msg {
            SettingsMsg::SaveClamdConfig => {
                // TODO Phase 5: serialize → D-Bus → privileged write /etc/clamav/clamd.conf
                tracing::info!("Save clamd.conf: TODO Phase 5");
            }
            SettingsMsg::SaveFreshclamConfig => {
                // TODO Phase 2: serialize → D-Bus
                tracing::info!("Save freshclam.conf: TODO Phase 2");
            }
            SettingsMsg::ResetDefaults => {
                self.clamd = ClamdConfig::default();
            }
        }
    }
}
