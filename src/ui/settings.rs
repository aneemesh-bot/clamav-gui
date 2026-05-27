use adw::prelude::*;
use relm4::prelude::*;

use crate::components::config_parser::{ClamdConfig, parse_clamd_conf, parse_freshclam_conf};

pub struct SettingsModel {
    clamd: ClamdConfig,
    update_interval_hours: u32,
    custom_mirror: String,
    proxy_host: String,
    proxy_port: u16,
}

#[derive(Debug)]
pub enum ClamdToggleField {
    Archives,
    Elf,
    Pe,
    Ole2,
    Html,
    Pdf,
}

#[derive(Debug)]
pub enum SettingsMsg {
    SaveClamdConfig,
    SaveFreshclamConfig,
    ResetDefaults,
    // clamd toggle tracking
    ClamdToggleChanged(ClamdToggleField, bool),
    // clamd spin tracking
    ClamdMaxFileSizeChanged(f64),
    ClamdMaxScanSizeChanged(f64),
    ClamdMaxRecursionChanged(f64),
    ClamdMaxFilesChanged(f64),
    // freshclam field tracking
    UpdateIntervalChanged(f64),
    CustomMirrorChanged(String),
    ProxyHostChanged(String),
    ProxyPortChanged(f64),
}

#[derive(Debug)]
pub enum SettingsOutput {
    ShowToast(String),
    SaveClamdConf(ClamdConfig),
    SaveFreshclamConf {
        checks_per_day: u32,
        mirror: String,
        proxy_host: String,
        proxy_port: u16,
    },
}

#[relm4::component(pub)]
impl SimpleComponent for SettingsModel {
    type Init = ();
    type Input = SettingsMsg;
    type Output = SettingsOutput;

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
                            #[watch]
                            set_value: model.clamd.max_file_size_mb as f64,
                            connect_value_notify[sender] => move |row| {
                                sender.input(SettingsMsg::ClamdMaxFileSizeChanged(row.value()));
                            }
                        },

                        adw::SpinRow {
                            set_title: "Max Scan Size (MB)",
                            set_subtitle: "Data scanned per file",
                            set_adjustment: Some(&gtk::Adjustment::new(
                                model.clamd.max_scan_size_mb as f64,
                                1.0, 4096.0, 1.0, 10.0, 0.0,
                            )),
                            #[watch]
                            set_value: model.clamd.max_scan_size_mb as f64,
                            connect_value_notify[sender] => move |row| {
                                sender.input(SettingsMsg::ClamdMaxScanSizeChanged(row.value()));
                            }
                        },

                        adw::SpinRow {
                            set_title: "Max Recursion Depth",
                            set_subtitle: "Archive nesting limit",
                            set_adjustment: Some(&gtk::Adjustment::new(
                                model.clamd.max_recursion as f64,
                                1.0, 64.0, 1.0, 5.0, 0.0,
                            )),
                            #[watch]
                            set_value: model.clamd.max_recursion as f64,
                            connect_value_notify[sender] => move |row| {
                                sender.input(SettingsMsg::ClamdMaxRecursionChanged(row.value()));
                            }
                        },

                        adw::SpinRow {
                            set_title: "Max Files per Archive",
                            set_adjustment: Some(&gtk::Adjustment::new(
                                model.clamd.max_files as f64,
                                1.0, 100000.0, 100.0, 1000.0, 0.0,
                            )),
                            #[watch]
                            set_value: model.clamd.max_files as f64,
                            connect_value_notify[sender] => move |row| {
                                sender.input(SettingsMsg::ClamdMaxFilesChanged(row.value()));
                            }
                        },
                    },

                    // ── File type toggles ──────────────────────────────
                    adw::PreferencesGroup {
                        set_title: "File Types to Scan",

                        adw::SwitchRow {
                            set_title: "Archives (ZIP, RAR, 7z…)",
                            #[watch]
                            set_active: model.clamd.scan_archives,
                            connect_active_notify[sender] => move |row| {
                                sender.input(SettingsMsg::ClamdToggleChanged(
                                    ClamdToggleField::Archives, row.is_active(),
                                ));
                            }
                        },
                        adw::SwitchRow {
                            set_title: "ELF Executables",
                            set_subtitle: "Linux native binaries",
                            #[watch]
                            set_active: model.clamd.scan_elf,
                            connect_active_notify[sender] => move |row| {
                                sender.input(SettingsMsg::ClamdToggleChanged(
                                    ClamdToggleField::Elf, row.is_active(),
                                ));
                            }
                        },
                        adw::SwitchRow {
                            set_title: "PE Executables",
                            set_subtitle: "Windows binaries (cross-infection risk)",
                            #[watch]
                            set_active: model.clamd.scan_pe,
                            connect_active_notify[sender] => move |row| {
                                sender.input(SettingsMsg::ClamdToggleChanged(
                                    ClamdToggleField::Pe, row.is_active(),
                                ));
                            }
                        },
                        adw::SwitchRow {
                            set_title: "OLE2 (Office Macros)",
                            #[watch]
                            set_active: model.clamd.scan_ole2,
                            connect_active_notify[sender] => move |row| {
                                sender.input(SettingsMsg::ClamdToggleChanged(
                                    ClamdToggleField::Ole2, row.is_active(),
                                ));
                            }
                        },
                        adw::SwitchRow {
                            set_title: "HTML Heuristics",
                            #[watch]
                            set_active: model.clamd.heuristic_alerts_html,
                            connect_active_notify[sender] => move |row| {
                                sender.input(SettingsMsg::ClamdToggleChanged(
                                    ClamdToggleField::Html, row.is_active(),
                                ));
                            }
                        },
                        adw::SwitchRow {
                            set_title: "PDF Heuristics",
                            #[watch]
                            set_active: model.clamd.heuristic_alerts_pdf,
                            connect_active_notify[sender] => move |row| {
                                sender.input(SettingsMsg::ClamdToggleChanged(
                                    ClamdToggleField::Pdf, row.is_active(),
                                ));
                            }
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
                            connect_value_notify[sender] => move |row| {
                                sender.input(SettingsMsg::UpdateIntervalChanged(row.value()));
                            }
                        },

                        adw::EntryRow {
                            set_title: "Custom Mirror URL",
                            #[watch]
                            set_text: &model.custom_mirror,
                            connect_changed[sender] => move |row| {
                                sender.input(SettingsMsg::CustomMirrorChanged(row.text().to_string()));
                            }
                        },

                        adw::EntryRow {
                            set_title: "Proxy Host",
                            #[watch]
                            set_text: &model.proxy_host,
                            connect_changed[sender] => move |row| {
                                sender.input(SettingsMsg::ProxyHostChanged(row.text().to_string()));
                            }
                        },

                        adw::SpinRow {
                            set_title: "Proxy Port",
                            set_adjustment: Some(&gtk::Adjustment::new(
                                model.proxy_port as f64,
                                0.0, 65535.0, 1.0, 100.0, 0.0,
                            )),
                            connect_value_notify[sender] => move |row| {
                                sender.input(SettingsMsg::ProxyPortChanged(row.value()));
                            }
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
        let clamd_content = std::fs::read_to_string("/etc/clamav/clamd.conf").unwrap_or_default();
        let fc_content = std::fs::read_to_string("/etc/clamav/freshclam.conf").unwrap_or_default();
        let clamd = parse_clamd_conf(&clamd_content);
        let fc = parse_freshclam_conf(&fc_content);

        let model = SettingsModel {
            clamd,
            update_interval_hours: if fc.checks_per_day > 0 {
                24 / fc.checks_per_day.max(1)
            } else {
                0
            },
            custom_mirror: if fc.database_mirror == "database.clamav.net" {
                String::new()
            } else {
                fc.database_mirror
            },
            proxy_host: fc.http_proxy_server,
            proxy_port: fc.http_proxy_port,
        };
        let widgets = view_output!();
        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>) {
        match msg {
            SettingsMsg::SaveClamdConfig => {
                sender.output(SettingsOutput::SaveClamdConf(self.clamd.clone())).ok();
            }
            SettingsMsg::SaveFreshclamConfig => {
                let checks_per_day = if self.update_interval_hours == 0 {
                    0
                } else {
                    (24 / self.update_interval_hours).max(1).min(50)
                };
                sender
                    .output(SettingsOutput::SaveFreshclamConf {
                        checks_per_day,
                        mirror: self.custom_mirror.clone(),
                        proxy_host: self.proxy_host.clone(),
                        proxy_port: self.proxy_port,
                    })
                    .ok();
            }
            SettingsMsg::ResetDefaults => {
                self.clamd = ClamdConfig::default();
            }
            SettingsMsg::ClamdToggleChanged(field, v) => {
                let current = match field {
                    ClamdToggleField::Archives => &mut self.clamd.scan_archives,
                    ClamdToggleField::Elf      => &mut self.clamd.scan_elf,
                    ClamdToggleField::Pe       => &mut self.clamd.scan_pe,
                    ClamdToggleField::Ole2     => &mut self.clamd.scan_ole2,
                    ClamdToggleField::Html     => &mut self.clamd.heuristic_alerts_html,
                    ClamdToggleField::Pdf      => &mut self.clamd.heuristic_alerts_pdf,
                };
                if *current == v {
                    return;
                }
                *current = v;
            }
            SettingsMsg::ClamdMaxFileSizeChanged(v) => {
                if v as u32 == self.clamd.max_file_size_mb { return; }
                self.clamd.max_file_size_mb = v as u32;
            }
            SettingsMsg::ClamdMaxScanSizeChanged(v) => {
                if v as u32 == self.clamd.max_scan_size_mb { return; }
                self.clamd.max_scan_size_mb = v as u32;
            }
            SettingsMsg::ClamdMaxRecursionChanged(v) => {
                if v as u32 == self.clamd.max_recursion { return; }
                self.clamd.max_recursion = v as u32;
            }
            SettingsMsg::ClamdMaxFilesChanged(v) => {
                if v as u32 == self.clamd.max_files { return; }
                self.clamd.max_files = v as u32;
            }
            SettingsMsg::UpdateIntervalChanged(v) => {
                self.update_interval_hours = v as u32;
            }
            SettingsMsg::CustomMirrorChanged(s) => {
                self.custom_mirror = s;
            }
            SettingsMsg::ProxyHostChanged(s) => {
                self.proxy_host = s;
            }
            SettingsMsg::ProxyPortChanged(v) => {
                self.proxy_port = v as u16;
            }
        }
    }
}
