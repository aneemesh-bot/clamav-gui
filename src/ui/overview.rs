use adw::prelude::*;
use relm4::prelude::*;

use crate::components::state::SystemStatus;

pub struct OverviewModel {
    status: SystemStatus,
    updating: bool,
}

#[derive(Debug)]
pub enum OverviewMsg {
    QuickScan,
    RequestUpdate,
    StatusChanged(SystemStatus),
    UpdateStarted,
    UpdateDone,
    UpdateFailed(String),
}

/// Separate output type so forward() in app.rs stays exhaustive.
#[derive(Debug)]
pub enum OverviewOutput {
    QuickScan,
    UpdateSignatures,
}

#[relm4::component(pub)]
impl SimpleComponent for OverviewModel {
    type Init = ();
    type Input = OverviewMsg;
    type Output = OverviewOutput;

    view! {
        #[root]
        gtk::ScrolledWindow {
            set_hexpand: true,
            set_vexpand: true,
            set_policy: (gtk::PolicyType::Never, gtk::PolicyType::Automatic),

            adw::Clamp {
                set_maximum_size: 800,
                set_margin_top: 24,
                set_margin_bottom: 24,
                set_margin_start: 24,
                set_margin_end: 24,

                gtk::Box {
                    set_orientation: gtk::Orientation::Vertical,
                    set_spacing: 20,

                    // ── Daemon status cards ────────────────────────────
                    gtk::Box {
                        set_orientation: gtk::Orientation::Horizontal,
                        set_spacing: 12,
                        set_homogeneous: true,

                        gtk::Frame {
                            gtk::Box {
                                set_orientation: gtk::Orientation::Vertical,
                                set_spacing: 6,
                                set_margin_top: 12,
                                set_margin_bottom: 12,
                                set_margin_start: 12,
                                set_margin_end: 12,
                                gtk::Image {
                                    #[watch]
                                    set_icon_name: Some(model.status.clamd.status_icon()),
                                    set_pixel_size: 32,
                                },
                                gtk::Label {
                                    set_text: "Scanner Daemon",
                                    add_css_class: "heading",
                                },
                                gtk::Label {
                                    #[watch]
                                    set_text: model.status.clamd.label(),
                                },
                            }
                        },

                        gtk::Frame {
                            gtk::Box {
                                set_orientation: gtk::Orientation::Vertical,
                                set_spacing: 6,
                                set_margin_top: 12,
                                set_margin_bottom: 12,
                                set_margin_start: 12,
                                set_margin_end: 12,
                                gtk::Image {
                                    #[watch]
                                    set_icon_name: Some(model.status.clamonacc.status_icon()),
                                    set_pixel_size: 32,
                                },
                                gtk::Label {
                                    set_text: "Real-Time Protection",
                                    add_css_class: "heading",
                                },
                                gtk::Label {
                                    #[watch]
                                    set_text: model.status.clamonacc.label(),
                                },
                            }
                        },

                        gtk::Frame {
                            gtk::Box {
                                set_orientation: gtk::Orientation::Vertical,
                                set_spacing: 6,
                                set_margin_top: 12,
                                set_margin_bottom: 12,
                                set_margin_start: 12,
                                set_margin_end: 12,
                                gtk::Image {
                                    #[watch]
                                    set_icon_name: Some(model.status.freshclam.status_icon()),
                                    set_pixel_size: 32,
                                },
                                gtk::Label {
                                    set_text: "Signature Updater",
                                    add_css_class: "heading",
                                },
                                gtk::Label {
                                    #[watch]
                                    set_text: model.status.freshclam.label(),
                                },
                            }
                        },
                    },

                    // ── Signature DB info ──────────────────────────────
                    adw::PreferencesGroup {
                        set_title: "Signature Database",

                        adw::ActionRow {
                            set_title: "Version",
                            #[watch]
                            set_subtitle: &model.status.db_version,
                        },
                        adw::ActionRow {
                            set_title: "Total Signatures",
                            #[watch]
                            set_subtitle: &model.status.total_signatures,
                        },
                        adw::ActionRow {
                            set_title: "Last Updated",
                            #[watch]
                            set_subtitle: &model.status.last_updated,
                        },
                    },

                    // ── Last scan summary ──────────────────────────────
                    adw::PreferencesGroup {
                        set_title: "Last Scan",

                        adw::ActionRow {
                            set_title: "Files Scanned",
                            #[watch]
                            set_subtitle: &model.status.last_scan_files,
                        },
                        adw::ActionRow {
                            set_title: "Threats Found",
                            #[watch]
                            set_subtitle: &model.status.last_scan_threats,
                        },
                        adw::ActionRow {
                            set_title: "Duration",
                            #[watch]
                            set_subtitle: &model.status.last_scan_duration,
                        },
                    },

                    // ── Action buttons ─────────────────────────────────
                    gtk::Box {
                        set_orientation: gtk::Orientation::Horizontal,
                        set_spacing: 12,
                        set_halign: gtk::Align::Center,
                        set_margin_top: 8,

                        gtk::Button {
                            set_label: "Quick Scan",
                            add_css_class: "suggested-action",
                            add_css_class: "pill",
                            connect_clicked[sender] => move |_| {
                                sender.input(OverviewMsg::QuickScan);
                            }
                        },

                        gtk::Button {
                            #[watch]
                            set_label: if model.updating { "Updating…" } else { "Update Signatures" },
                            #[watch]
                            set_sensitive: !model.updating,
                            add_css_class: "pill",
                            connect_clicked[sender] => move |_| {
                                sender.input(OverviewMsg::RequestUpdate);
                            }
                        },
                    },
                }
            }
        }
    }

    fn init(_: Self::Init, _root: Self::Root, sender: ComponentSender<Self>) -> ComponentParts<Self> {
        let model = OverviewModel {
            status: SystemStatus::default(),
            updating: false,
        };
        let widgets = view_output!();
        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>) {
        match msg {
            OverviewMsg::QuickScan => {
                sender.output(OverviewOutput::QuickScan).ok();
            }
            OverviewMsg::RequestUpdate => {
                sender.output(OverviewOutput::UpdateSignatures).ok();
            }
            OverviewMsg::StatusChanged(s) => {
                self.status = s;
            }
            OverviewMsg::UpdateStarted => {
                self.updating = true;
            }
            OverviewMsg::UpdateDone => {
                self.updating = false;
            }
            OverviewMsg::UpdateFailed(_err) => {
                self.updating = false;
            }
        }
    }
}
