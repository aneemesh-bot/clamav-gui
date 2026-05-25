use adw::prelude::*;
use relm4::prelude::*;

use crate::components::state::{DaemonStatus, SystemStatus};
use crate::workers::service_control::{ServiceAction, ServiceTarget};

#[derive(Debug, Clone, Default)]
pub struct ServiceOps {
    pub clamd: bool,
    pub clamonacc: bool,
    pub freshclam: bool,
}

impl ServiceOps {
    pub fn get(&self, target: &ServiceTarget) -> bool {
        match target {
            ServiceTarget::Clamd => self.clamd,
            ServiceTarget::Clamonacc => self.clamonacc,
            ServiceTarget::Freshclam => self.freshclam,
        }
    }

    pub fn set(&mut self, target: &ServiceTarget, val: bool) {
        match target {
            ServiceTarget::Clamd => self.clamd = val,
            ServiceTarget::Clamonacc => self.clamonacc = val,
            ServiceTarget::Freshclam => self.freshclam = val,
        }
    }
}

pub struct SecurityModel {
    status: SystemStatus,
    ops: ServiceOps,
}

#[derive(Debug)]
pub enum SecurityMsg {
    StatusChanged(SystemStatus),
    RequestService { target: ServiceTarget, action: ServiceAction },
    ServiceOpStarted(ServiceTarget),
    ServiceOpDone(ServiceTarget),
    ServiceOpFailed(ServiceTarget, String),
}

#[derive(Debug)]
pub enum SecurityOutput {
    ServiceAction { target: ServiceTarget, action: ServiceAction },
    ShowToast(String),
}

fn daemon_row_label(status: &DaemonStatus) -> &'static str {
    match status {
        DaemonStatus::Running => "Running",
        DaemonStatus::Stopped => "Stopped",
        DaemonStatus::Unknown => "Unknown",
        DaemonStatus::Error(_) => "Error",
    }
}

fn daemon_icon(status: &DaemonStatus) -> &'static str {
    match status {
        DaemonStatus::Running => "emblem-ok-symbolic",
        DaemonStatus::Stopped => "process-stop-symbolic",
        DaemonStatus::Unknown => "dialog-question-symbolic",
        DaemonStatus::Error(_) => "dialog-error-symbolic",
    }
}

#[relm4::component(pub)]
impl SimpleComponent for SecurityModel {
    type Init = ();
    type Input = SecurityMsg;
    type Output = SecurityOutput;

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

                    // ── Health banner ──────────────────────────────────────
                    adw::StatusPage {
                        #[watch]
                        set_icon_name: Some(model.status.health_icon()),
                        #[watch]
                        set_title: model.status.health_label(),
                        #[watch]
                        set_description: Some(model.status.health_description()),
                        set_vexpand: false,
                    },

                    // ── Service controls ───────────────────────────────────
                    adw::PreferencesGroup {
                        set_title: "Service Control",
                        set_description: Some("Use pkexec to start, stop, or restart ClamAV services."),

                        // Clamd row
                        adw::ActionRow {
                            set_title: "Scanner Daemon (clamd)",
                            #[watch]
                            set_subtitle: daemon_row_label(&model.status.clamd),
                            add_prefix = &gtk::Image {
                                #[watch]
                                set_icon_name: Some(daemon_icon(&model.status.clamd)),
                            },
                            add_suffix = &gtk::Box {
                                set_orientation: gtk::Orientation::Horizontal,
                                set_spacing: 6,
                                set_valign: gtk::Align::Center,

                                gtk::Button {
                                    set_label: "Start",
                                    add_css_class: "flat",
                                    #[watch]
                                    set_sensitive: !model.ops.clamd && !matches!(model.status.clamd, DaemonStatus::Running),
                                    connect_clicked[sender] => move |_| {
                                        sender.input(SecurityMsg::RequestService {
                                            target: ServiceTarget::Clamd,
                                            action: ServiceAction::Start,
                                        });
                                    }
                                },
                                gtk::Button {
                                    set_label: "Stop",
                                    add_css_class: "flat",
                                    #[watch]
                                    set_sensitive: !model.ops.clamd && matches!(model.status.clamd, DaemonStatus::Running),
                                    connect_clicked[sender] => move |_| {
                                        sender.input(SecurityMsg::RequestService {
                                            target: ServiceTarget::Clamd,
                                            action: ServiceAction::Stop,
                                        });
                                    }
                                },
                                gtk::Button {
                                    set_label: "Restart",
                                    add_css_class: "flat",
                                    #[watch]
                                    set_sensitive: !model.ops.clamd,
                                    connect_clicked[sender] => move |_| {
                                        sender.input(SecurityMsg::RequestService {
                                            target: ServiceTarget::Clamd,
                                            action: ServiceAction::Restart,
                                        });
                                    }
                                },
                                gtk::Spinner {
                                    #[watch]
                                    set_spinning: model.ops.clamd,
                                    #[watch]
                                    set_visible: model.ops.clamd,
                                },
                            },
                        },

                        // Clamonacc row
                        adw::ActionRow {
                            set_title: "Real-Time Protection (clamonacc)",
                            #[watch]
                            set_subtitle: daemon_row_label(&model.status.clamonacc),
                            add_prefix = &gtk::Image {
                                #[watch]
                                set_icon_name: Some(daemon_icon(&model.status.clamonacc)),
                            },
                            add_suffix = &gtk::Box {
                                set_orientation: gtk::Orientation::Horizontal,
                                set_spacing: 6,
                                set_valign: gtk::Align::Center,

                                gtk::Button {
                                    set_label: "Start",
                                    add_css_class: "flat",
                                    #[watch]
                                    set_sensitive: !model.ops.clamonacc && !matches!(model.status.clamonacc, DaemonStatus::Running),
                                    connect_clicked[sender] => move |_| {
                                        sender.input(SecurityMsg::RequestService {
                                            target: ServiceTarget::Clamonacc,
                                            action: ServiceAction::Start,
                                        });
                                    }
                                },
                                gtk::Button {
                                    set_label: "Stop",
                                    add_css_class: "flat",
                                    #[watch]
                                    set_sensitive: !model.ops.clamonacc && matches!(model.status.clamonacc, DaemonStatus::Running),
                                    connect_clicked[sender] => move |_| {
                                        sender.input(SecurityMsg::RequestService {
                                            target: ServiceTarget::Clamonacc,
                                            action: ServiceAction::Stop,
                                        });
                                    }
                                },
                                gtk::Button {
                                    set_label: "Restart",
                                    add_css_class: "flat",
                                    #[watch]
                                    set_sensitive: !model.ops.clamonacc,
                                    connect_clicked[sender] => move |_| {
                                        sender.input(SecurityMsg::RequestService {
                                            target: ServiceTarget::Clamonacc,
                                            action: ServiceAction::Restart,
                                        });
                                    }
                                },
                                gtk::Spinner {
                                    #[watch]
                                    set_spinning: model.ops.clamonacc,
                                    #[watch]
                                    set_visible: model.ops.clamonacc,
                                },
                            },
                        },

                        // Freshclam row
                        adw::ActionRow {
                            set_title: "Signature Updater (freshclam)",
                            #[watch]
                            set_subtitle: daemon_row_label(&model.status.freshclam),
                            add_prefix = &gtk::Image {
                                #[watch]
                                set_icon_name: Some(daemon_icon(&model.status.freshclam)),
                            },
                            add_suffix = &gtk::Box {
                                set_orientation: gtk::Orientation::Horizontal,
                                set_spacing: 6,
                                set_valign: gtk::Align::Center,

                                gtk::Button {
                                    set_label: "Start",
                                    add_css_class: "flat",
                                    #[watch]
                                    set_sensitive: !model.ops.freshclam && !matches!(model.status.freshclam, DaemonStatus::Running),
                                    connect_clicked[sender] => move |_| {
                                        sender.input(SecurityMsg::RequestService {
                                            target: ServiceTarget::Freshclam,
                                            action: ServiceAction::Start,
                                        });
                                    }
                                },
                                gtk::Button {
                                    set_label: "Stop",
                                    add_css_class: "flat",
                                    #[watch]
                                    set_sensitive: !model.ops.freshclam && matches!(model.status.freshclam, DaemonStatus::Running),
                                    connect_clicked[sender] => move |_| {
                                        sender.input(SecurityMsg::RequestService {
                                            target: ServiceTarget::Freshclam,
                                            action: ServiceAction::Stop,
                                        });
                                    }
                                },
                                gtk::Button {
                                    set_label: "Restart",
                                    add_css_class: "flat",
                                    #[watch]
                                    set_sensitive: !model.ops.freshclam,
                                    connect_clicked[sender] => move |_| {
                                        sender.input(SecurityMsg::RequestService {
                                            target: ServiceTarget::Freshclam,
                                            action: ServiceAction::Restart,
                                        });
                                    }
                                },
                                gtk::Spinner {
                                    #[watch]
                                    set_spinning: model.ops.freshclam,
                                    #[watch]
                                    set_visible: model.ops.freshclam,
                                },
                            },
                        },
                    },

                    // ── Recommendations ────────────────────────────────────
                    adw::PreferencesGroup {
                        set_title: "Recommendations",
                        #[watch]
                        set_visible: !matches!(model.status.health, crate::components::state::HealthStatus::Secure),

                        adw::ActionRow {
                            set_title: "Start clamd to enable scanning",
                            set_subtitle: "The scanner daemon must be running to perform any scans.",
                            #[watch]
                            set_visible: !matches!(model.status.clamd, DaemonStatus::Running),
                            add_prefix = &gtk::Image {
                                set_icon_name: Some("dialog-warning-symbolic"),
                            },
                        },
                        adw::ActionRow {
                            set_title: "Start clamonacc for real-time protection",
                            set_subtitle: "On-access scanning requires the clamonacc daemon.",
                            #[watch]
                            set_visible: !matches!(model.status.clamonacc, DaemonStatus::Running),
                            add_prefix = &gtk::Image {
                                set_icon_name: Some("dialog-warning-symbolic"),
                            },
                        },
                        adw::ActionRow {
                            set_title: "Enable freshclam for automatic updates",
                            set_subtitle: "Keep your signature database current.",
                            #[watch]
                            set_visible: !matches!(model.status.freshclam, DaemonStatus::Running),
                            add_prefix = &gtk::Image {
                                set_icon_name: Some("dialog-information-symbolic"),
                            },
                        },
                    },
                }
            }
        }
    }

    fn init(_: Self::Init, _root: Self::Root, sender: ComponentSender<Self>) -> ComponentParts<Self> {
        let model = SecurityModel {
            status: SystemStatus::default(),
            ops: ServiceOps::default(),
        };
        let widgets = view_output!();
        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>) {
        match msg {
            SecurityMsg::StatusChanged(s) => {
                self.status = s;
            }
            SecurityMsg::RequestService { target, action } => {
                if self.ops.get(&target) {
                    return; // already in progress
                }
                self.ops.set(&target, true);
                sender.output(SecurityOutput::ServiceAction { target, action }).ok();
            }
            SecurityMsg::ServiceOpStarted(target) => {
                self.ops.set(&target, true);
            }
            SecurityMsg::ServiceOpDone(target) => {
                self.ops.set(&target, false);
            }
            SecurityMsg::ServiceOpFailed(target, err) => {
                self.ops.set(&target, false);
                sender.output(SecurityOutput::ShowToast(err)).ok();
            }
        }
    }
}
