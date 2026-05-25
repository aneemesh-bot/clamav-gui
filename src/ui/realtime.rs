use adw::prelude::*;
use relm4::prelude::*;

use crate::components::state::DaemonStatus;
use crate::workers::service_control::{ServiceAction, ServiceTarget};

pub struct RealTimeModel {
    enabled: bool,
    prevention_mode: bool,
    watch_paths: Vec<String>,
    exclude_paths: Vec<String>,
}

#[derive(Debug)]
pub enum RealTimeMsg {
    Toggle(bool),
    TogglePrevention(bool),
    /// Authoritative update from the 30-second status poller.
    StatusChanged(DaemonStatus),
    AddWatchPath,
    RemoveWatchPath(usize),
    AddExcludePath,
    RemoveExcludePath(usize),
}

#[derive(Debug)]
pub enum RealTimeOutput {
    /// User toggled the switch — request a start/stop via pkexec.
    ServiceAction { target: ServiceTarget, action: ServiceAction },
}

#[relm4::component(pub)]
impl SimpleComponent for RealTimeModel {
    type Init = ();
    type Input = RealTimeMsg;
    type Output = RealTimeOutput;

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

                    // ── Master toggle ──────────────────────────────────
                    adw::PreferencesGroup {
                        set_title: "On-Access Scanning (clamonacc)",
                        set_description: Some("Monitors filesystem events via Linux Fanotify. Requires elevated privileges."),

                        adw::SwitchRow {
                            set_title: "Enable Real-Time Protection",
                            set_subtitle: "Start/stop the clamonacc daemon",
                            #[watch]
                            set_active: model.enabled,
                            connect_active_notify[sender] => move |row| {
                                sender.input(RealTimeMsg::Toggle(row.is_active()));
                            }
                        },

                        adw::SwitchRow {
                            set_title: "Prevention Mode",
                            set_subtitle: "Block access to infected files (OnAccessPrevention)",
                            #[watch]
                            set_active: model.prevention_mode,
                            #[watch]
                            set_sensitive: model.enabled,
                            connect_active_notify[sender] => move |row| {
                                sender.input(RealTimeMsg::TogglePrevention(row.is_active()));
                            }
                        },
                    },

                    // ── Watch paths ────────────────────────────────────
                    adw::PreferencesGroup {
                        set_title: "Watched Directories",
                        set_description: Some("OnAccessIncludePath — directories monitored for changes."),

                        adw::ActionRow {
                            set_title: "/home",
                            set_subtitle: "User home directories",
                            set_activatable: false,
                            add_suffix = &gtk::Button {
                                set_icon_name: "list-remove-symbolic",
                                set_valign: gtk::Align::Center,
                                add_css_class: "flat",
                                connect_clicked[sender] => move |_| {
                                    sender.input(RealTimeMsg::RemoveWatchPath(0));
                                }
                            }
                        },

                        adw::ActionRow {
                            set_title: "Add Directory…",
                            set_activatable: true,
                            add_prefix = &gtk::Image {
                                set_icon_name: Some("list-add-symbolic"),
                            },
                            connect_activated[sender] => move |_| {
                                sender.input(RealTimeMsg::AddWatchPath);
                            }
                        },
                    },

                    // ── Exclude paths ──────────────────────────────────
                    adw::PreferencesGroup {
                        set_title: "Excluded Directories",
                        set_description: Some("OnAccessExcludePath — directories exempt from scanning."),

                        adw::ActionRow {
                            set_title: "/proc",
                            set_subtitle: "Kernel process filesystem",
                            set_activatable: false,
                            add_suffix = &gtk::Button {
                                set_icon_name: "list-remove-symbolic",
                                set_valign: gtk::Align::Center,
                                add_css_class: "flat",
                                connect_clicked[sender] => move |_| {
                                    sender.input(RealTimeMsg::RemoveExcludePath(0));
                                }
                            }
                        },
                        adw::ActionRow {
                            set_title: "/sys",
                            set_subtitle: "Kernel sysfs",
                            set_activatable: false,
                            add_suffix = &gtk::Button {
                                set_icon_name: "list-remove-symbolic",
                                set_valign: gtk::Align::Center,
                                add_css_class: "flat",
                                connect_clicked[sender] => move |_| {
                                    sender.input(RealTimeMsg::RemoveExcludePath(1));
                                }
                            }
                        },

                        adw::ActionRow {
                            set_title: "Add Exclusion…",
                            set_activatable: true,
                            add_prefix = &gtk::Image {
                                set_icon_name: Some("list-add-symbolic"),
                            },
                            connect_activated[sender] => move |_| {
                                sender.input(RealTimeMsg::AddExcludePath);
                            }
                        },
                    },
                }
            }
        }
    }

    fn init(_: Self::Init, _root: Self::Root, sender: ComponentSender<Self>) -> ComponentParts<Self> {
        let model = RealTimeModel {
            enabled: false,
            prevention_mode: false,
            watch_paths: vec!["/home".into()],
            exclude_paths: vec!["/proc".into(), "/sys".into()],
        };
        let widgets = view_output!();
        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>) {
        match msg {
            RealTimeMsg::Toggle(on) => {
                // Guard: when #[watch] calls set_active() and the value changes, GTK fires
                // notify::active and echoes this message back.  If the requested state already
                // matches the model we skip the service action to avoid spurious start/stop.
                if on == self.enabled {
                    return;
                }
                self.enabled = on; // Optimistic: flip now; StatusChanged will correct if it fails.
                let action = if on { ServiceAction::Start } else { ServiceAction::Stop };
                sender
                    .output(RealTimeOutput::ServiceAction {
                        target: ServiceTarget::Clamonacc,
                        action,
                    })
                    .ok();
            }
            RealTimeMsg::StatusChanged(s) => {
                self.enabled = matches!(s, DaemonStatus::Running);
            }
            RealTimeMsg::TogglePrevention(on) => {
                self.prevention_mode = on;
            }
            RealTimeMsg::AddWatchPath => {
                tracing::info!("Add watch path: TODO Phase 5");
            }
            RealTimeMsg::RemoveWatchPath(idx) => {
                if idx < self.watch_paths.len() {
                    self.watch_paths.remove(idx);
                }
            }
            RealTimeMsg::AddExcludePath => {
                tracing::info!("Add exclude path: TODO Phase 5");
            }
            RealTimeMsg::RemoveExcludePath(idx) => {
                if idx < self.exclude_paths.len() {
                    self.exclude_paths.remove(idx);
                }
            }
        }
    }
}
