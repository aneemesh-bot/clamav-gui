use adw::prelude::*;
use relm4::prelude::*;

use crate::components::state::DaemonStatus;
use crate::workers::service_control::{ServiceAction, ServiceTarget};

pub struct RealTimeModel {
    enabled: bool,
    prevention_mode: bool,
    watch_paths: Vec<String>,
    exclude_paths: Vec<String>,
    watch_list: Option<gtk::ListBox>,
    exclude_list: Option<gtk::ListBox>,
}

#[derive(Debug)]
pub enum RealTimeMsg {
    Toggle(bool),
    TogglePrevention(bool),
    StatusChanged(DaemonStatus),
    AddWatchPath,
    WatchPathChosen(String),
    RemoveWatchPath(usize),
    AddExcludePath,
    ExcludePathChosen(String),
    RemoveExcludePath(usize),
    PathsLoaded { watch: Vec<String>, exclude: Vec<String> },
}

#[derive(Debug)]
pub enum RealTimeOutput {
    ServiceAction { target: ServiceTarget, action: ServiceAction },
    WriteOnAccessPaths { watch: Vec<String>, exclude: Vec<String> },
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

                        #[name = "watch_list"]
                        gtk::ListBox {
                            add_css_class: "boxed-list",
                            set_selection_mode: gtk::SelectionMode::None,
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

                        #[name = "exclude_list"]
                        gtk::ListBox {
                            add_css_class: "boxed-list",
                            set_selection_mode: gtk::SelectionMode::None,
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
        let mut model = RealTimeModel {
            enabled: false,
            prevention_mode: false,
            watch_paths: vec!["/home".into()],
            exclude_paths: vec!["/proc".into(), "/sys".into()],
            watch_list: None,
            exclude_list: None,
        };
        let widgets = view_output!();
        model.watch_list = Some(widgets.watch_list.clone());
        model.exclude_list = Some(widgets.exclude_list.clone());

        // Build initial rows
        model.rebuild_watch_list(&sender);
        model.rebuild_exclude_list(&sender);

        // Load actual paths from clamd.conf asynchronously
        let sc = sender.clone();
        tokio::spawn(async move {
            let content = tokio::fs::read_to_string("/etc/clamav/clamd.conf")
                .await
                .unwrap_or_default();
            let (watch, exclude) =
                crate::components::config_parser::parse_on_access_paths(&content);
            if !watch.is_empty() || !exclude.is_empty() {
                sc.input(RealTimeMsg::PathsLoaded { watch, exclude });
            }
        });

        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>) {
        match msg {
            RealTimeMsg::Toggle(on) => {
                if on == self.enabled {
                    return;
                }
                self.enabled = on;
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
            RealTimeMsg::PathsLoaded { watch, exclude } => {
                self.watch_paths = watch;
                self.exclude_paths = exclude;
                self.rebuild_watch_list(&sender);
                self.rebuild_exclude_list(&sender);
            }
            RealTimeMsg::AddWatchPath => {
                let parent = crate::app::ROOT_WINDOW.with(|rw| {
                    rw.borrow().as_ref().map(|w| w.clone().upcast::<gtk::Window>())
                });
                let dialog = gtk::FileDialog::new();
                dialog.set_title("Select Directory to Watch");
                dialog.set_modal(true);
                let sc = sender.clone();
                dialog.select_folder(
                    parent.as_ref(),
                    None::<&gtk::gio::Cancellable>,
                    move |result| {
                        if let Ok(file) = result {
                            if let Some(path) = file.path() {
                                sc.input(RealTimeMsg::WatchPathChosen(
                                    path.to_string_lossy().into_owned(),
                                ));
                            }
                        }
                    },
                );
            }
            RealTimeMsg::WatchPathChosen(path) => {
                if !self.watch_paths.contains(&path) {
                    self.watch_paths.push(path);
                    self.rebuild_watch_list(&sender);
                    sender
                        .output(RealTimeOutput::WriteOnAccessPaths {
                            watch: self.watch_paths.clone(),
                            exclude: self.exclude_paths.clone(),
                        })
                        .ok();
                }
            }
            RealTimeMsg::RemoveWatchPath(idx) => {
                if idx < self.watch_paths.len() {
                    self.watch_paths.remove(idx);
                    self.rebuild_watch_list(&sender);
                    sender
                        .output(RealTimeOutput::WriteOnAccessPaths {
                            watch: self.watch_paths.clone(),
                            exclude: self.exclude_paths.clone(),
                        })
                        .ok();
                }
            }
            RealTimeMsg::AddExcludePath => {
                let parent = crate::app::ROOT_WINDOW.with(|rw| {
                    rw.borrow().as_ref().map(|w| w.clone().upcast::<gtk::Window>())
                });
                let dialog = gtk::FileDialog::new();
                dialog.set_title("Select Directory to Exclude");
                dialog.set_modal(true);
                let sc = sender.clone();
                dialog.select_folder(
                    parent.as_ref(),
                    None::<&gtk::gio::Cancellable>,
                    move |result| {
                        if let Ok(file) = result {
                            if let Some(path) = file.path() {
                                sc.input(RealTimeMsg::ExcludePathChosen(
                                    path.to_string_lossy().into_owned(),
                                ));
                            }
                        }
                    },
                );
            }
            RealTimeMsg::ExcludePathChosen(path) => {
                if !self.exclude_paths.contains(&path) {
                    self.exclude_paths.push(path);
                    self.rebuild_exclude_list(&sender);
                    sender
                        .output(RealTimeOutput::WriteOnAccessPaths {
                            watch: self.watch_paths.clone(),
                            exclude: self.exclude_paths.clone(),
                        })
                        .ok();
                }
            }
            RealTimeMsg::RemoveExcludePath(idx) => {
                if idx < self.exclude_paths.len() {
                    self.exclude_paths.remove(idx);
                    self.rebuild_exclude_list(&sender);
                    sender
                        .output(RealTimeOutput::WriteOnAccessPaths {
                            watch: self.watch_paths.clone(),
                            exclude: self.exclude_paths.clone(),
                        })
                        .ok();
                }
            }
        }
    }
}

impl RealTimeModel {
    fn rebuild_watch_list(&self, sender: &ComponentSender<Self>) {
        let Some(lb) = &self.watch_list else { return };
        while let Some(row) = lb.row_at_index(0) {
            lb.remove(&row);
        }
        for (idx, path) in self.watch_paths.iter().enumerate() {
            let row = self.make_path_row(path, idx, true, sender);
            lb.append(&row);
        }
    }

    fn rebuild_exclude_list(&self, sender: &ComponentSender<Self>) {
        let Some(lb) = &self.exclude_list else { return };
        while let Some(row) = lb.row_at_index(0) {
            lb.remove(&row);
        }
        for (idx, path) in self.exclude_paths.iter().enumerate() {
            let row = self.make_path_row(path, idx, false, sender);
            lb.append(&row);
        }
    }

    fn make_path_row(
        &self,
        path: &str,
        idx: usize,
        is_watch: bool,
        sender: &ComponentSender<Self>,
    ) -> gtk::ListBoxRow {
        let row = gtk::ListBoxRow::new();
        let box_ = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        box_.set_margin_top(10);
        box_.set_margin_bottom(10);
        box_.set_margin_start(12);
        box_.set_margin_end(8);

        let label = gtk::Label::new(Some(path));
        label.set_halign(gtk::Align::Start);
        label.set_hexpand(true);
        label.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
        label.set_max_width_chars(60);

        let remove_btn = gtk::Button::new();
        remove_btn.set_icon_name("list-remove-symbolic");
        remove_btn.set_valign(gtk::Align::Center);
        remove_btn.add_css_class("flat");
        let sc = sender.clone();
        remove_btn.connect_clicked(move |_| {
            if is_watch {
                sc.input(RealTimeMsg::RemoveWatchPath(idx));
            } else {
                sc.input(RealTimeMsg::RemoveExcludePath(idx));
            }
        });

        box_.append(&label);
        box_.append(&remove_btn);
        row.set_child(Some(&box_));
        row
    }
}
