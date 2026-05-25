use adw::prelude::*;
use relm4::prelude::*;

use crate::workers::setup::SetupStatus;

pub struct SetupModel {
    checking: bool,
    status: Option<SetupStatus>,
}

#[derive(Debug)]
pub enum SetupMsg {
    StartCheck,
    CheckResult(SetupStatus),
    Proceed,
}

#[derive(Debug)]
pub enum SetupOutput {
    Proceed,
}

#[relm4::component(pub)]
impl SimpleComponent for SetupModel {
    type Init = ();
    type Input = SetupMsg;
    type Output = SetupOutput;

    view! {
        #[root]
        gtk::Box {
            set_orientation: gtk::Orientation::Vertical,
            set_hexpand: true,
            set_vexpand: true,
            set_halign: gtk::Align::Center,
            set_valign: gtk::Align::Center,
            set_spacing: 24,
            set_margin_top: 48,
            set_margin_bottom: 48,
            set_margin_start: 48,
            set_margin_end: 48,

            gtk::Image {
                set_icon_name: Some("security-medium-symbolic"),
                set_pixel_size: 96,
            },

            gtk::Label {
                set_text: "Welcome to ClamAV",
                add_css_class: "title-1",
            },

            gtk::Label {
                set_text: "Checking for ClamAV installation…",
                add_css_class: "body",
                set_halign: gtk::Align::Center,
            },

            // Checking spinner
            gtk::Spinner {
                #[watch]
                set_spinning: model.checking,
                #[watch]
                set_visible: model.checking,
            },

            // Results box — visible once check is done
            gtk::Box {
                set_orientation: gtk::Orientation::Vertical,
                set_spacing: 8,
                #[watch]
                set_visible: model.status.is_some(),

                gtk::Frame {
                    gtk::Box {
                        set_orientation: gtk::Orientation::Vertical,
                        set_spacing: 6,
                        set_margin_top: 16,
                        set_margin_bottom: 16,
                        set_margin_start: 16,
                        set_margin_end: 16,

                        gtk::Box {
                            set_orientation: gtk::Orientation::Horizontal,
                            set_spacing: 12,
                            gtk::Image {
                                #[watch]
                                set_icon_name: Some(if model.status.as_ref().map(|s| s.clamd).unwrap_or(false) {
                                    "emblem-ok-symbolic"
                                } else {
                                    "dialog-error-symbolic"
                                }),
                            },
                            gtk::Label {
                                set_text: "clamd — Scanner Daemon",
                                set_hexpand: true,
                                set_halign: gtk::Align::Start,
                            },
                        },
                        gtk::Box {
                            set_orientation: gtk::Orientation::Horizontal,
                            set_spacing: 12,
                            gtk::Image {
                                #[watch]
                                set_icon_name: Some(if model.status.as_ref().map(|s| s.clamdscan).unwrap_or(false) {
                                    "emblem-ok-symbolic"
                                } else {
                                    "dialog-error-symbolic"
                                }),
                            },
                            gtk::Label {
                                set_text: "clamdscan — Scanner Client",
                                set_hexpand: true,
                                set_halign: gtk::Align::Start,
                            },
                        },
                        gtk::Box {
                            set_orientation: gtk::Orientation::Horizontal,
                            set_spacing: 12,
                            gtk::Image {
                                #[watch]
                                set_icon_name: Some(if model.status.as_ref().map(|s| s.freshclam).unwrap_or(false) {
                                    "emblem-ok-symbolic"
                                } else {
                                    "dialog-error-symbolic"
                                }),
                            },
                            gtk::Label {
                                set_text: "freshclam — Signature Updater",
                                set_hexpand: true,
                                set_halign: gtk::Align::Start,
                            },
                        },
                    }
                },

                // Not-found install hint
                gtk::Box {
                    set_orientation: gtk::Orientation::Vertical,
                    set_spacing: 4,
                    #[watch]
                    set_visible: model.status.as_ref().map(|s| !s.ready()).unwrap_or(false),

                    gtk::Label {
                        set_text: "ClamAV is not installed. Install it with your package manager:",
                        add_css_class: "caption",
                        set_halign: gtk::Align::Center,
                        set_wrap: true,
                    },
                    gtk::Label {
                        set_text: "  Arch: sudo pacman -S clamav\n  Debian/Ubuntu: sudo apt install clamav clamav-daemon\n  Fedora/RHEL: sudo dnf install clamav clamd",
                        add_css_class: "monospace",
                        set_halign: gtk::Align::Start,
                        set_selectable: true,
                    },
                },
            },

            // Action buttons
            gtk::Box {
                set_orientation: gtk::Orientation::Horizontal,
                set_spacing: 12,
                set_halign: gtk::Align::Center,

                gtk::Button {
                    set_label: "Retry Detection",
                    #[watch]
                    set_visible: model.status.as_ref().map(|s| !s.ready()).unwrap_or(false),
                    connect_clicked[sender] => move |_| {
                        sender.input(SetupMsg::StartCheck);
                    }
                },

                gtk::Button {
                    set_label: "Launch ClamAV",
                    add_css_class: "suggested-action",
                    add_css_class: "pill",
                    #[watch]
                    set_sensitive: model.status.as_ref().map(|s| s.ready()).unwrap_or(false),
                    #[watch]
                    set_visible: !model.checking,
                    connect_clicked[sender] => move |_| {
                        sender.input(SetupMsg::Proceed);
                    }
                },
            },
        }
    }

    fn init(_: Self::Init, _root: Self::Root, sender: ComponentSender<Self>) -> ComponentParts<Self> {
        let model = SetupModel { checking: true, status: None };
        let widgets = view_output!();
        sender.input(SetupMsg::StartCheck);
        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>) {
        match msg {
            SetupMsg::StartCheck => {
                self.checking = true;
                self.status = None;
                let task_sender = sender.clone();
                tokio::spawn(async move {
                    let result = crate::workers::setup::check().await;
                    task_sender.input(SetupMsg::CheckResult(result));
                });
            }
            SetupMsg::CheckResult(s) => {
                let ready = s.ready();
                self.status = Some(s);
                self.checking = false;
                if ready {
                    sender.output(SetupOutput::Proceed).ok();
                }
            }
            SetupMsg::Proceed => {
                sender.output(SetupOutput::Proceed).ok();
            }
        }
    }
}
