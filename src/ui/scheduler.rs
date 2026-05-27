use adw::prelude::*;
use relm4::prelude::*;

pub struct SchedulerModel {
    quick_enabled: bool,
    quick_freq: u32,
    quick_hour: u32,
    full_enabled: bool,
    full_freq: u32,
    full_hour: u32,
}

#[derive(Debug)]
pub enum SchedulerMsg {
    ToggleQuick(bool),
    ToggleFull(bool),
    QuickFreqChanged(u32),
    FullFreqChanged(u32),
    QuickHourChanged(f64),
    FullHourChanged(f64),
    SaveSchedule,
}

#[derive(Debug)]
pub enum SchedulerOutput {
    ShowToast(String),
}

#[relm4::component(pub)]
impl SimpleComponent for SchedulerModel {
    type Init = ();
    type Input = SchedulerMsg;
    type Output = SchedulerOutput;

    view! {
        #[root]
        gtk::ScrolledWindow {
            set_hexpand: true,
            set_vexpand: true,
            set_policy: (gtk::PolicyType::Never, gtk::PolicyType::Automatic),

            adw::Clamp {
                set_maximum_size: 700,
                set_margin_top: 24,
                set_margin_bottom: 24,
                set_margin_start: 24,
                set_margin_end: 24,

                gtk::Box {
                    set_orientation: gtk::Orientation::Vertical,
                    set_spacing: 20,

                    gtk::Label {
                        set_text: "Scheduled scans generate user-level systemd timer units.",
                        set_halign: gtk::Align::Start,
                        add_css_class: "caption",
                        add_css_class: "dim-label",
                    },

                    // ── Quick Scan schedule ────────────────────────────
                    adw::PreferencesGroup {
                        set_title: "Quick Scan Schedule",

                        adw::SwitchRow {
                            set_title: "Enable Scheduled Quick Scan",
                            #[watch]
                            set_active: model.quick_enabled,
                            connect_active_notify[sender] => move |row| {
                                sender.input(SchedulerMsg::ToggleQuick(row.is_active()));
                            }
                        },

                        adw::ComboRow {
                            set_title: "Frequency",
                            set_subtitle: "How often to run",
                            #[watch]
                            set_sensitive: model.quick_enabled,
                            set_model: Some(&gtk::StringList::new(&["Daily", "Weekly", "Monthly"])),
                            #[watch]
                            set_selected: model.quick_freq,
                            connect_selected_notify[sender] => move |row| {
                                sender.input(SchedulerMsg::QuickFreqChanged(row.selected()));
                            }
                        },

                        adw::SpinRow {
                            set_title: "Hour of Day (0–23)",
                            #[watch]
                            set_sensitive: model.quick_enabled,
                            set_adjustment: Some(&gtk::Adjustment::new(
                                model.quick_hour as f64, 0.0, 23.0, 1.0, 1.0, 0.0,
                            )),
                            #[watch]
                            set_value: model.quick_hour as f64,
                            connect_value_notify[sender] => move |row| {
                                sender.input(SchedulerMsg::QuickHourChanged(row.value()));
                            }
                        },
                    },

                    // ── Full Scan schedule ─────────────────────────────
                    adw::PreferencesGroup {
                        set_title: "Full System Scan Schedule",

                        adw::SwitchRow {
                            set_title: "Enable Scheduled Full Scan",
                            #[watch]
                            set_active: model.full_enabled,
                            connect_active_notify[sender] => move |row| {
                                sender.input(SchedulerMsg::ToggleFull(row.is_active()));
                            }
                        },

                        adw::ComboRow {
                            set_title: "Frequency",
                            #[watch]
                            set_sensitive: model.full_enabled,
                            set_model: Some(&gtk::StringList::new(&["Daily", "Weekly", "Monthly"])),
                            #[watch]
                            set_selected: model.full_freq,
                            connect_selected_notify[sender] => move |row| {
                                sender.input(SchedulerMsg::FullFreqChanged(row.selected()));
                            }
                        },

                        adw::SpinRow {
                            set_title: "Hour of Day (0–23)",
                            #[watch]
                            set_sensitive: model.full_enabled,
                            set_adjustment: Some(&gtk::Adjustment::new(
                                model.full_hour as f64, 0.0, 23.0, 1.0, 1.0, 0.0,
                            )),
                            #[watch]
                            set_value: model.full_hour as f64,
                            connect_value_notify[sender] => move |row| {
                                sender.input(SchedulerMsg::FullHourChanged(row.value()));
                            }
                        },
                    },

                    gtk::Button {
                        set_label: "Save Schedule",
                        set_halign: gtk::Align::End,
                        add_css_class: "suggested-action",
                        connect_clicked[sender] => move |_| {
                            sender.input(SchedulerMsg::SaveSchedule);
                        }
                    },
                }
            }
        }
    }

    fn init(_: Self::Init, _root: Self::Root, sender: ComponentSender<Self>) -> ComponentParts<Self> {
        let (quick, full) = crate::workers::scheduler::load_schedule();
        let model = SchedulerModel {
            quick_enabled: quick.is_some(),
            quick_freq: quick.map(|(f, _)| f).unwrap_or(0),
            quick_hour: quick.map(|(_, h)| h).unwrap_or(3),
            full_enabled: full.is_some(),
            full_freq: full.map(|(f, _)| f).unwrap_or(1),
            full_hour: full.map(|(_, h)| h).unwrap_or(2),
        };
        let widgets = view_output!();
        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>) {
        match msg {
            SchedulerMsg::ToggleQuick(on) => self.quick_enabled = on,
            SchedulerMsg::ToggleFull(on)  => self.full_enabled = on,
            SchedulerMsg::QuickFreqChanged(v) => {
                if v != self.quick_freq { self.quick_freq = v; }
            }
            SchedulerMsg::FullFreqChanged(v) => {
                if v != self.full_freq { self.full_freq = v; }
            }
            SchedulerMsg::QuickHourChanged(v) => {
                if v as u32 != self.quick_hour { self.quick_hour = v as u32; }
            }
            SchedulerMsg::FullHourChanged(v) => {
                if v as u32 != self.full_hour { self.full_hour = v as u32; }
            }
            SchedulerMsg::SaveSchedule => {
                let quick = self.quick_enabled.then_some((self.quick_freq, self.quick_hour));
                let full  = self.full_enabled.then_some((self.full_freq, self.full_hour));
                let sc = sender.clone();
                tokio::spawn(async move {
                    match crate::workers::scheduler::apply_schedule(quick, full).await {
                        Ok(()) => sc.output(SchedulerOutput::ShowToast("Schedule saved".into())).ok(),
                        Err(e) => sc.output(SchedulerOutput::ShowToast(format!("Schedule failed: {e}"))).ok(),
                    };
                });
            }
        }
    }
}
