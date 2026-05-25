use adw::prelude::*;
use relm4::prelude::*;

use crate::components::quarantine_db::QuarantinedFile;

pub struct QuarantineModel {
    items: Vec<QuarantinedFile>,
    selected_idx: Option<usize>,
}

#[derive(Debug)]
pub enum QuarantineMsg {
    Refresh,
    Select(Option<usize>),
    DeleteSelected,
    RestoreSelected,
    WhitelistSelected,
}

#[relm4::component(pub)]
impl SimpleComponent for QuarantineModel {
    type Init = ();
    type Input = QuarantineMsg;
    type Output = ();

    view! {
        #[root]
        gtk::Box {
            set_orientation: gtk::Orientation::Vertical,
            set_hexpand: true,
            set_vexpand: true,
            set_margin_all: 24,
            set_spacing: 16,

            // ── Toolbar ────────────────────────────────────────────────
            gtk::Box {
                set_orientation: gtk::Orientation::Horizontal,
                set_spacing: 8,

                gtk::Button {
                    set_icon_name: "view-refresh-symbolic",
                    set_tooltip_text: Some("Refresh"),
                    connect_clicked[sender] => move |_| {
                        sender.input(QuarantineMsg::Refresh);
                    }
                },

                gtk::Separator { set_orientation: gtk::Orientation::Vertical },

                gtk::Button {
                    set_label: "Restore",
                    #[watch]
                    set_sensitive: model.selected_idx.is_some(),
                    connect_clicked[sender] => move |_| {
                        sender.input(QuarantineMsg::RestoreSelected);
                    }
                },

                gtk::Button {
                    set_label: "Whitelist",
                    #[watch]
                    set_sensitive: model.selected_idx.is_some(),
                    connect_clicked[sender] => move |_| {
                        sender.input(QuarantineMsg::WhitelistSelected);
                    }
                },

                gtk::Button {
                    set_label: "Delete",
                    add_css_class: "destructive-action",
                    #[watch]
                    set_sensitive: model.selected_idx.is_some(),
                    connect_clicked[sender] => move |_| {
                        sender.input(QuarantineMsg::DeleteSelected);
                    }
                },
            },

            // ── File list ──────────────────────────────────────────────
            gtk::ScrolledWindow {
                set_vexpand: true,
                set_hexpand: true,
                #[watch]
                set_visible: !model.items.is_empty(),

                #[name = "list_box"]
                gtk::ListBox {
                    set_selection_mode: gtk::SelectionMode::Single,
                    add_css_class: "boxed-list",

                    connect_row_selected[sender] => move |_, row| {
                        let idx = row.map(|r| r.index() as usize);
                        sender.input(QuarantineMsg::Select(idx));
                    }
                }
            },

            // ── Empty state ────────────────────────────────────────────
            adw::StatusPage {
                set_icon_name: Some("security-high-symbolic"),
                set_title: "Quarantine is Empty",
                set_description: Some("No threats have been isolated."),
                set_vexpand: true,
                #[watch]
                set_visible: model.items.is_empty(),
            }
        }
    }

    fn init(_: Self::Init, _root: Self::Root, sender: ComponentSender<Self>) -> ComponentParts<Self> {
        let model = QuarantineModel {
            items: Vec::new(),
            selected_idx: None,
        };
        let widgets = view_output!();
        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, _sender: ComponentSender<Self>) {
        match msg {
            QuarantineMsg::Refresh => {
                // TODO Phase 4: load from rusqlite quarantine.db
                tracing::info!("Quarantine refresh: TODO Phase 4");
            }
            QuarantineMsg::Select(idx) => {
                self.selected_idx = idx;
            }
            QuarantineMsg::DeleteSelected => {
                if let Some(idx) = self.selected_idx {
                    if idx < self.items.len() {
                        tracing::info!("Deleting: {}", self.items[idx].original_path.display());
                        // TODO Phase 4: D-Bus call → delete → remove from DB
                        self.items.remove(idx);
                        self.selected_idx = None;
                    }
                }
            }
            QuarantineMsg::RestoreSelected => {
                tracing::info!("Restore: TODO Phase 4");
            }
            QuarantineMsg::WhitelistSelected => {
                tracing::info!("Whitelist: TODO Phase 4");
            }
        }
    }
}
