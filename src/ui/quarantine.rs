use adw::prelude::*;
use relm4::prelude::*;

use crate::components::quarantine_db::{QuarantinedFile, QuarantineDb};

pub struct QuarantineModel {
    items: Vec<QuarantinedFile>,
    selected_idx: Option<usize>,
    list_box: Option<gtk::ListBox>,
    db: Option<QuarantineDb>,
}

#[derive(Debug)]
pub enum QuarantineMsg {
    Refresh,
    Select(Option<usize>),
    DeleteSelected,
    DeleteDone(i64),
    RestoreSelected,
    RestoreDone(i64),
    RestoreFailed(String),
    WhitelistSelected,
    WhitelistDone(i64),
    FileAdded(QuarantinedFile),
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
        let db = QuarantineDb::open().ok();
        let mut model = QuarantineModel {
            items: Vec::new(),
            selected_idx: None,
            list_box: None,
            db,
        };
        let widgets = view_output!();
        model.list_box = Some(widgets.list_box.clone());

        // Load existing quarantine entries on startup
        if let Some(db) = &model.db {
            if let Ok(files) = db.list_all() {
                model.items = files;
            }
        }
        model.rebuild_list();

        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>) {
        match msg {
            QuarantineMsg::Refresh => {
                if self.db.is_none() {
                    self.db = QuarantineDb::open().ok();
                }
                if let Some(db) = &self.db {
                    match db.list_all() {
                        Ok(files) => {
                            self.items = files;
                            self.selected_idx = None;
                            self.rebuild_list();
                        }
                        Err(e) => tracing::error!("Quarantine refresh error: {e}"),
                    }
                }
            }
            QuarantineMsg::Select(idx) => {
                self.selected_idx = idx;
            }
            QuarantineMsg::DeleteSelected => {
                if let Some(idx) = self.selected_idx {
                    if let Some(item) = self.items.get(idx).cloned() {
                        let qpath = item.quarantine_path.clone();
                        let db_id = item.id;
                        let sc = sender.clone();

                        tokio::spawn(async move {
                            if let Err(e) = crate::workers::quarantine::delete_quarantined(&qpath).await {
                                tracing::error!("Delete quarantined file: {e}");
                                // pkexec was cancelled or failed — leave UI unchanged
                                return;
                            }
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Ok(db) = QuarantineDb::open() {
                                    let _ = db.delete(db_id);
                                }
                            })
                            .await;
                            sc.input(QuarantineMsg::DeleteDone(db_id));
                        });
                    }
                }
            }
            QuarantineMsg::DeleteDone(id) => {
                self.items.retain(|item| item.id != id);
                self.selected_idx = None;
                self.rebuild_list();
            }
            QuarantineMsg::RestoreSelected => {
                if let Some(idx) = self.selected_idx {
                    if let Some(item) = self.items.get(idx).cloned() {
                        let qpath = item.quarantine_path.clone();
                        let orig_path = item.original_path.clone();
                        let db_id = item.id;
                        let sc = sender.clone();
                        tokio::spawn(async move {
                            if let Err(e) = crate::workers::quarantine::restore_quarantined(
                                &qpath, &orig_path,
                            )
                            .await
                            {
                                tracing::error!("Restore quarantined file: {e}");
                                sc.input(QuarantineMsg::RestoreFailed(e));
                                return;
                            }
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Ok(db) = QuarantineDb::open() {
                                    let _ = db.delete(db_id);
                                }
                            })
                            .await;
                            sc.input(QuarantineMsg::RestoreDone(db_id));
                        });
                    }
                }
            }
            QuarantineMsg::RestoreDone(id) => {
                self.items.retain(|item| item.id != id);
                self.selected_idx = None;
                self.rebuild_list();
            }
            QuarantineMsg::RestoreFailed(e) => {
                tracing::error!("Restore failed: {e}");
            }
            QuarantineMsg::WhitelistSelected => {
                if let Some(idx) = self.selected_idx {
                    if let Some(item) = self.items.get(idx).cloned() {
                        let qpath = item.quarantine_path.clone();
                        let sig_name = item.signature_name.clone();
                        let db_id = item.id;
                        let sc = sender.clone();
                        tokio::spawn(async move {
                            if let Err(e) = crate::workers::config_writer::whitelist_signature(&sig_name).await {
                                tracing::error!("Whitelist signature: {e}");
                                return;
                            }
                            // Delete the quarantined file even if it partially fails
                            if let Err(e) = crate::workers::quarantine::delete_quarantined(&qpath).await {
                                tracing::error!("Delete after whitelist: {e}");
                            }
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Ok(db) = QuarantineDb::open() {
                                    let _ = db.delete(db_id);
                                }
                            })
                            .await;
                            sc.input(QuarantineMsg::WhitelistDone(db_id));
                        });
                    }
                }
            }
            QuarantineMsg::WhitelistDone(id) => {
                self.items.retain(|item| item.id != id);
                self.selected_idx = None;
                self.rebuild_list();
            }
            QuarantineMsg::FileAdded(mut file) => {
                // Insert into DB to get the assigned id, then reload the full list
                if self.db.is_none() {
                    self.db = QuarantineDb::open().ok();
                }
                if let Some(db) = &self.db {
                    if db.insert(&file).is_ok() {
                        match db.list_all() {
                            Ok(files) => {
                                self.items = files;
                                self.rebuild_list();
                                return;
                            }
                            Err(e) => tracing::error!("Quarantine list after insert: {e}"),
                        }
                    }
                }
                // Fallback: prepend without a real DB id
                file.id = self.items.len() as i64 + 1;
                self.items.insert(0, file);
                self.rebuild_list();
            }
        }
    }
}

impl QuarantineModel {
    fn rebuild_list(&self) {
        let Some(lb) = &self.list_box else { return };

        while let Some(row) = lb.row_at_index(0) {
            lb.remove(&row);
        }

        for item in &self.items {
            let row = gtk::ListBoxRow::new();

            let box_ = gtk::Box::new(gtk::Orientation::Horizontal, 12);
            box_.set_margin_top(10);
            box_.set_margin_bottom(10);
            box_.set_margin_start(12);
            box_.set_margin_end(12);

            let label_box = gtk::Box::new(gtk::Orientation::Vertical, 3);
            label_box.set_hexpand(true);

            let sig_label = gtk::Label::new(Some(&item.signature_name));
            sig_label.set_halign(gtk::Align::Start);
            sig_label.add_css_class("heading");

            let path_label = gtk::Label::new(Some(&item.original_path.to_string_lossy()));
            path_label.set_halign(gtk::Align::Start);
            path_label.add_css_class("caption");
            path_label.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
            path_label.set_max_width_chars(70);

            let date_str = item.quarantined_at.format("%Y-%m-%d %H:%M").to_string();
            let date_label = gtk::Label::new(Some(&date_str));
            date_label.set_halign(gtk::Align::Start);
            date_label.add_css_class("caption");
            date_label.add_css_class("dim-label");

            label_box.append(&sig_label);
            label_box.append(&path_label);
            label_box.append(&date_label);
            box_.append(&label_box);

            row.set_child(Some(&box_));
            lb.append(&row);
        }
    }
}
