use adw::prelude::*;
use relm4::prelude::*;

use crate::components::quarantine_db::QuarantinedFile;
use crate::components::state::SystemStatus;
use crate::workers::service_control::{ServiceAction, ServiceTarget};
use crate::components::config_parser::ClamdConfig;
use crate::ui::{
    logs::LogsModel,
    overview::{OverviewModel, OverviewMsg, OverviewOutput},
    quarantine::{QuarantineModel, QuarantineMsg},
    realtime::{RealTimeModel, RealTimeMsg, RealTimeOutput},
    scanner::{ScannerModel, ScannerMsg, ScannerOutput},
    scheduler::SchedulerModel,
    security::{SecurityModel, SecurityMsg, SecurityOutput},
    settings::{SettingsModel, SettingsOutput},
    setup::{SetupModel, SetupOutput},
};

#[derive(Debug, Clone, PartialEq)]
pub enum NavItem {
    Overview,
    Security,
    Scanner,
    RealTime,
    Quarantine,
    Scheduler,
    Settings,
    Logs,
}

impl NavItem {
    fn label(&self) -> &'static str {
        match self {
            NavItem::Overview => "Overview",
            NavItem::Security => "Security Status",
            NavItem::Scanner => "Scanner",
            NavItem::RealTime => "Real-Time Protection",
            NavItem::Quarantine => "Quarantine",
            NavItem::Scheduler => "Scheduler",
            NavItem::Settings => "Settings",
            NavItem::Logs => "Logs",
        }
    }

    fn icon(&self) -> &'static str {
        match self {
            NavItem::Overview => "security-medium-symbolic",
            NavItem::Security => "security-low-symbolic",
            NavItem::Scanner => "folder-saved-search-symbolic",
            NavItem::RealTime => "security-high-symbolic",
            NavItem::Quarantine => "emblem-important-symbolic",
            NavItem::Scheduler => "appointment-new-symbolic",
            NavItem::Settings => "preferences-system-symbolic",
            NavItem::Logs => "text-x-generic-symbolic",
        }
    }

    fn stack_name(&self) -> &'static str {
        match self {
            NavItem::Overview => "overview",
            NavItem::Security => "security",
            NavItem::Scanner => "scanner",
            NavItem::RealTime => "realtime",
            NavItem::Quarantine => "quarantine",
            NavItem::Scheduler => "scheduler",
            NavItem::Settings => "settings",
            NavItem::Logs => "logs",
        }
    }

    fn all() -> &'static [NavItem] {
        &[
            NavItem::Overview,
            NavItem::Security,
            NavItem::Scanner,
            NavItem::RealTime,
            NavItem::Quarantine,
            NavItem::Scheduler,
            NavItem::Settings,
            NavItem::Logs,
        ]
    }
}

pub struct AppModel {
    current_view: NavItem,
    system_status: SystemStatus,
    setup_done: bool,
    toast_overlay: Option<adw::ToastOverlay>,
    /// System-bus connection to the privileged daemon (None when daemon is absent).
    daemon_conn: Option<zbus::Connection>,
    overview: Controller<OverviewModel>,
    security: Controller<SecurityModel>,
    scanner: Controller<ScannerModel>,
    realtime: Controller<RealTimeModel>,
    quarantine: Controller<QuarantineModel>,
    scheduler: Controller<SchedulerModel>,
    settings: Controller<SettingsModel>,
    logs: Controller<LogsModel>,
    setup: Controller<SetupModel>,
}

#[derive(Debug)]
pub enum AppMsg {
    Navigate(NavItem),
    StatusUpdate(SystemStatus),
    StartQuickScan,
    SetupDone,
    TriggerFreshclam,
    FreshclamDone,
    FreshclamFailed(String),
    ServiceControl { target: ServiceTarget, action: ServiceAction },
    ServiceOpDone(ServiceTarget),
    ServiceOpFailed(ServiceTarget, String),
    ShowToast(String),
    FileQuarantined(QuarantinedFile),
    ScanComplete { files: u64, threats: u64, duration: String },
    DaemonConnected(zbus::Connection),
    SaveClamdConf(ClamdConfig),
    SaveFreshclamConf {
        checks_per_day: u32,
        mirror: String,
        proxy_host: String,
        proxy_port: u16,
    },
    WriteOnAccessPaths {
        watch: Vec<String>,
        exclude: Vec<String>,
    },
}

#[relm4::component(pub)]
impl SimpleComponent for AppModel {
    type Init = ();
    type Input = AppMsg;
    type Output = ();

    view! {
        #[root]
        adw::ApplicationWindow {
            set_title: Some("ClamAV"),
            set_default_size: (1100, 720),

            #[name = "toast_overlay"]
            adw::ToastOverlay {
                set_hexpand: true,
                set_vexpand: true,

                // Top-level stack: setup vs main app
                #[name = "root_stack"]
                gtk::Stack {
                    set_transition_type: gtk::StackTransitionType::Crossfade,
                    set_transition_duration: 200,
                    #[watch]
                    set_visible_child_name: if model.setup_done { "app" } else { "setup" },
                }
            }
        }
    }

    fn init(_: Self::Init, root: Self::Root, sender: ComponentSender<Self>) -> ComponentParts<Self> {
        let overview = OverviewModel::builder()
            .launch(())
            .forward(sender.input_sender(), |out| match out {
                OverviewOutput::QuickScan => AppMsg::StartQuickScan,
                OverviewOutput::UpdateSignatures => AppMsg::TriggerFreshclam,
            });

        let security = SecurityModel::builder()
            .launch(())
            .forward(sender.input_sender(), |out| match out {
                SecurityOutput::ServiceAction { target, action } => {
                    AppMsg::ServiceControl { target, action }
                }
                SecurityOutput::ShowToast(msg) => AppMsg::ShowToast(msg),
            });

        let scanner = ScannerModel::builder()
            .launch(())
            .forward(sender.input_sender(), |out| match out {
                ScannerOutput::FileQuarantined(f) => AppMsg::FileQuarantined(f),
                ScannerOutput::ScanComplete { files, threats, duration } =>
                    AppMsg::ScanComplete { files, threats, duration },
            });
        let realtime = RealTimeModel::builder()
            .launch(())
            .forward(sender.input_sender(), |out| match out {
                RealTimeOutput::ServiceAction { target, action } => {
                    AppMsg::ServiceControl { target, action }
                }
                RealTimeOutput::WriteOnAccessPaths { watch, exclude } => {
                    AppMsg::WriteOnAccessPaths { watch, exclude }
                }
            });
        let quarantine = QuarantineModel::builder().launch(()).detach();
        let scheduler = SchedulerModel::builder()
            .launch(())
            .forward(sender.input_sender(), |out| match out {
                crate::ui::scheduler::SchedulerOutput::ShowToast(msg) => AppMsg::ShowToast(msg),
            });
        let settings = SettingsModel::builder()
            .launch(())
            .forward(sender.input_sender(), |out| match out {
                SettingsOutput::ShowToast(msg) => AppMsg::ShowToast(msg),
                SettingsOutput::SaveClamdConf(cfg) => AppMsg::SaveClamdConf(cfg),
                SettingsOutput::SaveFreshclamConf { checks_per_day, mirror, proxy_host, proxy_port } => {
                    AppMsg::SaveFreshclamConf { checks_per_day, mirror, proxy_host, proxy_port }
                }
            });
        let logs = LogsModel::builder().launch(()).detach();

        let setup = SetupModel::builder()
            .launch(())
            .forward(sender.input_sender(), |out| match out {
                SetupOutput::Proceed => AppMsg::SetupDone,
            });

        // Try connecting to the privileged daemon; fall back to pkexec if absent
        let daemon_sender = sender.clone();
        tokio::spawn(async move {
            if let Some(conn) = crate::components::communicator::connect_daemon().await {
                daemon_sender.input(AppMsg::DaemonConnected(conn));
            }
        });

        let mut model = AppModel {
            current_view: NavItem::Overview,
            system_status: SystemStatus::default(),
            setup_done: false,
            toast_overlay: None,
            daemon_conn: None,
            overview,
            security,
            scanner,
            realtime,
            quarantine,
            scheduler,
            settings,
            logs,
            setup,
        };

        let widgets = view_output!();

        model.toast_overlay = Some(widgets.toast_overlay.clone());

        // Store the root window so dialogs in child components can use it as a parent
        ROOT_WINDOW.with(|rw| *rw.borrow_mut() = Some(root.clone()));

        // Setup page
        widgets.root_stack.add_named(model.setup.widget(), Some("setup"));

        // Main app layout
        let main_box = gtk::Box::new(gtk::Orientation::Horizontal, 0);

        // Sidebar
        let sidebar = gtk::Box::new(gtk::Orientation::Vertical, 0);
        sidebar.set_width_request(220);

        let sidebar_header = adw::HeaderBar::new();
        sidebar_header.set_show_end_title_buttons(false);
        let title_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let title_icon = gtk::Image::from_icon_name("security-medium-symbolic");
        let title_label = gtk::Label::new(Some("ClamAV"));
        title_label.add_css_class("heading");
        title_box.append(&title_icon);
        title_box.append(&title_label);
        sidebar_header.set_title_widget(Some(&title_box));
        sidebar.append(&sidebar_header);

        let nav_scroll = gtk::ScrolledWindow::new();
        nav_scroll.set_vexpand(true);
        nav_scroll.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Automatic);

        let nav_list = gtk::ListBox::new();
        nav_list.set_selection_mode(gtk::SelectionMode::Single);
        nav_list.add_css_class("navigation-sidebar");
        nav_list.add_css_class("sidebar-list");

        {
            let nav_sender = sender.clone();
            nav_list.connect_row_selected(move |_, row| {
                if let Some(row) = row {
                    let idx = row.index() as usize;
                    if let Some(item) = NavItem::all().get(idx) {
                        nav_sender.input(AppMsg::Navigate(item.clone()));
                    }
                }
            });
        }

        for item in NavItem::all() {
            let row = gtk::ListBoxRow::new();
            let box_ = gtk::Box::new(gtk::Orientation::Horizontal, 10);
            box_.set_margin_top(8);
            box_.set_margin_bottom(8);
            box_.set_margin_start(14);
            box_.set_margin_end(14);
            let icon = gtk::Image::from_icon_name(item.icon());
            icon.set_icon_size(gtk::IconSize::Normal);
            let label = gtk::Label::new(Some(item.label()));
            label.set_halign(gtk::Align::Start);
            label.set_hexpand(true);
            box_.append(&icon);
            box_.append(&label);
            row.set_child(Some(&box_));
            nav_list.append(&row);
        }

        nav_scroll.set_child(Some(&nav_list));
        sidebar.append(&nav_scroll);

        let separator = gtk::Separator::new(gtk::Orientation::Vertical);

        // Content area
        let content_box = gtk::Box::new(gtk::Orientation::Vertical, 0);
        content_box.set_hexpand(true);

        let content_header = adw::HeaderBar::new();
        content_header.set_hexpand(true);
        // We can't use #[watch] in imperative code, so we store the label separately
        // and update it manually. For now use a static label; we'll update on Navigate.
        let header_label = gtk::Label::new(Some("Overview"));
        header_label.add_css_class("heading");
        content_header.set_title_widget(Some(&header_label));
        content_box.append(&content_header);

        let content_stack = gtk::Stack::new();
        content_stack.set_hexpand(true);
        content_stack.set_vexpand(true);
        content_stack.set_transition_type(gtk::StackTransitionType::Crossfade);
        content_stack.set_transition_duration(150);

        content_stack.add_named(model.overview.widget(), Some("overview"));
        content_stack.add_named(model.security.widget(), Some("security"));
        content_stack.add_named(model.scanner.widget(), Some("scanner"));
        content_stack.add_named(model.realtime.widget(), Some("realtime"));
        content_stack.add_named(model.quarantine.widget(), Some("quarantine"));
        content_stack.add_named(model.scheduler.widget(), Some("scheduler"));
        content_stack.add_named(model.settings.widget(), Some("settings"));
        content_stack.add_named(model.logs.widget(), Some("logs"));

        content_box.append(&content_stack);

        main_box.append(&sidebar);
        main_box.append(&separator);
        main_box.append(&content_box);

        widgets.root_stack.add_named(&main_box, Some("app"));

        // Select Overview on startup
        if let Some(row) = nav_list.row_at_index(0) {
            nav_list.select_row(Some(&row));
        }

        model.system_status = SystemStatus::default();

        CONTENT_STACK.with(|cs| *cs.borrow_mut() = Some(content_stack));
        HEADER_LABEL.with(|hl| *hl.borrow_mut() = Some(header_label));

        // Spawn background status poller
        let poll_sender = sender.clone();
        tokio::spawn(async move {
            loop {
                let status = crate::workers::status::poll().await;
                poll_sender.input(AppMsg::StatusUpdate(status));
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        });

        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>) {
        match msg {
            AppMsg::Navigate(item) => {
                self.current_view = item.clone();
                CONTENT_STACK.with(|cs| {
                    if let Some(stack) = cs.borrow().as_ref() {
                        stack.set_visible_child_name(item.stack_name());
                    }
                });
                HEADER_LABEL.with(|hl| {
                    if let Some(label) = hl.borrow().as_ref() {
                        label.set_text(item.label());
                    }
                });
            }
            AppMsg::SetupDone => {
                self.setup_done = true;
            }
            AppMsg::StatusUpdate(status) => {
                self.system_status = status.clone();
                self.overview.emit(OverviewMsg::StatusChanged(status.clone()));
                self.security.emit(SecurityMsg::StatusChanged(status.clone()));
                self.scanner.emit(ScannerMsg::DaemonStatus(status.clamd.clone()));
                self.realtime.emit(RealTimeMsg::StatusChanged(status.clamonacc.clone()));
            }
            AppMsg::StartQuickScan => {
                self.current_view = NavItem::Scanner;
                CONTENT_STACK.with(|cs| {
                    if let Some(stack) = cs.borrow().as_ref() {
                        stack.set_visible_child_name("scanner");
                    }
                });
                HEADER_LABEL.with(|hl| {
                    if let Some(label) = hl.borrow().as_ref() {
                        label.set_text("Scanner");
                    }
                });
                self.scanner.emit(ScannerMsg::StartQuick);
            }
            AppMsg::TriggerFreshclam => {
                self.overview.emit(OverviewMsg::UpdateStarted);
                let task_sender = sender.clone();
                tokio::spawn(async move {
                    crate::workers::freshclam::run(move |event| {
                        use crate::workers::freshclam::Event;
                        match event {
                            Event::Done => task_sender.input(AppMsg::FreshclamDone),
                            Event::Failed(e) => task_sender.input(AppMsg::FreshclamFailed(e)),
                            Event::Line(_) => {}
                        }
                    })
                    .await;
                });
            }
            AppMsg::FreshclamDone => {
                self.overview.emit(OverviewMsg::UpdateDone);
                self.show_toast("Signature database updated successfully");
                let repoll_sender = sender.clone();
                tokio::spawn(async move {
                    let status = crate::workers::status::poll().await;
                    repoll_sender.input(AppMsg::StatusUpdate(status));
                });
            }
            AppMsg::FreshclamFailed(err) => {
                self.overview.emit(OverviewMsg::UpdateFailed(err.clone()));
                self.show_toast(&format!("Update failed: {err}"));
            }
            AppMsg::DaemonConnected(conn) => {
                tracing::info!("Connected to clamav-gui-daemon on system bus");
                self.daemon_conn = Some(conn);
            }
            AppMsg::ServiceControl { target, action } => {
                let task_sender = sender.clone();
                let target_clone = target.clone();
                let daemon_conn = self.daemon_conn.clone();
                tokio::spawn(async move {
                    let result = if let Some(conn) = daemon_conn {
                        // Delegate to privileged daemon via D-Bus
                        use crate::components::communicator::ClamAvOrchestratorProxy;
                        use crate::workers::service_control::{ServiceAction, ServiceTarget};
                        match ClamAvOrchestratorProxy::new(&conn).await {
                            Ok(proxy) => match (&target_clone, &action) {
                                (ServiceTarget::Clamd, ServiceAction::Start) => {
                                    proxy.start_clamd().await.map_err(|e| e.to_string())
                                }
                                (ServiceTarget::Clamd, ServiceAction::Stop) => {
                                    proxy.stop_clamd().await.map_err(|e| e.to_string())
                                }
                                (ServiceTarget::Clamonacc, ServiceAction::Start) => {
                                    proxy.start_clamonacc().await.map_err(|e| e.to_string())
                                }
                                (ServiceTarget::Clamonacc, ServiceAction::Stop) => {
                                    proxy.stop_clamonacc().await.map_err(|e| e.to_string())
                                }
                                _ => {
                                    // Restart and Freshclam variants fall through to pkexec
                                    crate::workers::service_control::control(
                                        target_clone.clone(),
                                        action,
                                    )
                                    .await
                                }
                            },
                            Err(e) => {
                                tracing::warn!("Daemon proxy failed, falling back to pkexec: {e}");
                                crate::workers::service_control::control(
                                    target_clone.clone(),
                                    action,
                                )
                                .await
                            }
                        }
                    } else {
                        // Daemon not available — use pkexec workers
                        crate::workers::service_control::control(target_clone.clone(), action)
                            .await
                    };
                    match result {
                        Ok(()) => {
                            let status = crate::workers::status::poll().await;
                            task_sender.input(AppMsg::StatusUpdate(status));
                            task_sender.input(AppMsg::ServiceOpDone(target_clone));
                        }
                        Err(e) => {
                            task_sender.input(AppMsg::ServiceOpFailed(target_clone, e));
                        }
                    }
                });
            }
            AppMsg::ServiceOpDone(target) => {
                self.security.emit(SecurityMsg::ServiceOpDone(target.clone()));
                let label = target.label();
                self.show_toast(&format!("{label} service operation completed"));
            }
            AppMsg::ServiceOpFailed(target, err) => {
                self.security.emit(SecurityMsg::ServiceOpFailed(target, err.clone()));
                self.show_toast(&format!("Service operation failed: {err}"));
            }
            AppMsg::ShowToast(msg) => {
                self.show_toast(&msg);
            }
            AppMsg::FileQuarantined(file) => {
                self.quarantine.emit(QuarantineMsg::FileAdded(file));
                self.show_toast("File quarantined successfully");
            }
            AppMsg::ScanComplete { files, threats, duration } => {
                self.system_status.last_scan_files    = files.to_string();
                self.system_status.last_scan_threats  = threats.to_string();
                self.system_status.last_scan_duration = duration;
                self.overview.emit(OverviewMsg::StatusChanged(self.system_status.clone()));
            }
            AppMsg::SaveClamdConf(cfg) => {
                let conn = self.daemon_conn.clone();
                let task_sender = sender.clone();
                tokio::spawn(async move {
                    let result = if let Some(c) = conn {
                        let existing = tokio::fs::read_to_string("/etc/clamav/clamd.conf")
                            .await
                            .unwrap_or_default();
                        let patched = crate::workers::config_writer::patch_clamd_conf(&existing, &cfg);
                        match crate::components::communicator::ClamAvOrchestratorProxy::new(&c).await {
                            Ok(proxy) => proxy.write_clamd_conf(&patched).await.map_err(|e| e.to_string()),
                            Err(e) => {
                                tracing::warn!("Daemon proxy unavailable, using pkexec: {e}");
                                crate::workers::config_writer::write_clamd_conf(&cfg).await
                            }
                        }
                    } else {
                        crate::workers::config_writer::write_clamd_conf(&cfg).await
                    };
                    match result {
                        Ok(()) => task_sender.input(AppMsg::ShowToast("Engine settings saved".into())),
                        Err(e) => task_sender.input(AppMsg::ShowToast(format!("Save failed: {e}"))),
                    }
                });
            }
            AppMsg::SaveFreshclamConf { checks_per_day, mirror, proxy_host, proxy_port } => {
                let conn = self.daemon_conn.clone();
                let task_sender = sender.clone();
                tokio::spawn(async move {
                    let existing = tokio::fs::read_to_string("/etc/clamav/freshclam.conf")
                        .await
                        .unwrap_or_default();
                    let patched = crate::workers::config_writer::patch_conf(
                        &existing,
                        checks_per_day,
                        &mirror,
                        &proxy_host,
                        proxy_port,
                    );
                    let result = if let Some(c) = conn {
                        match crate::components::communicator::ClamAvOrchestratorProxy::new(&c).await {
                            Ok(proxy) => proxy.write_freshclam_conf(&patched).await.map_err(|e| e.to_string()),
                            Err(e) => {
                                tracing::warn!("Daemon proxy unavailable, using pkexec: {e}");
                                crate::workers::config_writer::write_freshclam_conf(
                                    checks_per_day, &mirror, &proxy_host, proxy_port,
                                )
                                .await
                            }
                        }
                    } else {
                        crate::workers::config_writer::write_freshclam_conf(
                            checks_per_day, &mirror, &proxy_host, proxy_port,
                        )
                        .await
                    };
                    match result {
                        Ok(()) => task_sender.input(AppMsg::ShowToast("Update settings saved".into())),
                        Err(e) => task_sender.input(AppMsg::ShowToast(format!("Save failed: {e}"))),
                    }
                });
            }
            AppMsg::WriteOnAccessPaths { watch, exclude } => {
                let conn = self.daemon_conn.clone();
                let task_sender = sender.clone();
                tokio::spawn(async move {
                    let result = if let Some(c) = conn {
                        let existing = tokio::fs::read_to_string("/etc/clamav/clamd.conf")
                            .await
                            .unwrap_or_default();
                        let patched = crate::workers::config_writer::patch_on_access_paths(
                            &existing, &watch, &exclude,
                        );
                        match crate::components::communicator::ClamAvOrchestratorProxy::new(&c).await {
                            Ok(proxy) => proxy.write_clamd_conf(&patched).await.map_err(|e| e.to_string()),
                            Err(e) => {
                                tracing::warn!("Daemon proxy unavailable, using pkexec: {e}");
                                crate::workers::config_writer::write_on_access_paths(&watch, &exclude).await
                            }
                        }
                    } else {
                        crate::workers::config_writer::write_on_access_paths(&watch, &exclude).await
                    };
                    match result {
                        Ok(()) => task_sender.input(AppMsg::ShowToast("Watch paths saved".into())),
                        Err(e) => task_sender.input(AppMsg::ShowToast(format!("Save failed: {e}"))),
                    }
                });
            }
        }
    }
}

impl AppModel {
    fn show_toast(&self, message: &str) {
        if let Some(overlay) = &self.toast_overlay {
            overlay.add_toast(adw::Toast::new(message));
        }
    }
}

// Thread-locals to share GTK widgets created imperatively in init() with update().
// GTK widgets are not Send, so we use thread_local which is accessed only on the GTK thread.
use std::cell::RefCell;

thread_local! {
    static CONTENT_STACK: RefCell<Option<gtk::Stack>> = RefCell::new(None);
    static HEADER_LABEL: RefCell<Option<gtk::Label>> = RefCell::new(None);
    /// Root window — read by child components to use as a dialog parent.
    pub static ROOT_WINDOW: RefCell<Option<adw::ApplicationWindow>> = RefCell::new(None);
}
