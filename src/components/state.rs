use serde::{Deserialize, Serialize};

/// Operational state of a single daemon process.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DaemonStatus {
    Running,
    Stopped,
    Unknown,
    Error(String),
}

impl Default for DaemonStatus {
    fn default() -> Self {
        DaemonStatus::Unknown
    }
}

impl DaemonStatus {
    pub fn label(&self) -> &'static str {
        match self {
            DaemonStatus::Running => "Running",
            DaemonStatus::Stopped => "Stopped",
            DaemonStatus::Unknown => "Unknown",
            DaemonStatus::Error(_) => "Error",
        }
    }

    pub fn css_class(&self) -> &'static str {
        match self {
            DaemonStatus::Running => "status-ok",
            DaemonStatus::Stopped => "status-error",
            DaemonStatus::Unknown => "dim-label",
            DaemonStatus::Error(_) => "status-error",
        }
    }

    pub fn status_icon(&self) -> &'static str {
        match self {
            DaemonStatus::Running => "emblem-ok-symbolic",
            DaemonStatus::Stopped => "process-stop-symbolic",
            DaemonStatus::Unknown => "dialog-question-symbolic",
            DaemonStatus::Error(_) => "dialog-error-symbolic",
        }
    }
}

/// Top-level health indicator shown in the dashboard banner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum HealthStatus {
    Secure,
    Warning,
    AtRisk,
}

impl Default for HealthStatus {
    fn default() -> Self {
        HealthStatus::Warning
    }
}

/// Aggregated status snapshot for the entire system.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemStatus {
    pub health: HealthStatus,
    pub clamd: DaemonStatus,
    pub clamonacc: DaemonStatus,
    pub freshclam: DaemonStatus,
    pub db_version: String,
    pub total_signatures: String,
    pub last_updated: String,
    pub last_scan_files: String,
    pub last_scan_threats: String,
    pub last_scan_duration: String,
}

impl SystemStatus {
    pub fn health_icon(&self) -> &'static str {
        match self.health {
            HealthStatus::Secure => "security-high-symbolic",
            HealthStatus::Warning => "security-medium-symbolic",
            HealthStatus::AtRisk => "security-low-symbolic",
        }
    }

    pub fn health_label(&self) -> &'static str {
        match self.health {
            HealthStatus::Secure => "System is Secure",
            HealthStatus::Warning => "Action Recommended",
            HealthStatus::AtRisk => "System at Risk",
        }
    }

    pub fn health_description(&self) -> &'static str {
        match self.health {
            HealthStatus::Secure => "All protection services are active and up-to-date.",
            HealthStatus::Warning => "Some services are inactive or signatures may be outdated.",
            HealthStatus::AtRisk => "Real-time protection is disabled or threats are unresolved.",
        }
    }
}

/// Commands sent from the GTK UI thread to Tokio async workers.
#[derive(Debug, Clone)]
pub enum AppCommand {
    CheckDaemonStatus,
    UpdateSignatures,
    StartScan(ScanRequest),
    CancelScan,
    QuarantineFile(std::path::PathBuf),
    RestoreFile(std::path::PathBuf),
}

#[derive(Debug, Clone)]
pub struct ScanRequest {
    pub scan_type: crate::components::scan_engine::ScanType,
}

/// Events emitted by Tokio workers back to the GTK main thread.
#[derive(Debug, Clone)]
pub enum AppEvent {
    DaemonStatusUpdate(SystemStatus),
    ScanProgress { progress: f64, current_file: String },
    ThreatDetected(String),
    ScanComplete { files: u64, threats: u64 },
    ScanFailed(String),
    UpdateComplete,
    UpdateFailed(String),
    NotificationRequest { summary: String, body: String },
}
