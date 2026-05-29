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
