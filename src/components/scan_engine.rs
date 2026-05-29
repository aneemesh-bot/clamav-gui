use std::path::PathBuf;
use serde::{Deserialize, Serialize};

/// Which scan to perform (maps to clamdscan invocation arguments).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ScanType {
    /// Home directory + common execution paths
    Quick,
    /// Quick scan with a user-configured subset of paths
    QuickWith(Vec<PathBuf>),
    /// Entire filesystem (/)
    Full,
    /// User-supplied path
    Custom(PathBuf),
}

/// Lifecycle state of the active scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ScanState {
    Idle,
    Running,
    Paused,
    Finished,
    Failed(String),
}

impl ScanState {
    pub fn is_idle(&self) -> bool {
        matches!(self, ScanState::Idle)
    }

    pub fn is_running(&self) -> bool {
        matches!(self, ScanState::Running | ScanState::Paused)
    }

    pub fn is_finished(&self) -> bool {
        matches!(self, ScanState::Finished | ScanState::Failed(_))
    }
}

/// Quick-scan directories (home + common PATH entries).
pub fn quick_scan_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        paths.push(PathBuf::from(home));
    }
    for dir in ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/opt"] {
        paths.push(PathBuf::from(dir));
    }
    paths
}

