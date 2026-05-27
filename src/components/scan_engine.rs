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

/// Build the clamdscan argument list for a given scan type.
pub fn build_clamdscan_args(scan_type: &ScanType) -> Vec<String> {
    let mut args = vec![
        "--multiscan".into(),
        "--recursive".into(),
        "--no-summary".into(),
    ];

    match scan_type {
        ScanType::Quick => {
            for path in quick_scan_paths() {
                args.push(path.to_string_lossy().into_owned());
            }
        }
        ScanType::QuickWith(paths) => {
            for path in paths {
                args.push(path.to_string_lossy().into_owned());
            }
        }
        ScanType::Full => {
            args.push("/".into());
        }
        ScanType::Custom(path) => {
            args.push(path.to_string_lossy().into_owned());
        }
    }

    args
}

/// Regex patterns for parsing clamdscan stdout.
pub mod patterns {
    /// Matches a clean file line: `/path/to/file: OK`
    pub const CLEAN: &str = r"^(.+): OK$";
    /// Matches an infected file: `/path/to/file: Eicar.Test FOUND`
    pub const INFECTED: &str = r"^(.+): (.+) FOUND$";
    /// Matches the summary line: `----------- SCAN SUMMARY -----------`
    pub const SUMMARY_START: &str = r"^-+ SCAN SUMMARY -+$";
    /// `Infected files: N`
    pub const INFECTED_COUNT: &str = r"^Infected files:\s+(\d+)$";
    /// `Scanned files: N`
    pub const SCANNED_COUNT: &str = r"^Scanned files:\s+(\d+)$";
}
