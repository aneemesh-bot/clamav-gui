use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use regex::Regex;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use crate::components::scan_engine::ScanType;

pub type CancelFlag = Arc<AtomicBool>;

pub fn cancel_flag() -> CancelFlag {
    Arc::new(AtomicBool::new(false))
}

#[derive(Debug, Clone)]
pub enum Event {
    /// A clean file was scanned.
    FileScanned(String),
    /// An infected file was found: formatted as "path: VirusName".
    ThreatFound(String),
    /// Scan finished (our running counters).
    ScanComplete { files: u64, threats: u64 },
    /// Scan could not complete.
    ScanFailed(String),
}

/// Build the command to run for a given scan type.
///
/// Returns `(binary, args)`.  Full scan uses `pkexec clamdscan` so the user is
/// prompted for elevated privileges (needed to open files in /root, other
/// users' homes, etc.).  Quick and Custom run as the current user.
fn build_command(scan_type: &ScanType) -> (String, Vec<String>) {
    let mut args: Vec<String> = vec![
        "--multiscan".into(),
        "--no-summary".into(),
    ];

    let use_pkexec = matches!(scan_type, ScanType::Full);

    match scan_type {
        ScanType::Quick => {
            for path in crate::components::scan_engine::quick_scan_paths() {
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

    if use_pkexec {
        // pkexec clamdscan <args…>
        let mut pkexec_args = vec!["clamdscan".to_string()];
        pkexec_args.extend(args);
        ("pkexec".into(), pkexec_args)
    } else {
        ("clamdscan".into(), args)
    }
}

pub async fn run<F>(scan_type: ScanType, cancel: CancelFlag, on_event: F)
where
    F: Fn(Event) + Send + 'static,
{
    let (binary, args) = build_command(&scan_type);

    let mut child = match Command::new(&binary)
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            on_event(Event::ScanFailed(format!("Cannot start {binary}: {e}")));
            return;
        }
    };

    let infected_re = Regex::new(r"^(.+): (.+) FOUND$").unwrap();
    let clean_re = Regex::new(r"^(.+): OK$").unwrap();
    let error_re = Regex::new(r"^(.+): (.+) ERROR$").unwrap();

    let mut files: u64 = 0;
    let mut threats: u64 = 0;

    if let Some(stdout) = child.stdout.take() {
        let mut lines = BufReader::new(stdout).lines();
        loop {
            if cancel.load(Ordering::Relaxed) {
                child.kill().await.ok();
                on_event(Event::ScanFailed("Scan cancelled".into()));
                return;
            }
            match lines.next_line().await {
                Ok(Some(line)) => {
                    if let Some(caps) = infected_re.captures(&line) {
                        let path = caps.get(1).map(|m| m.as_str()).unwrap_or("").to_string();
                        let name = caps.get(2).map(|m| m.as_str()).unwrap_or("").to_string();
                        threats += 1;
                        on_event(Event::ThreatFound(format!("{path}: {name}")));
                    } else if clean_re.is_match(&line) {
                        // Extract just the path portion for display
                        let path = line.trim_end_matches(": OK").to_string();
                        files += 1;
                        on_event(Event::FileScanned(path));
                    } else if error_re.is_match(&line) {
                        // Errors (permission denied etc.) — count as scanned, log them
                        let path = line.split(':').next().unwrap_or("").to_string();
                        files += 1;
                        on_event(Event::FileScanned(path));
                    }
                    // Ignore blank lines, summary header, etc.
                }
                Ok(None) => break, // EOF
                Err(_) => break,
            }
        }
    }

    let status = child.wait().await;
    match status {
        // exit 0: no threats; exit 1: threats found — both are normal terminations.
        Ok(s) if matches!(s.code(), Some(0) | Some(1)) => {
            on_event(Event::ScanComplete { files, threats });
        }
        Ok(s) => {
            let code = s.code().unwrap_or(-1);
            let msg = if code == 126 {
                "Authentication cancelled".into()
            } else if code == 127 {
                "Not authorised (pkexec)".into()
            } else {
                format!("clamdscan exited with code {code}")
            };
            on_event(Event::ScanFailed(msg));
        }
        Err(e) => on_event(Event::ScanFailed(e.to_string())),
    }
}
