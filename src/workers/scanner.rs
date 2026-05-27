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
fn build_command(scan_type: &ScanType) -> (String, Vec<String>) {
    let mut args: Vec<String> = vec![
        "--multiscan".into(),
        "--recursive".into(),
        "--no-summary".into(),
    ];

    let use_pkexec = matches!(scan_type, ScanType::Full | ScanType::Quick | ScanType::QuickWith(_));

    match scan_type {
        ScanType::Quick => {
            for path in crate::components::scan_engine::quick_scan_paths() {
                args.push(path.to_string_lossy().into_owned());
            }
        }
        ScanType::QuickWith(paths) => {
            for path in paths {
                args.push(path.to_string_lossy().into_owned());
            }
        }
        ScanType::Full => {
            // Exclude virtual filesystems: they cause exit code 2 and waste time
            args.push("--exclude-dir=^/proc".into());
            args.push("--exclude-dir=^/sys".into());
            args.push("--exclude-dir=^/dev".into());
            args.push("--exclude-dir=^/run".into());
            args.push("/".into());
        }
        ScanType::Custom(path) => {
            args.push(path.to_string_lossy().into_owned());
        }
    }

    if use_pkexec {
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
                kill_orphan_scanners().await;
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
                        let path = line.trim_end_matches(": OK").to_string();
                        files += 1;
                        on_event(Event::FileScanned(path));
                    } else if error_re.is_match(&line) {
                        let path = line.split(':').next().unwrap_or("").to_string();
                        files += 1;
                        on_event(Event::FileScanned(path));
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    }

    let status = child.wait().await;
    match status {
        // exit 0: no threats; exit 1: threats found; exit 2: some files couldn't be scanned
        // All three are normal scan completions.
        Ok(s) if matches!(s.code(), Some(0) | Some(1) | Some(2)) => {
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

/// Count files under the paths implied by `scan_type`.
/// Runs asynchronously so it can be spawned before the scan starts.
pub async fn count_files(scan_type: &ScanType) -> Option<u64> {
    let cmd = match scan_type {
        ScanType::Quick => {
            let paths = crate::components::scan_engine::quick_scan_paths();
            let path_args: Vec<String> = paths.iter()
                .map(|p| shell_quote(&p.to_string_lossy()))
                .collect();
            format!("find {} -type f 2>/dev/null | wc -l", path_args.join(" "))
        }
        ScanType::QuickWith(paths) => {
            if paths.is_empty() {
                return Some(0);
            }
            let path_args: Vec<String> = paths.iter()
                .map(|p| shell_quote(&p.to_string_lossy()))
                .collect();
            format!("find {} -type f 2>/dev/null | wc -l", path_args.join(" "))
        }
        ScanType::Full => {
            // Chained -prune idiom: no parentheses or shell escaping required.
            // Each virtual FS is pruned before find descends into it.
            "find / -path /proc -prune -o -path /sys -prune -o -path /dev -prune -o -path /run -prune -o -type f -print 2>/dev/null | wc -l".into()
        }
        ScanType::Custom(path) => {
            format!("find {} -type f 2>/dev/null | wc -l", shell_quote(&path.to_string_lossy()))
        }
    };

    let out = Command::new("sh")
        .arg("-c")
        .arg(&cmd)
        .output()
        .await
        .ok()?;

    String::from_utf8_lossy(&out.stdout).trim().parse::<u64>().ok()
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Kill stray or orphaned `clamdscan` processes left from a cancelled scan,
/// escalating to `clamd` only if the stray scan cannot otherwise be stopped.
///
/// Escalation ladder:
///   1. SIGKILL all user-accessible `clamdscan` instances via `pkill`.
///   2. If a root-owned `clamdscan` is detected (Quick/Full scans run under
///      pkexec), kill it via `pkexec pkill`. This is usually silent because
///      polkit credentials are still cached from the scan that just ran.
///   3. If `clamdscan` is still alive after step 2 (pkexec auth was denied),
///      send SIGKILL to `clamd` as a last resort so it drops all pending scan
///      connections. `systemd` will restart `clamd` automatically if the unit
///      is configured with `Restart=on-failure` or similar.
pub async fn kill_orphan_scanners() {
    // Step 1: kill any user-owned clamdscan orphans immediately
    Command::new("pkill")
        .args(["-KILL", "-x", "clamdscan"])
        .output()
        .await
        .ok();

    // Step 2: check for a root-owned clamdscan before invoking pkexec so we
    // don't trigger an unnecessary polkit dialog when no elevated scan ran
    let has_root_scan = Command::new("pgrep")
        .args(["-x", "-u", "root", "clamdscan"])
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false);

    if has_root_scan {
        Command::new("pkexec")
            .args(["pkill", "-KILL", "-x", "clamdscan"])
            .output()
            .await
            .ok();

        // Step 3: if clamdscan is still alive (pkexec auth denied), kill clamd
        let still_running = Command::new("pgrep")
            .args(["-x", "clamdscan"])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false);

        if still_running {
            Command::new("pkexec")
                .args(["pkill", "-KILL", "-x", "clamd"])
                .output()
                .await
                .ok();
        }
    }
}
