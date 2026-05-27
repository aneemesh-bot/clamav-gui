use std::process::Stdio;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;

// ── Shared pkexec write helper ─────────────────────────────────────────────

async fn write_file_pkexec(path: &str, content: &str) -> Result<(), String> {
    let mut child = Command::new("pkexec")
        .args(["tee", path])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| format!("Cannot run pkexec: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(content.as_bytes()).await.ok();
    }

    let status = child.wait().await.map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(match status.code().unwrap_or(-1) {
            126 => "Authentication cancelled".into(),
            127 => "Not authorised (pkexec)".into(),
            c => format!("Config write failed (code {c})"),
        })
    }
}

// ── clamd.conf ─────────────────────────────────────────────────────────────

/// Rebuild `clamd.conf` content, replacing the 8 keys managed by the GUI
/// while preserving all other lines (same pattern as `patch_conf` for freshclam).
pub fn patch_clamd_conf(
    content: &str,
    cfg: &crate::components::config_parser::ClamdConfig,
) -> String {
    use crate::components::config_parser::format_clamav_size;

    let managed = [
        "MaxFileSize", "MaxScanSize", "MaxRecursion", "MaxFiles",
        "ScanArchive", "ScanELF", "ScanPE", "ScanOLE2",
    ];
    let new_vals: [String; 8] = [
        format_clamav_size(cfg.max_file_size_mb as u64 * 1024 * 1024),
        format_clamav_size(cfg.max_scan_size_mb as u64 * 1024 * 1024),
        cfg.max_recursion.to_string(),
        cfg.max_files.to_string(),
        if cfg.scan_archives { "yes" } else { "no" }.to_string(),
        if cfg.scan_elf      { "yes" } else { "no" }.to_string(),
        if cfg.scan_pe       { "yes" } else { "no" }.to_string(),
        if cfg.scan_ole2     { "yes" } else { "no" }.to_string(),
    ];
    let mut seen = [false; 8];
    let mut out = String::with_capacity(content.len() + 128);

    for line in content.lines() {
        let stripped = line.trim_start_matches('#').trim();
        let idx = managed.iter().position(|k| {
            stripped == *k || stripped.starts_with(&format!("{k} "))
        });
        match idx {
            None => { out.push_str(line); out.push('\n'); }
            Some(i) if seen[i] => {}
            Some(i) => {
                seen[i] = true;
                out.push_str(&format!("{} {}\n", managed[i], new_vals[i]));
            }
        }
    }
    for i in 0..8 {
        if !seen[i] {
            out.push_str(&format!("{} {}\n", managed[i], new_vals[i]));
        }
    }
    out
}

/// Rebuild `clamd.conf`, replacing all `OnAccessIncludePath` /
/// `OnAccessExcludePath` directives with the provided lists.
/// All other lines are preserved.
pub fn patch_on_access_paths(
    content: &str,
    watch: &[String],
    exclude: &[String],
) -> String {
    let mut out = String::with_capacity(content.len() + 128);
    for line in content.lines() {
        let stripped = line.trim_start_matches('#').trim();
        if stripped.starts_with("OnAccessIncludePath ")
            || stripped == "OnAccessIncludePath"
            || stripped.starts_with("OnAccessExcludePath ")
            || stripped == "OnAccessExcludePath"
        {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    for path in watch {
        out.push_str(&format!("OnAccessIncludePath {path}\n"));
    }
    for path in exclude {
        out.push_str(&format!("OnAccessExcludePath {path}\n"));
    }
    out
}

/// Pkexec fallback: read, patch, and write `/etc/clamav/clamd.conf`.
pub async fn write_clamd_conf(
    config: &crate::components::config_parser::ClamdConfig,
) -> Result<(), String> {
    let content = tokio::fs::read_to_string("/etc/clamav/clamd.conf")
        .await
        .unwrap_or_default();
    let patched = patch_clamd_conf(&content, config);
    write_file_pkexec("/etc/clamav/clamd.conf", &patched).await
}

/// Pkexec fallback: write on-access paths to `/etc/clamav/clamd.conf`.
pub async fn write_on_access_paths(
    watch: &[String],
    exclude: &[String],
) -> Result<(), String> {
    let content = tokio::fs::read_to_string("/etc/clamav/clamd.conf")
        .await
        .unwrap_or_default();
    let patched = patch_on_access_paths(&content, watch, exclude);
    write_file_pkexec("/etc/clamav/clamd.conf", &patched).await
}

/// Append a ClamAV signature name to `/var/lib/clamav/clamav-gui.ign2`
/// so clamd ignores it on future scans.
pub async fn whitelist_signature(sig_name: &str) -> Result<(), String> {
    let path = "/var/lib/clamav/clamav-gui.ign2";
    let existing = tokio::fs::read_to_string(path).await.unwrap_or_default();
    let new_content = format!("{existing}{sig_name}\n");
    write_file_pkexec(path, &new_content).await
}

// ── freshclam.conf ─────────────────────────────────────────────────────────

/// Patch the four app-managed keys in `/etc/clamav/freshclam.conf` and write
/// the result back via `pkexec tee` (full overwrite, not append).
pub async fn write_freshclam_conf(
    checks_per_day: u32,
    mirror: &str,
    proxy_host: &str,
    proxy_port: u16,
) -> Result<(), String> {
    let conf_path = "/etc/clamav/freshclam.conf";
    let content = tokio::fs::read_to_string(conf_path)
        .await
        .unwrap_or_default();

    let patched = patch_conf(&content, checks_per_day, mirror, proxy_host, proxy_port);

    let mut child = Command::new("pkexec")
        .args(["tee", conf_path])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| format!("Cannot run pkexec: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(patched.as_bytes()).await.ok();
    }

    let status = child.wait().await.map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(match status.code().unwrap_or(-1) {
            126 => "Authentication cancelled".into(),
            127 => "Not authorised (pkexec)".into(),
            c => format!("Config write failed (code {c})"),
        });
    }
    Ok(())
}

/// Rebuild freshclam.conf content, replacing managed keys while preserving all others.
///
/// A line matches a managed key if its content (stripped of leading `#` and whitespace)
/// starts with the key name.  The first matching line is replaced; duplicates are dropped.
/// Keys absent from the original file are appended at the end.
pub fn patch_conf(
    content: &str,
    checks_per_day: u32,
    mirror: &str,
    proxy_host: &str,
    proxy_port: u16,
) -> String {
    let mirror_val = if mirror.is_empty() { "database.clamav.net" } else { mirror };
    let proxy_server_val: Option<&str> = if proxy_host.is_empty() { None } else { Some(proxy_host) };
    let proxy_port_val: Option<u16> = if proxy_port == 0 { None } else { Some(proxy_port) };

    let managed = ["Checks", "DatabaseMirror", "HTTPProxyServer", "HTTPProxyPort"];
    let mut seen = [false; 4];
    let mut out = String::with_capacity(content.len() + 128);

    for line in content.lines() {
        let stripped = line.trim_start_matches('#').trim();
        let key_idx = managed.iter().position(|k| {
            stripped == *k || stripped.starts_with(&format!("{k} "))
        });

        match key_idx {
            None => { out.push_str(line); out.push('\n'); }
            Some(i) if seen[i] => {}
            Some(i) => {
                seen[i] = true;
                match i {
                    0 => out.push_str(&format!("Checks {checks_per_day}\n")),
                    1 => out.push_str(&format!("DatabaseMirror {mirror_val}\n")),
                    2 => match proxy_server_val {
                        Some(h) => out.push_str(&format!("HTTPProxyServer {h}\n")),
                        None    => out.push_str("# HTTPProxyServer\n"),
                    },
                    3 => match proxy_port_val {
                        Some(p) => out.push_str(&format!("HTTPProxyPort {p}\n")),
                        None    => out.push_str("# HTTPProxyPort\n"),
                    },
                    _ => unreachable!(),
                }
            }
        }
    }

    if !seen[0] { out.push_str(&format!("Checks {checks_per_day}\n")); }
    if !seen[1] { out.push_str(&format!("DatabaseMirror {mirror_val}\n")); }
    if !seen[2] {
        if let Some(h) = proxy_server_val { out.push_str(&format!("HTTPProxyServer {h}\n")); }
    }
    if !seen[3] {
        if let Some(p) = proxy_port_val { out.push_str(&format!("HTTPProxyPort {p}\n")); }
    }

    out
}
