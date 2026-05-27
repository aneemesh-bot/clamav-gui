use serde::{Deserialize, Serialize};

/// Strongly-typed representation of the relevant `clamd.conf` fields.
///
/// Custom (de)serializers handle ClamAV's "10M" byte notation.
/// Phase 5 will implement the full parse/write cycle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClamdConfig {
    pub max_file_size_mb: u32,
    pub max_scan_size_mb: u32,
    pub max_recursion: u32,
    pub max_files: u32,
    pub scan_archives: bool,
    pub scan_elf: bool,
    pub scan_pe: bool,
    pub scan_ole2: bool,
    pub heuristic_alerts_html: bool,
    pub heuristic_alerts_pdf: bool,
}

impl Default for ClamdConfig {
    fn default() -> Self {
        ClamdConfig {
            max_file_size_mb: 100,
            max_scan_size_mb: 400,
            max_recursion: 17,
            max_files: 10000,
            scan_archives: true,
            scan_elf: true,
            scan_pe: true,
            scan_ole2: true,
            heuristic_alerts_html: true,
            heuristic_alerts_pdf: true,
        }
    }
}

/// Relevant fields from `freshclam.conf`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreshclamConfig {
    pub checks_per_day: u32,
    pub database_mirror: String,
    pub http_proxy_server: String,
    pub http_proxy_port: u16,
}

impl Default for FreshclamConfig {
    fn default() -> Self {
        FreshclamConfig {
            checks_per_day: 2,
            database_mirror: "database.clamav.net".into(),
            http_proxy_server: String::new(),
            http_proxy_port: 0,
        }
    }
}

/// Parse a ClamAV byte-size value like "10M" or "1G" into bytes.
pub fn parse_clamav_size(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (num_str, multiplier) = if s.ends_with('G') || s.ends_with('g') {
        (&s[..s.len() - 1], 1024 * 1024 * 1024u64)
    } else if s.ends_with('M') || s.ends_with('m') {
        (&s[..s.len() - 1], 1024 * 1024u64)
    } else if s.ends_with('K') || s.ends_with('k') {
        (&s[..s.len() - 1], 1024u64)
    } else {
        (s, 1u64)
    };
    num_str.parse::<u64>().ok().map(|n| n * multiplier)
}

/// Serialize bytes back to ClamAV notation ("10M").
pub fn format_clamav_size(bytes: u64) -> String {
    if bytes % (1024 * 1024 * 1024) == 0 {
        format!("{}G", bytes / (1024 * 1024 * 1024))
    } else if bytes % (1024 * 1024) == 0 {
        format!("{}M", bytes / (1024 * 1024))
    } else if bytes % 1024 == 0 {
        format!("{}K", bytes / 1024)
    } else {
        bytes.to_string()
    }
}

/// Parse a clamd.conf key=value line.
///
/// ClamAV config format: lines are `Key Value` (space-separated, no `=`).
pub fn parse_conf_line(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    if line.starts_with('#') || line.is_empty() {
        return None;
    }
    let mut parts = line.splitn(2, char::is_whitespace);
    let key = parts.next()?;
    let value = parts.next()?.trim();
    Some((key, value))
}

/// Parse the fields clamav-gui manages from a `clamd.conf` content string.
pub fn parse_clamd_conf(content: &str) -> ClamdConfig {
    let mut cfg = ClamdConfig::default();
    for line in content.lines() {
        let Some((key, val)) = parse_conf_line(line) else { continue };
        match key {
            "MaxFileSize"  => if let Some(b) = parse_clamav_size(val) { cfg.max_file_size_mb = (b / (1024 * 1024)) as u32; }
            "MaxScanSize"  => if let Some(b) = parse_clamav_size(val) { cfg.max_scan_size_mb = (b / (1024 * 1024)) as u32; }
            "MaxRecursion" => if let Ok(n) = val.parse() { cfg.max_recursion = n; }
            "MaxFiles"     => if let Ok(n) = val.parse() { cfg.max_files = n; }
            "ScanArchive"  => cfg.scan_archives = val != "false" && val != "no",
            "ScanELF"      => cfg.scan_elf = val != "false" && val != "no",
            "ScanPE"       => cfg.scan_pe = val != "false" && val != "no",
            "ScanOLE2"     => cfg.scan_ole2 = val != "false" && val != "no",
            _ => {}
        }
    }
    cfg
}

/// Parse freshclam.conf fields managed by the GUI.
pub fn parse_freshclam_conf(content: &str) -> FreshclamConfig {
    let mut cfg = FreshclamConfig::default();
    for line in content.lines() {
        let Some((key, val)) = parse_conf_line(line) else { continue };
        match key {
            "Checks"          => if let Ok(n) = val.parse() { cfg.checks_per_day = n; }
            "DatabaseMirror"  => cfg.database_mirror = val.to_string(),
            "HTTPProxyServer" => cfg.http_proxy_server = val.to_string(),
            "HTTPProxyPort"   => if let Ok(n) = val.parse() { cfg.http_proxy_port = n; }
            _ => {}
        }
    }
    cfg
}

/// Parse `OnAccessIncludePath` / `OnAccessExcludePath` directives from clamd.conf.
/// Returns `(watch_paths, exclude_paths)`.
pub fn parse_on_access_paths(content: &str) -> (Vec<String>, Vec<String>) {
    let mut watch = Vec::new();
    let mut exclude = Vec::new();
    for line in content.lines() {
        let Some((key, val)) = parse_conf_line(line) else { continue };
        match key {
            "OnAccessIncludePath" => watch.push(val.to_string()),
            "OnAccessExcludePath" => exclude.push(val.to_string()),
            _ => {}
        }
    }
    (watch, exclude)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_size_megabytes() {
        assert_eq!(parse_clamav_size("10M"), Some(10 * 1024 * 1024));
    }

    #[test]
    fn roundtrip_size() {
        let bytes = 100 * 1024 * 1024;
        assert_eq!(parse_clamav_size(&format_clamav_size(bytes)), Some(bytes));
    }
}
