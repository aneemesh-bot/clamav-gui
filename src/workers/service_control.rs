use std::process::Stdio;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(Debug, Clone, PartialEq)]
pub enum ServiceTarget {
    Clamd,
    Clamonacc,
    Freshclam,
}

impl ServiceTarget {
    pub fn label(&self) -> &'static str {
        match self {
            ServiceTarget::Clamd => "Scanner Daemon",
            ServiceTarget::Clamonacc => "Real-Time Protection",
            ServiceTarget::Freshclam => "Signature Updater",
        }
    }

    fn candidates(&self) -> &'static [&'static str] {
        match self {
            ServiceTarget::Clamd => &["clamav", "clamav-daemon", "clamd"],
            ServiceTarget::Clamonacc => &["clamonacc", "clamav-clamonacc"],
            ServiceTarget::Freshclam => &["clamav-freshclam", "clamav-freshclamd", "freshclamd"],
        }
    }
}

#[derive(Debug, Clone)]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
}

/// Find which service unit name actually exists on this system.
async fn resolve_name(target: &ServiceTarget) -> Option<&'static str> {
    for &name in target.candidates() {
        let ok = Command::new("systemctl")
            .args(["cat", name])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            return Some(name);
        }
    }
    None
}

/// Append the minimum required OnAccess settings to clamd.conf if not already present.
/// Idempotent: reads the file unprivileged first; only calls pkexec if the setting is missing.
async fn ensure_clamonacc_config() -> Result<(), String> {
    let conf_path = "/etc/clamav/clamd.conf";
    let content = tokio::fs::read_to_string(conf_path).await.unwrap_or_default();
    let has_exclude = content.lines().any(|l| {
        let l = l.trim();
        !l.starts_with('#')
            && (l.starts_with("OnAccessExcludeUname ")
                || l.starts_with("OnAccessExcludeUID ")
                || l.starts_with("OnAccessExcludeRootUID "))
    });
    if has_exclude {
        return Ok(());
    }

    let to_append = "\n# Added by clamav-gui for on-access scanning\nOnAccessExcludeUname clamav\nOnAccessIncludePath /home\n";
    let mut child = Command::new("pkexec")
        .args(["tee", "-a", conf_path])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| format!("Cannot run pkexec: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(to_append.as_bytes()).await.ok();
    }
    let status = child.wait().await.map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(match status.code().unwrap_or(-1) {
            126 => "Authentication cancelled".into(),
            127 => "Not authorised (pkexec)".into(),
            c => format!("Config patch failed (code {c})"),
        });
    }
    Ok(())
}

pub async fn control(target: ServiceTarget, action: ServiceAction) -> Result<(), String> {
    if matches!((&target, &action), (ServiceTarget::Clamonacc, ServiceAction::Start)) {
        ensure_clamonacc_config().await?;
    }

    let name = resolve_name(&target)
        .await
        .unwrap_or_else(|| target.candidates()[0]);

    let action_str = match action {
        ServiceAction::Start => "start",
        ServiceAction::Stop => "stop",
        ServiceAction::Restart => "restart",
    };

    let out = Command::new("pkexec")
        .args(["systemctl", action_str, name])
        .output()
        .await
        .map_err(|e| format!("Cannot run pkexec: {e}"))?;

    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = stderr.trim();
        Err(if msg.is_empty() {
            format!("pkexec exited with {}", out.status)
        } else {
            msg.to_string()
        })
    }
}
