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

pub async fn control(target: ServiceTarget, action: ServiceAction) -> Result<(), String> {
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
