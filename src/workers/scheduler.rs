use std::path::PathBuf;
use tokio::process::Command;

#[derive(Debug, Clone, Copy)]
pub enum Frequency {
    Daily,
    Weekly,
    Monthly,
}

impl Frequency {
    pub fn from_idx(i: u32) -> Self {
        match i {
            1 => Self::Weekly,
            2 => Self::Monthly,
            _ => Self::Daily,
        }
    }

    fn on_calendar(self, hour: u32) -> String {
        match self {
            Self::Daily   => format!("*-*-* {:02}:00:00", hour),
            Self::Weekly  => format!("Mon *-*-* {:02}:00:00", hour),
            Self::Monthly => format!("*-*-01 {:02}:00:00", hour),
        }
    }
}

fn unit_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    PathBuf::from(home).join(".config/systemd/user")
}

fn service_content(description: &str, exec: &str) -> String {
    format!("[Unit]\nDescription={description}\n\n[Service]\nType=oneshot\nExecStart={exec}\n")
}

fn timer_content(description: &str, on_calendar: &str) -> String {
    format!(
        "[Unit]\nDescription={description}\n\n\
         [Timer]\nOnCalendar={on_calendar}\nPersistent=true\n\n\
         [Install]\nWantedBy=timers.target\n"
    )
}

/// Write or remove unit files for both scan types, reload systemd, then enable/disable timers.
/// `quick`/`full`: `Some((freq_idx, hour))` to enable, `None` to disable.
pub async fn apply_schedule(
    quick: Option<(u32, u32)>,
    full: Option<(u32, u32)>,
) -> Result<(), String> {
    let dir = unit_dir();
    tokio::fs::create_dir_all(&dir).await.map_err(|e| e.to_string())?;

    write_or_remove_unit(
        &dir, "clamav-quick-scan", quick,
        "ClamAV Quick Scan", "/usr/bin/clamdscan --fdpass %h",
    ).await?;
    write_or_remove_unit(
        &dir, "clamav-full-scan", full,
        "ClamAV Full System Scan", "/usr/bin/clamdscan --fdpass /",
    ).await?;

    run_systemctl(&["daemon-reload"]).await?;

    for (name, enabled) in [
        ("clamav-quick-scan.timer", quick.is_some()),
        ("clamav-full-scan.timer",  full.is_some()),
    ] {
        if enabled {
            run_systemctl(&["enable", "--now", name]).await?;
        } else {
            let _ = run_systemctl(&["disable", "--now", name]).await;
        }
    }

    Ok(())
}

async fn write_or_remove_unit(
    dir: &std::path::Path,
    stem: &str,
    params: Option<(u32, u32)>,
    description: &str,
    exec: &str,
) -> Result<(), String> {
    let svc = dir.join(format!("{stem}.service"));
    let tmr = dir.join(format!("{stem}.timer"));

    match params {
        None => {
            let _ = tokio::fs::remove_file(&svc).await;
            let _ = tokio::fs::remove_file(&tmr).await;
        }
        Some((freq_idx, hour)) => {
            let freq = Frequency::from_idx(freq_idx);
            tokio::fs::write(&svc, service_content(description, exec))
                .await
                .map_err(|e| format!("write {stem}.service: {e}"))?;
            tokio::fs::write(&tmr, timer_content(description, &freq.on_calendar(hour)))
                .await
                .map_err(|e| format!("write {stem}.timer: {e}"))?;
        }
    }
    Ok(())
}

async fn run_systemctl(args: &[&str]) -> Result<(), String> {
    let status = Command::new("systemctl")
        .arg("--user")
        .args(args)
        .status()
        .await
        .map_err(|e| format!("systemctl: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "systemctl --user {} failed (code {:?})",
            args.join(" "),
            status.code()
        ))
    }
}

/// Parse existing timer files and return `(quick_params, full_params)`.
/// Each is `Some((freq_idx, hour))` if the timer file exists, `None` otherwise.
pub fn load_schedule() -> (Option<(u32, u32)>, Option<(u32, u32)>) {
    let dir = unit_dir();
    (
        parse_timer_file(&dir.join("clamav-quick-scan.timer")),
        parse_timer_file(&dir.join("clamav-full-scan.timer")),
    )
}

fn parse_timer_file(path: &std::path::Path) -> Option<(u32, u32)> {
    let content = std::fs::read_to_string(path).ok()?;
    let on_cal = content
        .lines()
        .find(|l| l.starts_with("OnCalendar="))?
        .trim_start_matches("OnCalendar=");

    let freq_idx = if on_cal.starts_with("Mon") {
        1
    } else if on_cal.contains("-01 ") {
        2
    } else {
        0
    };

    let time_part = on_cal.rsplit(' ').next()?;
    let hour: u32 = time_part.splitn(2, ':').next()?.parse().ok()?;
    Some((freq_idx, hour))
}
