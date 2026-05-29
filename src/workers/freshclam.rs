use std::process::Stdio;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub enum Event {
    /// A streamed line of freshclam output. Retained for callers that display
    /// live update progress; the current relm4 handler ignores the payload.
    #[allow(dead_code)]
    Line(String),
    Done,
    Failed(String),
}

/// Spawn `freshclam` and forward each line of output plus a terminal Done/Failed
/// event via the `on_event` callback. Merges stdout and stderr.
pub async fn run<F>(on_event: F)
where
    F: Fn(Event) + Send + 'static,
{
    // Stop the freshclam daemon (if running) so the one-shot run isn't blocked
    // by the PID file, then restart the daemon after the update completes.
    let mut child = match Command::new("pkexec")
        .args([
            "sh", "-c",
            "systemctl stop clamav-freshclam 2>/dev/null; \
             freshclam; STATUS=$?; \
             systemctl start clamav-freshclam 2>/dev/null; \
             exit $STATUS",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            on_event(Event::Failed(format!("Cannot start freshclam: {e}")));
            return;
        }
    };

    // Channel to merge stdout + stderr lines onto a single stream.
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();

    if let Some(stdout) = child.stdout.take() {
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                tx.send(line).ok();
            }
        });
    }

    if let Some(stderr) = child.stderr.take() {
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                tx.send(line).ok();
            }
        });
    }

    // Drop our sender copy so the channel closes when both reader tasks finish.
    drop(tx);

    while let Some(line) = rx.recv().await {
        on_event(Event::Line(line));
    }

    match child.wait().await {
        // 0 = updated, 1 = already up-to-date; both are successful outcomes
        Ok(s) if matches!(s.code(), Some(0) | Some(1)) => on_event(Event::Done),
        Ok(s) => {
            let code = s.code().unwrap_or(-1);
            let msg = match code {
                126 => "Authentication cancelled".into(),
                127 => "Not authorised (pkexec)".into(),
                _ => format!("freshclam exited with error code {code}"),
            };
            on_event(Event::Failed(msg))
        }
        Err(e) => on_event(Event::Failed(e.to_string())),
    }
}
