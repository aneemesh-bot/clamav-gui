use std::process::Stdio;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub enum Event {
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
    let mut child = match Command::new("freshclam")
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
        Ok(s) if s.success() => on_event(Event::Done),
        Ok(s) => on_event(Event::Failed(format!("freshclam exited with {s}"))),
        Err(e) => on_event(Event::Failed(e.to_string())),
    }
}
