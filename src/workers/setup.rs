use tokio::process::Command;

#[derive(Debug, Clone)]
pub struct SetupStatus {
    pub clamd: bool,
    pub clamdscan: bool,
    pub freshclam: bool,
    pub clamscan: bool,
}

impl SetupStatus {
    pub fn ready(&self) -> bool {
        self.clamd && self.clamdscan && self.freshclam
    }
}

pub async fn check() -> SetupStatus {
    async fn which(bin: &str) -> bool {
        Command::new("which")
            .arg(bin)
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    let (clamd, clamdscan, freshclam, clamscan) =
        tokio::join!(which("clamd"), which("clamdscan"), which("freshclam"), which("clamscan"));

    SetupStatus { clamd, clamdscan, freshclam, clamscan }
}
