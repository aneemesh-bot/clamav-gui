use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct LastScan {
    pub files: u64,
    pub threats: u64,
    pub duration: String,
}

fn path() -> Option<std::path::PathBuf> {
    let home = std::env::var("HOME").ok()?;
    Some(std::path::PathBuf::from(home).join(".local/share/clamav-gui/last-scan.json"))
}

pub async fn save(files: u64, threats: u64, duration: &str) -> Result<(), String> {
    let p = path().ok_or("no HOME")?;
    tokio::fs::create_dir_all(p.parent().unwrap())
        .await
        .map_err(|e| e.to_string())?;
    let rec = LastScan { files, threats, duration: duration.to_string() };
    let json = serde_json::to_string(&rec).map_err(|e| e.to_string())?;
    tokio::fs::write(&p, json).await.map_err(|e| e.to_string())
}

pub fn load() -> Option<LastScan> {
    let p = path()?;
    let text = std::fs::read_to_string(p).ok()?;
    serde_json::from_str(&text).ok()
}
