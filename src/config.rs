use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRulesConfig {
    pub watched_countries: Vec<String>,
    pub watched_ports: Vec<u16>,
    pub upload_spike_mb_per_sec: f32,
    pub alert_on_high_risk: bool,
    pub alert_on_proxy: bool,
}

impl Default for AlertRulesConfig {
    fn default() -> Self {
        Self {
            watched_countries: Vec::new(),
            watched_ports: vec![22, 3389, 445],
            upload_spike_mb_per_sec: 10.0,
            alert_on_high_risk: true,
            alert_on_proxy: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub theme: String,
    pub map_style: String,
    pub home_lat: Option<f32>,
    pub home_lon: Option<f32>,
    pub home_label: Option<String>,
    pub start_with_windows: bool,
    pub tray_notifications: bool,
    pub abuseipdb_key: String,
    pub vt_key: String,
    pub alert_rules: AlertRulesConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            theme: "charcoal".to_string(),
            map_style: "map".to_string(),
            home_lat: None,
            home_lon: None,
            home_label: None,
            start_with_windows: false,
            tray_notifications: true,
            abuseipdb_key: String::new(),
            vt_key: String::new(),
            alert_rules: AlertRulesConfig::default(),
        }
    }
}

impl AppConfig {
    pub fn storage_path() -> PathBuf {
        #[cfg(windows)]
        {
            if let Ok(appdata) = std::env::var("APPDATA") {
                return PathBuf::from(appdata)
                    .join("PacketAtlas")
                    .join("settings.json");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("packetatlas")
                .join("settings.json");
        }
        PathBuf::from("packetatlas_settings.json")
    }

    pub fn load_or_default() -> Self {
        let path = Self::storage_path();
        if let Ok(content) = fs::read_to_string(&path) {
            if let Ok(cfg) = serde_json::from_str::<AppConfig>(&content) {
                return cfg;
            }
        }
        Self::default()
    }

    pub fn save(&self) -> Result<(), String> {
        let path = Self::storage_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let body = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        fs::write(&path, body).map_err(|e| e.to_string())
    }
}

/// Enable or disable auto-start on Windows login (minimized to system tray).
pub fn apply_start_with_windows(enable: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let run_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        let output = if enable {
            let cmd_val = format!("\"{}\" --minimized", exe.display());
            Command::new("reg")
                .args(["add", run_key, "/v", "PacketAtlas", "/t", "REG_SZ", "/d", &cmd_val, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| e.to_string())?
        } else {
            Command::new("reg")
                .args(["delete", run_key, "/v", "PacketAtlas", "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| e.to_string())?
        };
        if output.status.success() || !enable {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
        }
    }
    #[cfg(not(windows))]
    {
        let _ = enable;
        Ok(())
    }
}
