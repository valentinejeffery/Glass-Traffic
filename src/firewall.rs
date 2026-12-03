use chrono::Local;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockKind {
    Ip,
    App,
}

impl BlockKind {
    pub fn label(&self) -> &'static str {
        match self {
            BlockKind::Ip => "IP",
            BlockKind::App => "App",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedRule {
    pub rule_name: String,
    pub kind: BlockKind,
    pub target: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallManager {
    pub rules: Vec<BlockedRule>,
}

impl FirewallManager {
    pub fn storage_path() -> PathBuf {
        #[cfg(windows)]
        {
            if let Ok(appdata) = std::env::var("APPDATA") {
                return PathBuf::from(appdata)
                    .join("PacketAtlas")
                    .join("blocked_rules.json");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("packetatlas")
                .join("blocked_rules.json");
        }
        PathBuf::from("packetatlas_blocked_rules.json")
    }

    pub fn load_or_default() -> Self {
        let path = Self::storage_path();
        if let Ok(content) = fs::read_to_string(&path) {
            if let Ok(mgr) = serde_json::from_str::<FirewallManager>(&content) {
                return mgr;
            }
        }
        Self::default()
    }

    fn save(&self) {
        let path = Self::storage_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(body) = serde_json::to_string_pretty(self) {
            let _ = fs::write(&path, body);
        }
    }

    pub fn is_blocked(&self, kind: BlockKind, target: &str) -> bool {
        self.rules.iter().any(|r| r.kind == kind && r.target == target)
    }

    pub fn block_ip(&mut self, ip: &str) -> Result<String, String> {
        let ip = ip.trim();
        if ip.is_empty() || ip == "0.0.0.0" || ip == "::" || ip == "127.0.0.1" {
            return Err("Cannot block local or unspecified IP.".to_string());
        }
        if self.is_blocked(BlockKind::Ip, ip) {
            return Ok(format!("{} is already blocked.", ip));
        }

        let rule_name = format!("PacketAtlas Block IP {}", ip);
        #[cfg(windows)]
        {
            run_netsh(&[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", rule_name),
                "dir=out",
                "action=block",
                &format!("remoteip={}", ip),
            ])?;
            run_netsh(&[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", rule_name),
                "dir=in",
                "action=block",
                &format!("remoteip={}", ip),
            ])?;
        }

        self.rules.push(BlockedRule {
            rule_name,
            kind: BlockKind::Ip,
            target: ip.to_string(),
            created_at: Local::now().format("%Y-%m-%d %H:%M").to_string(),
        });
        self.save();
        Ok(format!("Blocked IP {} in Windows Firewall.", ip))
    }

    pub fn block_app(&mut self, exe_path: &str, app_name: &str) -> Result<String, String> {
        let path = exe_path.trim();
        if path.is_empty() {
            return Err(format!(
                "Executable path unavailable for {}. Run as Administrator.",
                app_name
            ));
        }
        if self.is_blocked(BlockKind::App, path) {
            return Ok(format!("{} is already blocked.", app_name));
        }

        let rule_name = format!("PacketAtlas Block App {}", app_name);
        #[cfg(windows)]
        {
            run_netsh(&[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", rule_name),
                "dir=out",
                "action=block",
                &format!("program={}", path),
            ])?;
            run_netsh(&[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", rule_name),
                "dir=in",
                "action=block",
                &format!("program={}", path),
            ])?;
        }

        self.rules.push(BlockedRule {
            rule_name,
            kind: BlockKind::App,
            target: path.to_string(),
            created_at: Local::now().format("%Y-%m-%d %H:%M").to_string(),
        });
        self.save();
        Ok(format!("Blocked {} in Windows Firewall.", app_name))
    }

    pub fn unblock(&mut self, rule_name: &str) -> Result<String, String> {
        #[cfg(windows)]
        {
            run_netsh(&[
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={}", rule_name),
            ])?;
        }

        self.rules.retain(|r| r.rule_name != rule_name);
        self.save();
        Ok(format!("Removed firewall rule {}.", rule_name))
    }
}

#[cfg(windows)]
fn run_netsh(args: &[&str]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let out = Command::new("netsh")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to run netsh: {}", e))?;

    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let msg = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        if msg.to_lowercase().contains("elevation") || msg.to_lowercase().contains("administrator")
        {
            Err("Run PacketAtlas as Administrator to manage Windows Firewall rules.".to_string())
        } else {
            Err(format!("Windows Firewall error: {}", msg))
        }
    }
}
