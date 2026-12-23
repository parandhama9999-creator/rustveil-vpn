use crate::crypto::Psk;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const DEFAULT_DOH_URL: &str = "https://1.1.1.1/dns-query";
pub const DEFAULT_OBFS_PADDING: u8 = 48;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub listen_addr: String,
    pub psk: String,
    #[serde(default = "default_doh_url")]
    pub doh_url: String,
    #[serde(default = "default_fallback_dns")]
    pub fallback_dns: String,
    #[serde(default = "default_obfs_padding")]
    pub obfs_padding_max: u8,
    #[serde(default)]
    pub metrics_addr: Option<String>,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    #[serde(default)]
    pub allow_private_targets: bool,
}

impl ServerConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let raw = fs::read_to_string(path.as_ref())
            .with_context(|| format!("failed to read server config: {}", path.as_ref().display()))?;
        let cfg: Self = serde_json::from_str(&raw).context("invalid server config JSON")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<Psk> {
        if self.listen_addr.trim().is_empty() {
            bail!("listen_addr cannot be empty");
        }
        if self.max_connections == 0 {
            bail!("max_connections must be > 0");
        }
        Psk::from_base64(&self.psk)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub region: String,
    pub server_addr: String,
    pub psk: String,
    #[serde(default = "default_doh_url")]
    pub doh_url: String,
    #[serde(default = "default_obfs_padding")]
    pub obfs_padding_max: u8,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl ServerProfile {
    pub fn validate(&self) -> Result<Psk> {
        if self.id.trim().is_empty() {
            bail!("profile id cannot be empty");
        }
        if self.server_addr.trim().is_empty() {
            bail!("profile '{}' server_addr cannot be empty", self.id);
        }
        Psk::from_base64(&self.psk)
            .with_context(|| format!("invalid PSK in profile '{}'", self.id))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    #[serde(default = "default_socks_addr")]
    pub local_socks_addr: String,
    #[serde(default)]
    pub local_dns_addr: Option<String>,
    #[serde(default = "default_web_ui_addr")]
    pub web_ui_addr: Option<String>,
    #[serde(default = "default_true")]
    pub kill_switch: bool,
    #[serde(default = "default_true")]
    pub doh_enabled: bool,
    #[serde(default = "default_true")]
    pub auto_reconnect: bool,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u64,
    pub active_profile_id: String,
    pub profiles: Vec<ServerProfile>,
}

impl ClientConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let raw = fs::read_to_string(path.as_ref())
            .with_context(|| format!("failed to read client config: {}", path.as_ref().display()))?;
        let cfg: Self = serde_json::from_str(&raw).context("invalid client config JSON")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.profiles.is_empty() {
            bail!("at least one server profile is required");
        }
        for profile in &self.profiles {
            profile.validate()?;
        }
        if !self.profiles.iter().any(|p| p.id == self.active_profile_id) {
            bail!(
                "active_profile_id '{}' not found in profiles",
                self.active_profile_id
            );
        }
        Ok(())
    }

    pub fn active_profile(&self) -> Option<&ServerProfile> {
        self.profiles.iter().find(|p| p.id == self.active_profile_id)
    }
}

fn default_doh_url() -> String {
    DEFAULT_DOH_URL.to_string()
}

fn default_fallback_dns() -> String {
    "1.1.1.1:53".to_string()
}

fn default_obfs_padding() -> u8 {
    DEFAULT_OBFS_PADDING
}

fn default_max_connections() -> usize {
    1024
}

fn default_socks_addr() -> String {
    "127.0.0.1:1080".to_string()
}

fn default_web_ui_addr() -> Option<String> {
    Some("127.0.0.1:9090".to_string())
}

fn default_connect_timeout() -> u64 {
    10
}

fn default_true() -> bool {
    true
}
