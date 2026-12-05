//! User settings, persisted as `settings.json`.

use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum RouteMode {
    /// Rules decide: private/LAN and the bypass lists go direct, the rest through the proxy.
    #[default]
    Rule,
    /// Everything through the proxy (except LAN when `bypass_lan`).
    Global,
    /// Everything direct.
    Direct,
}

impl RouteMode {
    /// The Clash API mode name sing-box uses for `clash_mode` rules.
    pub fn clash_name(self) -> &'static str {
        match self {
            RouteMode::Rule => "Rule",
            RouteMode::Global => "Global",
            RouteMode::Direct => "Direct",
        }
    }
    pub const ALL: [RouteMode; 3] = [RouteMode::Rule, RouteMode::Global, RouteMode::Direct];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TunStack {
    #[default]
    Mixed,
    System,
    Gvisor,
}

impl TunStack {
    pub fn as_str(self) -> &'static str {
        match self {
            TunStack::Mixed => "mixed",
            TunStack::System => "system",
            TunStack::Gvisor => "gvisor",
        }
    }
    pub const ALL: [TunStack; 3] = [TunStack::Mixed, TunStack::System, TunStack::Gvisor];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsStrategy {
    #[default]
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

impl DnsStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            DnsStrategy::PreferIpv4 => "prefer_ipv4",
            DnsStrategy::PreferIpv6 => "prefer_ipv6",
            DnsStrategy::Ipv4Only => "ipv4_only",
            DnsStrategy::Ipv6Only => "ipv6_only",
        }
    }
    pub const ALL: [DnsStrategy; 4] = [
        DnsStrategy::PreferIpv4,
        DnsStrategy::PreferIpv6,
        DnsStrategy::Ipv4Only,
        DnsStrategy::Ipv6Only,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    System,
    Dark,
    Light,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    // Inbounds
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub system_proxy: bool,
    pub tun: bool,
    pub tun_stack: TunStack,
    pub tun_mtu: u32,
    pub tun_strict_route: bool,
    pub tun_ipv6: bool,

    // Routing
    pub mode: RouteMode,
    pub bypass_lan: bool,
    /// Country codes whose IPs and domains go direct in Rule mode (sing-geoip / sing-geosite rule sets).
    pub bypass_countries: Vec<String>,
    pub block_ads: bool,
    /// One per line: `domain`, `.suffix`, `keyword:x`, `regex:x`, an IP or CIDR, or `process:name`.
    pub direct_rules: String,
    pub proxy_rules: String,
    pub block_rules: String,
    /// Base URL of the `.srs` rule sets; `{name}` is replaced by e.g. `geoip-cn`.
    pub rule_set_url: String,

    // DNS
    pub remote_dns: String,
    pub direct_dns: String,
    pub dns_strategy: DnsStrategy,

    // Core
    pub core_path: String,
    pub log_level: String,
    pub sniff: bool,
    pub test_url: String,
    pub test_timeout_ms: u64,
    pub subscription_user_agent: String,
    /// Fetch subscriptions through the running core.
    pub sub_via_proxy: bool,
    /// Extra JSON merged into the generated config (advanced; a JSON object).
    pub custom_config: String,

    // App
    pub theme: Theme,
    pub start_minimized: bool,
    /// The window's close button hides it to the tray (when a tray is available).
    pub close_to_tray: bool,
    /// The first-close explanation was shown.
    pub tray_hint_shown: bool,
    /// Check GitHub for newer sboxrust and sing-box releases (at start and daily).
    pub check_updates: bool,
    pub connect_on_start: bool,
    pub last_group: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mixed_port: 2080,
            allow_lan: false,
            system_proxy: false,
            tun: false,
            tun_stack: TunStack::Mixed,
            tun_mtu: 9000,
            tun_strict_route: true,
            tun_ipv6: true,
            mode: RouteMode::Rule,
            bypass_lan: true,
            bypass_countries: Vec::new(),
            block_ads: false,
            direct_rules: String::new(),
            proxy_rules: String::new(),
            block_rules: String::new(),
            rule_set_url:
                "https://raw.githubusercontent.com/SagerNet/sing-{kind}/rule-set/{name}.srs".into(),
            remote_dns: "https://1.1.1.1/dns-query".into(),
            direct_dns: "local".into(),
            dns_strategy: DnsStrategy::PreferIpv4,
            core_path: String::new(),
            log_level: "info".into(),
            sniff: true,
            test_url: "https://www.gstatic.com/generate_204".into(),
            test_timeout_ms: 5000,
            subscription_user_agent: format!(
                "sboxrust/{} sing-box/{}",
                env!("CARGO_PKG_VERSION"),
                crate::SING_BOX_VERSION
            ),
            sub_via_proxy: false,
            custom_config: String::new(),
            theme: Theme::System,
            start_minimized: false,
            close_to_tray: true,
            tray_hint_shown: false,
            check_updates: true,
            connect_on_start: false,
            last_group: crate::model::DEFAULT_GROUP,
        }
    }
}

impl Settings {
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("settings.json")
    }

    pub fn load(data_dir: &Path) -> Self {
        Self::load_checked(data_dir).0
    }

    /// Loads the settings, keeping every valid value. Values that can't be read (e.g. hand-edited, or written by
    /// a newer version) fall back to their defaults; a file that isn't JSON at all is moved aside. Either way the
    /// original is kept as `settings.broken-<time>.json`, and the message says what happened.
    pub fn load_checked(data_dir: &Path) -> (Self, Option<String>) {
        let path = Self::path(data_dir);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Self::default(), None),
            Err(e) => {
                return (
                    Self::default(),
                    Some(format!("{} could not be read: {e}", path.display())),
                );
            }
        };
        let backup = data_dir.join(format!("settings.broken-{}.json", crate::util::now_secs()));
        match parse_lenient(&text) {
            Ok((mut s, dropped)) => {
                s.migrate();
                if dropped.is_empty() {
                    return (s, None);
                }
                let saved = std::fs::copy(&path, &backup).is_ok();
                let msg = format!(
                    "Some settings could not be read and were reset to their defaults: {}{}",
                    dropped.join(", "),
                    if saved {
                        format!(" (the original file was saved as {})", backup.display())
                    } else {
                        String::new()
                    }
                );
                (s, Some(msg))
            }
            Err(e) => {
                let moved = std::fs::rename(&path, &backup).is_ok();
                let msg = format!(
                    "settings.json could not be read ({e}), so the defaults are used{}",
                    if moved {
                        format!("; the file was moved to {}", backup.display())
                    } else {
                        String::new()
                    }
                );
                (Self::default(), Some(msg))
            }
        }
    }

    /// Keeps values written by older versions current.
    fn migrate(&mut self) {
        // The default User-Agent names the sboxrust and sing-box versions; older versions saved theirs.
        let ua = self.subscription_user_agent.trim();
        let mut words = ua.split(' ');
        let generated = matches!(
            (words.next(), words.next(), words.next()),
            (Some(a), Some(b), None) if a.starts_with("sboxrust/") && b.starts_with("sing-box/")
        );
        if ua.is_empty() || generated {
            self.subscription_user_agent = Self::default().subscription_user_agent;
        }
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        crate::write_atomic(
            &Self::path(data_dir),
            serde_json::to_string_pretty(self)?.as_bytes(),
        )
    }
}

/// Parses settings, dropping (and naming) the fields whose values don't fit, instead of failing on the first one.
fn parse_lenient(text: &str) -> Result<(Settings, Vec<String>)> {
    let v: serde_json::Value = serde_json::from_str(text)?;
    if let Ok(s) = serde_json::from_value::<Settings>(v.clone()) {
        return Ok((s, Vec::new()));
    }
    let serde_json::Value::Object(map) = v else {
        anyhow::bail!("not a JSON object");
    };
    let mut good = serde_json::Map::new();
    let mut dropped = Vec::new();
    for (k, val) in map {
        let mut trial = good.clone();
        trial.insert(k.clone(), val.clone());
        if serde_json::from_value::<Settings>(serde_json::Value::Object(trial)).is_ok() {
            good.insert(k, val);
        } else {
            dropped.push(k);
        }
    }
    Ok((
        serde_json::from_value(serde_json::Value::Object(good))?,
        dropped,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("sbox-settings-{}", crate::util::random_secret()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn bad_values_fall_back_one_by_one() {
        let d = dir();
        std::fs::write(
            Settings::path(&d),
            r#"{"mixed_port": 70000, "tun_stack": "future", "direct_rules": "example.com", "subscription_user_agent": "sboxrust/0.1.0 sing-box/1.12.0"}"#,
        )
        .unwrap();
        let (s, msg) = Settings::load_checked(&d);
        assert_eq!(s.direct_rules, "example.com");
        assert_eq!(s.mixed_port, 2080);
        assert_eq!(s.tun_stack, TunStack::Mixed);
        assert_eq!(
            s.subscription_user_agent,
            Settings::default().subscription_user_agent
        );
        let msg = msg.unwrap();
        assert!(
            msg.contains("mixed_port") && msg.contains("tun_stack"),
            "{msg}"
        );
        // The original is kept.
        assert!(std::fs::read_dir(&d).unwrap().flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("settings.broken-")
        }));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unparsable_file_is_moved_aside() {
        let d = dir();
        std::fs::write(Settings::path(&d), "{ not json").unwrap();
        let (s, msg) = Settings::load_checked(&d);
        assert_eq!(s, Settings::default());
        assert!(msg.is_some());
        assert!(!Settings::path(&d).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn custom_user_agent_is_kept() {
        let mut s = Settings {
            subscription_user_agent: "clash.meta".into(),
            ..Settings::default()
        };
        s.migrate();
        assert_eq!(s.subscription_user_agent, "clash.meta");
    }
}
