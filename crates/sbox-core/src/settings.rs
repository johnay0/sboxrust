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
        std::fs::read_to_string(Self::path(data_dir))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        crate::write_atomic(
            &Self::path(data_dir),
            serde_json::to_string_pretty(self)?.as_bytes(),
        )
    }
}
