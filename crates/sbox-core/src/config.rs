//! Generates the sing-box configuration (1.12+ formats: new DNS servers, rule actions, endpoints).

use std::path::PathBuf;

use anyhow::{Result, anyhow, bail};
use serde_json::{Map, Value, json};

use crate::model::Profile;
use crate::settings::Settings;
use crate::util::is_endpoint_type;

pub const PROXY_TAG: &str = "proxy";
pub const DIRECT_TAG: &str = "direct";
const DNS_REMOTE: &str = "dns-remote";
const DNS_DIRECT: &str = "dns-direct";
/// The system resolver; resolves the host name of the direct DNS server.
const DNS_BOOTSTRAP: &str = "dns-bootstrap";
/// Rule fields that match the destination domain (the ones DNS rules understand).
const DOMAIN_FIELDS: [&str; 4] = ["domain", "domain_suffix", "domain_keyword", "domain_regex"];
/// Names that only the local network can resolve: private-use TLDs (RFC 6762, RFC 8375, `.internal`).
const LAN_SUFFIXES: [&str; 6] = [
    "lan",
    "local",
    "localdomain",
    "home.arpa",
    "internal",
    "localhost",
];
/// Single-label names (`nas`, `printer`) resolve through the LAN's search domain.
const SINGLE_LABEL_REGEX: &str = r"^[^.]+$";

pub fn profile_tag(id: u64) -> String {
    format!("p{id}")
}

pub fn tag_profile_id(tag: &str) -> Option<u64> {
    tag.strip_prefix('p')?.parse().ok()
}

/// A rule set referenced by the settings: `geoip-cn` from sing-geoip, `geosite-cn` from sing-geosite.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleSetRef(pub String);

impl RuleSetRef {
    pub fn kind(&self) -> &str {
        if self.0.starts_with("geoip-") {
            "geoip"
        } else {
            "geosite"
        }
    }
    pub fn url(&self, template: &str) -> String {
        template
            .replace("{kind}", self.kind())
            .replace("{name}", &self.0)
    }
    pub fn file_name(&self) -> String {
        format!("{}.srs", self.0)
    }
}

pub struct BuildInput<'a> {
    pub settings: &'a Settings,
    /// Profiles to include (the selector lets the running core switch between them).
    pub profiles: Vec<&'a Profile>,
    pub selected: u64,
    pub clash_api: Option<(u16, String)>,
    /// Local path of a downloaded rule set, if available.
    pub rule_set_path: &'a dyn Fn(&RuleSetRef) -> Option<PathBuf>,
}

pub struct BuildOutput {
    pub config: Value,
    /// Rule sets the settings use but which are not downloaded; their rules were left out.
    pub missing_rule_sets: Vec<RuleSetRef>,
}

/// Outbounds/endpoints of one profile with tags assigned; helper tags are prefixed by the profile tag.
pub fn profile_outbounds(p: &Profile) -> (Vec<Value>, Vec<Value>) {
    let tag = profile_tag(p.id);
    let rename = |t: &str| format!("{tag}-{t}");
    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    let mut push = |mut o: Value, t: String| {
        if let Some(obj) = o.as_object_mut() {
            obj.insert("tag".into(), t.into());
            if let Some(d) = obj.get("detour").and_then(Value::as_str).map(str::to_owned) {
                obj.insert("detour".into(), rename(&d).into());
            }
        }
        if is_endpoint_type(o["type"].as_str().unwrap_or_default()) {
            endpoints.push(o);
        } else {
            outbounds.push(o);
        }
    };
    push(p.outbound.clone(), tag.clone());
    for (i, e) in p.extra.iter().enumerate() {
        let t = e["tag"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or(format!("hop{i}"));
        push(e.clone(), rename(&t));
    }
    (outbounds, endpoints)
}

/// Parses a DNS server spec into a sing-box 1.12+ DNS server object.
/// `local`, `dhcp://auto`, `1.1.1.1`, `udp://`, `tcp://`, `tls://`, `quic://`, `https://`, `h3://`.
/// A server given by host name gets a `domain_resolver`: the direct DNS server, or for the direct DNS server
/// itself the system resolver (`dns-bootstrap`, which the config must then define).
pub fn dns_server(spec: &str, tag: &str, detour: Option<&str>) -> Result<Value> {
    let spec = spec.trim();
    let mut s = Map::new();
    s.insert("tag".into(), tag.into());
    if spec.is_empty() || spec == "local" {
        s.insert("type".into(), "local".into());
        return Ok(s.into());
    }
    if let Some(iface) = spec.strip_prefix("dhcp://") {
        s.insert("type".into(), "dhcp".into());
        if !iface.is_empty() && iface != "auto" {
            s.insert("interface".into(), iface.into());
        }
        return Ok(s.into());
    }
    let (scheme, rest) = spec.split_once("://").unwrap_or(("udp", spec));
    let ty = match scheme {
        "udp" => "udp",
        "tcp" => "tcp",
        "tls" | "dot" => "tls",
        "quic" | "doq" => "quic",
        "https" | "doh" => "https",
        "h3" | "http3" => "h3",
        other => bail!("unknown DNS scheme {other}://"),
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], Some(&rest[i..])),
        None => (rest, None),
    };
    let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
        let (h, p) = h
            .split_once(']')
            .ok_or_else(|| anyhow!("bad DNS server {spec}"))?;
        (h, p.strip_prefix(':'))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, Some(p)),
            _ => (hostport, None),
        }
    };
    if host.is_empty() {
        bail!("bad DNS server {spec}");
    }
    s.insert("type".into(), ty.into());
    s.insert("server".into(), host.into());
    if let Some(p) = port {
        let p: u16 = p.parse().map_err(|_| anyhow!("bad DNS port in {spec}"))?;
        s.insert("server_port".into(), p.into());
    }
    if matches!(ty, "https" | "h3")
        && let Some(path) = path.filter(|p| *p != "/dns-query")
    {
        s.insert("path".into(), path.into());
    }
    if let Some(d) = detour {
        s.insert("detour".into(), d.into());
    }
    if host.parse::<std::net::IpAddr>().is_err() {
        let resolver = if tag == DNS_DIRECT {
            DNS_BOOTSTRAP
        } else {
            DNS_DIRECT
        };
        s.insert("domain_resolver".into(), resolver.into());
    }
    Ok(s.into())
}

/// The prefixes a rule line may start with (case-insensitive), e.g. `keyword:ads`, `GEOSITE:netflix`.
const RULE_PREFIXES: [&str; 10] = [
    "full", "domain", "suffix", "keyword", "regex", "process", "port", "geoip", "geosite", "ip",
];

/// One parsed rule line.
#[derive(Debug, PartialEq)]
enum RuleItem {
    /// A destination field (`domain*`, `ip_cidr`); sing-box ORs these within one rule.
    Dest(&'static str, String),
    ProcessName(String),
    ProcessPath(String),
    /// `port` or `port_range` (also OR-ed with each other).
    Port(&'static str, Value),
    Set(RuleSetRef),
}

/// Parses one rule line: `Ok(None)` for blank and comment lines, `Err(reason)` for lines that are ignored.
fn parse_rule_line(line: &str) -> Result<Option<RuleItem>, String> {
    let line = line.split('#').next().unwrap_or("").trim();
    if line.is_empty() {
        return Ok(None);
    }
    let prefixed = line.split_once(':').and_then(|(p, v)| {
        let p = p.trim().to_ascii_lowercase();
        RULE_PREFIXES.contains(&p.as_str()).then(|| (p, v.trim()))
    });
    let Some((prefix, value)) = prefixed else {
        return bare_rule_item(line).map(Some);
    };
    if value.is_empty() {
        return Err("has nothing after the prefix".into());
    }
    let item = match prefix.as_str() {
        "full" | "domain" => RuleItem::Dest(
            "domain",
            domain_name(value, false).ok_or("is not a valid domain")?,
        ),
        "suffix" => RuleItem::Dest(
            "domain_suffix",
            domain_name(value, true).ok_or("is not a valid domain suffix")?,
        ),
        "keyword" => RuleItem::Dest("domain_keyword", value.to_lowercase()),
        "regex" => RuleItem::Dest("domain_regex", value.into()),
        "process" if value.contains(['/', '\\']) => RuleItem::ProcessPath(value.into()),
        "process" => RuleItem::ProcessName(value.into()),
        "port" => {
            port_item(value).ok_or("is not a port (1-65535) or a range like port:8000-9000")?
        }
        "geoip" | "geosite" => {
            let name = value.to_ascii_lowercase();
            let ok = !name.starts_with('.')
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.!@".contains(c));
            if !ok {
                return Err("is not a valid rule set name".into());
            }
            RuleItem::Set(RuleSetRef(format!("{prefix}-{name}")))
        }
        _ => RuleItem::Dest(
            "ip_cidr",
            ip_cidr(value).ok_or("is not an IP address or CIDR")?,
        ),
    };
    Ok(Some(item))
}

/// A line without a known prefix: an IP, a CIDR or a domain suffix (`example.com`, `*.example.com`, `.example.com`).
fn bare_rule_item(line: &str) -> Result<RuleItem, String> {
    if let Some(c) = ip_cidr(line) {
        return Ok(RuleItem::Dest("ip_cidr", c));
    }
    if line
        .split_once('/')
        .is_some_and(|(a, _)| a.parse::<std::net::IpAddr>().is_ok())
    {
        return Err("has an invalid CIDR prefix length".into());
    }
    let d = line.strip_prefix("*.").unwrap_or(line);
    domain_name(d, true)
        .map(|d| RuleItem::Dest("domain_suffix", d))
        .ok_or_else(|| "is not a domain, IP/CIDR, or known prefix".into())
}

/// A lowercased domain name without the trailing dot, if `d` can be one; `suffix` allows a leading dot
/// (sing-box: subdomains only).
fn domain_name(d: &str, suffix: bool) -> Option<String> {
    let d = d.strip_suffix('.').unwrap_or(d).to_ascii_lowercase();
    let body = if suffix {
        d.strip_prefix('.').unwrap_or(&d)
    } else {
        &d
    };
    let labels: Vec<&str> = body.split('.').collect();
    let ok = !body.is_empty()
        && body.len() <= 253
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        // A top-level domain is never all digits; such lines are mistyped IPs.
        && !labels.last().is_some_and(|l| l.chars().all(|c| c.is_ascii_digit()));
    ok.then_some(d)
}

/// `1.2.3.4` → `1.2.3.4/32`, `::1` → `::1/128`, a valid CIDR as is.
fn ip_cidr(v: &str) -> Option<String> {
    if let Ok(ip) = v.parse::<std::net::IpAddr>() {
        return Some(format!("{v}/{}", if ip.is_ipv4() { 32 } else { 128 }));
    }
    let (addr, len) = v.split_once('/')?;
    let max = if addr.parse::<std::net::IpAddr>().ok()?.is_ipv4() {
        32
    } else {
        128
    };
    (len.parse::<u8>().ok()? <= max).then(|| v.into())
}

/// `443` → `port`; `8000-9000`, `8000:9000`, `8000:` → `port_range` (sing-box's `start:end`).
fn port_item(v: &str) -> Option<RuleItem> {
    let port = |p: &str| p.trim().parse::<u16>().ok().filter(|p| *p > 0);
    if let Some(p) = port(v) {
        return Some(RuleItem::Port("port", p.into()));
    }
    let (a, b) = v.split_once(['-', ':'])?;
    let (a, b) = (a.trim(), b.trim());
    let (start, end) = (port(a), port(b));
    let valid = match (start, end) {
        (Some(s), Some(e)) => s <= e,
        (Some(_), None) => b.is_empty(),
        (None, Some(_)) => a.is_empty(),
        (None, None) => false,
    };
    valid.then(|| RuleItem::Port("port_range", format!("{a}:{b}").into()))
}

/// Custom rule lines → sing-box rule matchers (each map is one rule; fields inside are OR-ed by sing-box).
/// Lines that `rule_line_problems` reports are skipped.
pub fn parse_rule_lines(text: &str) -> (Vec<Map<String, Value>>, Vec<RuleSetRef>) {
    let mut dest = Map::new();
    let mut names = Map::new();
    let mut paths = Map::new();
    let mut ports = Map::new();
    let mut sets = Vec::new();
    let add = |m: &mut Map<String, Value>, k: &str, v: Value| {
        if let Some(a) = m
            .entry(k)
            .or_insert_with(|| Value::Array(vec![]))
            .as_array_mut()
        {
            a.push(v);
        }
    };
    for line in text.lines() {
        match parse_rule_line(line) {
            Ok(Some(RuleItem::Dest(k, v))) => add(&mut dest, k, v.into()),
            Ok(Some(RuleItem::ProcessName(v))) => add(&mut names, "process_name", v.into()),
            Ok(Some(RuleItem::ProcessPath(v))) => add(&mut paths, "process_path", v.into()),
            Ok(Some(RuleItem::Port(k, v))) => add(&mut ports, k, v),
            Ok(Some(RuleItem::Set(r))) => {
                if !sets.contains(&r) {
                    sets.push(r);
                }
            }
            Ok(None) | Err(_) => {}
        }
    }
    // process_name and process_path are AND-ed by sing-box, so they need rules of their own.
    let rules = [dest, names, paths, ports]
        .into_iter()
        .filter(|m| !m.is_empty())
        .collect();
    (rules, sets)
}

/// One message per rule line that `parse_rule_lines` ignores, e.g.
/// `line 3: "foo bar" is not a domain, IP/CIDR, or known prefix`.
pub fn rule_line_problems(text: &str) -> Vec<String> {
    text.lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let reason = parse_rule_line(line).err()?;
            let shown = line.split('#').next().unwrap_or("").trim();
            Some(format!("line {}: \"{shown}\" {reason}", i + 1))
        })
        .collect()
}

/// Rule sets for a bypassed country code.
pub fn country_rule_sets(cc: &str) -> Vec<RuleSetRef> {
    let cc = cc.trim().to_lowercase();
    let mut v = vec![RuleSetRef(format!("geoip-{cc}"))];
    match cc.as_str() {
        "cn" => v.push(RuleSetRef("geosite-cn".into())),
        "ir" | "ru" => v.push(RuleSetRef(format!("geosite-category-{cc}"))),
        _ => {}
    }
    v
}

/// Every rule set the settings reference.
pub fn wanted_rule_sets(s: &Settings) -> Vec<RuleSetRef> {
    let mut v: Vec<RuleSetRef> = s
        .bypass_countries
        .iter()
        .flat_map(|c| country_rule_sets(c))
        .collect();
    if s.block_ads {
        v.push(RuleSetRef("geosite-category-ads-all".into()));
    }
    for text in [&s.direct_rules, &s.proxy_rules, &s.block_rules] {
        v.extend(parse_rule_lines(text).1);
    }
    v.sort();
    v.dedup();
    v
}

pub fn build(input: &BuildInput) -> Result<BuildOutput> {
    let s = input.settings;
    if input.profiles.is_empty() {
        bail!("no profile selected");
    }
    let mut missing = Vec::new();
    let mut rule_sets: Vec<Value> = Vec::new();
    let mut use_set = |r: &RuleSetRef, missing: &mut Vec<RuleSetRef>| -> bool {
        match (input.rule_set_path)(r) {
            Some(path) => {
                if !rule_sets.iter().any(|x| x["tag"] == r.0.as_str()) {
                    rule_sets.push(json!({
                        "type": "local",
                        "tag": r.0,
                        "format": "binary",
                        "path": path.to_string_lossy(),
                    }));
                }
                true
            }
            None => {
                if !missing.contains(r) {
                    missing.push(r.clone());
                }
                false
            }
        }
    };

    // ---- outbounds / endpoints
    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    let mut tags = Vec::new();
    for p in &input.profiles {
        let (o, e) = profile_outbounds(p);
        outbounds.extend(o);
        endpoints.extend(e);
        tags.push(profile_tag(p.id));
    }
    let selected = profile_tag(input.selected);
    if !tags.contains(&selected) {
        bail!("selected profile is not in the config");
    }
    let mut all = vec![json!({
        "type": "selector",
        "tag": PROXY_TAG,
        "outbounds": tags,
        "default": selected,
        "interrupt_exist_connections": true,
    })];
    all.extend(outbounds);
    all.push(json!({"type": "direct", "tag": DIRECT_TAG}));

    // ---- inbounds
    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": if s.allow_lan { "::" } else { "127.0.0.1" },
        "listen_port": s.mixed_port,
    })];
    if s.tun {
        let mut addr = vec!["172.19.0.1/30"];
        if s.tun_ipv6 {
            addr.push("fdfe:dcba:9876::1/126");
        }
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": if cfg!(target_os = "macos") { "" } else { "sboxrust" },
            "address": addr,
            "mtu": s.tun_mtu,
            "auto_route": true,
            "strict_route": s.tun_strict_route,
            "stack": s.tun_stack.as_str(),
        }));
        if cfg!(target_os = "macos") {
            inbounds[1]
                .as_object_mut()
                .map(|o| o.remove("interface_name"));
        }
    }

    // ---- route rules
    let mut rules: Vec<Value> = Vec::new();
    if s.sniff {
        rules.push(json!({"action": "sniff"}));
        rules.push(json!({"protocol": "dns", "action": "hijack-dns"}));
    } else {
        // Without sniffing no connection has a protocol; port 53 still catches plain DNS.
        rules.push(json!({
            "type": "logical",
            "mode": "or",
            "rules": [{"protocol": "dns"}, {"port": 53}],
            "action": "hijack-dns",
        }));
    }
    // The custom config's route rules go here: after sniffing and DNS hijacking, before everything else.
    let custom_rules_at = rules.len();
    let mut dns_rules: Vec<Value> = Vec::new();
    if s.bypass_lan {
        // Before the clash_mode rules: LAN stays direct in Global mode too.
        let mut lan = lan_names();
        lan.insert("outbound".into(), DIRECT_TAG.into());
        rules.push(lan.into());
        rules.push(json!({"ip_is_private": true, "outbound": DIRECT_TAG}));
        let mut lan = lan_names();
        lan.insert("server".into(), DNS_DIRECT.into());
        dns_rules.push(lan.into());
    }
    rules.push(json!({"clash_mode": "Direct", "outbound": DIRECT_TAG}));
    rules.push(json!({"clash_mode": "Global", "outbound": PROXY_TAG}));
    dns_rules.push(json!({"clash_mode": "Direct", "server": DNS_DIRECT}));
    dns_rules.push(json!({"clash_mode": "Global", "server": DNS_REMOTE}));

    // The custom lists (block, proxy, direct, in that order) come before the bypassed countries, and so do
    // their DNS rules: a domain in the proxy list resolves over the remote DNS even if a country's rule set or
    // the direct list also has it.
    let mut push_rules = |text: &str,
                          action: Value,
                          dns: Option<&str>,
                          rules: &mut Vec<Value>,
                          dns_rules: &mut Vec<Value>,
                          missing: &mut Vec<RuleSetRef>| {
        let (matchers, sets) = parse_rule_lines(text);
        for mut m in matchers {
            if let Some(server) = dns {
                let mut d: Map<String, Value> = DOMAIN_FIELDS
                    .iter()
                    .filter_map(|k| Some((k.to_string(), m.get(*k)?.clone())))
                    .collect();
                if !d.is_empty() {
                    d.insert("server".into(), server.into());
                    dns_rules.push(d.into());
                }
            }
            m.extend(action.as_object().cloned().unwrap_or_default());
            rules.push(m.into());
        }
        let ok: Vec<RuleSetRef> = sets.into_iter().filter(|r| use_set(r, missing)).collect();
        if ok.is_empty() {
            return;
        }
        let sites: Vec<&str> = ok
            .iter()
            .filter(|r| r.kind() == "geosite")
            .map(|r| r.0.as_str())
            .collect();
        if let Some(server) = dns
            && !sites.is_empty()
        {
            dns_rules.push(json!({"rule_set": sites, "server": server}));
        }
        let mut r = json!({"rule_set": ok.iter().map(|r| r.0.as_str()).collect::<Vec<_>>()});
        for (k, v) in action.as_object().into_iter().flatten() {
            r[k] = v.clone();
        }
        rules.push(r);
    };
    push_rules(
        &s.block_rules,
        json!({"action": "reject"}),
        None,
        &mut rules,
        &mut dns_rules,
        &mut missing,
    );
    push_rules(
        &s.proxy_rules,
        json!({"outbound": PROXY_TAG}),
        Some(DNS_REMOTE),
        &mut rules,
        &mut dns_rules,
        &mut missing,
    );
    push_rules(
        &s.direct_rules,
        json!({"outbound": DIRECT_TAG}),
        Some(DNS_DIRECT),
        &mut rules,
        &mut dns_rules,
        &mut missing,
    );
    if s.block_ads {
        let ads = RuleSetRef("geosite-category-ads-all".into());
        if use_set(&ads, &mut missing) {
            rules.push(json!({"rule_set": [ads.0], "action": "reject"}));
        }
    }
    let mut direct_sets = Vec::new();
    let mut direct_site_sets = Vec::new();
    let mut tlds = Vec::new();
    for cc in &s.bypass_countries {
        let cc = cc.trim().to_lowercase();
        if cc.is_empty() {
            continue;
        }
        tlds.push(Value::String(cc.clone()));
        for r in country_rule_sets(&cc) {
            if use_set(&r, &mut missing) {
                if r.kind() == "geosite" {
                    direct_site_sets.push(r.0.clone());
                }
                direct_sets.push(r.0);
            }
        }
    }
    if !tlds.is_empty() {
        rules.push(json!({"domain_suffix": tlds, "outbound": DIRECT_TAG}));
        dns_rules.push(json!({"domain_suffix": tlds, "server": DNS_DIRECT}));
    }
    if !direct_sets.is_empty() {
        // geoip rule sets match IPs; resolve domain destinations first (through the DNS rules, so domains that
        // are not direct still resolve over the remote DNS).
        if direct_sets.iter().any(|t| t.starts_with("geoip-")) {
            rules.push(json!({"action": "resolve"}));
        }
        rules.push(json!({"rule_set": direct_sets, "outbound": DIRECT_TAG}));
    }
    if !direct_site_sets.is_empty() {
        dns_rules.push(json!({"rule_set": direct_site_sets, "server": DNS_DIRECT}));
    }

    // ---- DNS
    let direct_dns = dns_server(&s.direct_dns, DNS_DIRECT, None)?;
    let mut servers = vec![
        dns_server(&s.remote_dns, DNS_REMOTE, Some(PROXY_TAG))?,
        direct_dns.clone(),
    ];
    if direct_dns.get("domain_resolver").is_some() {
        // The direct DNS server is given by name: the system resolver finds its address.
        servers.push(json!({"type": "local", "tag": DNS_BOOTSTRAP}));
    }
    let dns = json!({
        "servers": servers,
        "rules": dns_rules,
        "final": DNS_REMOTE,
        "strategy": s.dns_strategy.as_str(),
    });

    let mut route = json!({
        "rules": rules,
        "final": PROXY_TAG,
        "auto_detect_interface": true,
        "default_domain_resolver": DNS_DIRECT,
    });
    if !rule_sets.is_empty() {
        route["rule_set"] = rule_sets.into();
    }

    let mut config = json!({
        "log": {"level": s.log_level, "timestamp": true},
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": all,
        "route": route,
    });
    if !endpoints.is_empty() {
        config["endpoints"] = endpoints.into();
    }
    if let Some((port, secret)) = &input.clash_api {
        config["experimental"] = json!({"clash_api": {
            "external_controller": format!("127.0.0.1:{port}"),
            "secret": secret,
            "default_mode": s.mode.clash_name(),
        }});
    }
    if !s.custom_config.trim().is_empty() {
        let mut custom: Value = serde_json::from_str(&s.custom_config)
            .map_err(|e| anyhow!("custom config JSON: {e}"))?;
        // Custom route rules run after sniffing and DNS hijacking (which they would otherwise break); every
        // other array is prepended by `merge`.
        let custom_rules = custom
            .get_mut("route")
            .and_then(Value::as_object_mut)
            .filter(|r| r.get("rules").is_some_and(Value::is_array))
            .and_then(|r| r.remove("rules"));
        merge(&mut config, custom);
        if let Some(Value::Array(custom_rules)) = custom_rules
            && let Some(rules) = config
                .pointer_mut("/route/rules")
                .and_then(Value::as_array_mut)
        {
            let at = custom_rules_at.min(rules.len());
            rules.splice(at..at, custom_rules);
        }
    }
    Ok(BuildOutput {
        config,
        missing_rule_sets: missing,
    })
}

/// Matchers for LAN host names (`nas.lan`, `printer.local`, `router`), which only the local network resolves.
fn lan_names() -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("domain_suffix".into(), json!(LAN_SUFFIXES));
    m.insert("domain_regex".into(), json!([SINGLE_LABEL_REGEX]));
    m
}

/// Deep merge: objects recursively, arrays are prepended with the custom items, scalars replaced.
pub fn merge(base: &mut Value, custom: Value) {
    match (base, custom) {
        (Value::Object(b), Value::Object(c)) => {
            for (k, v) in c {
                match b.get_mut(&k) {
                    Some(existing) => merge(existing, v),
                    None => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (Value::Array(b), Value::Array(c)) => {
            let mut c = c;
            c.append(b);
            *b = c;
        }
        (b, c) => *b = c,
    }
}

/// A config for testing outbounds: no inbounds, only the Clash API. Its connections bind to the physical
/// interface (`auto_detect_interface`), so they bypass the TUN of a running main core.
pub fn build_test(profiles: &[&Profile], clash_port: u16, secret: &str) -> Value {
    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    for p in profiles {
        let (o, e) = profile_outbounds(p);
        outbounds.extend(o);
        endpoints.extend(e);
    }
    outbounds.push(json!({"type": "direct", "tag": DIRECT_TAG}));
    let mut c = json!({
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "local", "tag": "local"}]},
        "outbounds": outbounds,
        "route": {
            "final": DIRECT_TAG,
            "auto_detect_interface": true,
            "default_domain_resolver": "local",
        },
        "experimental": {"clash_api": {"external_controller": format!("127.0.0.1:{clash_port}"), "secret": secret}},
    });
    if !endpoints.is_empty() {
        c["endpoints"] = endpoints.into();
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link;

    fn profile(id: u64, l: &str) -> Profile {
        let p = link::parse(l).unwrap();
        Profile {
            id,
            group: 1,
            name: p.name,
            outbound: p.outbound,
            extra: p.extra,
            latency: None,
        }
    }

    #[test]
    fn dns_specs() {
        assert_eq!(dns_server("local", "t", None).unwrap()["type"], "local");
        let d = dns_server("https://dns.google/dns-query", "t", Some("proxy")).unwrap();
        assert_eq!(d["type"], "https");
        assert_eq!(d["server"], "dns.google");
        assert_eq!(d["domain_resolver"], DNS_DIRECT);
        assert!(d.get("path").is_none());
        let d = dns_server("8.8.8.8", "t", None).unwrap();
        assert_eq!(
            (d["type"].as_str(), d["server"].as_str()),
            (Some("udp"), Some("8.8.8.8"))
        );
        let d = dns_server("tls://[2606:4700::1111]:853", "t", None).unwrap();
        assert_eq!(d["server"], "2606:4700::1111");
        assert_eq!(d["server_port"], 853);
        assert!(d.get("domain_resolver").is_none());
        // The direct server cannot resolve its own name.
        let d = dns_server("tls://dns.google", DNS_DIRECT, None).unwrap();
        assert_eq!(d["domain_resolver"], DNS_BOOTSTRAP);
    }

    #[test]
    fn rules_parse() {
        let (rules, sets) = parse_rule_lines(
            "example.com\nkeyword:ads\n1.1.1.1\n10.0.0.0/8\nprocess:curl\ngeosite:netflix # comment\n",
        );
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["domain_suffix"], json!(["example.com"]));
        assert_eq!(rules[0]["ip_cidr"], json!(["1.1.1.1/32", "10.0.0.0/8"]));
        assert_eq!(rules[1]["process_name"], json!(["curl"]));
        assert_eq!(sets, vec![RuleSetRef("geosite-netflix".into())]);
    }

    #[test]
    fn rules_parse_more_kinds() {
        let text = "port:443\nport:8000-9000\nPort:10000:10100\nport:20000-\n\
                    process:/usr/bin/curl\nprocess:C:\\Apps\\x.exe\nprocess:firefox\n\
                    GEOSITE:Netflix\nGeoIP:US\ngeosite:netflix\nDOMAIN:Exact.Example.com\nSuffix:.sub.example.com\n\
                    *.Wild.example.com\nexample.org.\nlocalhost\nIP:2001:db8::/32\n::1\n";
        let (rules, sets) = parse_rule_lines(text);
        assert!(
            rule_line_problems(text).is_empty(),
            "{:?}",
            rule_line_problems(text)
        );
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[0]["domain"], json!(["exact.example.com"]));
        assert_eq!(
            rules[0]["domain_suffix"],
            json!([
                ".sub.example.com",
                "wild.example.com",
                "example.org",
                "localhost"
            ])
        );
        assert_eq!(rules[0]["ip_cidr"], json!(["2001:db8::/32", "::1/128"]));
        assert_eq!(rules[1]["process_name"], json!(["firefox"]));
        assert_eq!(
            rules[2]["process_path"],
            json!(["/usr/bin/curl", "C:\\Apps\\x.exe"])
        );
        assert_eq!(rules[3]["port"], json!([443]));
        assert_eq!(
            rules[3]["port_range"],
            json!(["8000:9000", "10000:10100", "20000:"])
        );
        assert_eq!(
            sets,
            vec![
                RuleSetRef("geosite-netflix".into()),
                RuleSetRef("geoip-us".into())
            ]
        );
    }

    #[test]
    fn rule_problems_are_reported_and_skipped() {
        let text = "good.com\nfoo bar\nexample.com:8080 # web\nport:abc\nport:9000-8000\nport:0\n\
                    geosite:\ngeosite:../x\nip:1.2.3\n10.0.0.0/33\nhttps://example.com/\n1.2.3\n\n# only a comment\n";
        let problems = rule_line_problems(text);
        assert_eq!(
            problems,
            vec![
                "line 2: \"foo bar\" is not a domain, IP/CIDR, or known prefix",
                "line 3: \"example.com:8080\" is not a domain, IP/CIDR, or known prefix",
                "line 4: \"port:abc\" is not a port (1-65535) or a range like port:8000-9000",
                "line 5: \"port:9000-8000\" is not a port (1-65535) or a range like port:8000-9000",
                "line 6: \"port:0\" is not a port (1-65535) or a range like port:8000-9000",
                "line 7: \"geosite:\" has nothing after the prefix",
                "line 8: \"geosite:../x\" is not a valid rule set name",
                "line 9: \"ip:1.2.3\" is not an IP address or CIDR",
                "line 10: \"10.0.0.0/33\" has an invalid CIDR prefix length",
                "line 11: \"https://example.com/\" is not a domain, IP/CIDR, or known prefix",
                "line 12: \"1.2.3\" is not a domain, IP/CIDR, or known prefix",
            ]
        );
        let (rules, sets) = parse_rule_lines(text);
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0],
            json!({"domain_suffix": ["good.com"]})
                .as_object()
                .unwrap()
                .clone()
        );
        assert!(sets.is_empty());
    }

    fn one_profile() -> Profile {
        profile(
            1,
            "ss://2022-blake3-aes-128-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@1.1.1.1:443#a",
        )
    }

    /// Builds with every rule set available.
    fn build_all(settings: &Settings) -> Value {
        let p = one_profile();
        let have = |r: &RuleSetRef| Some(PathBuf::from(format!("/x/{}", r.file_name())));
        build(&BuildInput {
            settings,
            profiles: vec![&p],
            selected: 1,
            clash_api: None,
            rule_set_path: &have,
        })
        .unwrap()
        .config
    }

    fn server<'a>(c: &'a Value, tag: &str) -> Option<&'a Value> {
        c["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == tag)
    }

    #[test]
    fn direct_dns_by_name_resolves_through_the_system() {
        for direct in [
            "https://dns.alidns.com/dns-query",
            "tls://dns.google",
            "h3://dns.alidns.com/dns-query",
        ] {
            let c = build_all(&Settings {
                direct_dns: direct.into(),
                remote_dns: "https://dns.google/dns-query".into(),
                ..Default::default()
            });
            assert_eq!(
                server(&c, DNS_REMOTE).unwrap()["domain_resolver"],
                DNS_DIRECT
            );
            assert_eq!(
                server(&c, DNS_DIRECT).unwrap()["domain_resolver"],
                DNS_BOOTSTRAP
            );
            assert_eq!(server(&c, DNS_BOOTSTRAP).unwrap()["type"], "local");
            for s in c["dns"]["servers"].as_array().unwrap() {
                assert_ne!(s["domain_resolver"], s["tag"]);
            }
            assert_eq!(c["route"]["default_domain_resolver"], DNS_DIRECT);
        }
        for direct in [
            "local",
            "223.5.5.5",
            "https://1.1.1.1/dns-query",
            "dhcp://auto",
        ] {
            let c = build_all(&Settings {
                direct_dns: direct.into(),
                ..Default::default()
            });
            assert!(
                server(&c, DNS_DIRECT)
                    .unwrap()
                    .get("domain_resolver")
                    .is_none()
            );
            assert!(server(&c, DNS_BOOTSTRAP).is_none(), "{direct}");
        }
    }

    #[test]
    fn dns_hijack_with_and_without_sniffing() {
        let c = build_all(&Settings::default());
        assert_eq!(c["route"]["rules"][0], json!({"action": "sniff"}));
        assert_eq!(
            c["route"]["rules"][1],
            json!({"protocol": "dns", "action": "hijack-dns"})
        );
        let c = build_all(&Settings {
            sniff: false,
            ..Default::default()
        });
        assert_eq!(
            c["route"]["rules"][0],
            json!({"type": "logical", "mode": "or", "rules": [{"protocol": "dns"}, {"port": 53}],
                   "action": "hijack-dns"})
        );
        assert!(
            !c["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["action"] == "sniff")
        );
    }

    #[test]
    fn test_config_bypasses_tun() {
        let p = one_profile();
        let c = build_test(&[&p], 9090, "s");
        assert_eq!(c["route"]["auto_detect_interface"], true);
        assert_eq!(c["route"]["final"], DIRECT_TAG);
    }

    #[test]
    fn custom_route_rules_follow_sniff_and_hijack() {
        let custom = r#"{"route": {"rules": [{"domain": ["a.com"], "outbound": "direct"},
                                              {"port": [22], "outbound": "direct"}], "final": "direct"},
                         "dns": {"rules": [{"domain": ["a.com"], "server": "dns-direct"}]}}"#;
        for sniff in [true, false] {
            let c = build_all(&Settings {
                sniff,
                custom_config: custom.into(),
                ..Default::default()
            });
            let rules = c["route"]["rules"].as_array().unwrap();
            let head = if sniff { 2 } else { 1 };
            assert_eq!(rules[head - 1]["action"], "hijack-dns");
            assert_eq!(rules[head]["domain"], json!(["a.com"]));
            assert_eq!(rules[head + 1]["port"], json!([22]));
            assert_eq!(rules[head + 2]["outbound"], DIRECT_TAG); // bypass_lan
            assert_eq!(c["route"]["final"], "direct");
            assert_eq!(c["dns"]["rules"][0]["domain"], json!(["a.com"]));
        }
        // A non-array `route.rules` is merged as before (replaced).
        let c = build_all(&Settings {
            custom_config: r#"{"route": {"rules": "x"}}"#.into(),
            ..Default::default()
        });
        assert_eq!(c["route"]["rules"], "x");
        // A custom config that is not an object replaces the config (sing-box check rejects it); no panic.
        let c = build_all(&Settings {
            custom_config: "[1]".into(),
            ..Default::default()
        });
        assert_eq!(c, json!([1]));
    }

    fn position(list: &Value, pred: impl Fn(&Value) -> bool) -> usize {
        list.as_array().unwrap().iter().position(pred).unwrap()
    }

    #[test]
    fn bypass_lan_covers_lan_names() {
        let c = build_all(&Settings::default());
        let (rules, dns) = (&c["route"]["rules"], &c["dns"]["rules"]);
        let lan = position(rules, |r| {
            r["domain_suffix"].to_string().contains("home.arpa")
        });
        assert_eq!(rules[lan]["outbound"], DIRECT_TAG);
        assert_eq!(rules[lan]["domain_regex"], json!([SINGLE_LABEL_REGEX]));
        let private = position(rules, |r| r["ip_is_private"] == true);
        let global = position(rules, |r| r["clash_mode"] == "Global");
        assert!(lan < global && private < global);
        let dns_lan = position(dns, |r| r["domain_suffix"].to_string().contains("\"lan\""));
        assert_eq!(dns[dns_lan]["server"], DNS_DIRECT);
        assert!(dns_lan < position(dns, |r| r["clash_mode"] == "Global"));

        let c = build_all(&Settings {
            bypass_lan: false,
            ..Default::default()
        });
        assert!(!c.to_string().contains("home.arpa"));
        assert!(!c.to_string().contains("ip_is_private"));
    }

    #[test]
    fn proxy_list_wins_over_direct_lists_and_countries() {
        let c = build_all(&Settings {
            bypass_countries: vec!["cn".into()],
            proxy_rules: "google.cn\nkeyword:openai\ngeosite:google\n1.2.3.4".into(),
            direct_rules: "google.cn\ngeosite:apple".into(),
            block_rules: "ads.example.com".into(),
            ..Default::default()
        });
        let (rules, dns) = (&c["route"]["rules"], &c["dns"]["rules"]);
        // DNS: proxy list → remote, before the direct list and the country.
        let remote = position(dns, |r| r["domain_suffix"] == json!(["google.cn"]));
        assert_eq!(dns[remote]["server"], DNS_REMOTE);
        assert_eq!(dns[remote]["domain_keyword"], json!(["openai"]));
        assert!(dns[remote].get("ip_cidr").is_none());
        let remote_sets = position(dns, |r| r["rule_set"] == json!(["geosite-google"]));
        assert_eq!(dns[remote_sets]["server"], DNS_REMOTE);
        let direct = position(dns, |r| {
            r["domain_suffix"] == json!(["google.cn"]) && r["server"] == DNS_DIRECT
        });
        let direct_sets = position(dns, |r| r["rule_set"] == json!(["geosite-apple"]));
        let tld = position(dns, |r| r["domain_suffix"] == json!(["cn"]));
        let country = position(dns, |r| r["rule_set"] == json!(["geosite-cn"]));
        assert!(remote < direct && remote_sets < direct && direct < tld && direct_sets < country);
        assert_eq!(dns[direct_sets]["server"], DNS_DIRECT);
        assert!(position(dns, |r| r["clash_mode"] == "Global") < remote);
        // Route: block, then proxy, then direct list, then the country.
        let block = position(rules, |r| r["action"] == "reject");
        let proxy = position(rules, |r| {
            r["domain_suffix"] == json!(["google.cn"]) && r["outbound"] == PROXY_TAG
        });
        let direct = position(rules, |r| {
            r["domain_suffix"] == json!(["google.cn"]) && r["outbound"] == DIRECT_TAG
        });
        let country = position(rules, |r| r["rule_set"].to_string().contains("geoip-cn"));
        assert!(block < proxy && proxy < direct && direct < country);
        // Blocked domains get no DNS rule.
        assert!(!dns.to_string().contains("ads.example.com"));
    }

    #[test]
    fn builds_full_config() {
        let a = profile(
            5,
            "ss://2022-blake3-aes-128-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@1.1.1.1:443#a",
        );
        let b = profile(
            6,
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.2.3.4:443/?plugin=shadow-tls%3Bhost%3Dx.com%3Bpassword%3Dabc%3Bversion%3D3#b",
        );
        let w = profile(
            7,
            "wg://a2V5@1.1.1.1:2408?publickey=cGs%3D&address=10.0.0.2#w",
        );
        let settings = Settings {
            tun: true,
            bypass_countries: vec!["cn".into(), "ir".into()],
            direct_rules: "example.com\ngeosite:private".into(),
            ..Default::default()
        };
        let have = |r: &RuleSetRef| (r.0 == "geoip-cn").then(|| PathBuf::from("/x/geoip-cn.srs"));
        let out = build(&BuildInput {
            settings: &settings,
            profiles: vec![&a, &b, &w],
            selected: 6,
            clash_api: Some((9090, "s".into())),
            rule_set_path: &have,
        })
        .unwrap();
        let c = &out.config;
        assert_eq!(c["outbounds"][0]["default"], "p6");
        assert_eq!(c["outbounds"][0]["outbounds"], json!(["p5", "p6", "p7"]));
        let tags: Vec<&str> = c["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["tag"].as_str().unwrap())
            .collect();
        assert_eq!(tags, vec!["proxy", "p5", "p6", "p6-shadowtls", "direct"]);
        assert_eq!(c["outbounds"][2]["detour"], "p6-shadowtls");
        assert_eq!(c["endpoints"][0]["tag"], "p7");
        assert_eq!(c["inbounds"][1]["type"], "tun");
        assert_eq!(c["route"]["rule_set"][0]["tag"], "geoip-cn");
        let missing: Vec<&str> = out.missing_rule_sets.iter().map(|r| r.0.as_str()).collect();
        assert_eq!(
            missing,
            vec![
                "geosite-private",
                "geosite-cn",
                "geoip-ir",
                "geosite-category-ir"
            ]
        );
        assert_eq!(
            c["experimental"]["clash_api"]["external_controller"],
            "127.0.0.1:9090"
        );
    }

    #[test]
    fn merge_custom() {
        let mut a = json!({"route": {"rules": [1], "final": "proxy"}, "log": {"level": "info"}});
        merge(
            &mut a,
            json!({"route": {"rules": [0], "final": "direct"}, "ntp": {"enabled": true}}),
        );
        assert_eq!(a["route"]["rules"], json!([0, 1]));
        assert_eq!(a["route"]["final"], "direct");
        assert_eq!(a["ntp"]["enabled"], true);
    }
}
