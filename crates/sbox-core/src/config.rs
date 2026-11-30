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
        s.insert("domain_resolver".into(), DNS_DIRECT.into());
    }
    Ok(s.into())
}

/// Custom rule lines → sing-box rule matchers (each map is one rule; fields inside are OR-ed by sing-box).
pub fn parse_rule_lines(text: &str) -> (Vec<Map<String, Value>>, Vec<RuleSetRef>) {
    let mut domain_like = Map::new();
    let mut process = Vec::new();
    let mut ports = Vec::new();
    let mut sets = Vec::new();
    let add = |m: &mut Map<String, Value>, k: &str, v: String| {
        if let Some(a) = m
            .entry(k)
            .or_insert_with(|| Value::Array(vec![]))
            .as_array_mut()
        {
            a.push(v.into());
        }
    };
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (prefix, value) = match line.split_once(':') {
            Some((p, v))
                if matches!(
                    p,
                    "full"
                        | "domain"
                        | "suffix"
                        | "keyword"
                        | "regex"
                        | "process"
                        | "port"
                        | "geoip"
                        | "geosite"
                        | "ip"
                ) =>
            {
                (p, v.trim())
            }
            _ => ("", line),
        };
        match prefix {
            "full" | "domain" => add(&mut domain_like, "domain", value.into()),
            "suffix" => add(&mut domain_like, "domain_suffix", value.into()),
            "keyword" => add(&mut domain_like, "domain_keyword", value.into()),
            "regex" => add(&mut domain_like, "domain_regex", value.into()),
            "process" => process.push(Value::String(value.into())),
            "port" => {
                if let Ok(p) = value.parse::<u16>() {
                    ports.push(Value::from(p));
                }
            }
            "geoip" | "geosite" => {
                sets.push(RuleSetRef(format!("{prefix}-{}", value.to_lowercase())))
            }
            "ip" => add(&mut domain_like, "ip_cidr", cidr(value)),
            _ => {
                if value.parse::<std::net::IpAddr>().is_ok()
                    || (value.contains('/')
                        && value
                            .split('/')
                            .next()
                            .is_some_and(|a| a.parse::<std::net::IpAddr>().is_ok()))
                {
                    add(&mut domain_like, "ip_cidr", cidr(value));
                } else {
                    add(
                        &mut domain_like,
                        "domain_suffix",
                        value.trim_start_matches("*.").into(),
                    );
                }
            }
        }
    }
    let mut rules = Vec::new();
    if !domain_like.is_empty() {
        rules.push(domain_like);
    }
    if !process.is_empty() {
        let mut m = Map::new();
        m.insert("process_name".into(), process.into());
        rules.push(m);
    }
    if !ports.is_empty() {
        let mut m = Map::new();
        m.insert("port".into(), ports.into());
        rules.push(m);
    }
    (rules, sets)
}

fn cidr(v: &str) -> String {
    if v.contains('/') {
        v.into()
    } else if v.contains(':') {
        format!("{v}/128")
    } else {
        format!("{v}/32")
    }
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
    }
    rules.push(json!({"protocol": "dns", "action": "hijack-dns"}));
    if s.bypass_lan {
        rules.push(json!({"ip_is_private": true, "outbound": DIRECT_TAG}));
    }
    rules.push(json!({"clash_mode": "Direct", "outbound": DIRECT_TAG}));
    rules.push(json!({"clash_mode": "Global", "outbound": PROXY_TAG}));

    let mut dns_direct_rules: Vec<Value> = Vec::new();
    let mut push_rules = |text: &str,
                          action: Value,
                          rules: &mut Vec<Value>,
                          missing: &mut Vec<RuleSetRef>,
                          dns_direct: bool,
                          dns_rules: &mut Vec<Value>| {
        let (matchers, sets) = parse_rule_lines(text);
        for m in matchers {
            let mut r = m.clone();
            for (k, v) in action.as_object().into_iter().flatten() {
                r.insert(k.clone(), v.clone());
            }
            if dns_direct
                && (m.contains_key("domain")
                    || m.contains_key("domain_suffix")
                    || m.contains_key("domain_keyword")
                    || m.contains_key("domain_regex"))
            {
                let mut d = Map::new();
                for k in ["domain", "domain_suffix", "domain_keyword", "domain_regex"] {
                    if let Some(v) = m.get(k) {
                        d.insert(k.into(), v.clone());
                    }
                }
                d.insert("server".into(), DNS_DIRECT.into());
                dns_rules.push(d.into());
            }
            rules.push(r.into());
        }
        let ok: Vec<String> = sets
            .iter()
            .filter(|r| use_set(r, missing))
            .map(|r| r.0.clone())
            .collect();
        if !ok.is_empty() {
            let mut r = json!({"rule_set": ok});
            for (k, v) in action.as_object().into_iter().flatten() {
                r[k] = v.clone();
            }
            rules.push(r);
        }
    };
    push_rules(
        &s.block_rules,
        json!({"action": "reject"}),
        &mut rules,
        &mut missing,
        false,
        &mut dns_direct_rules,
    );
    push_rules(
        &s.proxy_rules,
        json!({"outbound": PROXY_TAG}),
        &mut rules,
        &mut missing,
        false,
        &mut dns_direct_rules,
    );
    push_rules(
        &s.direct_rules,
        json!({"outbound": DIRECT_TAG}),
        &mut rules,
        &mut missing,
        true,
        &mut dns_direct_rules,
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
        dns_direct_rules.push(json!({"domain_suffix": tlds, "server": DNS_DIRECT}));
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
        dns_direct_rules.push(json!({"rule_set": direct_site_sets, "server": DNS_DIRECT}));
    }

    // ---- DNS
    let mut dns_rules = vec![
        json!({"clash_mode": "Direct", "server": DNS_DIRECT}),
        json!({"clash_mode": "Global", "server": DNS_REMOTE}),
    ];
    dns_rules.extend(dns_direct_rules);
    let dns = json!({
        "servers": [
            dns_server(&s.remote_dns, DNS_REMOTE, Some(PROXY_TAG))?,
            dns_server(&s.direct_dns, DNS_DIRECT, None)?,
        ],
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
        let custom: Value = serde_json::from_str(&s.custom_config)
            .map_err(|e| anyhow!("custom config JSON: {e}"))?;
        merge(&mut config, custom);
    }
    Ok(BuildOutput {
        config,
        missing_rule_sets: missing,
    })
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

/// A config for testing outbounds: no inbounds, only the Clash API.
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
        "route": {"final": DIRECT_TAG, "default_domain_resolver": "local"},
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
