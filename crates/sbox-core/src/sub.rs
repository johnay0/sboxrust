//! Importing text (pasted, from a file or a subscription): share links, base64 link lists, sing-box JSON,
//! Clash YAML.

use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::link::{self, Parsed};
use crate::util::b64_decode;

#[derive(Debug, Default)]
pub struct Imported {
    pub profiles: Vec<Parsed>,
    /// Lines or proxies that could not be imported, with the reason.
    pub errors: Vec<String>,
}

/// Detects the format of `text` and imports every proxy in it.
pub fn parse_text(text: &str) -> Imported {
    let text = text.trim().trim_start_matches('\u{feff}');
    let mut out = Imported::default();
    if text.is_empty() {
        return out;
    }
    if (text.starts_with('{') || text.starts_with('['))
        && let Ok(v) = serde_json::from_str::<Value>(text)
    {
        out.profiles = link::from_singbox_json(&v);
        if out.profiles.is_empty() {
            out.errors.push("JSON has no importable outbounds".into());
        }
        return out;
    }
    if crate::clash::looks_like_yaml(text) {
        match crate::clash::parse_yaml(text) {
            Ok((p, e)) => {
                out.profiles = p;
                out.errors = e;
            }
            Err(e) => out.errors.push(e.to_string()),
        }
        return out;
    }
    // A base64-encoded list (one blob, possibly wrapped).
    if !text.contains("://")
        && let Ok(bytes) = b64_decode(text)
        && let Ok(decoded) = String::from_utf8(bytes)
        && decoded.contains("://")
    {
        return parse_text(&decoded);
    }
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if !line.contains("://") {
            out.errors.push(format!("not a link: {}", short(line)));
            continue;
        }
        match link::parse(line) {
            Ok(p) => out.profiles.push(p),
            Err(e) => out.errors.push(format!("{}: {e:#}", short(line))),
        }
    }
    out
}

fn short(s: &str) -> String {
    if s.chars().count() > 60 {
        format!("{}…", s.chars().take(60).collect::<String>())
    } else {
        s.to_owned()
    }
}

/// `subscription-userinfo: upload=..; download=..; total=..; expire=..`
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SubInfo {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: u64,
}

impl SubInfo {
    pub fn parse(header: &str) -> Option<Self> {
        let mut info = SubInfo::default();
        let mut any = false;
        for part in header.split(';') {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            let v: u64 = v.trim().parse::<f64>().map(|f| f as u64).unwrap_or(0);
            any = true;
            match k.trim() {
                "upload" => info.upload = v,
                "download" => info.download = v,
                "total" => info.total = v,
                "expire" => info.expire = v,
                _ => {}
            }
        }
        any.then_some(info)
    }
}

pub struct Fetched {
    pub body: String,
    pub info: Option<SubInfo>,
    /// `profile-title` header (some panels send the subscription's name), base64 or plain.
    pub title: Option<String>,
}

/// Downloads a subscription. `proxy` is e.g. `socks5://127.0.0.1:2080` to fetch through the running core.
pub fn fetch(url: &str, user_agent: &str, proxy: Option<&str>) -> Result<Fetched> {
    let mut cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .user_agent(user_agent);
    if let Some(p) = proxy {
        cfg = cfg.proxy(Some(ureq::Proxy::new(p)?));
    }
    let agent: ureq::Agent = cfg.build().into();
    let mut resp = agent
        .get(url)
        .call()
        .with_context(|| format!("GET {url}"))?;
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let info = header("subscription-userinfo").and_then(|h| SubInfo::parse(&h));
    let title = header("profile-title").map(|t| {
        t.strip_prefix("base64:")
            .and_then(|b| b64_decode(b).ok())
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or(t)
    });
    let body = resp
        .body_mut()
        .with_config()
        .limit(64 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| anyhow!("reading {url}: {e}"))?;
    Ok(Fetched { body, info, title })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_formats() {
        let links = "vless://id@a.com:443?security=tls#a\n\nss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.2.3.4:8388#b\nnonsense\n";
        let r = parse_text(links);
        assert_eq!(r.profiles.len(), 2);
        assert_eq!(r.errors.len(), 1);
        let b64 = crate::util::b64_encode(links);
        assert_eq!(parse_text(&b64).profiles.len(), 2);
        let json = r#"{"outbounds":[{"type":"trojan","tag":"t","server":"x.com","server_port":443,"password":"p"}]}"#;
        assert_eq!(parse_text(json).profiles[0].name, "t");
    }

    #[test]
    fn userinfo_header() {
        let i =
            SubInfo::parse("upload=1; download=2; total=10737418240; expire=1700000000").unwrap();
        assert_eq!(i.total, 10737418240);
        assert_eq!(i.expire, 1700000000);
    }
}
