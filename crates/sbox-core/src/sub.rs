//! Importing text (pasted, from a file or a subscription): share links, base64 link lists, sing-box JSON,
//! Clash YAML.

use std::time::Duration;

use anyhow::{Result, anyhow};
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
    let text = text.trim_start_matches('\u{feff}').trim();
    let mut out = Imported::default();
    if text.is_empty() {
        return out;
    }
    let head: String = text
        .chars()
        .take(9)
        .collect::<String>()
        .to_ascii_lowercase();
    if head.starts_with("<!doctype") || head.starts_with("<html") {
        out.errors
            .push("the server returned an HTML page, not a subscription".into());
        return out;
    }
    // `[General]` starts an INI-style config (Surge, Quantumult), not JSON.
    let ini_section = text.lines().next().is_some_and(|l| {
        l.trim()
            .strip_prefix('[')
            .and_then(|l| l.strip_suffix(']'))
            .is_some_and(|s| {
                s.starts_with(|c: char| c.is_ascii_alphabetic())
                    && s.chars().all(|c| c.is_alphanumeric() || c == ' ')
            })
    });
    if (text.starts_with('{') || text.starts_with('[')) && !ini_section {
        match serde_json::from_str::<Value>(text) {
            Ok(v) => {
                out.profiles = link::from_singbox_json(&v);
                if out.profiles.is_empty() {
                    out.errors.push("JSON has no importable outbounds".into());
                }
                return out;
            }
            Err(e) => {
                // YAML in flow style (`{proxies: [...]}`) also starts with a brace.
                match crate::clash::parse_yaml(text) {
                    Ok((p, errors)) => {
                        out.profiles = p;
                        out.errors = errors;
                    }
                    Err(_) => out.errors.push(format!("invalid JSON: {e}")),
                }
                return out;
            }
        }
    }
    if crate::clash::looks_like_yaml(text)
        || text.lines().any(|l| l.starts_with("proxy-providers:"))
    {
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
            Err(e) => out
                .errors
                .push(format!("{}: {e:#}", link::redact_link(line))),
        }
    }
    out
}

/// A single http(s) URL with a path and no credentials: a subscription, not an HTTP proxy link.
pub fn is_subscription_url(t: &str) -> bool {
    let Some(rest) = t
        .strip_prefix("https://")
        .or_else(|| t.strip_prefix("http://"))
    else {
        return false;
    };
    !t.contains(char::is_whitespace)
        && !rest.split('/').next().unwrap_or("").contains('@')
        && rest
            .split_once('/')
            .is_some_and(|(_, path)| !path.is_empty())
}

/// A URL for logs and error messages, without user info, query and most of the path (which often holds the
/// token): `https://sub.example.com/api/…`.
pub fn redact_url(url: &str) -> String {
    let url = url.trim();
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let hidden_query = rest.contains(['?', '#']);
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let tail = match segments.as_slice() {
        [] if hidden_query => "/…".to_owned(),
        [] => String::new(),
        [_] => "/…".to_owned(),
        [first, ..] => format!("/{first}/…"),
    };
    if scheme.is_empty() {
        format!("{host}{tail}")
    } else {
        format!("{scheme}://{host}{tail}")
    }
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
    /// `None` unless at least one known key has a number (floats such as `1.5e9` are truncated).
    pub fn parse(header: &str) -> Option<Self> {
        let mut info = SubInfo::default();
        let mut any = false;
        for part in header.split(';') {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            let v = v.trim();
            let Some(n) = v.parse::<u64>().ok().or_else(|| {
                v.parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite() && *f >= 0.0)
                    .map(|f| f as u64)
            }) else {
                continue;
            };
            let field = match k.trim().to_ascii_lowercase().as_str() {
                "upload" => &mut info.upload,
                "download" => &mut info.download,
                "total" => &mut info.total,
                "expire" => &mut info.expire,
                _ => continue,
            };
            *field = n;
            any = true;
        }
        any.then_some(info)
    }
}

pub struct Fetched {
    pub body: String,
    pub info: Option<SubInfo>,
    /// The subscription's name: the `profile-title` header (base64 or plain), else the file name in
    /// `content-disposition` without its extension.
    pub title: Option<String>,
    /// `profile-update-interval`: how often the provider suggests updating, in hours.
    pub update_interval_hours: Option<u32>,
}

fn title_from_headers(profile_title: Option<&str>, disposition: Option<&str>) -> Option<String> {
    let title = profile_title.map(|t| {
        let t = t.trim();
        t.strip_prefix("base64:")
            .and_then(|b| b64_decode(b).ok())
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| t.to_owned())
    });
    title
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .or_else(|| disposition.and_then(disposition_name))
}

/// `attachment; filename*=UTF-8''%E8%8A%82%E7%82%B9.yaml` or `attachment; filename="nodes.yaml"` → the name
/// without its extension.
fn disposition_name(header: &str) -> Option<String> {
    let mut plain = None;
    let mut extended = None;
    for part in header.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let v = v.trim().trim_matches('"');
        match k.trim().to_ascii_lowercase().as_str() {
            // RFC 5987: charset'language'percent-encoded
            "filename*" => extended = Some(v.splitn(3, '\'').nth(2).unwrap_or(v).to_owned()),
            "filename" => plain = Some(v.to_owned()),
            _ => {}
        }
    }
    let raw = extended.or(plain)?;
    let name = percent_encoding::percent_decode_str(&raw).decode_utf8_lossy();
    let name = name.rsplit(['/', '\\']).next().unwrap_or_default().trim();
    let stem = match name.rsplit_once('.') {
        Some((stem, ext))
            if !stem.is_empty()
                && ext.len() <= 5
                && ext.chars().all(|c| c.is_ascii_alphanumeric())
                && ext.chars().any(|c| c.is_ascii_alphabetic()) =>
        {
            stem
        }
        _ => name,
    };
    let stem = stem.trim();
    (!stem.is_empty()).then(|| stem.to_owned())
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
    // The URL usually carries the account token: keep it out of error messages.
    let shown = redact_url(url);
    let mut resp = agent
        .get(url)
        .call()
        .map_err(|e| anyhow!("GET {shown}: {}", e.to_string().replace(url, &shown)))?;
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let info = header("subscription-userinfo").and_then(|h| SubInfo::parse(&h));
    let title = title_from_headers(
        header("profile-title").as_deref(),
        header("content-disposition").as_deref(),
    );
    let update_interval_hours = header("profile-update-interval")
        .and_then(|h| h.trim().parse::<u32>().ok())
        .filter(|h| *h > 0);
    let body = resp
        .body_mut()
        .with_config()
        .limit(64 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| anyhow!("reading {shown}: {}", e.to_string().replace(url, &shown)))?;
    Ok(Fetched {
        body,
        info,
        title,
        update_interval_hours,
    })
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
        assert_eq!(SubInfo::parse("foo=bar"), None);
        assert_eq!(SubInfo::parse("upload=abc; total="), None);
        assert_eq!(SubInfo::parse(""), None);
        let i = SubInfo::parse("upload=1.5e9; download=2.7; total=10737418240.0; expire=").unwrap();
        assert_eq!(
            (i.upload, i.download, i.total, i.expire),
            (1_500_000_000, 2, 10737418240, 0)
        );
    }

    const LINKS: &str = "vless://id@a.com:443?security=tls#a\r\nss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.2.3.4:8388#???\r\n";

    #[test]
    fn base64_lists() {
        use base64::Engine;
        // Wrapped at 76 columns with CRLF, like MIME.
        let b64 = crate::util::b64_encode(LINKS);
        let wrapped: Vec<String> = b64
            .as_bytes()
            .chunks(76)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect();
        let r = parse_text(&wrapped.join("\r\n"));
        assert_eq!((r.profiles.len(), r.errors.len()), (2, 0), "{:?}", r.errors);
        // URL-safe alphabet without padding.
        let url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(LINKS);
        assert!(url.contains(['-', '_']), "{url}");
        let r = parse_text(&url);
        assert_eq!((r.profiles.len(), r.errors.len()), (2, 0), "{:?}", r.errors);
        assert_eq!(r.profiles[1].name, "???");
    }

    #[test]
    fn bom_and_bodies_that_are_not_subscriptions() {
        let json = "\u{feff}\r\n{\"outbounds\":[{\"type\":\"trojan\",\"tag\":\"t\",\"server\":\"x.com\",\"server_port\":443,\"password\":\"p\"}]}";
        let r = parse_text(json);
        assert_eq!(r.profiles.len(), 1, "{:?}", r.errors);
        assert_eq!(parse_text("\u{feff}\n").errors.len(), 0);

        for html in [
            "<!DOCTYPE html>\n<html><body>Login</body></html>",
            "\n  <HTML lang=en>\n<head></head>",
        ] {
            let r = parse_text(html);
            assert_eq!(
                r.errors,
                vec!["the server returned an HTML page, not a subscription"]
            );
            assert!(r.profiles.is_empty());
        }

        let r = parse_text("{\"outbounds\": [\n{\"type\": \"vless\",\n");
        assert_eq!(r.errors.len(), 1, "{:?}", r.errors);
        assert!(r.errors[0].starts_with("invalid JSON"), "{:?}", r.errors);

        let r = parse_text(
            "mixed-port: 7890\nproxy-providers:\n  p:\n    type: http\n    url: https://example.com/p\n",
        );
        assert_eq!(
            r.errors,
            vec!["proxy-providers are not fetched; use the provider's URL as a subscription"]
        );

        // YAML flow style still works.
        let r = parse_text(
            "{proxies: [{name: s, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw}]}",
        );
        assert_eq!(r.profiles.len(), 1, "{:?}", r.errors);
    }

    #[test]
    fn import_errors_hide_credentials() {
        let r = parse_text("vless://secret-uuid@a.com:443?type=xhttp&security=tls#x");
        assert_eq!(r.errors.len(), 1);
        assert!(
            r.errors[0].starts_with("vless://…a.com:443#x:"),
            "{:?}",
            r.errors
        );
        assert!(!r.errors[0].contains("secret"), "{:?}", r.errors);
    }

    #[test]
    fn subscription_urls() {
        for (t, want) in [
            (
                "https://sub.example.com/api/v1/client/subscribe?token=x",
                true,
            ),
            ("http://1.2.3.4:8080/sub", true),
            ("https://example.com", false),
            ("https://example.com/", false),
            ("http://user:pass@proxy.example.com:8080/x", false),
            ("https://a.com/x y", false),
            ("vless://id@a.com:443", false),
            ("ftp://a.com/x", false),
        ] {
            assert_eq!(is_subscription_url(t), want, "{t}");
        }
    }

    #[test]
    fn redacted_urls() {
        for (url, want) in [
            (
                "https://user:pw@sub.example.com/api/v1/client/subscribe?token=abc",
                "https://sub.example.com/api/…",
            ),
            (
                "https://sub.example.com:8443/TOKEN123",
                "https://sub.example.com:8443/…",
            ),
            (
                "https://sub.example.com/?token=x",
                "https://sub.example.com/…",
            ),
            ("https://sub.example.com", "https://sub.example.com"),
        ] {
            assert_eq!(redact_url(url), want, "{url}");
        }
    }

    #[test]
    fn titles() {
        assert_eq!(
            title_from_headers(Some("base64:5rWL6K+V"), Some("attachment; filename=x.yaml")),
            Some("测试".into())
        );
        assert_eq!(
            title_from_headers(Some("My Sub"), None),
            Some("My Sub".into())
        );
        for (cd, want) in [
            (
                "attachment; filename*=UTF-8''%E6%B5%8B%E8%AF%95.yaml",
                Some("测试"),
            ),
            ("attachment; filename=\"nodes.yaml\"", Some("nodes")),
            (
                "attachment; filename=\"fallback.txt\"; filename*=utf-8'en'Real%20Name.txt",
                Some("Real Name"),
            ),
            ("attachment; filename=v2.0", Some("v2.0")),
            ("inline", None),
        ] {
            assert_eq!(
                title_from_headers(None, Some(cd)),
                want.map(str::to_owned),
                "{cd}"
            );
        }
    }
}
