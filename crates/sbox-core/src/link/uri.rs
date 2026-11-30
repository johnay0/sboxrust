//! A forgiving share-link splitter.
//!
//! Share links in the wild are not always valid URLs: base64 user info with `/` and `+`, port ranges such as
//! `host:443,2000-3000`, unencoded spaces in names. `url::Url` rejects many of these, so links are split by hand:
//! `scheme://[userinfo@]host[:port][/path][?query][#fragment]`.

use anyhow::{Result, bail};
use percent_encoding::percent_decode_str;

#[derive(Debug, Clone, Default)]
pub struct Uri {
    pub scheme: String,
    /// Raw (still percent-encoded) user info, without the `@`.
    pub userinfo: Option<String>,
    pub host: String,
    /// Raw port text: usually a number, sometimes a list or range (`443,2000-3000`).
    pub port: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    /// Decoded fragment (the profile name).
    pub fragment: String,
}

pub fn decode(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

impl Uri {
    pub fn parse(link: &str) -> Result<Self> {
        let link = link.trim();
        let Some((scheme, rest)) = link.split_once("://") else {
            bail!("not a link: missing ://");
        };
        let mut uri = Uri {
            scheme: scheme.to_ascii_lowercase(),
            ..Default::default()
        };
        let (rest, fragment) = match rest.split_once('#') {
            Some((r, f)) => (r, decode(f)),
            None => (rest, String::new()),
        };
        uri.fragment = fragment.trim().to_owned();
        let (rest, query) = match rest.split_once('?') {
            Some((r, q)) => (r, Some(q)),
            None => (rest, None),
        };
        if let Some(q) = query {
            for pair in q.split('&').filter(|p| !p.is_empty()) {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                uri.query.push((decode(k), decode(v)));
            }
        }
        // The user info may contain '/', so the authority ends at the first '/' after the last '@'.
        let (userinfo, hostpart) = match rest.rfind('@') {
            Some(i) => (Some(&rest[..i]), &rest[i + 1..]),
            None => (None, rest),
        };
        uri.userinfo = userinfo.map(str::to_owned);
        let (authority, path) = match hostpart.find('/') {
            Some(i) => (&hostpart[..i], &hostpart[i..]),
            None => (hostpart, ""),
        };
        uri.path = decode(path);
        if let Some(stripped) = authority.strip_prefix('[') {
            let Some((h, after)) = stripped.split_once(']') else {
                bail!("bad IPv6 host");
            };
            uri.host = h.to_owned();
            uri.port = after.strip_prefix(':').unwrap_or("").to_owned();
        } else {
            match authority.split_once(':') {
                Some((h, p)) => {
                    uri.host = decode(h);
                    uri.port = p.to_owned();
                }
                None => uri.host = decode(authority),
            }
        }
        Ok(uri)
    }

    /// Last value of a query key (case-sensitive, then case-insensitive).
    pub fn q(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .or_else(|| {
                self.query
                    .iter()
                    .rev()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
            })
            .map(|(_, v)| v.as_str())
            .filter(|v| !v.is_empty())
    }

    /// First present key among `keys`.
    pub fn q_any(&self, keys: &[&str]) -> Option<&str> {
        keys.iter().find_map(|k| self.q(k))
    }

    pub fn q_bool(&self, keys: &[&str]) -> bool {
        self.q_any(keys)
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    }

    /// User and password from the user info, decoded. `user:pass` or just `user`.
    pub fn user_pass(&self) -> (Option<String>, Option<String>) {
        match &self.userinfo {
            None => (None, None),
            Some(ui) => match ui.split_once(':') {
                Some((u, p)) => (Some(decode(u)), Some(decode(p))),
                None => (Some(decode(ui)), None),
            },
        }
    }

    /// The first port of the raw port text; `default` if absent.
    pub fn port_num(&self, default: u16) -> Result<u16> {
        let first = self
            .port
            .split([',', '-'])
            .next()
            .unwrap_or("")
            .trim()
            .trim_end_matches('/');
        if first.is_empty() {
            return Ok(default);
        }
        first
            .parse()
            .map_err(|_| anyhow::anyhow!("bad port {:?}", self.port))
    }

    /// Extra ports (`443,2000-3000` → `["2000:3000"]` beyond the first single port) in sing-box `server_ports` form.
    pub fn port_ranges(&self) -> Vec<String> {
        let mut out = Vec::new();
        let parts: Vec<&str> = self.port.split(',').collect();
        if parts.len() == 1 && !parts[0].contains('-') {
            return out;
        }
        for p in parts {
            let p = p.trim();
            if p.is_empty() {
                continue;
            }
            match p.split_once('-') {
                Some((a, b)) => out.push(format!("{a}:{b}")),
                None => out.push(format!("{p}:{p}")),
            }
        }
        out
    }

    pub fn name_or(&self, fallback: &str) -> String {
        if self.fragment.is_empty() {
            fallback.to_owned()
        } else {
            self.fragment.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_odd_links() {
        let u = Uri::parse("ss://YWVz/LTI1Ni1nY20=@1.2.3.4:8388/?plugin=x#My%20Node").unwrap();
        assert_eq!(u.userinfo.as_deref(), Some("YWVz/LTI1Ni1nY20="));
        assert_eq!(u.host, "1.2.3.4");
        assert_eq!(u.port_num(0).unwrap(), 8388);
        assert_eq!(u.q("plugin"), Some("x"));
        assert_eq!(u.fragment, "My Node");

        let u = Uri::parse("hy2://pw@[2001:db8::1]:443,2000-3000/?sni=a.com").unwrap();
        assert_eq!(u.host, "2001:db8::1");
        assert_eq!(u.port_num(0).unwrap(), 443);
        assert_eq!(u.port_ranges(), vec!["443:443", "2000:3000"]);
    }
}
