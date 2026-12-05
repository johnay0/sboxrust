//! sing-box outbound → share link, for the common protocols.

use base64::Engine;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};

const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn enc(s: &str) -> String {
    utf8_percent_encode(s, COMPONENT).to_string()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or_default()
}

fn host_port(o: &Value) -> String {
    let host = s(o, "server");
    let port = o["server_port"].as_u64().unwrap_or(0);
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

struct Q(Vec<(String, String)>);

impl Q {
    fn add(&mut self, k: &str, v: impl Into<String>) {
        let v = v.into();
        if !v.is_empty() {
            self.0.push((k.into(), v));
        }
    }
    fn finish(&self) -> String {
        if self.0.is_empty() {
            return String::new();
        }
        let parts: Vec<String> = self
            .0
            .iter()
            .map(|(k, v)| format!("{k}={}", enc(v)))
            .collect();
        format!("?{}", parts.join("&"))
    }
}

fn tls_query(q: &mut Q, o: &Value) {
    let t = &o["tls"];
    if !t["enabled"].as_bool().unwrap_or(false) {
        return;
    }
    if t["reality"]["enabled"].as_bool().unwrap_or(false) {
        q.add("security", "reality");
        q.add("pbk", s(&t["reality"], "public_key"));
        q.add("sid", s(&t["reality"], "short_id"));
    } else {
        q.add("security", "tls");
    }
    q.add("sni", s(t, "server_name"));
    if t["insecure"].as_bool().unwrap_or(false) {
        q.add("allowInsecure", "1");
    }
    if let Some(a) = t["alpn"].as_array() {
        let a: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
        q.add("alpn", a.join(","));
    }
    if t["utls"]["enabled"].as_bool().unwrap_or(false) {
        q.add("fp", s(&t["utls"], "fingerprint"));
    }
}

fn tls_enabled(o: &Value) -> bool {
    o["tls"]["enabled"].as_bool().unwrap_or(false)
}

/// The WebSocket path with Xray-style early data (`?ed=2048`), which means the `Sec-WebSocket-Protocol` header.
fn ws_path(t: &Value) -> String {
    let mut path = s(t, "path").to_owned();
    if let Some(ed) = t["max_early_data"].as_u64().filter(|n| *n > 0)
        && s(t, "early_data_header_name") == "Sec-WebSocket-Protocol"
    {
        path.push(if path.contains('?') { '&' } else { '?' });
        path.push_str(&format!("ed={ed}"));
    }
    path
}

/// `host` of an HTTP transport: a list (or a single string) joined with commas.
fn http_hosts(t: &Value) -> String {
    match &t["host"] {
        Value::Array(h) => {
            let h: Vec<&str> = h.iter().filter_map(Value::as_str).collect();
            h.join(",")
        }
        Value::String(h) => h.clone(),
        _ => String::new(),
    }
}

fn transport_query(q: &mut Q, o: &Value) {
    let t = &o["transport"];
    match s(t, "type") {
        "ws" => {
            q.add("type", "ws");
            q.add("path", ws_path(t));
            q.add("host", s(&t["headers"], "Host"));
        }
        "grpc" => {
            q.add("type", "grpc");
            q.add("serviceName", s(t, "service_name"));
        }
        // Without TLS sing-box speaks HTTP/1.1, which Xray calls TCP with an HTTP header (`type=http` is HTTP/2).
        "http" if !tls_enabled(o) => {
            q.add("type", "tcp");
            q.add("headerType", "http");
            q.add("path", s(t, "path"));
            q.add("host", http_hosts(t));
            let method = s(t, "method");
            if !method.eq_ignore_ascii_case("GET") {
                q.add("method", method);
            }
        }
        "http" => {
            q.add("type", "http");
            q.add("path", s(t, "path"));
            q.add("host", http_hosts(t));
        }
        "httpupgrade" => {
            q.add("type", "httpupgrade");
            q.add("path", s(t, "path"));
            q.add("host", s(t, "host"));
        }
        "quic" => q.add("type", "quic"),
        _ => q.add("type", "tcp"),
    }
}

/// A share link for `outbound`, or `None` for protocols without a common link format.
pub fn to_link(name: &str, o: &Value) -> Option<String> {
    let frag = format!("#{}", enc(name));
    let mut q = Q(Vec::new());
    let link = match s(o, "type") {
        "vless" => {
            q.add("encryption", "none");
            q.add("flow", s(o, "flow"));
            tls_query(&mut q, o);
            transport_query(&mut q, o);
            format!(
                "vless://{}@{}{}",
                enc(s(o, "uuid")),
                host_port(o),
                q.finish()
            )
        }
        "trojan" => {
            // Trojan links mean TLS unless told otherwise.
            if !tls_enabled(o) {
                q.add("security", "none");
            }
            tls_query(&mut q, o);
            transport_query(&mut q, o);
            format!(
                "trojan://{}@{}{}",
                enc(s(o, "password")),
                host_port(o),
                q.finish()
            )
        }
        "vmess" => {
            let t = &o["transport"];
            let tls = &o["tls"];
            // HTTP without TLS is HTTP/1.1: v2rayN's TCP with an HTTP header; with TLS it is h2.
            let (net, header) = match s(t, "type") {
                "" => ("tcp", "none"),
                "http" if !tls_enabled(o) => ("tcp", "http"),
                "http" => ("h2", "none"),
                x => (x, "none"),
            };
            let (host, path) = match s(t, "type") {
                "ws" => (s(&t["headers"], "Host").to_owned(), ws_path(t)),
                "grpc" => (String::new(), s(t, "service_name").to_owned()),
                "http" => (http_hosts(t), s(t, "path").to_owned()),
                _ => (s(t, "host").to_owned(), s(t, "path").to_owned()),
            };
            let alpn: Vec<&str> = tls["alpn"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let mut v = json!({
                "v": "2",
                "ps": name,
                "add": s(o, "server"),
                "port": o["server_port"].as_u64().unwrap_or(0).to_string(),
                "id": s(o, "uuid"),
                "aid": o["alter_id"].as_u64().unwrap_or(0).to_string(),
                "scy": if s(o, "security").is_empty() { "auto" } else { s(o, "security") },
                "net": net,
                "type": header,
                "host": host,
                "path": path,
                "tls": if tls_enabled(o) { "tls" } else { "" },
                "sni": s(tls, "server_name"),
                "alpn": alpn.join(","),
                "fp": s(&tls["utls"], "fingerprint"),
            });
            if tls["insecure"].as_bool().unwrap_or(false) {
                v["allowInsecure"] = "1".into();
            }
            return Some(format!(
                "vmess://{}",
                base64::engine::general_purpose::STANDARD.encode(v.to_string())
            ));
        }
        "shadowsocks" => {
            if !s(o, "plugin").is_empty() {
                q.add(
                    "plugin",
                    format!("{};{}", s(o, "plugin"), s(o, "plugin_opts")),
                );
            }
            if o["udp_over_tcp"].as_bool().unwrap_or(false)
                || o["udp_over_tcp"]["enabled"].as_bool().unwrap_or(false)
            {
                q.add("uot", "1");
            }
            let method = s(o, "method");
            let ui = if method.starts_with("2022-") {
                format!("{}:{}", enc(method), enc(s(o, "password")))
            } else {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(format!("{method}:{}", s(o, "password")))
            };
            format!("ss://{ui}@{}{}", host_port(o), q.finish())
        }
        "hysteria2" => {
            let tls = &o["tls"];
            q.add("sni", s(tls, "server_name"));
            if tls["insecure"].as_bool().unwrap_or(false) {
                q.add("insecure", "1");
            }
            if !o["obfs"].is_null() {
                q.add("obfs", s(&o["obfs"], "type"));
                q.add("obfs-password", s(&o["obfs"], "password"));
            }
            if let Some(p) = o["server_ports"].as_array() {
                let p: Vec<String> = p
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|r| r.replace(':', "-"))
                    .collect();
                q.add("mport", p.join(","));
            }
            for (k, key) in [("upmbps", "up_mbps"), ("downmbps", "down_mbps")] {
                if let Some(n) = o[key].as_u64().filter(|n| *n > 0) {
                    q.add(k, n.to_string());
                }
            }
            format!(
                "hysteria2://{}@{}/{}",
                enc(s(o, "password")),
                host_port(o),
                q.finish()
            )
        }
        "tuic" => {
            let tls = &o["tls"];
            q.add("sni", s(tls, "server_name"));
            q.add("congestion_control", s(o, "congestion_control"));
            q.add("udp_relay_mode", s(o, "udp_relay_mode"));
            if let Some(a) = tls["alpn"].as_array() {
                let a: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
                q.add("alpn", a.join(","));
            }
            if tls["insecure"].as_bool().unwrap_or(false) {
                q.add("allow_insecure", "1");
            }
            format!(
                "tuic://{}:{}@{}{}",
                enc(s(o, "uuid")),
                enc(s(o, "password")),
                host_port(o),
                q.finish()
            )
        }
        "anytls" => {
            let tls = &o["tls"];
            q.add("sni", s(tls, "server_name"));
            if tls["insecure"].as_bool().unwrap_or(false) {
                q.add("insecure", "1");
            }
            format!(
                "anytls://{}@{}{}",
                enc(s(o, "password")),
                host_port(o),
                q.finish()
            )
        }
        ty @ ("socks" | "http" | "naive") => {
            let scheme = match ty {
                "socks" => "socks5".to_owned(),
                "naive" if o["quic"].as_bool().unwrap_or(false) => "naive+quic".into(),
                "naive" => "naive+https".into(),
                _ if o["tls"]["enabled"].as_bool().unwrap_or(false) => "https".into(),
                _ => "http".into(),
            };
            let user = s(o, "username");
            let ui = if user.is_empty() {
                String::new()
            } else {
                format!("{}:{}@", enc(user), enc(s(o, "password")))
            };
            format!("{scheme}://{ui}{}", host_port(o))
        }
        _ => return None,
    };
    Some(link + &frag)
}

/// A share link for a profile: `outbound` plus the helper outbounds in `extra` that its `detour` dials through.
/// Of the chains only Shadowsocks over a ShadowTLS hop has a link form (`plugin=shadow-tls;…`); `None` for others.
pub fn to_share_link(name: &str, o: &Value, extra: &[Value]) -> Option<String> {
    let Some(detour) = o.get("detour").and_then(Value::as_str) else {
        return to_link(name, o);
    };
    let hop = extra.iter().find(|h| s(h, "tag") == detour)?;
    if s(o, "type") != "shadowsocks"
        || !s(o, "plugin").is_empty()
        || s(hop, "type") != "shadowtls"
        || hop.get("detour").is_some()
        || hop["server"].as_str().is_none_or(str::is_empty)
    {
        return None;
    }
    let mut opts = Vec::new();
    let sni = s(&hop["tls"], "server_name");
    if !sni.is_empty() {
        opts.push(format!("host={sni}"));
    }
    let password = s(hop, "password");
    if !password.is_empty() {
        opts.push(format!("password={password}"));
    }
    // sing-box's default ShadowTLS version is 1.
    opts.push(format!("version={}", hop["version"].as_u64().unwrap_or(1)));
    let mut ss = o.clone();
    let m = ss.as_object_mut()?;
    m.remove("detour");
    m.insert("server".into(), hop["server"].clone());
    m.insert("server_port".into(), hop["server_port"].clone());
    m.insert("plugin".into(), "shadow-tls".into());
    m.insert("plugin_opts".into(), opts.join(";").into());
    to_link(name, &ss)
}
