//! Clash / Mihomo YAML `proxies:` → sing-box outbounds.

use std::collections::HashMap;

use anyhow::{Result, anyhow, bail};
use serde_json::{Map, Value, json};

use crate::link::{Parsed, parse_mbps, sni_from_host, split_early_data, wg_reserved};

/// Parses a Clash YAML document; returns the converted proxies and the names of skipped ones with reasons.
pub fn parse_yaml(text: &str) -> Result<(Vec<Parsed>, Vec<String>)> {
    let doc: Value = serde_yaml_ng::from_str(text).map_err(|e| anyhow!("YAML: {e}"))?;
    let Some(proxies) = doc
        .get("proxies")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    else {
        if doc.get("proxy-providers").is_some_and(|p| !p.is_null()) {
            bail!("proxy-providers are not fetched; use the provider's URL as a subscription");
        }
        bail!("no proxies in YAML");
    };
    let mut floats = FloatTexts {
        text,
        tokens: HashMap::new(),
    };
    let mut ok = Vec::new();
    let mut skipped = Vec::new();
    for p in proxies {
        let mut p = p.clone();
        let mut bad = None;
        scalars_to_strings(&mut p, "", &mut floats, &mut bad);
        let name = p["name"].as_str().unwrap_or("?").to_owned();
        let result = match bad {
            Some(e) => Err(anyhow!(e)),
            None => convert(&p),
        };
        match result {
            Ok(parsed) => ok.push(parsed),
            Err(e) => skipped.push(format!("{name}: {e}")),
        }
    }
    Ok((ok, skipped))
}

/// Mihomo reads strings written as YAML numbers (`password: 12345678`, `short-id: 12345678`) as text, and so do we:
/// integers and booleans become their text. A float (`password: 6e47`) has lost its spelling in parsing, so it is
/// looked up in the source; if that is ambiguous, `bad` gets an error for the proxy.
fn scalars_to_strings(v: &mut Value, key: &str, floats: &mut FloatTexts, bad: &mut Option<String>) {
    let text = match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                scalars_to_strings(x, k, floats, bad);
            }
            return;
        }
        Value::Array(a) => {
            for x in a {
                scalars_to_strings(x, key, floats, bad);
            }
            return;
        }
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
            (Some(i), _, _) => i.to_string(),
            (_, Some(u), _) => u.to_string(),
            (_, _, Some(f)) => match floats.get(key, f) {
                Some(t) => t,
                None => {
                    bad.get_or_insert_with(|| {
                        format!("{key}: cannot read the number {n} exactly; quote it in the YAML")
                    });
                    return;
                }
            },
            _ => return,
        },
        _ => return,
    };
    *v = Value::String(text);
}

/// The source spellings of plain scalars, by key, to recover floats.
struct FloatTexts<'a> {
    text: &'a str,
    tokens: HashMap<String, Vec<&'a str>>,
}

impl FloatTexts<'_> {
    /// The one spelling of `value` written after `key:` in the document, if there is exactly one.
    fn get(&mut self, key: &str, value: f64) -> Option<String> {
        let text = self.text;
        let tokens = self
            .tokens
            .entry(key.to_owned())
            .or_insert_with(|| plain_values(text, key));
        let mut found = tokens
            .iter()
            .filter(|t| t.parse::<f64>().ok() == Some(value));
        let first = *found.next()?;
        found.all(|t| *t == first).then(|| first.to_owned())
    }
}

/// The unquoted values written after `key:` anywhere in `text` (block or flow style).
fn plain_values<'a>(text: &'a str, key: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    if key.is_empty() {
        return out;
    }
    for (i, _) in text.match_indices(key) {
        let before = text[..i].chars().next_back();
        if !matches!(
            before,
            None | Some(' ' | '\t' | '\n' | '\r' | '{' | ',' | '"' | '\'')
        ) {
            continue;
        }
        let rest = &text[i + key.len()..];
        let rest = rest.strip_prefix(['"', '\'']).unwrap_or(rest);
        let Some(rest) = rest.trim_start_matches([' ', '\t']).strip_prefix(':') else {
            continue;
        };
        let rest = rest.trim_start_matches([' ', '\t']);
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']' | '#'))
            .unwrap_or(rest.len());
        if end > 0 {
            out.push(&rest[..end]);
        }
    }
    out
}

pub fn looks_like_yaml(text: &str) -> bool {
    text.lines().any(|l| l.trim_start().starts_with("proxies:"))
}

fn st<'a>(p: &'a Value, k: &str) -> Option<&'a str> {
    p.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn num(p: &Value, k: &str) -> Option<u64> {
    match p.get(k)? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn boolean(p: &Value, k: &str) -> bool {
    match p.get(k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "true" || s == "1",
        Some(Value::Number(n)) => n.as_u64() == Some(1),
        _ => false,
    }
}

fn str_or_list(v: &Value) -> Vec<Value> {
    match v {
        Value::String(s) => vec![s.clone().into()],
        Value::Array(a) => a.clone(),
        _ => vec![],
    }
}

fn tls(p: &Value, forced: bool, quic: bool) -> Option<Value> {
    if !forced && !boolean(p, "tls") {
        return None;
    }
    let mut t = Map::new();
    t.insert("enabled".into(), true.into());
    // Without `servername`, Mihomo takes the server name from the transport's Host header.
    let sni = st(p, "servername")
        .or(st(p, "sni"))
        .or(st(p, "peer"))
        .map(str::to_owned)
        .or_else(|| transport_host(p).and_then(|h| sni_from_host(&h)));
    put(&mut t, "server_name", sni);
    if boolean(p, "skip-cert-verify") {
        t.insert("insecure".into(), true.into());
    }
    if let Some(a) = p.get("alpn") {
        let a = str_or_list(a);
        if !a.is_empty() {
            t.insert("alpn".into(), a.into());
        }
    }
    if !quic && let Some(fp) = st(p, "client-fingerprint").filter(|f| *f != "none") {
        t.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
    }
    if let Some(r) = p.get("reality-opts").filter(|r| r.is_object()) {
        let mut reality = json!({"enabled": true});
        if let Some(k) = st(r, "public-key") {
            reality["public_key"] = k.into();
        }
        if let Some(s) = st(r, "short-id") {
            reality["short_id"] = s.into();
        }
        t.insert("reality".into(), reality);
        t.entry("utls")
            .or_insert(json!({"enabled": true, "fingerprint": "chrome"}));
    }
    if let Some(ech) = p.get("ech-opts").filter(|e| boolean(e, "enable")) {
        let mut e = json!({"enabled": true});
        if let Some(c) = st(ech, "config") {
            e["config"] = json!([
                "-----BEGIN ECH CONFIGS-----",
                c,
                "-----END ECH CONFIGS-----"
            ]);
        }
        t.insert("ech".into(), e);
    }
    Some(t.into())
}

/// The first value of a string-or-list.
fn first(v: &Value) -> Option<Value> {
    str_or_list(v).into_iter().next()
}

/// The `Host` header of the proxy's ws / http / h2 transport.
fn transport_host(p: &Value) -> Option<String> {
    let host = match st(p, "network")? {
        "ws" => first(&p["ws-opts"]["headers"]["Host"]),
        "http" => first(&p["http-opts"]["headers"]["Host"]),
        "h2" => first(&p["h2-opts"]["host"]),
        _ => None,
    };
    host?.as_str().map(str::to_owned)
}

fn transport(p: &Value) -> Result<Option<Value>> {
    let net = st(p, "network").unwrap_or("tcp");
    Ok(Some(match net {
        "tcp" => return Ok(None),
        "ws" => {
            let o = &p["ws-opts"];
            let path = st(o, "path").unwrap_or("/");
            let mut headers = o
                .get("headers")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            if boolean(o, "v2ray-http-upgrade") {
                // `v2ray-http-upgrade-fast-open` has no sing-box counterpart; it only saves a round trip.
                let mut t = json!({"type": "httpupgrade", "path": path});
                if let Some(h) = headers.remove("Host").as_ref().and_then(first) {
                    t["host"] = h;
                }
                if !headers.is_empty() {
                    t["headers"] = headers.into();
                }
                t
            } else {
                // Xray-style `/path?ed=2048` means early data in the Sec-WebSocket-Protocol header.
                let (path, ed) = split_early_data(path);
                let mut t = json!({"type": "ws", "path": path});
                if !headers.is_empty() {
                    t["headers"] = headers.into();
                }
                if let Some(n) = num(o, "max-early-data").filter(|n| *n > 0).or(ed) {
                    t["max_early_data"] = n.into();
                    t["early_data_header_name"] = st(o, "early-data-header-name")
                        .unwrap_or("Sec-WebSocket-Protocol")
                        .into();
                }
                t
            }
        }
        "grpc" => {
            json!({"type": "grpc", "service_name": st(&p["grpc-opts"], "grpc-service-name").unwrap_or_default()})
        }
        "h2" => {
            let o = &p["h2-opts"];
            let mut t = json!({"type": "http"});
            if let Some(h) = o.get("host") {
                t["host"] = str_or_list(h).into();
            }
            if let Some(path) = st(o, "path") {
                t["path"] = path.into();
            }
            t
        }
        "http" => {
            let o = &p["http-opts"];
            let mut t = json!({"type": "http", "method": st(o, "method").unwrap_or("GET")});
            if let Some(path) = o
                .get("path")
                .map(str_or_list)
                .and_then(|v| v.into_iter().next())
            {
                t["path"] = path;
            }
            if let Some(h) = o["headers"].get("Host") {
                t["host"] = str_or_list(h).into();
            }
            t
        }
        other => bail!("network {other:?} is not supported by sing-box"),
    }))
}

fn mux(p: &Value) -> Option<Value> {
    let s = p.get("smux")?;
    if !boolean(s, "enabled") {
        return None;
    }
    Some(json!({"enabled": true, "protocol": st(s, "protocol").unwrap_or("h2mux")}))
}

fn ports(p: &Value) -> Vec<Value> {
    st(p, "ports")
        .map(|s| {
            s.split([',', '/'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|r| match r.split_once('-') {
                    Some((a, b)) => format!("{a}:{b}").into(),
                    None => format!("{r}:{r}").into(),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn put(m: &mut Map<String, Value>, k: &str, v: Option<impl Into<Value>>) {
    if let Some(v) = v {
        m.insert(k.into(), v.into());
    }
}

fn convert(p: &Value) -> Result<Parsed> {
    let ty = st(p, "type").ok_or_else(|| anyhow!("missing type"))?;
    let name = st(p, "name").unwrap_or("proxy").to_owned();
    let server = st(p, "server").ok_or_else(|| anyhow!("missing server"))?;
    let port = num(p, "port").ok_or_else(|| anyhow!("missing port"))?;
    let mut m = Map::new();
    let mut extra = Vec::new();
    let sb_type = match ty {
        "ss" => "shadowsocks",
        "socks5" => "socks",
        "hy2" => "hysteria2",
        t => t,
    };
    m.insert("type".into(), sb_type.into());
    m.insert("server".into(), server.into());
    m.insert("server_port".into(), port.into());
    match ty {
        "ss" => {
            m.insert(
                "method".into(),
                st(p, "cipher")
                    .ok_or_else(|| anyhow!("missing cipher"))?
                    .into(),
            );
            put(&mut m, "password", st(p, "password"));
            if boolean(p, "udp-over-tcp") {
                m.insert("udp_over_tcp".into(), true.into());
            }
            if let Some(plugin) = st(p, "plugin") {
                let o = &p["plugin-opts"];
                match plugin {
                    "obfs" => {
                        m.insert("plugin".into(), "obfs-local".into());
                        let mut opts = format!("obfs={}", st(o, "mode").unwrap_or("http"));
                        if let Some(h) = st(o, "host") {
                            opts.push_str(&format!(";obfs-host={h}"));
                        }
                        m.insert("plugin_opts".into(), opts.into());
                    }
                    "v2ray-plugin" => {
                        m.insert("plugin".into(), "v2ray-plugin".into());
                        let mut opts =
                            vec![format!("mode={}", st(o, "mode").unwrap_or("websocket"))];
                        if boolean(o, "tls") {
                            opts.push("tls".into());
                        }
                        if let Some(h) = st(o, "host") {
                            opts.push(format!("host={h}"));
                        }
                        if let Some(path) = st(o, "path") {
                            opts.push(format!("path={path}"));
                        }
                        if boolean(o, "mux") {
                            opts.push("mux=1".into());
                        }
                        m.insert("plugin_opts".into(), opts.join(";").into());
                    }
                    "shadow-tls" => {
                        let hop = crate::link::make_shadowtls(
                            &m["server"],
                            &m["server_port"],
                            num(o, "version").unwrap_or(2),
                            st(o, "password").unwrap_or_default().to_owned(),
                            st(o, "host").map(str::to_owned),
                            st(p, "client-fingerprint"),
                        );
                        m.remove("server");
                        m.remove("server_port");
                        m.insert("detour".into(), "shadowtls".into());
                        extra.push(hop);
                    }
                    other => bail!("plugin {other:?} is not supported by sing-box"),
                }
            }
            put(&mut m, "multiplex", mux(p));
        }
        "vmess" => {
            m.insert(
                "uuid".into(),
                st(p, "uuid").ok_or_else(|| anyhow!("missing uuid"))?.into(),
            );
            m.insert("alter_id".into(), num(p, "alterId").unwrap_or(0).into());
            m.insert("security".into(), st(p, "cipher").unwrap_or("auto").into());
            put(&mut m, "tls", tls(p, false, false));
            put(&mut m, "transport", transport(p)?);
            m.insert("packet_encoding".into(), "xudp".into());
            put(&mut m, "multiplex", mux(p));
        }
        "vless" => {
            m.insert(
                "uuid".into(),
                st(p, "uuid").ok_or_else(|| anyhow!("missing uuid"))?.into(),
            );
            if let Some(enc) = st(p, "encryption").filter(|e| *e != "none") {
                // Only the mode: the rest of the value is key material.
                let mode = enc.split('.').next().unwrap_or_default();
                bail!("VLESS encryption {mode:?} is not supported by sing-box");
            }
            put(&mut m, "flow", st(p, "flow"));
            put(&mut m, "tls", tls(p, false, false));
            put(&mut m, "transport", transport(p)?);
            m.insert(
                "packet_encoding".into(),
                st(p, "packet-encoding").unwrap_or("xudp").into(),
            );
            put(&mut m, "multiplex", mux(p));
        }
        "trojan" => {
            put(&mut m, "password", st(p, "password"));
            put(&mut m, "tls", tls(p, true, false));
            put(&mut m, "transport", transport(p)?);
            put(&mut m, "multiplex", mux(p));
        }
        "hysteria" => {
            if let Some(proto) = st(p, "protocol").filter(|x| *x != "udp") {
                bail!("hysteria protocol {proto:?} is not supported by sing-box");
            }
            put(&mut m, "auth_str", st(p, "auth-str").or(st(p, "auth_str")));
            m.insert(
                "up_mbps".into(),
                st(p, "up")
                    .or(st(p, "up-speed"))
                    .and_then(parse_mbps)
                    .unwrap_or(10)
                    .into(),
            );
            m.insert(
                "down_mbps".into(),
                st(p, "down")
                    .or(st(p, "down-speed"))
                    .and_then(parse_mbps)
                    .unwrap_or(50)
                    .into(),
            );
            put(&mut m, "obfs", st(p, "obfs"));
            let pr = ports(p);
            if !pr.is_empty() {
                m.insert("server_ports".into(), pr.into());
            }
            put(&mut m, "tls", tls(p, true, true));
        }
        "hysteria2" | "hy2" => {
            put(&mut m, "password", st(p, "password").or(st(p, "auth")));
            if let Some(o) = st(p, "obfs") {
                m.insert(
                    "obfs".into(),
                    json!({"type": o, "password": st(p, "obfs-password").unwrap_or_default()}),
                );
            }
            // `fingerprint` (a certificate hash) is not mapped: see `pinSHA256` in the link importer.
            put(&mut m, "up_mbps", st(p, "up").and_then(parse_mbps));
            put(&mut m, "down_mbps", st(p, "down").and_then(parse_mbps));
            let pr = ports(p);
            if !pr.is_empty() {
                m.insert("server_ports".into(), pr.into());
            }
            let mut t = tls(p, true, true).unwrap_or_default();
            if t.get("alpn").is_none() {
                t["alpn"] = json!(["h3"]);
            }
            m.insert("tls".into(), t);
        }
        "tuic" => {
            let Some(uuid) = st(p, "uuid") else {
                if st(p, "token").is_some() {
                    bail!("TUIC v4 is not supported by sing-box");
                }
                bail!("missing uuid");
            };
            m.insert("uuid".into(), uuid.into());
            put(&mut m, "password", st(p, "password"));
            put(&mut m, "congestion_control", st(p, "congestion-controller"));
            put(&mut m, "udp_relay_mode", st(p, "udp-relay-mode"));
            if boolean(p, "reduce-rtt") {
                m.insert("zero_rtt_handshake".into(), true.into());
            }
            let mut t = tls(p, true, true).unwrap_or_default();
            if boolean(p, "disable-sni") {
                t["disable_sni"] = true.into();
            }
            if t.get("alpn").is_none() {
                t["alpn"] = json!(["h3"]);
            }
            m.insert("tls".into(), t);
        }
        "anytls" => {
            put(&mut m, "password", st(p, "password"));
            put(&mut m, "tls", tls(p, true, false));
        }
        "socks5" => {
            m.insert("version".into(), "5".into());
            put(&mut m, "username", st(p, "username"));
            put(&mut m, "password", st(p, "password"));
            if boolean(p, "tls") {
                bail!("socks5 over TLS is not supported by sing-box");
            }
        }
        "http" => {
            put(&mut m, "username", st(p, "username"));
            put(&mut m, "password", st(p, "password"));
            put(&mut m, "tls", tls(p, false, false));
        }
        "ssh" => {
            put(&mut m, "user", st(p, "username"));
            put(&mut m, "password", st(p, "password"));
            put(&mut m, "private_key", st(p, "private-key"));
            put(
                &mut m,
                "private_key_passphrase",
                st(p, "private-key-passphrase"),
            );
            if let Some(h) = p.get("host-key") {
                m.insert("host_key".into(), str_or_list(h).into());
            }
        }
        "snell" => {
            put(&mut m, "psk", st(p, "psk"));
            m.insert("version".into(), num(p, "version").unwrap_or(1).into());
            let o = &p["obfs-opts"];
            put(&mut m, "obfs_mode", st(o, "mode"));
            put(&mut m, "obfs_host", st(o, "host"));
        }
        "wireguard" => {
            let mut addr = Vec::new();
            for k in ["ip", "ipv6"] {
                if let Some(a) = st(p, k) {
                    addr.push(Value::String(if a.contains('/') {
                        a.to_owned()
                    } else if a.contains(':') {
                        format!("{a}/128")
                    } else {
                        format!("{a}/32")
                    }));
                }
            }
            if addr.is_empty() {
                bail!("missing ip (the WireGuard interface address)");
            }
            let mut peer = json!({
                "address": server,
                "port": port,
                "public_key": st(p, "public-key").ok_or_else(|| anyhow!("missing public-key"))?,
                "allowed_ips": p.get("allowed-ips").map(str_or_list).unwrap_or_else(|| vec!["0.0.0.0/0".into(), "::/0".into()]),
            });
            if let Some(psk) = st(p, "pre-shared-key") {
                peer["pre_shared_key"] = psk.into();
            }
            // `[1, 2, 3]`, or the three bytes in base64 (`U4An`).
            let reserved = match p.get("reserved") {
                Some(Value::Array(a)) => a
                    .iter()
                    .map(|x| {
                        x.as_u64()
                            .or_else(|| x.as_str()?.trim().parse().ok())
                            .filter(|b| *b <= 255)
                    })
                    .collect::<Option<Vec<u64>>>()
                    .filter(|b| b.len() == 3),
                Some(Value::String(s)) => wg_reserved(s),
                _ => None,
            };
            if let Some(r) = reserved {
                peer["reserved"] = r.into();
            }
            let mut w = Map::new();
            w.insert("type".into(), "wireguard".into());
            w.insert("address".into(), addr.into());
            w.insert(
                "private_key".into(),
                st(p, "private-key")
                    .ok_or_else(|| anyhow!("missing private-key"))?
                    .into(),
            );
            put(&mut w, "mtu", num(p, "mtu"));
            w.insert("peers".into(), json!([peer]));
            return Ok(Parsed {
                name,
                outbound: w.into(),
                extra,
            });
        }
        other => bail!("type {other:?} is not supported by sing-box"),
    }
    Ok(Parsed {
        name,
        outbound: m.into(),
        extra,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_common_proxies() {
        let yaml = r#"
port: 7890
proxies:
  - {name: "ss1", type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw, plugin: obfs, plugin-opts: {mode: tls, host: bing.com}}
  - name: vl
    type: vless
    server: v.example.com
    port: 443
    uuid: bf000d23-0752-40b4-affe-68f7707a9661
    network: ws
    tls: true
    servername: v.example.com
    client-fingerprint: chrome
    ws-opts: {path: /ws, headers: {Host: v.example.com}}
  - {name: rl, type: vless, server: r.com, port: 443, uuid: x, flow: xtls-rprx-vision, tls: true, reality-opts: {public-key: pk, short-id: "01"}}
  - {name: h2, type: hysteria2, server: h.com, port: 443, password: p, ports: "20000-30000", obfs: salamander, obfs-password: o, up: "30 Mbps"}
  - {name: tu, type: tuic, server: t.com, port: 443, uuid: u, password: p, congestion-controller: bbr, alpn: [h3]}
  - {name: wg, type: wireguard, server: 1.1.1.1, port: 2408, ip: 172.16.0.2, private-key: k, public-key: pk, reserved: [1,2,3]}
  - {name: bad, type: ssr, server: 1.1.1.1, port: 1}
"#;
        let (ok, skipped) = parse_yaml(yaml).unwrap();
        assert_eq!(ok.len(), 6);
        assert_eq!(skipped.len(), 1);
        assert_eq!(ok[0].outbound["plugin_opts"], "obfs=tls;obfs-host=bing.com");
        assert_eq!(
            ok[1].outbound["transport"]["headers"]["Host"],
            "v.example.com"
        );
        assert_eq!(ok[1].outbound["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(ok[2].outbound["tls"]["reality"]["short_id"], "01");
        assert_eq!(ok[3].outbound["server_ports"], json!(["20000:30000"]));
        assert_eq!(ok[3].outbound["up_mbps"], 30);
        assert_eq!(ok[4].outbound["congestion_control"], "bbr");
        assert_eq!(ok[5].outbound["address"], json!(["172.16.0.2/32"]));
    }

    fn one(proxy: &str) -> Result<Parsed, String> {
        let (mut ok, skipped) = parse_yaml(&format!("proxies:\n  - {proxy}\n")).unwrap();
        match (ok.pop(), skipped.first()) {
            (Some(p), None) => Ok(p),
            (_, Some(e)) => Err(e.clone()),
            _ => unreachable!(),
        }
    }

    #[test]
    fn numbers_are_read_as_text() {
        let yaml = r#"
proxies:
  - {name: 12345, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: 12345678}
  - {name: r, type: vless, server: r.com, port: 443, uuid: bf000d23-0752-40b4-affe-68f7707a9661, tls: true, reality-opts: {public-key: pk, short-id: 12345678}}
  - name: f
    type: trojan
    server: t.com
    port: 443
    password: 6e47
  - {name: b, type: hysteria2, server: h.com, port: 443, password: true, obfs: salamander, obfs-password: 42}
"#;
        let (ok, skipped) = parse_yaml(yaml).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(ok[0].name, "12345");
        assert_eq!(ok[0].outbound["password"], "12345678");
        assert_eq!(ok[1].outbound["tls"]["reality"]["short_id"], "12345678");
        assert_eq!(ok[2].outbound["password"], "6e47");
        assert_eq!(ok[3].outbound["password"], "true");
        assert_eq!(ok[3].outbound["obfs"]["password"], "42");
        // Two spellings of the same float cannot be told apart: an error, not a wrong password.
        let yaml = "proxies:\n  - {name: a, type: trojan, server: t.com, port: 443, password: 6e47}\n  - {name: b, type: trojan, server: t.com, port: 443, password: 6.0e47}\n";
        let (ok, skipped) = parse_yaml(yaml).unwrap();
        assert!(ok.is_empty());
        assert_eq!(skipped.len(), 2);
        assert!(skipped[0].contains("quote it"), "{skipped:?}");
    }

    #[test]
    fn ws_variants() {
        let p = one("{name: hu, type: vless, server: 1.2.3.4, port: 443, uuid: u, tls: true, network: ws, ws-opts: {path: /up, headers: {Host: cdn.a.com}, v2ray-http-upgrade: true, v2ray-http-upgrade-fast-open: true}}").unwrap();
        assert_eq!(
            p.outbound["transport"],
            json!({"type": "httpupgrade", "path": "/up", "host": "cdn.a.com"})
        );
        assert_eq!(p.outbound["tls"]["server_name"], "cdn.a.com");
        let p = one("{name: ed, type: vmess, server: 1.2.3.4, port: 80, uuid: u, network: ws, ws-opts: {path: \"/ws?ed=2048\"}}").unwrap();
        let t = &p.outbound["transport"];
        assert_eq!(t["path"], "/ws");
        assert_eq!(t["max_early_data"], 2048);
        assert_eq!(t["early_data_header_name"], "Sec-WebSocket-Protocol");
    }

    #[test]
    fn sni_falls_back_to_transport_host() {
        let p = one("{name: a, type: vmess, server: 1.2.3.4, port: 443, uuid: u, tls: true, network: ws, ws-opts: {headers: {Host: cdn.a.com}}}").unwrap();
        assert_eq!(p.outbound["tls"]["server_name"], "cdn.a.com");
        let p = one("{name: a, type: vmess, server: 1.2.3.4, port: 443, uuid: u, tls: true, servername: s.com, network: ws, ws-opts: {headers: {Host: cdn.a.com}}}").unwrap();
        assert_eq!(p.outbound["tls"]["server_name"], "s.com");
        let p = one("{name: a, type: vless, server: 1.2.3.4, port: 443, uuid: u, tls: true, network: h2, h2-opts: {host: [h2.a.com, x.com], path: /}}").unwrap();
        assert_eq!(p.outbound["tls"]["server_name"], "h2.a.com");
        let p = one("{name: a, type: vmess, server: 1.2.3.4, port: 443, uuid: u, tls: true, network: http, http-opts: {headers: {Host: [h.a.com]}}}").unwrap();
        assert_eq!(p.outbound["tls"]["server_name"], "h.a.com");
        // Never an IP address, and nothing for plain TCP.
        let p = one("{name: a, type: vmess, server: 1.2.3.4, port: 443, uuid: u, tls: true, network: ws, ws-opts: {headers: {Host: 5.6.7.8}}}").unwrap();
        assert!(p.outbound["tls"].get("server_name").is_none());
        let p = one("{name: a, type: trojan, server: 1.2.3.4, port: 443, password: p}").unwrap();
        assert!(p.outbound["tls"].get("server_name").is_none());
    }

    #[test]
    fn unsupported_by_sing_box_is_an_error() {
        let e = one("{name: t4, type: tuic, server: t.com, port: 443, token: abc}").unwrap_err();
        assert!(e.contains("TUIC v4 is not supported by sing-box"), "{e}");
        let e = one("{name: w, type: wireguard, server: 1.1.1.1, port: 2408, private-key: k, public-key: pk}")
            .unwrap_err();
        assert!(e.contains("missing ip"), "{e}");
        for proto in ["faketcp", "wechat-video"] {
            let e = one(&format!(
                "{{name: h, type: hysteria, server: h.com, port: 443, auth-str: a, protocol: {proto}}}"
            ))
            .unwrap_err();
            assert!(e.contains(proto), "{e}");
        }
        assert!(
            one("{name: h, type: hysteria, server: h.com, port: 443, auth-str: a, protocol: udp}")
                .is_ok()
        );
    }

    #[test]
    fn wireguard_reserved_forms() {
        let wg = "{name: w, type: wireguard, server: 1.1.1.1, port: 2408, ip: 172.16.0.2, ipv6: fd01::2, private-key: k, public-key: pk, reserved: ";
        let p = one(&format!("{wg}U4An}}")).unwrap();
        assert_eq!(p.outbound["peers"][0]["reserved"], json!([83, 128, 39]));
        assert_eq!(
            p.outbound["address"],
            json!(["172.16.0.2/32", "fd01::2/128"])
        );
        let p = one(&format!("{wg}[0, 128, 255]}}")).unwrap();
        assert_eq!(p.outbound["peers"][0]["reserved"], json!([0, 128, 255]));
    }

    #[test]
    fn bandwidth_units() {
        let p = one("{name: h, type: hysteria2, server: h.com, port: 443, password: p, up: \"1 Gbps\", down: \"10 MBps\"}").unwrap();
        assert_eq!(p.outbound["up_mbps"], 1000);
        assert_eq!(p.outbound["down_mbps"], 80);
        let p = one("{name: h, type: hysteria, server: h.com, port: 443, auth-str: a, up: 30, down: \"500 Kbps\"}").unwrap();
        assert_eq!(p.outbound["up_mbps"], 30);
        assert_eq!(p.outbound["down_mbps"], 1);
    }

    #[test]
    fn providers_only() {
        let yaml = "proxy-providers:\n  p1:\n    type: http\n    url: https://example.com/sub\nproxy-groups:\n  - name: g\n    type: select\n    proxies: [DIRECT]\n";
        let e = parse_yaml(yaml).unwrap_err().to_string();
        assert!(e.contains("proxy-providers are not fetched"), "{e}");
    }
}
