//! Share links → sing-box outbounds.
//!
//! Supported: `vless`, `vmess` (v2rayN base64 JSON and plain URI), `trojan`, `ss` (SIP002 and legacy),
//! `socks`/`socks4`/`socks5`, `http`/`https`, `hysteria`, `hysteria2`/`hy2`, `tuic`, `anytls`,
//! `wireguard`/`wg`, `ssh`, `naive+https`/`naive+quic`, `snell`, `shadowtls` and `sing-box` JSON outbounds.

mod export;
mod uri;

pub use export::{to_link, to_share_link};
pub use uri::Uri;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Map, Value, json};

use crate::util::{b64_decode, is_endpoint_type};

/// One imported proxy. `outbound` is a sing-box outbound (or endpoint) without a tag; `extra` holds helper
/// outbounds it needs (e.g. a shadow-tls hop), whose tags are referenced by `detour`.
#[derive(Debug, Clone, PartialEq)]
pub struct Parsed {
    pub name: String,
    pub outbound: Value,
    pub extra: Vec<Value>,
}

impl Parsed {
    fn new(name: String, outbound: Map<String, Value>) -> Self {
        Self {
            name,
            outbound: Value::Object(outbound),
            extra: Vec::new(),
        }
    }
}

/// Schemes this parser recognises, for detecting link lists.
pub const SCHEMES: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "ss",
    "socks",
    "socks4",
    "socks4a",
    "socks5",
    "socks5h",
    "http",
    "https",
    "hysteria",
    "hysteria2",
    "hy2",
    "tuic",
    "anytls",
    "wireguard",
    "wg",
    "ssh",
    "naive+https",
    "naive+quic",
    "snell",
    "shadowtls",
];

pub fn looks_like_link(line: &str) -> bool {
    line.split_once("://")
        .is_some_and(|(s, _)| SCHEMES.contains(&s.to_ascii_lowercase().as_str()))
}

/// Parses one share link.
pub fn parse(link: &str) -> Result<Parsed> {
    let link = link.trim();
    let scheme = link
        .split_once("://")
        .map(|(s, _)| s.to_ascii_lowercase())
        .ok_or_else(|| anyhow!("not a share link"))?;
    let parsed = match scheme.as_str() {
        "vmess" => vmess(link),
        "vless" => vless(&Uri::parse(link)?),
        "trojan" => trojan(&Uri::parse(link)?),
        "ss" => shadowsocks(link),
        "socks" | "socks4" | "socks4a" | "socks5" | "socks5h" => socks(&Uri::parse(link)?),
        "http" | "https" => http(&Uri::parse(link)?),
        "hysteria" => hysteria(&Uri::parse(link)?),
        "hysteria2" | "hy2" => hysteria2(&Uri::parse(link)?),
        "tuic" => tuic(&Uri::parse(link)?),
        "anytls" => anytls(&Uri::parse(link)?),
        "wireguard" | "wg" => wireguard(&Uri::parse(link)?),
        "ssh" => ssh(&Uri::parse(link)?),
        "naive+https" | "naive+quic" => naive(&Uri::parse(link)?),
        "snell" => snell(&Uri::parse(link)?),
        "shadowtls" => shadowtls(&Uri::parse(link)?),
        other => bail!("unsupported scheme {other}://"),
    }
    .with_context(|| format!("{scheme}:// link"))?;
    validate(&parsed)?;
    Ok(parsed)
}

fn validate(p: &Parsed) -> Result<()> {
    let o = &p.outbound;
    let ty = o["type"].as_str().unwrap_or_default();
    // Endpoints carry their peers' addresses; chained outbounds dial through their hop.
    if is_endpoint_type(ty) || (!p.extra.is_empty() && o.get("detour").is_some()) {
        return Ok(());
    }
    if o["server"].as_str().is_none_or(str::is_empty) {
        bail!("missing server address");
    }
    if o["server_port"].as_u64().is_none_or(|p| p == 0) && o.get("server_ports").is_none() {
        bail!("missing server port");
    }
    Ok(())
}

// ---------- shared pieces ----------

fn base(ty: &str, u: &Uri, default_port: u16) -> Result<Map<String, Value>> {
    let mut m = Map::new();
    m.insert("type".into(), ty.into());
    m.insert("server".into(), u.host.clone().into());
    m.insert("server_port".into(), u.port_num(default_port)?.into());
    Ok(m)
}

fn put(m: &mut Map<String, Value>, k: &str, v: Option<impl Into<Value>>) {
    if let Some(v) = v {
        m.insert(k.into(), v.into());
    }
}

fn csv(s: &str) -> Vec<Value> {
    s.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_owned()))
        .collect()
}

/// TLS options from the common query keys. `forced` enables TLS even without `security=tls`.
fn tls_from_query(u: &Uri, forced: bool) -> Option<Value> {
    let security = u
        .q_any(&["security", "tls"])
        .unwrap_or_default()
        .to_ascii_lowercase();
    let reality = security == "reality" || u.q("pbk").is_some();
    let enabled = forced || reality || matches!(security.as_str(), "tls" | "xtls" | "1" | "true");
    if !enabled {
        return None;
    }
    let mut t = Map::new();
    t.insert("enabled".into(), true.into());
    // Like v2rayN and Mihomo: without an explicit SNI, the transport's Host is the server name.
    let sni = u
        .q_any(&["sni", "peer", "serverName", "servername"])
        .map(str::to_owned)
        .or_else(|| u.q("host").and_then(sni_from_host));
    put(&mut t, "server_name", sni);
    if u.q_bool(&[
        "allowInsecure",
        "allow_insecure",
        "insecure",
        "skip-cert-verify",
    ]) {
        t.insert("insecure".into(), true.into());
    }
    if let Some(alpn) = u.q("alpn") {
        let a = csv(alpn);
        if !a.is_empty() {
            t.insert("alpn".into(), a.into());
        }
    }
    let fp = u.q_any(&["fp", "fingerprint"]);
    if let Some(fp) = fp.filter(|f| *f != "none")
        && !fp.is_empty()
    {
        t.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
    }
    // Hysteria2 `pinSHA256` is the hex SHA-256 of the whole certificate. sing-box 1.14 can only pin the public key
    // (`certificate_public_key_sha256`, a different hash; `certificate_sha256` arrives in 1.15), so it is ignored.
    if reality {
        let mut r = Map::new();
        r.insert("enabled".into(), true.into());
        put(&mut r, "public_key", u.q("pbk"));
        put(&mut r, "short_id", u.q("sid"));
        t.insert("reality".into(), r.into());
        // REALITY needs uTLS in sing-box.
        if !t.contains_key("utls") {
            t.insert(
                "utls".into(),
                json!({"enabled": true, "fingerprint": "chrome"}),
            );
        }
    }
    if let Some(ech) = u.q("ech").filter(|e| !matches!(*e, "0" | "false")) {
        let mut e = Map::new();
        e.insert("enabled".into(), true.into());
        if !matches!(ech, "1" | "true") && !ech.contains('.') {
            e.insert("config".into(), json!(ech_pem(ech)));
        }
        t.insert("ech".into(), e.into());
    }
    Some(t.into())
}

/// The server name implied by a Host header value: its first entry without a port, unless it is an IP address.
pub(crate) fn sni_from_host(host: &str) -> Option<String> {
    let h = host.split(',').map(str::trim).find(|h| !h.is_empty())?;
    let h = match h.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => {
            name
        }
        _ => h,
    };
    let bare = h.trim_start_matches('[').trim_end_matches(']');
    (!h.is_empty() && bare.parse::<std::net::IpAddr>().is_err()).then(|| h.to_owned())
}

/// Xray-style early data in a WebSocket path: `/ws?ed=2048` → (`/ws`, `Some(2048)`); other query keys are kept.
pub(crate) fn split_early_data(path: &str) -> (String, Option<u64>) {
    let Some((p, q)) = path.split_once('?') else {
        return (path.to_owned(), None);
    };
    let mut ed = None;
    let mut rest = Vec::new();
    for kv in q.split('&') {
        match kv.split_once('=') {
            Some(("ed", n)) => ed = n.parse::<u64>().ok().or(ed),
            _ => rest.push(kv),
        }
    }
    let path = if rest.is_empty() {
        p.to_owned()
    } else {
        format!("{p}?{}", rest.join("&"))
    };
    (path, ed)
}

fn ech_pem(b64: &str) -> Vec<String> {
    vec![
        "-----BEGIN ECH CONFIGS-----".into(),
        b64.to_owned(),
        "-----END ECH CONFIGS-----".into(),
    ]
}

/// V2Ray transport from `type`/`net` and friends. `None` for plain TCP.
fn transport(
    net: &str,
    host: Option<&str>,
    path: Option<&str>,
    header_type: Option<&str>,
    service_name: Option<&str>,
    method: Option<&str>,
) -> Result<Option<Value>> {
    let net = net.to_ascii_lowercase();
    let mut t = Map::new();
    match net.as_str() {
        "" | "tcp" | "raw" => {
            // Xray's HTTP header obfuscation over TCP: sing-box's plain HTTP/1.1 transport.
            if header_type.is_some_and(|h| h.eq_ignore_ascii_case("http")) {
                t.insert("type".into(), "http".into());
                put(&mut t, "host", host.map(csv));
                put(&mut t, "path", path);
                t.insert("method".into(), method.unwrap_or("GET").into());
            } else {
                return Ok(None);
            }
        }
        "ws" | "websocket" => {
            t.insert("type".into(), "ws".into());
            let (path, ed) = split_early_data(path.unwrap_or("/"));
            if let Some(n) = ed {
                t.insert("max_early_data".into(), n.into());
                t.insert(
                    "early_data_header_name".into(),
                    "Sec-WebSocket-Protocol".into(),
                );
            }
            t.insert("path".into(), path.into());
            if let Some(h) = host {
                t.insert("headers".into(), json!({"Host": h}));
            }
        }
        "grpc" | "gun" => {
            t.insert("type".into(), "grpc".into());
            put(&mut t, "service_name", service_name.or(path));
        }
        "h2" | "http" => {
            t.insert("type".into(), "http".into());
            put(&mut t, "host", host.map(csv));
            put(&mut t, "path", path);
        }
        "httpupgrade" => {
            t.insert("type".into(), "httpupgrade".into());
            put(&mut t, "host", host);
            put(&mut t, "path", path);
        }
        "quic" => {
            t.insert("type".into(), "quic".into());
        }
        other => bail!("transport {other:?} is not supported by sing-box"),
    }
    Ok(Some(t.into()))
}

fn transport_from_query(u: &Uri) -> Result<Option<Value>> {
    transport(
        u.q_any(&["type", "net", "network"]).unwrap_or("tcp"),
        u.q_any(&["host", "obfsParam"]),
        u.q("path"),
        u.q("headerType"),
        u.q_any(&["serviceName", "service_name"]),
        u.q("method"),
    )
}

fn multiplex_from_query(u: &Uri) -> Option<Value> {
    let mux = u.q("mux").or(u.q("multiplex"))?;
    if matches!(mux, "0" | "false" | "") {
        return None;
    }
    let protocol = if matches!(mux, "1" | "true") {
        "h2mux"
    } else {
        mux
    };
    Some(json!({"enabled": true, "protocol": protocol}))
}

// ---------- protocols ----------

fn vless(u: &Uri) -> Result<Parsed> {
    let mut m = base("vless", u, 443)?;
    let uuid = uri::decode(u.userinfo.as_deref().unwrap_or_default());
    if uuid.is_empty() {
        bail!("missing uuid");
    }
    m.insert("uuid".into(), uuid.into());
    if let Some(enc) = u.q("encryption")
        && enc != "none"
    {
        // Only the mode: the rest of the value (`mlkem768x25519plus.native.0rtt.<key>`) is key material.
        let mode = enc.split('.').next().unwrap_or_default();
        bail!("VLESS encryption {mode:?} is Xray-only and not supported by sing-box");
    }
    if let Some(flow) = u.q("flow") {
        // xtls-rprx-vision-udp443 is Xray's name for vision with UDP/443 allowed.
        let flow = flow.trim_end_matches("-udp443");
        m.insert("flow".into(), flow.into());
    }
    put(&mut m, "tls", tls_from_query(u, false));
    put(&mut m, "transport", transport_from_query(u)?);
    m.insert(
        "packet_encoding".into(),
        u.q("packetEncoding").unwrap_or("xudp").into(),
    );
    put(&mut m, "multiplex", multiplex_from_query(u));
    Ok(Parsed::new(u.name_or(&u.host), m))
}

fn trojan(u: &Uri) -> Result<Parsed> {
    let mut m = base("trojan", u, 443)?;
    let pw = uri::decode(u.userinfo.as_deref().unwrap_or_default());
    m.insert("password".into(), pw.into());
    // Trojan is TLS unless explicitly disabled.
    let plain = matches!(u.q("security"), Some("none"));
    put(&mut m, "tls", tls_from_query(u, !plain));
    put(&mut m, "transport", transport_from_query(u)?);
    put(&mut m, "multiplex", multiplex_from_query(u));
    Ok(Parsed::new(u.name_or(&u.host), m))
}

fn vmess(link: &str) -> Result<Parsed> {
    let body = link.split_once("://").map_or(link, |(_, b)| b);
    let (body, frag) = body.split_once('#').unwrap_or((body, ""));
    let (blob, query) = body.split_once('?').unwrap_or((body, ""));
    // Base64 (sometimes percent-encoded: `…fQ%3D%3D`) of either a v2rayN JSON object or Shadowrocket's
    // `security:uuid@host:port`, which keeps its settings in the query.
    let decoded = if blob.contains('@') {
        None
    } else {
        b64_decode(&uri::decode(blob))
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
    };
    if let Some(text) = decoded {
        let text = text.trim();
        if text.starts_with('{') {
            let v: Value = serde_json::from_str(text).context("base64 JSON")?;
            return vmess_json(&v, &uri::decode(frag));
        }
        let Some((ui, host_port)) = text.rsplit_once('@') else {
            bail!("the base64 body is neither v2rayN JSON nor security:uuid@host:port");
        };
        let (cipher, uuid) = ui.split_once(':').unwrap_or(("auto", ui));
        let u = Uri::parse(&format!("vmess://{uuid}@{host_port}?{query}#{frag}"))?;
        return vmess_uri(&u, Some(cipher), true);
    }
    // Otherwise a standard URI: vmess://uuid@host:port?...
    let u = Uri::parse(link)?;
    if u.userinfo.is_none() {
        bail!("neither base64 nor vmess://uuid@host:port");
    }
    vmess_uri(&u, None, false)
}

/// `vmess://uuid@host:port?…`, or the decoded Shadowrocket form (`cipher` from the base64 body; `obfs`,
/// `obfsParam`, `remarks` in the query).
fn vmess_uri(u: &Uri, cipher: Option<&str>, shadowrocket: bool) -> Result<Parsed> {
    let mut m = base("vmess", u, 443)?;
    let uuid = uri::decode(u.userinfo.as_deref().unwrap_or_default());
    if uuid.trim().is_empty() {
        bail!("missing uuid");
    }
    m.insert("uuid".into(), uuid.into());
    m.insert(
        "security".into(),
        cipher
            .filter(|c| !c.is_empty())
            .or(u.q_any(&["encryption", "scy", "security_vmess"]))
            .unwrap_or("auto")
            .into(),
    );
    m.insert(
        "alter_id".into(),
        u.q_any(&["alterId", "aid"])
            .and_then(|a| a.parse::<u64>().ok())
            .unwrap_or(0)
            .into(),
    );
    let mut tls = tls_from_query(u, false);
    let transport = if shadowrocket {
        let (net, header) = match u.q_any(&["type", "net", "network", "obfs"]) {
            None | Some("none") => ("tcp", None),
            Some("websocket") => ("ws", None),
            Some("http") => ("tcp", Some("http")),
            Some(other) => (other, None),
        };
        let host = u.q_any(&["obfsParam", "host"]);
        if let Some(t) = tls.as_mut()
            && t.get("server_name").is_none()
            && let Some(sni) = host.and_then(sni_from_host)
        {
            t["server_name"] = sni.into();
        }
        transport(
            net,
            host,
            u.q("path"),
            header,
            u.q("serviceName"),
            u.q("method"),
        )?
    } else {
        transport_from_query(u)?
    };
    put(&mut m, "tls", tls);
    put(&mut m, "transport", transport);
    m.insert("packet_encoding".into(), "xudp".into());
    put(&mut m, "multiplex", multiplex_from_query(u));
    let name = match u.q("remarks") {
        Some(r) if shadowrocket && u.fragment.is_empty() => r.to_owned(),
        _ => u.name_or(&u.host),
    };
    Ok(Parsed::new(name, m))
}

fn jstr<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn jnum(v: &Value, k: &str) -> Option<u64> {
    match v.get(k)? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn jbool(v: &Value, keys: &[&str]) -> bool {
    keys.iter().any(|k| match v.get(*k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_u64() == Some(1),
        Some(Value::String(s)) => matches!(s.trim(), "1" | "true"),
        _ => false,
    })
}

fn vmess_json(v: &Value, fragment: &str) -> Result<Parsed> {
    let server = jstr(v, "add").ok_or_else(|| anyhow!("missing add"))?;
    let port = jnum(v, "port").ok_or_else(|| anyhow!("missing port"))?;
    let mut m = Map::new();
    m.insert("type".into(), "vmess".into());
    m.insert("server".into(), server.into());
    m.insert("server_port".into(), port.into());
    let uuid = jstr(v, "id")
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| anyhow!("missing id"))?;
    m.insert("uuid".into(), uuid.into());
    m.insert("security".into(), jstr(v, "scy").unwrap_or("auto").into());
    m.insert("alter_id".into(), jnum(v, "aid").unwrap_or(0).into());
    let tls = jstr(v, "tls").unwrap_or_default();
    if tls == "tls" || tls == "reality" {
        let mut t = Map::new();
        t.insert("enabled".into(), true.into());
        put(
            &mut t,
            "server_name",
            jstr(v, "sni")
                .map(str::to_owned)
                .or_else(|| jstr(v, "host").and_then(sni_from_host)),
        );
        if let Some(alpn) = jstr(v, "alpn") {
            t.insert("alpn".into(), csv(alpn).into());
        }
        if let Some(fp) = jstr(v, "fp").filter(|f| *f != "none") {
            t.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
        }
        if jbool(v, &["allowInsecure", "insecure", "skip-cert-verify"]) {
            t.insert("insecure".into(), true.into());
        }
        m.insert("tls".into(), t.into());
    }
    let net = jstr(v, "net").unwrap_or("tcp");
    let path = jstr(v, "path");
    put(
        &mut m,
        "transport",
        transport(net, jstr(v, "host"), path, jstr(v, "type"), path, None)?,
    );
    m.insert("packet_encoding".into(), "xudp".into());
    let name = match jstr(v, "ps") {
        Some(ps) => ps.to_owned(),
        None if !fragment.trim().is_empty() => fragment.trim().to_owned(),
        None => server.to_owned(),
    };
    Ok(Parsed::new(name, m))
}

fn shadowsocks(link: &str) -> Result<Parsed> {
    let mut u = Uri::parse(link)?;
    // Legacy: ss://base64(method:password@host:port)#name
    if u.userinfo.is_none() {
        let decoded = String::from_utf8(b64_decode(&u.host)?)
            .map_err(|_| anyhow!("bad base64 in ss link"))?;
        let mut rebuilt = format!("ss://{decoded}");
        if !u.fragment.is_empty() {
            rebuilt.push('#');
            rebuilt.push_str(&u.fragment);
        }
        let fragment = u.fragment.clone();
        u = Uri::parse(&rebuilt)?;
        u.fragment = fragment;
    }
    let ui = u.userinfo.clone().unwrap_or_default();
    let ui_dec = uri::decode(&ui);
    let (method, password) = match ui_dec.split_once(':') {
        // SIP002 with plain method:password (required for 2022 ciphers).
        Some((m, p)) if !m.is_empty() && !m.contains('=') => (m.to_owned(), p.to_owned()),
        _ => {
            let plain = String::from_utf8(b64_decode(&ui_dec)?)
                .map_err(|_| anyhow!("bad base64 user info"))?;
            let (m, p) = plain
                .split_once(':')
                .ok_or_else(|| anyhow!("user info is not method:password"))?;
            (m.to_owned(), p.to_owned())
        }
    };
    let mut m = base("shadowsocks", &u, 8388)?;
    m.insert("method".into(), method.to_ascii_lowercase().into());
    m.insert("password".into(), password.into());
    if u.q_bool(&["uot", "udp-over-tcp"]) {
        m.insert("udp_over_tcp".into(), true.into());
    }
    put(&mut m, "multiplex", multiplex_from_query(&u));
    if let Some(plugin) = u.q("plugin") {
        let (name, opts) = plugin.split_once(';').unwrap_or((plugin, ""));
        let name = match name {
            "simple-obfs" | "obfs" => "obfs-local",
            n => n,
        };
        match name {
            "obfs-local" | "v2ray-plugin" => {
                m.insert("plugin".into(), name.into());
                m.insert("plugin_opts".into(), opts.into());
            }
            "shadow-tls" => return ss_shadowtls(u.name_or(&u.host), m, opts),
            other => bail!("shadowsocks plugin {other:?} is not supported by sing-box"),
        }
    }
    Ok(Parsed::new(u.name_or(&u.host), m))
}

/// `plugin=shadow-tls;host=...;password=...;version=3`: the ss outbound dials through a shadowtls hop.
fn ss_shadowtls(name: String, mut ss: Map<String, Value>, opts: &str) -> Result<Parsed> {
    let mut host = None;
    let mut password = None;
    let mut version = 3u64;
    for kv in opts.split(';') {
        match kv.split_once('=') {
            Some(("host", v)) => host = Some(v.to_owned()),
            Some(("password", v)) => password = Some(v.to_owned()),
            Some(("version", v)) => version = v.parse().unwrap_or(3),
            _ => {}
        }
    }
    let hop = shadowtls_outbound(
        &ss["server"],
        &ss["server_port"],
        version,
        password.unwrap_or_default(),
        host,
        None,
    );
    ss.insert("detour".into(), "shadowtls".into());
    ss.remove("server");
    ss.remove("server_port");
    let mut p = Parsed::new(name, ss);
    p.extra.push(hop);
    Ok(p)
}

pub(crate) fn shadowtls_outbound(
    server: &Value,
    port: &Value,
    version: u64,
    password: String,
    sni: Option<String>,
    fp: Option<&str>,
) -> Value {
    let mut tls = json!({"enabled": true});
    if let Some(sni) = sni {
        tls["server_name"] = sni.into();
    }
    tls["utls"] = json!({"enabled": true, "fingerprint": fp.unwrap_or("chrome")});
    let mut o = json!({
        "type": "shadowtls",
        "tag": "shadowtls",
        "server": server,
        "server_port": port,
        "version": version,
        "tls": tls,
    });
    if version >= 2 {
        o["password"] = password.into();
    }
    o
}

fn shadowtls(u: &Uri) -> Result<Parsed> {
    let mut m = base("shadowtls", u, 443)?;
    let (_, pw) = u.user_pass();
    let pw = pw.or_else(|| u.userinfo.as_deref().map(uri::decode));
    m.insert(
        "version".into(),
        u.q("version")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(3)
            .into(),
    );
    put(&mut m, "password", pw);
    put(&mut m, "tls", tls_from_query(u, true));
    Ok(Parsed::new(u.name_or(&u.host), m))
}

fn socks(u: &Uri) -> Result<Parsed> {
    let mut m = base("socks", u, 1080)?;
    let version = match u.scheme.as_str() {
        "socks4" => "4",
        "socks4a" => "4a",
        _ => "5",
    };
    m.insert("version".into(), version.into());
    let (mut user, mut pass) = u.user_pass();
    // v2rayN: socks://base64(user:pass)@host:port
    if pass.is_none()
        && let Some(raw) = &user
        && let Ok(dec) = b64_decode(raw)
        && let Ok(s) = String::from_utf8(dec)
        && let Some((a, b)) = s.split_once(':')
    {
        user = Some(a.to_owned());
        pass = Some(b.to_owned());
    }
    put(&mut m, "username", user.filter(|s| !s.is_empty()));
    put(&mut m, "password", pass.filter(|s| !s.is_empty()));
    Ok(Parsed::new(u.name_or(&u.host), m))
}

fn http(u: &Uri) -> Result<Parsed> {
    let https = u.scheme == "https";
    let mut m = base("http", u, if https { 443 } else { 80 })?;
    let (user, pass) = u.user_pass();
    put(&mut m, "username", user.filter(|s| !s.is_empty()));
    put(&mut m, "password", pass.filter(|s| !s.is_empty()));
    if https {
        put(&mut m, "tls", tls_from_query(u, true));
    }
    if !u.path.is_empty() && u.path != "/" {
        m.insert("path".into(), u.path.clone().into());
    }
    Ok(Parsed::new(u.name_or(&u.host), m))
}

fn quic_tls(u: &Uri, default_alpn: Option<&str>) -> Value {
    let mut t = tls_from_query(u, true).unwrap_or_else(|| json!({"enabled": true}));
    if t.get("alpn").is_none()
        && let Some(a) = default_alpn
    {
        t["alpn"] = json!([a]);
    }
    // QUIC protocols cannot use uTLS.
    if let Some(o) = t.as_object_mut() {
        o.remove("utls");
    }
    t
}

fn hysteria2(u: &Uri) -> Result<Parsed> {
    let mut m = base("hysteria2", u, 443)?;
    let pw = match u.user_pass() {
        (Some(a), Some(b)) => format!("{a}:{b}"),
        (Some(a), None) => a,
        _ => String::new(),
    };
    if !pw.is_empty() {
        m.insert("password".into(), pw.into());
    }
    let mut ports = u.port_ranges();
    if let Some(mport) = u.q("mport") {
        for p in mport.split(',') {
            let p = p.trim();
            match p.split_once('-') {
                Some((a, b)) => ports.push(format!("{a}:{b}")),
                None if !p.is_empty() => ports.push(format!("{p}:{p}")),
                None => {}
            }
        }
    }
    if !ports.is_empty() {
        m.insert("server_ports".into(), ports.into());
        put(
            &mut m,
            "hop_interval",
            u.q("hop_interval").or(u.q("hopInterval")),
        );
    }
    if let Some(obfs) = u.q("obfs").filter(|o| *o != "none") {
        m.insert(
            "obfs".into(),
            json!({"type": obfs, "password": u.q("obfs-password").or(u.q("obfs_password")).unwrap_or_default()}),
        );
    }
    put(
        &mut m,
        "up_mbps",
        u.q_any(&["upmbps", "up"]).and_then(parse_mbps),
    );
    put(
        &mut m,
        "down_mbps",
        u.q_any(&["downmbps", "down"]).and_then(parse_mbps),
    );
    m.insert("tls".into(), quic_tls(u, Some("h3")));
    Ok(Parsed::new(u.name_or(&u.host), m))
}

/// Bandwidth in whole Mbps (at least 1) from `100` (plain numbers are Mbps), `100 Mbps`, `1.5 Gbps`, `500kbps`,
/// `10 MBps`. The k/M/G/T prefixes are decimal and case-insensitive. Units are bits per second, except Mihomo's
/// byte units (a capital `B` before a lowercase `ps`: `Bps`, `KBps`, `MBps`, `GBps`, `TBps`), which count ×8.
/// `None` for zero, garbage or an unknown unit.
pub(crate) fn parse_mbps(s: &str) -> Option<u64> {
    let s = s.trim();
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: f64 = num.parse().ok()?;
    let unit = unit.trim();
    let (scale, rest) = match unit.chars().next().map(|c| c.to_ascii_lowercase()) {
        None => (1.0, ""),
        Some('k') => (1e-3, &unit[1..]),
        Some('m') => (1.0, &unit[1..]),
        Some('g') => (1e3, &unit[1..]),
        Some('t') => (1e6, &unit[1..]),
        Some(_) => (1e-6, unit),
    };
    let factor = if matches!(rest, "Bps" | "B/s") {
        8.0
    } else if rest.is_empty()
        || ["bps", "b/s", "b"]
            .iter()
            .any(|b| rest.eq_ignore_ascii_case(b))
    {
        1.0
    } else {
        return None;
    };
    let mbps = n * scale * factor;
    (mbps.is_finite() && mbps > 0.0).then(|| (mbps.round() as u64).max(1))
}

fn hysteria(u: &Uri) -> Result<Parsed> {
    let mut m = base("hysteria", u, 443)?;
    put(&mut m, "auth_str", u.q_any(&["auth", "auth_str"]));
    m.insert(
        "up_mbps".into(),
        u.q_any(&["upmbps", "up"])
            .and_then(parse_mbps)
            .unwrap_or(10)
            .into(),
    );
    m.insert(
        "down_mbps".into(),
        u.q_any(&["downmbps", "down"])
            .and_then(parse_mbps)
            .unwrap_or(50)
            .into(),
    );
    put(&mut m, "obfs", u.q_any(&["obfsParam", "obfs-password"]));
    let ports = u.port_ranges();
    if !ports.is_empty() {
        m.insert("server_ports".into(), ports.into());
    }
    if let Some(proto) = u.q("protocol")
        && proto != "udp"
    {
        bail!("hysteria protocol {proto:?} is not supported by sing-box");
    }
    m.insert("tls".into(), quic_tls(u, None));
    Ok(Parsed::new(u.name_or(&u.host), m))
}

fn tuic(u: &Uri) -> Result<Parsed> {
    let mut m = base("tuic", u, 443)?;
    let (user, pass) = u.user_pass();
    m.insert(
        "uuid".into(),
        user.ok_or_else(|| anyhow!("missing uuid"))?.into(),
    );
    put(&mut m, "password", pass);
    put(
        &mut m,
        "congestion_control",
        u.q_any(&["congestion_control", "congestion-control"]),
    );
    put(
        &mut m,
        "udp_relay_mode",
        u.q_any(&["udp_relay_mode", "udp-relay-mode"]),
    );
    if u.q_bool(&["reduce_rtt", "zero_rtt_handshake", "zero-rtt"]) {
        m.insert("zero_rtt_handshake".into(), true.into());
    }
    let mut tls = quic_tls(u, Some("h3"));
    if u.q_bool(&["disable_sni"]) {
        tls["disable_sni"] = true.into();
    }
    m.insert("tls".into(), tls);
    Ok(Parsed::new(u.name_or(&u.host), m))
}

fn anytls(u: &Uri) -> Result<Parsed> {
    let mut m = base("anytls", u, 443)?;
    let pw = uri::decode(u.userinfo.as_deref().unwrap_or_default());
    m.insert("password".into(), pw.into());
    put(&mut m, "tls", tls_from_query(u, true));
    Ok(Parsed::new(u.name_or(&u.host), m))
}

fn naive(u: &Uri) -> Result<Parsed> {
    let mut m = base("naive", u, 443)?;
    let (user, pass) = u.user_pass();
    put(&mut m, "username", user);
    put(&mut m, "password", pass);
    if u.scheme == "naive+quic" {
        m.insert("quic".into(), true.into());
    }
    if let Some(h) = u.q("extra-headers") {
        let mut headers = Map::new();
        for line in h.split("\r\n").flat_map(|l| l.split('\n')) {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().into(), v.trim().into());
            }
        }
        m.insert("extra_headers".into(), headers.into());
    }
    put(&mut m, "tls", tls_from_query(u, true));
    Ok(Parsed::new(u.name_or(&u.host), m))
}

fn snell(u: &Uri) -> Result<Parsed> {
    let mut m = base("snell", u, 443)?;
    let psk = u
        .q("psk")
        .map(str::to_owned)
        .or_else(|| u.userinfo.as_deref().map(uri::decode))
        .ok_or_else(|| anyhow!("missing psk"))?;
    m.insert("psk".into(), psk.into());
    m.insert(
        "version".into(),
        u.q("version")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(4)
            .into(),
    );
    put(&mut m, "obfs_mode", u.q_any(&["obfs", "obfs_mode"]));
    put(&mut m, "obfs_host", u.q_any(&["obfs-host", "obfs_host"]));
    Ok(Parsed::new(u.name_or(&u.host), m))
}

fn ssh(u: &Uri) -> Result<Parsed> {
    let mut m = base("ssh", u, 22)?;
    let (user, pass) = u.user_pass();
    put(&mut m, "user", user);
    put(&mut m, "password", pass);
    if let Some(k) = u.q_any(&["private_key", "pk"]) {
        let key = if k.contains("-----BEGIN") {
            k.to_owned()
        } else {
            String::from_utf8(b64_decode(k)?).unwrap_or_default()
        };
        m.insert("private_key".into(), key.into());
    }
    put(&mut m, "private_key_passphrase", u.q("passphrase"));
    if let Some(hk) = u.q_any(&["host_key", "hk"]) {
        m.insert("host_key".into(), csv(hk).into());
    }
    Ok(Parsed::new(u.name_or(&u.host), m))
}

fn wireguard(u: &Uri) -> Result<Parsed> {
    let private_key = uri::decode(u.userinfo.as_deref().unwrap_or_default());
    let private_key = if private_key.is_empty() {
        u.q_any(&["privatekey", "private_key", "secretKey"])
            .unwrap_or_default()
            .to_owned()
    } else {
        private_key
    };
    if private_key.is_empty() {
        bail!("missing private key");
    }
    let addresses: Vec<Value> = u
        .q_any(&["address", "ip", "local_address"])
        .map(|a| {
            a.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    if s.contains('/') {
                        s.to_owned()
                    } else if s.contains(':') {
                        format!("{s}/128")
                    } else {
                        format!("{s}/32")
                    }
                })
                .map(Value::String)
                .collect()
        })
        .unwrap_or_default();
    if addresses.is_empty() {
        bail!("missing local address");
    }
    let mut peer = Map::new();
    peer.insert("address".into(), u.host.clone().into());
    peer.insert("port".into(), u.port_num(51820)?.into());
    peer.insert(
        "public_key".into(),
        u.q_any(&["publickey", "public_key", "peer_public_key"])
            .ok_or_else(|| anyhow!("missing peer public key"))?
            .into(),
    );
    put(
        &mut peer,
        "pre_shared_key",
        u.q_any(&["presharedkey", "pre_shared_key", "psk"]),
    );
    peer.insert(
        "allowed_ips".into(),
        u.q("allowed_ips")
            .map(csv)
            .unwrap_or_else(|| vec!["0.0.0.0/0".into(), "::/0".into()])
            .into(),
    );
    if let Some(r) = u.q("reserved").and_then(wg_reserved) {
        peer.insert("reserved".into(), r.into());
    }
    put(
        &mut peer,
        "persistent_keepalive_interval",
        u.q("keepalive").and_then(|k| k.parse::<u64>().ok()),
    );
    let mut m = Map::new();
    m.insert("type".into(), "wireguard".into());
    m.insert("address".into(), addresses.into());
    m.insert("private_key".into(), private_key.into());
    put(
        &mut m,
        "mtu",
        u.q("mtu").and_then(|v| v.parse::<u64>().ok()),
    );
    m.insert("peers".into(), vec![Value::Object(peer)].into());
    Ok(Parsed::new(u.name_or(&u.host), m))
}

/// WireGuard `reserved`: `1,2,3` or the three bytes in base64 (`U4An`).
pub(crate) fn wg_reserved(r: &str) -> Option<Vec<u64>> {
    let bytes: Vec<u64> = if r.contains(',') {
        r.split(',')
            .map(|x| x.trim().parse::<u8>().ok().map(u64::from))
            .collect::<Option<_>>()?
    } else {
        b64_decode(r).ok()?.into_iter().map(u64::from).collect()
    };
    (bytes.len() == 3).then_some(bytes)
}

/// A link for logs and error messages, without credentials: `vless://…example.com:443#name`, or only
/// `scheme://…#name` when the address cannot be shown without decoding secrets.
pub fn redact_link(link: &str) -> String {
    let link = link.trim();
    let Some((scheme, _)) = link.split_once("://") else {
        return "…".into();
    };
    let scheme = if !scheme.is_empty()
        && scheme.len() <= 16
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        scheme.to_ascii_lowercase()
    } else {
        "?".into()
    };
    let addr_of = |host: &str, port: Option<u64>| match port {
        Some(p) if host.contains(':') => format!("[{host}]:{p}"),
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };
    let mut addr = None;
    let mut name = None;
    if let Ok(u) = Uri::parse(link) {
        let hostname_like = !u.host.is_empty()
            && u.host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-_:".contains(c));
        let port = u.port_num(0).ok().filter(|p| *p > 0).map(u64::from);
        // Without user info the "host" may be a base64 blob holding the credentials (legacy ss, v2rayN vmess).
        if hostname_like && (u.userinfo.is_some() || port.is_some()) {
            addr = Some(addr_of(&u.host, port));
        }
        let (_, body) = link.split_once("://").unwrap_or_default();
        let blob = body.split(['#', '?']).next().unwrap_or_default();
        if scheme == "vmess"
            && u.userinfo.is_none()
            && let Ok(json) = b64_decode(&uri::decode(blob))
            && let Ok(v) = serde_json::from_slice::<Value>(&json)
        {
            addr = jstr(&v, "add").map(|a| addr_of(a, jnum(&v, "port")));
            name = jstr(&v, "ps").map(str::to_owned);
        }
        if !u.fragment.is_empty() {
            name = Some(u.fragment.clone());
        } else if let Some(r) = u.q("remarks") {
            name = Some(r.to_owned());
        }
    }
    let mut out = format!("{scheme}://…{}", addr.unwrap_or_default());
    if let Some(n) = name {
        out.push('#');
        if n.chars().count() > 60 {
            out.extend(n.chars().take(60));
            out.push('…');
        } else {
            out.push_str(&n);
        }
    }
    out
}

/// Imports sing-box outbound/endpoint JSON: a single object, an array, or a full config.
pub fn from_singbox_json(v: &Value) -> Vec<Parsed> {
    let mut items: Vec<Value> = Vec::new();
    match v {
        Value::Array(a) => items.extend(a.iter().cloned()),
        Value::Object(o) if o.contains_key("outbounds") || o.contains_key("endpoints") => {
            for key in ["endpoints", "outbounds"] {
                if let Some(Value::Array(a)) = o.get(key) {
                    items.extend(a.iter().cloned());
                }
            }
        }
        Value::Object(_) => items.push(v.clone()),
        _ => {}
    }
    let by_tag: std::collections::HashMap<String, Value> = items
        .iter()
        .filter_map(|o| Some((o.get("tag")?.as_str()?.to_owned(), o.clone())))
        .collect();
    // Outbounds only used as another one's detour hop are imported with it, not on their own.
    let hops: std::collections::HashSet<&str> = items
        .iter()
        .filter_map(|o| o.get("detour")?.as_str())
        .collect();
    let mut out = Vec::new();
    for o in &items {
        let ty = o["type"].as_str().unwrap_or_default();
        if o.get("tag")
            .and_then(Value::as_str)
            .is_some_and(|t| hops.contains(t))
        {
            continue;
        }
        if matches!(ty, "" | "direct" | "block" | "dns" | "selector" | "urltest") {
            continue;
        }
        let mut outbound = o.clone();
        let name = outbound
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or(ty)
            .to_owned();
        if let Some(obj) = outbound.as_object_mut() {
            obj.remove("tag");
        }
        // Keep a detour chain of helper outbounds (e.g. shadowtls), when the referenced tag is in the input.
        let mut extra = Vec::new();
        let mut next = outbound
            .get("detour")
            .and_then(Value::as_str)
            .map(str::to_owned);
        while let Some(t) = next.take() {
            if extra.len() > 8 {
                break;
            }
            match by_tag.get(&t) {
                Some(h) if !matches!(h["type"].as_str(), Some("direct")) => {
                    next = h.get("detour").and_then(Value::as_str).map(str::to_owned);
                    extra.push(h.clone());
                }
                _ => {
                    if let Some(obj) = outbound.as_object_mut()
                        && extra.is_empty()
                    {
                        obj.remove("detour");
                    }
                }
            }
        }
        out.push(Parsed {
            name,
            outbound,
            extra,
        });
    }
    out
}

pub(crate) use shadowtls_outbound as make_shadowtls;

#[cfg(test)]
mod tests;
