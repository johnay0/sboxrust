use super::*;
use serde_json::json;

fn p(link: &str) -> Value {
    parse(link)
        .unwrap_or_else(|e| panic!("{link}: {e:#}"))
        .outbound
}

#[test]
fn vless_reality_vision() {
    let o = p(
        "vless://bf000d23-0752-40b4-affe-68f7707a9661@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=0123abcd&type=tcp#R%20node",
    );
    assert_eq!(o["type"], "vless");
    assert_eq!(o["server_port"], 443);
    assert_eq!(o["flow"], "xtls-rprx-vision");
    assert_eq!(o["tls"]["server_name"], "www.microsoft.com");
    assert_eq!(
        o["tls"]["reality"]["public_key"],
        "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"
    );
    assert_eq!(o["tls"]["reality"]["short_id"], "0123abcd");
    assert_eq!(o["tls"]["utls"]["fingerprint"], "chrome");
    assert!(o.get("transport").is_none());
    assert_eq!(
        parse("vless://bf000d23-0752-40b4-affe-68f7707a9661@example.com:443#R%20node")
            .unwrap()
            .name,
        "R node"
    );
}

#[test]
fn vless_ws_early_data() {
    let o = p(
        "vless://id@1.2.3.4:80?type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example.com&security=none",
    );
    assert_eq!(o["transport"]["type"], "ws");
    assert_eq!(o["transport"]["path"], "/ws");
    assert_eq!(o["transport"]["max_early_data"], 2048);
    assert_eq!(o["transport"]["headers"]["Host"], "cdn.example.com");
    assert!(o.get("tls").is_none());
}

#[test]
fn vless_xhttp_is_rejected() {
    assert!(parse("vless://id@1.2.3.4:443?type=xhttp&security=tls").is_err());
}

#[test]
fn vmess_v2rayn() {
    let v = json!({"v":"2","ps":"vm","add":"a.com","port":"443","id":"uuid-1","aid":"0","scy":"auto","net":"grpc","type":"none","host":"","path":"svc","tls":"tls","sni":"b.com"});
    let link = format!("vmess://{}", crate::util::b64_encode(v.to_string()));
    let r = parse(&link).unwrap();
    assert_eq!(r.name, "vm");
    assert_eq!(r.outbound["server_port"], 443);
    assert_eq!(r.outbound["transport"]["type"], "grpc");
    assert_eq!(r.outbound["transport"]["service_name"], "svc");
    assert_eq!(r.outbound["tls"]["server_name"], "b.com");
    // Round trip through the exporter.
    let again = parse(&to_link(&r.name, &r.outbound).unwrap()).unwrap();
    assert_eq!(again.outbound["transport"], r.outbound["transport"]);
}

#[test]
fn shadowsocks_forms() {
    // SIP002 base64 user info.
    let o = p("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.2.3.4:8388#ss1");
    assert_eq!(o["method"], "aes-256-gcm");
    assert_eq!(o["password"], "password");
    // 2022 plain user info.
    let o = p(
        "ss://2022-blake3-aes-128-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@[::1]:443",
    );
    assert_eq!(o["method"], "2022-blake3-aes-128-gcm");
    assert_eq!(
        o["password"],
        "YctPZ6U7xPPcU+gp3u+0tx/tRizJN9K8y+uKlW2qjlI="
    );
    assert_eq!(o["server"], "::1");
    // Legacy whole-link base64.
    let legacy = crate::util::b64_encode("chacha20-ietf-poly1305:pw@example.org:1234");
    let r = parse(&format!("ss://{legacy}#old")).unwrap();
    assert_eq!(r.name, "old");
    assert_eq!(r.outbound["server_port"], 1234);
    // Plugin.
    let o = p(
        "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dx.com",
    );
    assert_eq!(o["plugin"], "obfs-local");
    assert_eq!(o["plugin_opts"], "obfs=http;obfs-host=x.com");
}

#[test]
fn ss_shadow_tls_chain() {
    let r = parse("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.2.3.4:443/?plugin=shadow-tls%3Bhost%3Dcloud.tencent.com%3Bpassword%3Dabc%3Bversion%3D3").unwrap();
    assert_eq!(r.outbound["detour"], "shadowtls");
    assert_eq!(r.extra[0]["type"], "shadowtls");
    assert_eq!(r.extra[0]["server_port"], 443);
    assert_eq!(r.extra[0]["tls"]["server_name"], "cloud.tencent.com");
}

#[test]
fn trojan_defaults_to_tls() {
    let o = p("trojan://pa%40ss@t.example.com:443?sni=t.example.com&type=grpc&serviceName=g#t");
    assert_eq!(o["password"], "pa@ss");
    assert_eq!(o["tls"]["enabled"], true);
    assert_eq!(o["transport"]["service_name"], "g");
}

#[test]
fn hysteria2_ports_and_obfs() {
    let o = p(
        "hy2://secret@h.example.com:443?mport=20000-30000&obfs=salamander&obfs-password=x&sni=h.example.com&insecure=1#h",
    );
    assert_eq!(o["type"], "hysteria2");
    assert_eq!(o["password"], "secret");
    assert_eq!(o["server_ports"], json!(["20000:30000"]));
    assert_eq!(o["obfs"]["type"], "salamander");
    assert_eq!(o["tls"]["insecure"], true);
    assert_eq!(o["tls"]["alpn"], json!(["h3"]));
    let o = p("hysteria2://a:b@h.example.com:443,5000-6000/");
    assert_eq!(o["password"], "a:b");
    assert_eq!(o["server_ports"], json!(["443:443", "5000:6000"]));
}

#[test]
fn tuic_anytls_hysteria() {
    let o = p(
        "tuic://2DD61D93-75D8-4DA4-AC0E-6AECE7EAC365:hello@t.com:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=t.com&allow_insecure=1",
    );
    assert_eq!(o["uuid"], "2DD61D93-75D8-4DA4-AC0E-6AECE7EAC365");
    assert_eq!(o["password"], "hello");
    assert_eq!(o["congestion_control"], "bbr");
    let o = p("anytls://pw@a.com:8443?sni=a.com&insecure=1#a");
    assert_eq!(o["type"], "anytls");
    assert_eq!(o["tls"]["insecure"], true);
    let o = p(
        "hysteria://h.com:443?protocol=udp&auth=pw&peer=h.com&upmbps=20&downmbps=100&obfsParam=o",
    );
    assert_eq!(o["auth_str"], "pw");
    assert_eq!(o["up_mbps"], 20);
    assert_eq!(o["obfs"], "o");
}

#[test]
fn wireguard_endpoint() {
    let o = p(
        "wireguard://cPrivateKeyBase64%3D@162.159.192.1:2408?publickey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D&address=172.16.0.2%2F32%2C2606%3A4700%3A110%3A8f81%3A%3A1&reserved=1%2C2%2C3&mtu=1280#warp",
    );
    assert_eq!(o["type"], "wireguard");
    assert_eq!(o["private_key"], "cPrivateKeyBase64=");
    assert_eq!(
        o["address"],
        json!(["172.16.0.2/32", "2606:4700:110:8f81::1/128"])
    );
    assert_eq!(o["peers"][0]["port"], 2408);
    assert_eq!(o["peers"][0]["reserved"], json!([1, 2, 3]));
    assert_eq!(o["mtu"], 1280);
}

#[test]
fn simple_protocols() {
    let o = p("socks5://u:p@127.0.0.1:1080#s");
    assert_eq!(
        (o["username"].as_str(), o["version"].as_str()),
        (Some("u"), Some("5"))
    );
    let o = p("socks://dTpw@127.0.0.1:1080");
    assert_eq!(o["password"], "p");
    let o = p("https://u:p@proxy.example.com:8443");
    assert_eq!(o["tls"]["enabled"], true);
    let o = p("naive+quic://u:p@n.example.com:443#n");
    assert_eq!(o["quic"], true);
    let o = p("ssh://root:pw@s.example.com:2222");
    assert_eq!(o["user"], "root");
    assert_eq!(o["server_port"], 2222);
}

#[test]
fn export_round_trips() {
    for link in [
        "vless://bf000d23-0752-40b4-affe-68f7707a9661@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=abc&sid=01&type=tcp#a",
        "trojan://pw@t.com:443?security=tls&sni=t.com&type=ws&path=%2Fx&host=t.com#b",
        "ss://2022-blake3-aes-128-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@1.1.1.1:443#c",
        "hy2://secret@h.example.com:443?mport=20000-30000&obfs=salamander&obfs-password=x&sni=h.example.com#d",
        "tuic://u:p@t.com:443?congestion_control=bbr&sni=t.com#e",
        "anytls://pw@a.com:8443?sni=a.com#f",
        "socks5://u:p@127.0.0.1:1080#g",
    ] {
        let a = parse(link).unwrap();
        let exported = to_link(&a.name, &a.outbound).unwrap();
        let b = parse(&exported).unwrap_or_else(|e| panic!("{exported}: {e}"));
        assert_eq!(a, b, "{link} → {exported}");
    }
}

#[test]
fn singbox_json_import() {
    let cfg = json!({"outbounds": [
        {"type": "direct", "tag": "direct"},
        {"type": "selector", "tag": "proxy", "outbounds": ["a"]},
        {"type": "shadowsocks", "tag": "a", "method": "aes-128-gcm", "password": "x", "detour": "st"},
        {"type": "shadowtls", "tag": "st", "server": "1.2.3.4", "server_port": 443, "version": 3, "password": "y", "tls": {"enabled": true}},
        {"type": "tor", "tag": "tor"}
    ], "endpoints": [{"type": "wireguard", "tag": "wg", "address": ["10.0.0.2/32"], "private_key": "k", "peers": []}]});
    let r = from_singbox_json(&cfg);
    let names: Vec<&str> = r.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["wg", "a", "tor"]);
    assert_eq!(r[1].extra.len(), 1);
    assert!(r[1].outbound.get("tag").is_none());
}
