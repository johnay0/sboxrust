# sboxrust

A small, fast desktop GUI for [sing-box](https://github.com/SagerNet/sing-box), written in pure Rust
([egui](https://github.com/emilk/egui)). It runs on **Linux, Windows and macOS**.

sboxrust uses the **official, unmodified sing-box core** as is. The app turns your share links and subscriptions
into a sing-box configuration, runs `sing-box run`, and controls it through sing-box's Clash API. It never needs
a patched or forked core, so you can update sing-box on its own from inside the app.

![sboxrust](assets/icon.png)

## Features

- **Every sing-box outbound.** Share links are imported for the common protocols, and anything else can be
  written as sing-box JSON in the profile editor.
- **Import** from the clipboard (Ctrl+V), pasted text or a subscription URL, in any of these formats:
  - share links, one per line, or a base64-encoded list of them
  - **Clash / Mihomo YAML** (`proxies:`)
  - **sing-box JSON**: a single outbound, a list of outbounds, or a full config
- **Subscriptions** with auto-update, traffic used/total and expiry (`subscription-userinfo`), and an option to
  fetch through the proxy.
- **TUN mode** (whole-system VPN) with the system, gVisor or mixed stack, plus a **system proxy** toggle
  (Windows, macOS, GNOME and KDE).
- **Routing modes** Rule / Global / Direct. These switch live, without a restart.
- **Rules**:
  - bypass LAN
  - bypass countries (geoip + geosite rule sets, e.g. CN, IR, RU)
  - ad blocking
  - custom direct, proxy and block lists: domains, keywords, regex, CIDRs, process names, ports, `geosite:`,
    `geoip:`
- **DNS**: remote DNS over the proxy (DoH, DoT, DoQ, UDP, TCP), direct DNS (system, DHCP or any server), and an
  IPv4/IPv6 strategy.
- **Instant switching** inside a group: the whole group sits behind a sing-box `selector`, so changing profile
  needs no restart.
- **Latency tests** for a whole group in parallel. When disconnected, tests run in a temporary core.
- **Live connections** view (with close), traffic speed and totals, and a log viewer.
- Profile tools: edit, duplicate, copy share link, QR code, copy JSON, move between groups.
- **Core manager**: download the pinned or the latest sing-box release from inside the app.
- **Version and update checker** in the status bar: shows the sing-box core in use (bundled, downloaded or
  custom) and offers one-click updates when a newer sing-box or sboxrust release is out.
  - Every sboxrust update is verified against the release's SHA-256 checksums before it's installed, and the app
    restarts by itself.
  - How it installs depends on how you installed sboxrust: `.tar.gz`/`.zip`/portable folders are updated in
    place, `.deb` installs go through `pkexec dpkg -i`, and the macOS app bundle is swapped.
- A headless CLI (`sbox`) that uses the same engine and data folder.
- **System tray** icon showing whether you're connected and to which profile, with Show, Connect/Disconnect
  and Quit. Closing the window keeps sboxrust running in the tray, so the connection stays up. Start minimized
  is optional, and launching sboxrust again brings the running window back.

### Supported share links

| Scheme | sing-box type | Notes |
|---|---|---|
| `vless://` | vless | TLS, REALITY, uTLS, Vision flow; tcp/ws/grpc/http/h2/httpupgrade/quic transports, WS early data |
| `vmess://` | vmess | v2rayN base64 JSON and URI form |
| `trojan://` | trojan | all transports |
| `ss://` | shadowsocks | SIP002 (base64 or plain user info), legacy base64, 2022 ciphers, `obfs-local` / `v2ray-plugin`, `shadow-tls` plugin (chained) |
| `hysteria2://`, `hy2://` | hysteria2 | salamander obfs, port hopping (`mport`, `443,2000-3000`), pinned cert hash |
| `hysteria://` | hysteria | |
| `tuic://` | tuic | v5 |
| `anytls://` | anytls | |
| `wireguard://`, `wg://` | wireguard endpoint | reserved bytes, multiple addresses |
| `socks://`, `socks5://`, `socks4://` | socks | |
| `http://`, `https://` | http | an `https://` URL with a path and no credentials is treated as a subscription |
| `ssh://` | ssh | password or key |
| `naive+https://`, `naive+quic://` | naive | |
| `snell://`, `shadowtls://` | snell, shadowtls | |

Xray-only features that sing-box doesn't implement (XHTTP/SplitHTTP, mKCP, VLESS encryption) are reported as
unsupported, not silently broken.

## Install

Download the archive for your system from [Releases](https://github.com/johnay0/sboxrust/releases). Every
release bundles the official sing-box core.

- **Linux:** the `.deb` (`sudo apt install ./sboxrust_*.deb`), or the `.tar.gz` (extract it and run
  `./sboxrust`). The tarball needs `libxkbcommon-x11-0` and OpenGL (`libgl1`), which most desktops already have.
- **Windows:** extract the `.zip` and run `sboxrust.exe`.
- **macOS:** open the `.dmg` and drag sboxrust to Applications. The app is not notarized, so the first time,
  right-click it and choose **Open** (or run `xattr -dr com.apple.quarantine /Applications/sboxrust.app`).

If the core is missing, use **Settings → Core → Install** to download it.

## TUN mode

TUN needs elevated privileges. sboxrust itself always runs as your user; only the sing-box core is elevated:

| OS | What sboxrust does |
|---|---|
| Linux | `pkexec setcap cap_net_admin,cap_net_raw,cap_net_bind_service+ep <core>`. You enter your password once, and again after a core update. Manual equivalent: `sudo setcap cap_net_admin,cap_net_raw,cap_net_bind_service+ep $(which sing-box)` |
| macOS | Copies the core into the data folder and makes it setuid root after an administrator prompt. |
| Windows | Restarts sboxrust as Administrator (UAC prompt). |

## Tray

The window's close button hides sboxrust to the system tray. Use **Quit** in the tray menu to exit. The first time
you close the window, sboxrust asks which behaviour you want; change it later under Settings → Application.

- **Windows, macOS, KDE, XFCE, Cinnamon, MATE, Budgie, Sway/waybar and other StatusNotifierItem trays** work as
  is. On **GNOME**, the tray needs the *AppIndicator and KStatusNotifierItem Support* extension. Without a tray,
  closing the window quits.
- On Linux the window runs through X11 (XWayland on Wayland desktops), because native Wayland doesn't let an app
  hide its window and show it again. Set `SBOXRUST_WAYLAND=1` for native Wayland; closing the window then quits.
- `sboxrust --minimized` (or Settings → *Start minimized to the tray*) starts straight into the tray.

## Data folder

| OS | Path |
|---|---|
| Linux | `~/.config/sboxrust` |
| macOS | `~/Library/Application Support/sboxrust` |
| Windows | `%APPDATA%\sboxrust\config` |

Portable mode: put an empty file named `portable` next to the executable, and data goes to `./data`. You can
also override the folder with `--data-dir DIR` or the `SBOXRUST_DATA_DIR` environment variable.

The folder holds:
- `profiles.json` and `settings.json`
- `run/config.json`: the last generated sing-box config, handy for debugging
- `rules/`: downloaded rule sets
- `core/`: the core installed by the app

## CLI

```sh
sbox import 'vless://…'                 # or a file, or - for stdin
sbox import --sub https://provider/sub  # add a subscription group
sbox list
sbox test                               # URL-test every profile
sbox run 3                              # connect with profile 3 until Ctrl-C (mixed proxy on 127.0.0.1:2080)
sbox run 'hy2://…' --tun                # run a link directly, with TUN
sbox gen 3                              # print the generated sing-box config
sbox core install latest                # download sing-box
sbox grant                              # give the core TUN privileges
sbox upgrade                            # check for sboxrust / sing-box updates (--apply to install sboxrust)
```

## Building

You need Rust 1.88 or later. On Linux you also need `pkg-config`, `libxkbcommon-dev`, `libwayland-dev` and
`libgl-dev`.

```sh
cargo build --release
scripts/fetch-core.sh linux-amd64 target/release   # put sing-box next to the binaries
target/release/sboxrust
```

Release packages: `scripts/package.sh <platform> <target-triple>`. The sing-box version is pinned in
[`crates/sbox-core/SING_BOX_VERSION`](crates/sbox-core/SING_BOX_VERSION).

### Layout

| Crate | Role |
|---|---|
| `sbox-core` | Engine, with no GUI: share links, Clash YAML and sing-box JSON import, subscriptions, config generation (sing-box 1.12+ formats: new DNS servers, rule actions, endpoints), core process management, Clash API client, latency tests, rule-set and core downloads, system proxy, TUN privileges |
| `sboxrust` | The egui desktop app |
| `sbox-cli` | The `sbox` command line tool |

## How it compares

[Throne](https://github.com/throneproj/Throne) (formerly NekoRay), [Hiddify](https://github.com/hiddify/hiddify-app),
[GUI.for.SingBox](https://github.com/GUI-for-Cores/GUI.for.SingBox), [Karing](https://github.com/KaringX/karing)
and [v2rayN](https://github.com/2dust/v2rayN) are mature clients that inspired this project. sboxrust aims for:

- a single native Rust binary: no Qt, Electron, Flutter or WebView, about 17 MB
- the **stock sing-box binary** rather than a custom core build
- a small, readable codebase

## License

GPL-3.0-or-later. sing-box is © SagerNet, also GPL-3.0-or-later, and is distributed unmodified with release
builds.
