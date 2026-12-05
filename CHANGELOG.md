# Changelog

## 0.3.0

Reliability and quality-of-life release. sing-box 1.12 or newer is now required (the bundled core is 1.14.6).

**Cleaning up after a crash**

- If sboxrust or `sbox run` is killed, the next start stops the sing-box core it left running and turns off the
  system proxy it left on. On Windows the core also stops with sboxrust (Job Object).
- Quitting while a connection is starting no longer leaves sing-box running.
- `sbox run` also cleans up on SIGTERM and SIGHUP. `sbox proxy off` turns the system proxy off by hand.
- A system proxy that can't be set (e.g. Sway, Hyprland) no longer stops the connection: it comes up with a
  warning. If only part of it was set (GNOME but not KDE), that part is undone.

**Connecting**

- Connect failures show sing-box's own error lines in a banner (with Logs and Copy) instead of "exited with code
  1". A port already in use, or a core older than 1.12, is reported before starting.
- Fixed a hang when Connect was pressed with a highlighted profile that had been deleted.
- Fixed a crash at startup on Windows when the PC had booted less than an hour before.
- The window no longer freezes while a connection stops or a profile is switched.
- Switching the routing mode closes existing connections, so the new mode applies right away.
- A failed sboxrust update no longer shows "Disconnected" while sing-box keeps running.
- A relative `--data-dir` works.

**Routing and DNS**

- A direct DNS server given by name (e.g. `https://dns.alidns.com/dns-query`) is resolved through a bootstrap
  server instead of itself.
- DNS hijacking in TUN mode works with sniffing off.
- LAN host names (`.lan`, `.local`, `.home.arpa`, single-label names) go direct with bypass LAN.
- Rule lines: port ranges (`port:8000-9000`), process paths (`process:/usr/bin/curl`), case-insensitive prefixes.
  Lines that can't be read are listed under the box instead of being silently dropped.
- Custom config route rules go after sniffing and DNS hijacking.
- Latency tests while TUN is on no longer go through the tunnel, and overlapping tests no longer clash.

**Import and subscriptions**

- Clash YAML: values written as numbers (`password: 12345678`, a numeric REALITY `short-id`) are no longer lost;
  `v2ray-http-upgrade` and `?ed=` early data in ws paths are supported.
- SNI falls back to the `host` parameter; vmess links in the Shadowrocket form and percent-encoded vmess import;
  a vmess link that can't be decoded is reported instead of imported with an empty UUID.
- Bandwidth with units (`1 Gbps`) is read correctly.
- hy2 `pinSHA256` is ignored (sing-box only supports whole-certificate pinning from 1.15); before, it broke the
  profile.
- Share links and QR codes for ss + shadow-tls profiles work; trojan without TLS, HTTP transports and IPv6
  servers export correctly.
- Clear errors for a provider's HTML page, a providers-only Clash config, broken JSON, TUIC v4 and WireGuard
  without an address. Tokens and passwords are hidden in error messages.
- Pasting a subscription URL with Ctrl+V adds a subscription instead of an HTTPS proxy.
- Profiles you already have are skipped on import.
- Each subscription can have its own User-Agent. A new subscription follows the provider's suggested update
  interval and takes its name from the file name when there is no title.
- A failing subscription is retried later and later (from 5 minutes up to its interval) instead of every minute,
  and its profiles are kept when the provider returns nothing usable.

**Window**

- Profiles list: arrow keys (Shift to extend), Enter, Delete, Ctrl+A, Shift-click ranges and Ctrl-click; a
  message when the filter matches nothing; the sort order and tab are remembered.
- The selection only ever contains rows on screen, so Delete can't remove hidden profiles.
- Ctrl+Enter no longer toggles the connection while you type in a dialog; Escape or a click outside no longer
  closes a form with unsaved input.
- Settings are saved after you stop typing, not on every keystroke.
- "Grant" in Settings no longer connects afterwards (unless started from Connect).
- The Logs tab's Copy copies what the filter shows.
- Deleting a group while it updates no longer leaves profiles behind.

**Updates and system**

- An app update keeps a newer sing-box core that was updated in place, and its TUN permission.
- The restart after an update keeps `--data-dir`.
- A broken `settings.json` is kept as `settings.broken-<time>.json`, and settings that can be read are kept.
- Update checks fall back to the release page when the GitHub API is rate-limited, and show the real error.
- Downloads installed with `pkexec` go through a private temporary folder.
- macOS: granting TUN to a custom core path no longer loops.
- Windows: the proxy bypass list no longer matches public `172.2x` addresses; restarting as administrator
  handles paths with spaces and quotes.
- Pre-release tags (`-rc`) are published as pre-releases, which the updater skips.

**CLI**

- `sbox update` no longer empties a group when the provider returns an error page, uses each subscription's
  User-Agent, and exits non-zero when an update fails. `sbox test` exits non-zero when every test fails.
- `sbox import <url>` detects subscription URLs (`--sub` forces it, `--proxy-link` imports an HTTP proxy).
- New: `sbox run --no-tun/--no-system-proxy`, `sbox proxy off`, `sbox rules update`, `sbox completions <shell>`,
  and `--proxy URL` for downloads.
- `sbox upgrade` reports the sboxrust check even when the sing-box check fails.
- `sbox grant` on macOS grants the same core the GUI uses.

## 0.2.2

Hotfix for the sing-box core updater:

- **Updated in place:** the update replaces the core actually in use, in its own folder, instead of putting a
  second copy in the data folder.
  - The core bundled next to sboxrust is updated where it is; a `.deb` install's `/usr/lib/sboxrust` goes
    through `pkexec`.
  - The data folder is used only when there is no bundled core, or on macOS, where changing the signed app bundle
    would break it.
- `sbox core install` follows the same in-place rule.
- An older downloaded core is no longer deleted automatically when the bundled one is newer (added in 0.2.1).

## 0.2.1

- Status bar on the main window showing the sing-box core version in use and where it comes from (bundled,
  downloaded, custom path, PATH).
- Checks for newer sing-box and sboxrust releases at start and daily (Settings → Application → Updates), with
  "Check now".
- One-click sing-box core update.
- Built-in sboxrust updater: downloads the release for this platform and install type, verifies it against
  `SHA256SUMS.txt`, installs it, and restarts (reconnecting if you were connected).
- A newer bundled core (after an app update) now replaces an older downloaded one.
- `sbox upgrade [--apply]`.
- Release packages no longer contain LICENSE/README files.

## 0.2.0

- System tray icon: shows whether you're connected and to which profile, with Show sboxrust,
  Connect/Disconnect and Quit. The icon is greyed out while disconnected.
- The window's close button minimizes to the tray (asked once, can be changed in Settings → Application).
  Without a tray (e.g. GNOME without the AppIndicator extension) closing quits as before.
- *Start minimized to the tray* setting and `--minimized` flag.
- Only one copy runs per data folder: launching sboxrust again brings the running window forward.
- On Linux the window uses X11/XWayland so it can be hidden and shown again (`SBOXRUST_WAYLAND=1` for native
  Wayland).

## 0.1.0

First release.
