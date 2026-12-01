# Changelog

## Unreleased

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
