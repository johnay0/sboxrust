# Changelog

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
