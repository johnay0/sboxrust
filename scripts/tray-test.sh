#!/usr/bin/env bash
# Tray and close-to-tray test (Linux, X11). Run inside a private D-Bus session:
#   dbus-run-session -- xvfb-run -a scripts/tray-test.sh [target/debug]
# Needs python3-gi (for the stand-in tray host), xdotool, curl, network access to github.com and gstatic.com.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${1:-$ROOT/target/debug}
WORK=$(mktemp -d)
D=$WORK/data
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 (got '$2', want '$3')"; fail=1; fi; }
vis() { xdotool search --onlyvisible --name '^sboxrust$' 2>/dev/null | wc -l; }
alive() { kill -0 "$1" 2>/dev/null && echo yes || echo no; }
close_window() { python3 "$ROOT/scripts/tray/wm_close.py" "$(xdotool search --onlyvisible --name '^sboxrust$' | head -1)"; sleep 1.5; }
curl204() { curl -s -o /dev/null -w '%{http_code}' --max-time 8 -x socks5h://127.0.0.1:12090 https://www.gstatic.com/generate_204; }
cleanup() { kill $(jobs -p) 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

"$ROOT/scripts/fetch-core.sh" linux-amd64 "$D/core" > /dev/null
SB=$D/core/sing-box
cat > "$WORK/server.json" <<'EOF'
{"log":{"level":"warn"},"outbounds":[{"type":"direct"}],
 "inbounds":[{"type":"shadowsocks","listen":"127.0.0.1","listen_port":18388,"method":"2022-blake3-aes-128-gcm","password":"AAAAAAAAAAAAAAAAAAAAAA=="}]}
EOF
"$SB" run -c "$WORK/server.json" > /dev/null 2>&1 &
SBOXRUST_DATA_DIR=$D "$BIN/sbox" import 'ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@127.0.0.1:18388#local-ss' > /dev/null

echo "== no tray host"
echo '{"mixed_port": 12090}' > "$D/settings.json"
"$BIN/sboxrust" --data-dir "$D" > /dev/null 2>&1 & A=$!; sleep 3
close_window
check "X quits when there is no tray" "$(alive $A)" no

echo "== with a tray host"
python3 "$ROOT/scripts/tray/sni_watcher.py" > "$WORK/watcher.log" 2>&1 &
sleep 1
echo '{"mixed_port": 12090, "tray_hint_shown": true}' > "$D/settings.json"
"$BIN/sboxrust" --data-dir "$D" > "$WORK/app.log" 2>&1 & A=$!; sleep 3
SVC=$(awk '/REGISTERED/{print $2; exit}' "$WORK/watcher.log")
check "tray icon registered" "$([ -n "$SVC" ] && echo yes)" yes
tip() { gdbus call --session -d "$SVC" -o /StatusNotifierItem -m org.freedesktop.DBus.Properties.Get org.kde.StatusNotifierItem ToolTip | grep -o "'[^']*')" | tail -1 | tr -d "')"; }
layout() { gdbus call --session -d "$SVC" -o /MenuBar -m com.canonical.dbusmenu.GetLayout -- 0 -1 '[]'; }
labels() { layout | grep -o "'label': <'[^']*'>" | sed "s/'label': <'//; s/'>//" | paste -sd'|'; }
click() { id=$(layout | grep -o "([0-9]*, {[^}]*'label': <'$1'>" | head -1 | grep -o '^([0-9]*' | tr -d '('); gdbus call --session -d "$SVC" -o /MenuBar -m com.canonical.dbusmenu.Event "$id" clicked '<int32 0>' 0 > /dev/null; }
check "menu" "$(labels)" "Disconnected|Show sboxrust|Connect|Quit"
pixels=$(gdbus call --session -d "$SVC" -o /StatusNotifierItem -m org.freedesktop.DBus.Properties.Get org.kde.StatusNotifierItem IconPixmap | grep -o '(64, 64' | head -1)
check "icon pixmap" "$pixels" "(64, 64"
click Connect; sleep 3
check "tray Connect: tooltip" "$(tip)" "Connected: local-ss"
check "tray Connect: traffic" "$(curl204)" 204
check "menu while connected" "$(labels)" "Connected: local-ss|Show sboxrust|Disconnect|Quit"
close_window
check "X hides: still running" "$(alive $A)" yes
check "X hides: window hidden" "$(vis)" 0
check "X hides: connection stays up" "$(curl204)" 204
timeout 10 "$BIN/sboxrust" --data-dir "$D" > /dev/null 2>&1
check "second launch exits" "$?" 0
sleep 1
check "second launch shows the window" "$(vis)" 1
close_window
gdbus call --session -d "$SVC" -o /StatusNotifierItem -m org.kde.StatusNotifierItem.Activate -- 0 0 > /dev/null; sleep 1.5
check "clicking the icon shows the window" "$(vis)" 1
close_window
click Quit
for _ in $(seq 50); do kill -0 $A 2>/dev/null || break; sleep 0.1; done
check "tray Quit exits" "$(alive $A)" no
check "tray Quit stops the core" "$( (echo > /dev/tcp/127.0.0.1/12090) 2>/dev/null && echo open || echo closed)" closed

echo "== start minimized"
"$BIN/sboxrust" --data-dir "$D" --minimized > /dev/null 2>&1 & A=$!; sleep 3
check "--minimized starts in the tray" "$(vis)" 0
kill $A
exit $fail
