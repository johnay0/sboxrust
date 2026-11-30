#!/usr/bin/env bash
# End-to-end test with the real sing-box core (Linux):
#  1. every supported share link is imported and the generated config passes `sing-box check`;
#  2. a local sing-box server (Shadowsocks 2022, VLESS+WS+TLS, Trojan+gRPC+TLS, Hysteria2) is started, profiles are
#     imported as links, URL-tested, and real HTTPS traffic goes through `sbox run` for each of them.
# Usage: scripts/e2e.sh [path-to-sbox]   (needs network access to github.com and gstatic.com)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SBOX=${1:-$ROOT/target/debug/sbox}
WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT
export SBOXRUST_DATA_DIR="$WORK/data"

"$ROOT/scripts/fetch-core.sh" linux-amd64 "$SBOXRUST_DATA_DIR/core" > /dev/null
SB="$SBOXRUST_DATA_DIR/core/sing-box"
"$SBOX" core info

echo "== 1. every link type passes sing-box check"
"$SBOX" import "$ROOT/scripts/testdata/links.txt"
first=$("$SBOX" list | awk 'NR==2 {print $1}')
"$SBOX" gen "$first" > "$WORK/all.json"
"$SB" check -c "$WORK/all.json"
echo "ok: $(grep -c '"type"' "$WORK/all.json") typed objects accepted"
rm "$SBOXRUST_DATA_DIR/profiles.json"

echo "== 2. traffic through a local server"
"$SB" generate tls-keypair test.local -m 1 > "$WORK/kp.txt"
awk '/BEGIN PRIVATE/,/END PRIVATE/' "$WORK/kp.txt" > "$WORK/key.pem"
awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/' "$WORK/kp.txt" > "$WORK/cert.pem"
cat > "$WORK/server.json" <<EOF
{"log":{"level":"warn"},
"inbounds":[
 {"type":"shadowsocks","listen":"127.0.0.1","listen_port":18388,"method":"2022-blake3-aes-128-gcm","password":"AAAAAAAAAAAAAAAAAAAAAA=="},
 {"type":"vless","listen":"127.0.0.1","listen_port":18443,"users":[{"uuid":"bf000d23-0752-40b4-affe-68f7707a9661"}],"tls":{"enabled":true,"certificate_path":"$WORK/cert.pem","key_path":"$WORK/key.pem"},"transport":{"type":"ws","path":"/ws"}},
 {"type":"trojan","listen":"127.0.0.1","listen_port":18444,"users":[{"password":"pw"}],"tls":{"enabled":true,"certificate_path":"$WORK/cert.pem","key_path":"$WORK/key.pem"},"transport":{"type":"grpc","service_name":"g"}},
 {"type":"hysteria2","listen":"127.0.0.1","listen_port":18445,"users":[{"password":"hy"}],"tls":{"enabled":true,"alpn":["h3"],"certificate_path":"$WORK/cert.pem","key_path":"$WORK/key.pem"}}
],
"outbounds":[{"type":"direct"}]}
EOF
"$SB" run -c "$WORK/server.json" > "$WORK/server.log" 2>&1 &
sleep 1
"$SBOX" import - <<'EOF'
ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@127.0.0.1:18388#ss2022
vless://bf000d23-0752-40b4-affe-68f7707a9661@127.0.0.1:18443?security=tls&sni=test.local&allowInsecure=1&type=ws&path=%2Fws#vless-ws-tls
trojan://pw@127.0.0.1:18444?sni=test.local&allowInsecure=1&type=grpc&serviceName=g#trojan-grpc
hy2://hy@127.0.0.1:18445?sni=test.local&insecure=1#hysteria2
EOF
echo '{"mixed_port": 12080}' > "$SBOXRUST_DATA_DIR/settings.json"
"$SBOX" test | tee "$WORK/test.txt"
if grep -q error "$WORK/test.txt"; then echo "latency test failed"; exit 1; fi

fail=0
for id in $("$SBOX" list | awk '$1 ~ /^[0-9]+$/ {print $1}'); do
  "$SBOX" run "$id" --duration 6 > "$WORK/run$id.log" 2>&1 &
  pid=$!
  for _ in $(seq 50); do (echo > /dev/tcp/127.0.0.1/12080) 2>/dev/null && break; sleep 0.1; done
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -x socks5h://127.0.0.1:12080 https://www.gstatic.com/generate_204 || true)
  wait $pid || true
  echo "profile $id: HTTP $code"
  if [ "$code" != 204 ]; then fail=1; cat "$WORK/run$id.log"; fi
done
exit $fail
