#!/usr/bin/env bash
# Packages a release build together with the official sing-box core.
#   scripts/package.sh <platform> <target-triple> [out-dir]
# platform: linux-amd64 | linux-arm64 | windows-amd64 | windows-arm64 | darwin-amd64 | darwin-arm64
# Expects `cargo build --release --target <triple>` to have run. Writes archives into out-dir (default: dist).
set -euo pipefail
PLATFORM=$1
TRIPLE=$2
OUT=${3:-dist}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)
BIN="$ROOT/target/$TRIPLE/release"
NAME="sboxrust-${VERSION}-${PLATFORM}"
STAGE=$(mktemp -d)
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
PY=$(command -v python3 || command -v python || true)

zipdir() { # zipdir <parent-dir> <folder> <zip>
  if command -v pwsh > /dev/null && command -v cygpath > /dev/null; then
    pwsh -NoProfile -Command "Compress-Archive -Path '$(cygpath -w "$1/$2")' -DestinationPath '$(cygpath -w "$3")' -Force"
  else
    (cd "$1" && "$PY" -c "import os,sys,zipfile
z=zipfile.ZipFile(sys.argv[2],'w',zipfile.ZIP_DEFLATED)
for r,_,fs in os.walk(sys.argv[1]):
    for f in fs: z.write(os.path.join(r,f))" "$2" "$3")
  fi
}

case "$PLATFORM" in
linux-*)
  ARCH=${PLATFORM#linux-}
  D="$STAGE/$NAME"
  mkdir -p "$D"
  cp "$BIN/sboxrust" "$BIN/sbox" "$D/"
  "$ROOT/scripts/fetch-core.sh" "$PLATFORM" "$D"
  cp "$ROOT/LICENSE" "$ROOT/README.md" "$D/"
  cp "$ROOT/packaging/linux/sboxrust.desktop" "$D/"
  cp "$ROOT/assets/icon.png" "$D/sboxrust.png"
  tar -C "$STAGE" -czf "$OUT/$NAME.tar.gz" "$NAME"

  # .deb
  P="$STAGE/deb"
  mkdir -p "$P/DEBIAN" "$P/usr/lib/sboxrust" "$P/usr/bin" "$P/usr/share/applications" \
    "$P/usr/share/icons/hicolor/512x512/apps" "$P/usr/share/doc/sboxrust"
  cp "$D/sboxrust" "$D/sbox" "$D"/sing-box "$P/usr/lib/sboxrust/"
  cp "$D"/libcronet* "$P/usr/lib/sboxrust/" 2>/dev/null || true
  ln -s ../lib/sboxrust/sboxrust "$P/usr/bin/sboxrust"
  ln -s ../lib/sboxrust/sbox "$P/usr/bin/sbox"
  cp "$ROOT/packaging/linux/sboxrust.desktop" "$P/usr/share/applications/"
  cp "$ROOT/assets/icon.png" "$P/usr/share/icons/hicolor/512x512/apps/sboxrust.png"
  cp "$ROOT/LICENSE" "$P/usr/share/doc/sboxrust/copyright"
  SIZE=$(du -sk "$P/usr" | cut -f1)
  cat > "$P/DEBIAN/control" <<EOF
Package: sboxrust
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Installed-Size: $SIZE
Depends: libc6, libgl1, libxkbcommon0, libxkbcommon-x11-0
Recommends: pkexec | policykit-1, libcap2-bin
Maintainer: sboxrust developers <noreply@github.com>
Homepage: https://github.com/johnay0/sboxrust
Description: GUI for the sing-box proxy core
 sboxrust imports share links and subscriptions (VLESS, VMess, Trojan,
 Shadowsocks, Hysteria, Hysteria2, TUIC, AnyTLS, WireGuard, SSH, Naive, ...)
 and runs them with the official sing-box core, with system proxy and TUN mode.
EOF
  chmod -R u+rwX,go+rX,go-w "$P"
  dpkg-deb --root-owner-group --build "$P" "$OUT/sboxrust_${VERSION}_${ARCH}.deb"
  ;;
windows-*)
  D="$STAGE/$NAME"
  mkdir -p "$D"
  cp "$BIN/sboxrust.exe" "$BIN/sbox.exe" "$D/"
  "$ROOT/scripts/fetch-core.sh" "$PLATFORM" "$D"
  cp "$ROOT/LICENSE" "$ROOT/README.md" "$D/"
  zipdir "$STAGE" "$NAME" "$OUT/$NAME.zip"
  ;;
darwin-*)
  APP="$STAGE/dmg/sboxrust.app"
  mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
  cp "$BIN/sboxrust" "$BIN/sbox" "$APP/Contents/MacOS/"
  "$ROOT/scripts/fetch-core.sh" "$PLATFORM" "$APP/Contents/MacOS"
  mv "$APP/Contents/MacOS/LICENSE.sing-box" "$APP/Contents/Resources/" 2>/dev/null || true
  cp "$ROOT/assets/icon.icns" "$APP/Contents/Resources/icon.icns"
  sed "s/@VERSION@/$VERSION/g" "$ROOT/packaging/macos/Info.plist" > "$APP/Contents/Info.plist"
  # Ad-hoc signature (no Apple developer ID): required for arm64, lets Gatekeeper offer "Open anyway".
  codesign --force --deep --sign - "$APP" || true
  ln -s /Applications "$STAGE/dmg/Applications"
  cp "$ROOT/LICENSE" "$STAGE/dmg/LICENSE.txt"
  hdiutil create -volname "sboxrust" -srcfolder "$STAGE/dmg" -ov -format UDZO "$OUT/$NAME.dmg"
  ;;
*)
  echo "unknown platform $PLATFORM" >&2
  exit 1
  ;;
esac
rm -rf "$STAGE"
ls -l "$OUT"
