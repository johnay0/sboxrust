#!/usr/bin/env bash
# Downloads the official sing-box release for a platform and extracts the core (and libcronet, used by the
# naive outbound on Linux/Windows) into DEST.
#   scripts/fetch-core.sh <platform> <dest>     platform: linux-amd64, linux-arm64, windows-amd64, windows-arm64,
#                                               darwin-amd64, darwin-arm64
set -euo pipefail
PLATFORM=$1
DEST=$2
VERSION=${SING_BOX_VERSION:-$(tr -d '[:space:]' < "$(dirname "$0")/../crates/sbox-core/SING_BOX_VERSION")}
NAME="sing-box-${VERSION}-${PLATFORM}"
case "$PLATFORM" in windows-*) EXT=zip ;; *) EXT=tar.gz ;; esac
URL="https://github.com/SagerNet/sing-box/releases/download/v${VERSION}/${NAME}.${EXT}"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
echo "Fetching $URL"
curl -fsSL --retry 3 -o "$TMP/core.$EXT" "$URL"
if [ "$EXT" = zip ]; then
  if command -v unzip > /dev/null; then
    unzip -q "$TMP/core.$EXT" -d "$TMP"
  elif command -v pwsh > /dev/null; then
    pwsh -NoProfile -Command "Expand-Archive -Path '$(cygpath -w "$TMP/core.$EXT" 2>/dev/null || echo "$TMP/core.$EXT")' -DestinationPath '$(cygpath -w "$TMP" 2>/dev/null || echo "$TMP")'"
  else
    python3 -c "import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$TMP/core.$EXT" "$TMP"
  fi
else
  tar -xzf "$TMP/core.$EXT" -C "$TMP"
fi
mkdir -p "$DEST"
for f in "$TMP/$NAME"/sing-box* "$TMP/$NAME"/libcronet*; do
  [ -e "$f" ] && cp "$f" "$DEST/"
done
cp "$TMP/$NAME/LICENSE" "$DEST/LICENSE.sing-box" 2>/dev/null || true
ls -l "$DEST"
