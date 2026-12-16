#!/bin/sh
# Cross-build the release binaries into dist/ with checksums.
# Usage: scripts/build-release.sh [version]   (default: v0.1.0)
set -eu
VERSION="${1:-v0.1.0}"
cd "$(dirname "$0")/.."
mkdir -p dist
TARGETS="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64"
for t in $TARGETS; do
  os="${t%/*}"; arch="${t#*/}"
  ext=""; [ "$os" = "windows" ] && ext=".exe"
  out="dist/rdvsh-${VERSION}-${os}-${arch}${ext}"
  echo "building $out"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "-s -w" -o "$out" ./cmd/rdvsh
done
cd dist
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum rdvsh-* > SHA256SUMS
else
  shasum -a 256 rdvsh-* > SHA256SUMS
fi
echo "done: dist/ (version $VERSION)"
