#!/usr/bin/env bash
set -euo pipefail

# Builds a single agentsec binary for one target; bundle-tools.sh adds the tools.
# Environment: VERSION, COMMIT, DATE, OS, ARCH, OUT_DIR (default dist/bundle).
OS="${OS:-linux}"
ARCH="${ARCH:-amd64}"
OUT_DIR="${OUT_DIR:-dist/bundle}"
VERSION="${VERSION:-0.1.0}"
VERSION="${VERSION#v}"
COMMIT="${COMMIT:-unknown}"
COMMIT="${COMMIT:0:7}"
DATE="${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
VERSION_PKG="github.com/Amirhosseing/agentsec/internal/version"

ext=""
if [ "$OS" = "windows" ]; then ext=".exe"; fi
mkdir -p "$OUT_DIR"
CGO_ENABLED=0 GOOS="$OS" GOARCH="$ARCH" go build -trimpath \
  -ldflags "-s -w -X ${VERSION_PKG}.Version=${VERSION} -X ${VERSION_PKG}.Commit=${COMMIT} -X ${VERSION_PKG}.Date=${DATE}" \
  -o "$OUT_DIR/agentsec${ext}" ./cmd/agentsec
# Ship docs, the runnable quickstart and the integration guides inside the
# bundle so the archive README links and examples/quickstart.* work after
# extraction.
cp README.md LICENSE "$OUT_DIR/"
rm -rf "$OUT_DIR/docs" "$OUT_DIR/examples" "$OUT_DIR/integrations" "$OUT_DIR/schemas"
cp -R docs examples integrations schemas "$OUT_DIR/"
echo "built agentsec ${VERSION} for ${OS}/${ARCH} -> $OUT_DIR/agentsec${ext}"
