#!/usr/bin/env bash
set -euo pipefail

OS=""
ARCH=""
BUNDLE_DIR=""
AGENTSEC_BIN=""
LOCK_FILE="$(cd "$(dirname "$0")/.." && pwd)/tools.lock"
SHA_FILE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --os) OS="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --bundle-dir) BUNDLE_DIR="$2"; shift 2 ;;
    --agentsec) AGENTSEC_BIN="$2"; shift 2 ;;
    --lock) LOCK_FILE="$2"; shift 2 ;;
    --sha256) SHA_FILE="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: bundle-tools.sh --os linux|darwin|windows --arch amd64|arm64 --bundle-dir DIR [--agentsec BIN] [--lock FILE] [--sha256 FILE]"
      exit 0
      ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$OS" ] || [ -z "$ARCH" ] || [ -z "$BUNDLE_DIR" ]; then
  echo "usage: bundle-tools.sh --os OS --arch ARCH --bundle-dir DIR" >&2
  exit 2
fi
case "$OS" in linux|darwin|windows) ;; *) echo "unsupported os: $OS" >&2; exit 2 ;; esac
case "$ARCH" in amd64|arm64) ;; *) echo "unsupported arch: $ARCH" >&2; exit 2 ;; esac
[ -f "$LOCK_FILE" ] || { echo "missing tools.lock: $LOCK_FILE" >&2; exit 2; }
if [ -z "$SHA_FILE" ]; then
  SHA_FILE="$(cd "$(dirname "$LOCK_FILE")" && pwd)/tools.sha256"
fi
[ -f "$SHA_FILE" ] || { echo "missing pinned digests: $SHA_FILE (set --sha256 FILE)" >&2; exit 2; }

# shellcheck disable=SC1090
. "$LOCK_FILE"

PYTHON="$(command -v python3 || command -v python || true)"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "neither sha256sum nor shasum is available to verify downloads" >&2
    exit 1
  fi
}

# verify_sha256 FILE ASSET_NAME fails closed unless the SHA-256 of FILE matches
# the digest pinned for ASSET_NAME in tools.sha256.
verify_sha256() {
  local file="$1" name="$2" want got
  want="$(awk -v n="$name" '$2 == n { print $1; exit }' "$SHA_FILE")"
  if [ -z "$want" ]; then
    echo "missing pinned SHA-256 for ${name} in ${SHA_FILE}" >&2
    exit 1
  fi
  got="$(sha256_of "$file")"
  if [ "$got" != "$want" ]; then
    echo "SHA-256 mismatch for ${name}: got ${got}, want ${want}" >&2
    exit 1
  fi
}

mkdir -p "$BUNDLE_DIR"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/x"
EXT=""
if [ "$OS" = "windows" ]; then EXT=".exe"; fi

if [ -n "$AGENTSEC_BIN" ] && [ -f "$AGENTSEC_BIN" ]; then
  cp "$AGENTSEC_BIN" "$BUNDLE_DIR/agentsec${EXT}"
  chmod +x "$BUNDLE_DIR/agentsec${EXT}" 2>/dev/null || true
fi

fetch_archive() {
  local binary="$1" repo="$2" version="$3"
  local folder="${binary}_${version}_${OS}_${ARCH}"
  local base="https://github.com/Amirhosseing/${repo}/releases/download/v${version}"
  if [ "$OS" = "windows" ]; then
    local asset="${folder}.zip"
    curl -fsSL "$base/$asset" -o "$TMP/$asset"
    verify_sha256 "$TMP/$asset" "$asset"
    if [ -z "$PYTHON" ]; then
      echo "python3 or python is required to extract Windows zip assets" >&2
      exit 1
    fi
    "$PYTHON" - "$TMP/$asset" "$TMP/x" <<'PY'
import sys, zipfile
zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])
PY
    local src="$TMP/x/$folder/${binary}.exe"
    [ -f "$src" ] || { echo "missing ${binary}.exe in $asset" >&2; exit 1; }
    cp "$src" "$BUNDLE_DIR/${binary}.exe"
  else
    local asset="${folder}.tar.gz"
    curl -fsSL "$base/$asset" -o "$TMP/$asset"
    verify_sha256 "$TMP/$asset" "$asset"
    tar -xzf "$TMP/$asset" -C "$TMP/x"
    local src="$TMP/x/$folder/${binary}"
    [ -f "$src" ] || { echo "missing ${binary} in $asset" >&2; exit 1; }
    cp "$src" "$BUNDLE_DIR/${binary}"
    chmod +x "$BUNDLE_DIR/${binary}"
  fi
  echo "  bundled ${binary} ${version}"
}

fetch_raw() {
  local binary="$1" repo="$2" version="$3"
  local base="https://github.com/Amirhosseing/${repo}/releases/download/v${version}"
  local asset="${binary}_${version}_${OS}_${ARCH}${EXT}"
  curl -fsSL "$base/$asset" -o "$TMP/$asset"
  verify_sha256 "$TMP/$asset" "$asset"
  cp "$TMP/$asset" "$BUNDLE_DIR/${binary}${EXT}"
  chmod +x "$BUNDLE_DIR/${binary}${EXT}" 2>/dev/null || true
  echo "  bundled ${binary} ${version}"
}

fetch_archive agent-catalog agent-catalog "${AGENT_CATALOG_VERSION:-0.1.0}"
fetch_archive mcpmap mcpmap "${MCPMAP_VERSION:-0.4.0}"
fetch_archive aig agent-identity-graph "${AGENT_IDENTITY_GRAPH_VERSION:-0.5.0}"
fetch_archive agentir agentir "${AGENTIR_VERSION:-0.5.0}"
fetch_archive trustgate trustgate "${TRUSTGATE_VERSION:-0.1.0}"
fetch_archive preflight-detect preflight-detect "${PREFLIGHT_DETECT_VERSION:-0.3.0}"
fetch_raw agent-preflight agent-preflight "${AGENT_PREFLIGHT_VERSION:-1.0.1}"
fetch_raw preflight preflight "${PREFLIGHT_VERSION:-0.5.1}"

# Self-test data: the release binaries for aig, agentir and preflight-detect
# expect demo/rules/fixtures files that are not included in their own release
# archives. Fetch them from the same pinned source tag and place them under
# share/<tool>/ so `agentsec doctor` can run every tool's self-test offline
# from any working directory.
fetch_source_tarball() {
  local repo="$1" version="$2" dest="$3"
  local archive="${repo}-${version}.tar.gz"
  curl -fsSL "https://github.com/Amirhosseing/${repo}/archive/refs/tags/v${version}.tar.gz" -o "$dest"
  verify_sha256 "$dest" "$archive"
}
fetch_share() {
  local tool="$1" repo="$2" version="$3" folder="$4"; shift 4
  local tgz="$TMP/${tool}-src.tar.gz"
  fetch_source_tarball "$repo" "$version" "$tgz"
  case "$tool" in
    aig)
      mkdir -p "$BUNDLE_DIR/share/aig/examples/demo"
      tar -xzf "$tgz" -C "$BUNDLE_DIR/share/aig/examples/demo" --strip-components=3 "${folder}-${version}/examples/demo/snapshot.json"
      ;;
    agentir)
      mkdir -p "$BUNDLE_DIR/share/agentir/examples/demo"
      tar -xzf "$tgz" -C "$BUNDLE_DIR/share/agentir/examples/demo" --strip-components=3 "${folder}-${version}/examples/demo/home"
      ;;
    preflight-detect)
      mkdir -p "$BUNDLE_DIR/share/preflight-detect"
      tar -xzf "$tgz" -C "$BUNDLE_DIR/share/preflight-detect" --strip-components=1 "${folder}-${version}/rules" "${folder}-${version}/fixtures"
      ;;
  esac
  echo "  bundled ${tool} self-test data (${version})"
}
fetch_share aig agent-identity-graph "${AGENT_IDENTITY_GRAPH_VERSION:-0.5.0}" agent-identity-graph
fetch_share agentir agentir "${AGENTIR_VERSION:-0.5.0}" agentir
fetch_share preflight-detect preflight-detect "${PREFLIGHT_DETECT_VERSION:-0.3.0}" preflight-detect

# Keep the binary names agentsec dispatches to; remove nothing else.
echo "bundle ready: $BUNDLE_DIR"
ls -1 "$BUNDLE_DIR"
