#!/usr/bin/env bash
# AgentSec end-to-end example (offline and synthetic).
#
# Usage: examples/quickstart.sh [BUNDLE_DIR]
#
#   BUNDLE_DIR  directory containing agentsec, the eight tool binaries and
#               share/ (an extracted release archive or dist/bundle). When
#               omitted, agentsec is located on PATH and its sibling share/
#               directory is used.
#
# The demo uses only reserved demo.test / acme synthetic fixtures from
# examples/fixtures plus the self-test data shipped in share/. Nothing is
# downloaded and no network requests are made. All work happens in a temporary
# directory that is removed on exit.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
FIX="$HERE/fixtures"

if [ "${1:-}" != "" ]; then
  BUNDLE_ARG="$1"
  BUNDLE="$(cd "$BUNDLE_ARG" && pwd)"
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) BUNDLE="$(cd "$BUNDLE_ARG" && pwd -W)" ;;
  esac
  if [ -x "$BUNDLE/agentsec" ]; then
    AS=("$BUNDLE/agentsec")
  elif [ -x "$BUNDLE/agentsec.exe" ]; then
    AS=("$BUNDLE/agentsec.exe")
  else
    echo "quickstart: no agentsec binary in $BUNDLE_ARG" >&2
    exit 2
  fi
  SHARE="$BUNDLE/share"
else
  AS_PATH="$(command -v agentsec || true)"
  if [ -z "$AS_PATH" ]; then
    echo "quickstart: agentsec not found on PATH; pass the bundle directory as the first argument" >&2
    exit 2
  fi
  AS=("$AS_PATH")
  SHARE="$(cd "$(dirname "$AS_PATH")" && pwd)/share"
fi

if [ ! -d "$SHARE" ]; then
  echo "quickstart: share/ not found beside agentsec ($SHARE); pass an extracted release bundle directory" >&2
  exit 2
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cp -R "$FIX/." "$WORK/"
cd "$WORK"

NOW="2026-12-19T00:00:00Z"
RULES="$SHARE/preflight-detect/rules"
FIXTURES="$SHARE/preflight-detect/fixtures"
as() { "${AS[@]}" "$@"; }

echo "### 1. Discover the bundled tools"
as tools

echo
echo "### 2. Run every tool's offline doctor self-test"
as doctor --require-all

echo
echo "### 3. mcpmap: offline plan for the synthetic demo.test scope (zero requests)"
as mcpmap plan --scope mcpmap/scope.yaml --passive-fixture mcpmap/passive-fixture.json \
  --now "$NOW" --save-inventory mcpmap-inventory.json --out text

echo
echo "### 4. agent-preflight: risky MCP config (literal secret, unpinned npx, plain HTTP)"
set +e
as agent-preflight check -path agent-preflight/risky -format text
echo "-> exit code $? (1 = error-level finding, expected)"
set -e
# The JSON report is reused by aig and the catalog recipe below.
as agent-preflight check -path agent-preflight/risky -format json -fail-on none \
  -output agent-preflight-report.json

echo
echo "### 5. preflight: weak Keycloak bootstrap password"
as preflight check -path keycloak -adapter keycloak -format text -fail-on none

echo
echo "### 6. trustgate: pull_request_target workflow reaching an admin AWS role"
set +e
as trustgate scan trustgate --repo acme/payments --context trustgate/context.json --now "$NOW" --out text
echo "-> exit code $? (2 = critical findings, expected)"
set -e

echo
echo "### 7. aig: build a snapshot from the MCPMap inventory + agent-preflight report"
as aig build --mcpmap mcpmap-inventory.json --agent-preflight agent-preflight-report.json \
  --generated-at "$NOW" -o snapshot.json
as aig analyze snapshot.json --fail-on none --out text
echo "-- bundled demo snapshot (summary) --"
as aig analyze "$SHARE/aig/examples/demo/snapshot.json" --fail-on none --out text --output aig-demo.txt
sed -n '1,4p' aig-demo.txt

echo
echo "### 8. agentsec run catalog: merge MCPMap + AIG + agent-preflight into one catalog"
as run catalog catalog.json mcpmap-inventory.json snapshot.json agent-preflight-report.json

echo
echo "### 9. agentir: collect the synthetic demo home, then run the incident recipe"
as agentir collect --home "$SHARE/agentir/examples/demo/home" --case case-demo \
  --now 2026-12-17T00:00:00Z
as run incident case-demo --out-dir incident
ls -1 incident

echo
echo "### 10. preflight-detect: replay bundled fixtures and the AgentIR report"
as preflight-detect test --rules "$RULES" --fixtures "$FIXTURES" --out text > pd-test.txt
tail -n 2 pd-test.txt
set +e
as preflight-detect scan "$FIXTURES/attacks/claude-credential-exfil.jsonl" \
  --rules "$RULES" --fail-on high --out text
echo "-> exit code $? (2 = high findings, expected)"
set -e
as preflight-detect scan incident/report.json --format agentir \
  --rules "$RULES" --fail-on none --out text --output pd-replay.txt
sed -n '1,5p' pd-replay.txt

echo
echo "### 11. agentsec run validate-preflight: clean agent config + catalog stats"
as run validate-preflight agent-preflight/clean catalog.json

echo
echo "quickstart: done"
