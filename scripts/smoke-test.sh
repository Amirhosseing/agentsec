#!/usr/bin/env bash
# Offline end-to-end smoke test for an AgentSec release bundle.
#
# Usage: scripts/smoke-test.sh <bundle-dir>
#
# The bundle directory must contain agentsec, the eight tool binaries and the
# share/ self-test data (exactly what a release archive contains). Every check
# runs through the bundle's own agentsec binary against synthetic fixtures in
# examples/fixtures and share/; no network access is used and nothing outside a
# temporary directory is written.
set -euo pipefail

BUNDLE_ARG="${1:-}"
if [ -z "$BUNDLE_ARG" ]; then
  echo "usage: scripts/smoke-test.sh <bundle-dir>" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUNDLE="$(cd "$BUNDLE_ARG" && pwd)"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) BUNDLE="$(cd "$BUNDLE_ARG" && pwd -W)" ;;
esac

if [ -x "$BUNDLE/agentsec" ]; then
  AS="$BUNDLE/agentsec"
elif [ -x "$BUNDLE/agentsec.exe" ]; then
  AS="$BUNDLE/agentsec.exe"
else
  echo "FAIL: no agentsec binary in $BUNDLE_ARG" >&2
  exit 1
fi

SHARE="$BUNDLE/share"
for req in \
  "$SHARE/aig/examples/demo/snapshot.json" \
  "$SHARE/agentir/examples/demo/home" \
  "$SHARE/preflight-detect/rules" \
  "$SHARE/preflight-detect/fixtures"; do
  if [ ! -e "$req" ]; then
    echo "FAIL: bundle is missing self-test data: $req" >&2
    exit 1
  fi
done

WORK="$(mktemp -d)"
OUT="$(mktemp -d)"
trap 'rm -rf "$WORK" "$OUT"' EXIT
cp -R "$ROOT/examples/fixtures/." "$WORK/"
cd "$WORK"

NOW="2026-12-19T00:00:00Z"
PASS=0

step() { printf '\n== %s\n' "$*"; }
ok() { PASS=$((PASS + 1)); printf '   ok: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
as() { "$AS" "$@"; }

expect_exit() {
  local want="$1"
  shift
  set +e
  "$@"
  local got=$?
  set -e
  if [ "$got" -ne "$want" ]; then
    fail "expected exit $want, got $got: $*"
  fi
}

step "tools discovery"
as tools --json >tools.json
grep -q '"total": 8' tools.json || fail "tools total != 8"
grep -q '"found": 8' tools.json || fail "tools found != 8"
[ "$(grep -c '"found": true' tools.json)" -eq 8 ] || fail "not all eight tools resolved"
as tools >tools.txt
grep -q '8/8 tools available' tools.txt || fail "tools text count"
if grep -q 'MISSING' tools.txt; then fail "tools text reports MISSING"; fi
ok "8/8 tools resolved from the bundle"

step "aggregated doctor"
as doctor --require-all --json >doctor.json
grep -q '"ok": true' doctor.json || fail "doctor ok != true"
grep -q '"passed": 8' doctor.json || fail "doctor passed != 8"
grep -q '"failed": 0' doctor.json || fail "doctor failed != 0"
grep -q '"missing": 0' doctor.json || fail "doctor missing != 0"
as doctor --require-all >doctor.txt
grep -q 'passed=8 failed=0 missing=0 total=8' doctor.txt || fail "doctor summary"
grep -q 'status: OK' doctor.txt || fail "doctor status"
ok "doctor --require-all passed 8/8"

step "unified offline scan (agentsec scan report + SARIF)"
expect_exit 2 as scan . --format json --output "$OUT/scan-report.json" --sarif-output "$OUT/scan.sarif" >scan.out 2>scan.log
grep -q '"schema": "agentsec.report/v1"' "$OUT/scan-report.json" || fail "scan report schema missing"
grep -q '"fail_on": "high"' "$OUT/scan-report.json" || fail "scan report fail_on missing"
grep -q '"name": "aig"' "$OUT/scan-report.json" || fail "scan report missing aig scanner"
grep -q '"tool": "preflight-detect"' "$OUT/scan-report.json" || fail "scan report missing preflight-detect findings"
grep -q '"rule_id": "PD-008"' "$OUT/scan-report.json" || fail "scan report missing PD-008"
grep -q '"rule_id": "AIG-001"' "$OUT/scan-report.json" || fail "scan report missing AIG-001"
grep -q '"fingerprint": "' "$OUT/scan-report.json" || fail "scan report missing finding fingerprints"
grep -q '"version": "2.1.0"' "$OUT/scan.sarif" || fail "scan SARIF version missing"
grep -q '"ruleId": "preflight-detect:PD-008"' "$OUT/scan.sarif" || fail "scan SARIF missing prefixed PD-008 rule"
grep -q '"ruleId": "aig:AIG-001"' "$OUT/scan.sarif" || fail "scan SARIF missing prefixed AIG-001 rule"
grep -q '"level": "error"' "$OUT/scan.sarif" || fail "scan SARIF missing error level"
grep -q '"partialFingerprints"' "$OUT/scan.sarif" || fail "scan SARIF missing partialFingerprints"
grep -q 'report written to' scan.out || fail "scan output summary missing"
grep -q 'SARIF written to' scan.log || fail "scan SARIF note missing"
ok "agentsec scan: unified agent-preflight/preflight/trustgate/preflight-detect/aig report + SARIF written, exit 2"

TOTAL_FINDINGS="$(grep -m1 -o '"findings": [0-9]*' "$OUT/scan-report.json" | grep -o '[0-9]*$')"
[ -n "$TOTAL_FINDINGS" ] && [ "$TOTAL_FINDINGS" -gt 0 ] || fail "scan report has no findings count"
expect_exit 0 as scan . --format json --baseline "$OUT/scan-report.json" --output "$OUT/scan-baseline.json" --sarif-output "$OUT/scan-baseline.sarif" --fail-on high >scan-baseline.out 2>scan-baseline.err
grep -q '"new": 0' "$OUT/scan-baseline.json" || fail "baseline scan reported new findings"
grep -q "\"existing\": ${TOTAL_FINDINGS}," "$OUT/scan-baseline.json" || fail "baseline scan existing count != ${TOTAL_FINDINGS}"
grep -q '"fixed": 0' "$OUT/scan-baseline.json" || fail "baseline scan fixed count != 0"
grep -q '"status": "existing"' "$OUT/scan-baseline.json" || fail "baseline findings not marked existing"
grep -q '"suppressions"' "$OUT/scan-baseline.sarif" || fail "baseline SARIF missing suppressions"
ok "agentsec scan --baseline: re-run marks ${TOTAL_FINDINGS} findings existing, 0 new, exit 0, SARIF suppressions"

# Policy-as-code: active allowlist rules suppress matching findings; an explicit
# --fail-on and inline annotations are exercised too.
cat >"$OUT/policy-allow.yml" <<'YAML'
version: agentsec.policy/v1
fail_on: high
rules:
  - id: smoke-trustgate
    owner: smoke@example.com
    expires: 2099-01-01
    tool: trustgate
  - id: smoke-pd
    owner: smoke@example.com
    expires: 2099-01-01
    tool: preflight-detect
  - id: smoke-aig
    owner: smoke@example.com
    expires: 2099-01-01
    tool: aig
  - id: smoke-preflight
    owner: smoke@example.com
    expires: 2099-01-01
    tool: preflight
  - id: smoke-agent-preflight
    owner: smoke@example.com
    expires: 2099-01-01
    tool: agent-preflight
YAML
expect_exit 0 as scan . --format json --policy "$OUT/policy-allow.yml" --output "$OUT/scan-policy.json" >policy.out 2>policy.err
grep -q "\"suppressed\": ${TOTAL_FINDINGS}," "$OUT/scan-policy.json" || fail "policy scan suppressed != ${TOTAL_FINDINGS}"
grep -q '"failing": 0' "$OUT/scan-policy.json" || fail "policy scan failing != 0"
grep -q '"action": "allow"' "$OUT/scan-policy.json" || fail "policy scan findings missing allow decision"
grep -q '"policy": {' "$OUT/scan-policy.json" || fail "policy scan missing policy block"
cat >"$OUT/policy-partial.yml" <<'YAML'
version: agentsec.policy/v1
fail_on: critical
rules:
  - id: smoke-allow-trustgate
    owner: smoke@example.com
    expires: 2099-01-01
    tool: trustgate
YAML
expect_exit 2 as scan . --format json --policy "$OUT/policy-partial.yml" --annotations --output "$OUT/scan-policy-partial.json" >policy-partial.out 2>policy-partial.err
grep -qE '"suppressed": [1-9]' "$OUT/scan-policy-partial.json" || fail "partial policy suppressed == 0"
if grep -q '"failing": 0' "$OUT/scan-policy-partial.json"; then fail "partial policy should have failing findings"; fi
grep -q '^::error ' policy-partial.err || fail "policy scan annotations missing ::error lines"
grep -q '^::warning ' policy-partial.err || fail "policy scan annotations missing ::warning lines"
if grep -q 'title=trustgate ' policy-partial.err; then fail "allowed trustgate finding was annotated"; fi
ok "agentsec scan --policy: all ${TOTAL_FINDINGS} suppressed -> exit 0; partial allowlist -> exit 2 with annotations"

step "bundle integrity verification (agentsec verify)"
as verify "$BUNDLE" >verify.txt
grep -q 'verified 9/9 files against sbom.cdx.json' verify.txt || fail "agentsec verify failed: $(cat verify.txt)"
as verify "$BUNDLE" --json >verify.json
grep -q '"schema": "agentsec.verify/v1"' verify.json || fail "verify JSON schema missing"
grep -q '"ok": true' verify.json || fail "verify JSON ok != true"
grep -q '"failed": 0' verify.json || fail "verify JSON failed != 0"
ok "agentsec verify: 9/9 bundle files match sbom.cdx.json (SHA-256 + size)"

step "mcpmap offline plan (zero target requests)"
as mcpmap plan --scope mcpmap/scope.yaml --passive-fixture mcpmap/passive-fixture.json \
  --now "$NOW" --save-inventory mcpmap-inventory.json --out text >mcpmap-plan.txt
grep -q 'Requests: 0' mcpmap-plan.txt || fail "mcpmap plan sent requests"
grep -q 'Candidates: 10' mcpmap-plan.txt || fail "mcpmap expected 10 candidates"
grep -q 'Hosts: 2' mcpmap-plan.txt || fail "mcpmap expected 2 hosts"
[ -s mcpmap-inventory.json ] || fail "mcpmap inventory missing"
# The scope has active_probing: false, so --active must never probe.
as mcpmap scan --scope mcpmap/scope.yaml --passive-fixture mcpmap/passive-fixture.json \
  --active --plan-only --now "$NOW" >mcpmap-gate.txt
grep -q 'Requests: 0' mcpmap-gate.txt || fail "mcpmap active gate emitted requests"
ok "mcpmap plan: 2 hosts, 10 candidates, 0 requests; active gate held"

step "agent-preflight check (offline, zero execution)"
expect_exit 1 as agent-preflight check -path agent-preflight/risky -format text >ap-risky.txt
grep -q 'mcp/plaintext-secret' ap-risky.txt || fail "agent-preflight missed plaintext secret"
grep -q '4 finding(s): 1 error(s), 3 warning(s)' ap-risky.txt || fail "agent-preflight finding summary"
as agent-preflight check -path agent-preflight/risky -format json -fail-on none -output ap.json
grep -q '"rule_id": "mcp/plaintext-secret"' ap.json || fail "agent-preflight JSON report"
as agent-preflight check -path agent-preflight/clean -format text >ap-clean.txt
grep -q 'No findings.' ap-clean.txt || fail "agent-preflight flagged the clean config"
ok "agent-preflight: risky = 1 error + 3 warnings, clean = 0 findings"

step "preflight keycloak configuration"
as preflight check -path keycloak -adapter keycloak -format text -fail-on none >preflight.txt
grep -q 'keycloak/bootstrap-admin' preflight.txt || fail "preflight missed weak bootstrap admin"
grep -q '1 finding(s): 0 error(s), 1 warning(s)' preflight.txt || fail "preflight finding summary"
ok "preflight: weak Keycloak bootstrap password flagged"

step "trustgate CI-to-cloud trust audit"
expect_exit 2 as trustgate scan trustgate --repo acme/payments --context trustgate/context.json \
  --now "$NOW" --out text >trustgate.txt
grep -q 'TG-003' trustgate.txt || fail "trustgate missed TG-003"
grep -q 'TG-010' trustgate.txt || fail "trustgate missed TG-010"
grep -qE 'findings=[1-9][0-9]*' trustgate.txt || fail "trustgate reported no findings"
grep -qE '\(critical=[1-9]' trustgate.txt || fail "trustgate expected critical findings"
ok "trustgate: fork-PR admin path found (TG-003, TG-010); exit 2 propagated"

step "aig build, analyze and export"
as aig build --mcpmap mcpmap-inventory.json --agent-preflight ap.json \
  --generated-at "$NOW" -o snapshot.json 2>aig-build.txt
grep -qE '[0-9]+ nodes, [0-9]+ edges' aig-build.txt || fail "aig build summary"
as aig analyze snapshot.json --fail-on none --out text >aig.txt
grep -qE 'Nodes: [0-9]+' aig.txt || fail "aig analyze nodes"
grep -q 'No identity risk paths found.' aig.txt || fail "aig analyze unexpected findings"
as aig analyze "$SHARE/aig/examples/demo/snapshot.json" --fail-on none --out text >aig-demo.txt
grep -qE 'Findings: [1-9][0-9]*  \(critical [1-9]' aig-demo.txt || fail "aig demo findings"
grep -q 'AIG-001' aig-demo.txt || fail "aig demo missing AIG-001"
as aig export snapshot.json --format cypher --output snapshot.cypher
[ -s snapshot.cypher ] || fail "aig Cypher export empty"
ok "aig: built a snapshot from MCPMap + agent-preflight; demo snapshot produces critical findings"

step "agentir collect and verify"
as agentir collect --home "$SHARE/agentir/examples/demo/home" --case case-demo \
  --now 2026-12-17T00:00:00Z >collect.txt
grep -qE 'Artifacts: +[0-9]+' collect.txt || fail "agentir collect artifact count"
as agentir verify case-demo >verify.txt
grep -qE 'OK: [0-9]+/[0-9]+ artifacts verified; no unlisted evidence files' verify.txt || fail "agentir verify"
ok "agentir: artifacts hashed and verified"

step "preflight-detect fixture replay"
as preflight-detect test --rules "$SHARE/preflight-detect/rules" \
  --fixtures "$SHARE/preflight-detect/fixtures" --out text >pd-test.txt
grep -q 'All fixtures passed.' pd-test.txt || fail "preflight-detect fixture replay failed"
expect_exit 2 as preflight-detect scan "$SHARE/preflight-detect/fixtures/attacks/claude-credential-exfil.jsonl" \
  --rules "$SHARE/preflight-detect/rules" --fail-on high --out text >pd-attack.txt
grep -q 'PD-008' pd-attack.txt || fail "preflight-detect missed PD-008"
grep -qE 'Findings: [1-9][0-9]*' pd-attack.txt || fail "preflight-detect attack findings missing"
as preflight-detect scan "$SHARE/preflight-detect/fixtures/benign/claude-dev-workflow.jsonl" \
  --rules "$SHARE/preflight-detect/rules" --fail-on high --out text >pd-benign.txt
grep -q 'No findings.' pd-benign.txt || fail "preflight-detect flagged a benign fixture"
ok "preflight-detect: all fixtures pass; attack trace flagged (exit 2); benign = 0"

step "recipe: agentsec run catalog"
as run catalog catalog.json mcpmap-inventory.json snapshot.json ap.json >recipe-catalog.out 2>recipe-catalog.log
grep -q '\[1/2\] agentsec catalog import --catalog catalog.json mcpmap-inventory.json snapshot.json ap.json' recipe-catalog.log \
  || fail "catalog recipe import step not printed"
grep -q '\[2/2\] agentsec catalog stats --catalog catalog.json' recipe-catalog.log \
  || fail "catalog recipe stats step not printed"
grep -q 'Sources: 3' recipe-catalog.out || fail "catalog sources"
grep -qE 'Agents: [1-9][0-9]*' recipe-catalog.out || fail "catalog agents"
grep -qE 'MCP servers: [1-9][0-9]*' recipe-catalog.out || fail "catalog MCP servers"
# Re-importing the same artifacts must be idempotent.
as catalog import --catalog catalog.json mcpmap-inventory.json snapshot.json ap.json >/dev/null
as catalog stats --catalog catalog.json >restats.txt
grep -qE 'Agents: [1-9][0-9]*' restats.txt || fail "catalog re-import changed agent count"
grep -qE 'MCP servers: [1-9][0-9]*' restats.txt || fail "catalog re-import changed MCP count"
ok "catalog recipe: 3 sources merged into agents + MCP servers; re-import idempotent"

step "recipe: agentsec run pipeline (mcpmap plan -> aig build -> catalog import/stats)"
as run pipeline mcpmap/scope.yaml mcpmap/passive-fixture.json --out-dir pipeline-out >pipeline.out 2>pipeline.log
grep -q '\[1/4\] agentsec mcpmap plan --scope mcpmap/scope.yaml --save-inventory pipeline-out/mcpmap-inventory.json --passive-fixture mcpmap/passive-fixture.json' pipeline.log \
  || fail "pipeline step 1 not printed"
grep -q '\[2/4\] agentsec aig build --mcpmap pipeline-out/mcpmap-inventory.json -o pipeline-out/snapshot.json' pipeline.log \
  || fail "pipeline step 2 not printed"
grep -q '\[3/4\] agentsec catalog import --catalog pipeline-out/catalog.json pipeline-out/mcpmap-inventory.json pipeline-out/snapshot.json' pipeline.log \
  || fail "pipeline step 3 not printed"
grep -q '\[4/4\] agentsec catalog stats --catalog pipeline-out/catalog.json' pipeline.log \
  || fail "pipeline step 4 not printed"
grep -q 'Sources: 2' pipeline.out || fail "pipeline catalog stats sources != 2"
for f in pipeline-out/mcpmap-inventory.json pipeline-out/snapshot.json pipeline-out/catalog.json; do
  [ -s "$f" ] || fail "pipeline recipe did not write $f"
done
ok "pipeline recipe: mcpmap plan -> aig build -> catalog import + stats"

step "recipe: agentsec run incident"
as run incident case-demo --out-dir incident >recipe-incident.out 2>recipe-incident.log
grep -qE 'OK: [0-9]+/[0-9]+ artifacts verified' recipe-incident.out || fail "incident verify output"
grep -q '\[1/4\] agentsec agentir verify case-demo' recipe-incident.log || fail "incident step 1 not printed"
grep -q '\[4/4\] agentsec agentir analyze case-demo --fail-on none --out ocsf --output incident/findings.ocsf.json' recipe-incident.log \
  || fail "incident step 4 not printed"
for f in incident/report.json incident/timeline.jsonl incident/findings.ocsf.json; do
  [ -s "$f" ] || fail "incident recipe did not write $f"
done
ok "incident recipe: verify + JSON, JSONL timeline and OCSF findings written"

step "AgentIR report replayed by preflight-detect"
as preflight-detect scan incident/report.json --format agentir \
  --rules "$SHARE/preflight-detect/rules" --fail-on none --out text >pd-replay.txt
grep -qE 'Events: [1-9][0-9]*' pd-replay.txt || fail "AgentIR replay event count"
grep -q 'PD-008' pd-replay.txt || fail "AgentIR replay missed PD-008"
grep -qE 'Findings: [1-9][0-9]*' pd-replay.txt || fail "AgentIR replay findings"
ok "preflight-detect replayed the AgentIR report (events + findings parsed)"

step "recipe: agentsec run validate-preflight"
as run validate-preflight agent-preflight/clean catalog.json >recipe-vp.out 2>recipe-vp.log
grep -q '\[1/2\] agentsec agent-preflight check -path agent-preflight/clean' recipe-vp.log \
  || fail "validate-preflight step 1 not printed"
grep -q 'No findings.' recipe-vp.out || fail "validate-preflight clean output"
grep -q '\[2/2\] agentsec catalog stats --catalog catalog.json' recipe-vp.log \
  || fail "validate-preflight step 2 not printed"
grep -q 'Agents: 6' recipe-vp.out || fail "validate-preflight catalog stats"
ok "validate-preflight recipe: clean agent config + existing catalog stats"

step "exit codes and CLI errors"
expect_exit 1 as not-a-tool 2>unknown.txt
grep -q 'unknown command or tool' unknown.txt || fail "unknown tool message"
# A copied agentsec with no sibling tools and an empty PATH reports missing tools.
mkdir -p solo empty-bin
cp "$AS" solo/
SOLO="solo/$(basename "$AS")"
set +e
env AGENTSEC_BIN_DIR="$WORK/empty-bin" PATH="$WORK/empty-bin" "$SOLO" mcpmap doctor 2>missing.txt
got=$?
set -e
[ "$got" -eq 1 ] || fail "missing tool exit code = $got, want 1"
if ! grep -q 'not found (install it on PATH' missing.txt; then fail "missing tool message"; fi
# --bin-dir works before the subcommand and after it.
as --bin-dir "$(dirname "$AS")" version >/dev/null
as tools --bin-dir "$(dirname "$AS")" >/dev/null
ok "unknown tool + missing tool errors; --bin-dir accepted before and after the subcommand"

printf '\nsmoke-test: PASS (%d checks)\n' "$PASS"
