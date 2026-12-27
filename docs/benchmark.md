# Benchmark and evidence method

A reproducible, honest evidence pack for the Agent Security Stack. No invented numbers: run the commands and commit the outputs.

## Method

1. **Synthetic fixture replay (deterministic).** Every tool's `doctor` self-test proves its built-in rules fire on committed attack fixtures and stay quiet on benign fixtures. Commands:
   ```sh
   agentsec doctor --require-all --json
   # bundle smoke (18 checks), MCP smoke (33 checks), Action runner (6 scenarios)
   bash scripts/smoke-test.sh dist/bundle
   python3 scripts/mcp-smoke-test.py dist/bundle
   python3 scripts/action/test-action.py dist/bundle
   python3 scripts/mcp-sdk-test.py dist/bundle
   ```
2. **Demo repositories (intentionally risky).** `preflight-demo` (14 adapters) and `agent-preflight-demo` (risky agent/MCP config) are scanned by the AgentSec Action on every push; reports are uploaded as artifacts. These are synthetic by design, so counts are evidence of rule coverage, not of real-world precision.
3. **Self-scan.** Run `agentsec scan` on this repository (which contains the same synthetic fixtures) and on each tool repository, with and without policy/baseline:
   ```sh
   agentsec scan . --format json --output self-report.json --fail-on none
   agentsec baseline create . --output .agentsec/baseline-report.json
   agentsec scan . --baseline .agentsec/baseline-report.json --fail-on new
   agentsec baseline compare .
   ```
4. **Record, don't claim.** Save the JSON reports as artifacts (`*-report.json`, SARIF) and note tool versions (`agentsec version`, `agentsec tools --json`). Report exact counts and how many findings are intentional (fixtures) vs actionable. Never report "N real repos scanned" or "X% precision" unless you actually ran that corpus and can publish the corpus and labels.

## Current synthetic evidence (December 2026, from release verification)

- AgentSec bundle: **19-check smoke**, **33-check MCP smoke**, **6-scenario Action runner**, **14-check official MCP SDK conformance** — all pass on Ubuntu, Windows and macOS-15-intel.
- `preflight-detect`: 25 rules, 18 fixtures, 100% rule coverage (`coverage --min-coverage 100`), `mutate --cases 32` = 576 cases with 0 crashes/unstable/errors/regressions.
- `trustgate`: 13/13 doctor checks, `fork-pr-admin` demo produces TG-003 + TG-010 critical findings; baseline re-run exits 0.
- `agent-identity-graph`: 11/11 queries, demo snapshot 44 nodes / 56 edges, 42 findings (13 critical, 18 high, 11 medium) incl. 20 `AIG-011` unused grants; `aig least-privilege` emits 21 proposals; deterministic `aig diff` with no drift.
- `agentir`: 14/14 coverage, demo 11 artifacts, 48 events, 6 sessions, 26 findings; merge of two verified cases re-verifies cleanly.
- `mcpmap`: 10/10 rules, offline plan 2 hosts / 10 candidates / 0 requests; `mcpmap audit verify` catches tampering; `--require-signature` fails before any target traffic.
- `agent-catalog`: doctor OK with 28 assertions (AI-BOM import, expiry, 2-of-3 threshold verification, rotation, federation, webhook retry).
- Nightly [stack-e2e](https://github.com/Amirhosseing/agentsec/actions/workflows/stack-e2e.yml) builds all eight tools from `main`, runs the bundle/MCP/Action tests and scans both demo repos (last dispatched run: success).

## What this does not show

- No real-world false-positive rate, no production coverage claims, no external adoption stats.
- `mcpmap` has never been run against arbitrary internet hosts in CI (by design: passive fixtures only; active probing requires explicit authorized scope).
- Cloud live collectors (`trustgate`/`aig` AWS/GCP/Azure) are tested against `httptest` fixtures, not against live cloud accounts.
