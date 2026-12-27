# The Agent Security Stack

Eight offline, read-only-by-default Go tools for the full lifecycle of an AI-agent security incident — plus a unified CLI/bundle (`agentsec`), MCP server, web GUI and GitHub Action.

| Layer | Tool | What it answers | Links |
|---|---|---|---|
| **Prevent (self-hosted config)** | [preflight](https://github.com/Amirhosseing/preflight) | Will this self-hosted security stack start and run securely? 14 adapters, 121 checks | [docs](https://amirhosseing.github.io/preflight/) · [Marketplace](https://github.com/marketplace/actions/preflight-security-config) |
| **Prevent (agents)** | [agent-preflight](https://github.com/Amirhosseing/agent-preflight) | Is this AI-coding-agent/MCP configuration safe before anything runs? 20 rules | [docs](https://amirhosseing.github.io/agent-preflight/) · [Marketplace](https://github.com/marketplace/actions/agent-preflight-security) |
| **Prevent (CI → cloud)** | [trustgate](https://github.com/Amirhosseing/trustgate) | Which workflow can assume which AWS role — and what is the least-privilege fix? | README · [JSON Schema](https://github.com/Amirhosseing/trustgate/blob/main/schemas/) |
| **Detect** | [preflight-detect](https://github.com/Amirhosseing/preflight-detect) | Do these normalized agent traces match tested detections? 25 rules, 100% fixture coverage, live OTLP receiver | README · [JSON Schema](https://github.com/Amirhosseing/preflight-detect/blob/main/schemas/) |
| **Map identity** | [agent-identity-graph](https://github.com/Amirhosseing/agent-identity-graph) | How can an agent or credential reach admin, secrets or production? 11 path queries, least-privilege Terraform proposals | README · [JSON Schema](https://github.com/Amirhosseing/agent-identity-graph/blob/main/schemas/) |
| **Respond** | [agentir](https://github.com/Amirhosseing/agentir) | What did the agent actually do, and is the evidence intact? 14 detections, hashed custody vault, multi-machine merge | README · [JSON Schema](https://github.com/Amirhosseing/agentir/blob/main/schemas/) |
| **External ASM** | [mcpmap](https://github.com/Amirhosseing/mcpmap) | What MCP, A2A and OAuth endpoints exist outside, within authorized scope? Hash-chained audit log | README · [JSON Schema](https://github.com/Amirhosseing/mcpmap/blob/main/schemas/) |
| **Catalog** | [agent-catalog](https://github.com/Amirhosseing/agent-catalog) | Which agents, MCP servers and skills do we have, merged across artifacts? Read-only server, Ed25519 signing, expiry alerts | README · [JSON Schema](https://github.com/Amirhosseing/agent-catalog/blob/main/schemas/) |
| **Unified CLI** | [agentsec](https://github.com/Amirhosseing/agentsec) | One CLI/bundle/MCP server/web GUI/GitHub Action for all eight | [policy](policy.md) · [code scanning](code-scanning.md) · [distribution](distribution.md) · [JSON Schema](https://github.com/Amirhosseing/agentsec/blob/main/schemas/) |

## The incident lifecycle

1. **Before running an agent** — `agent-preflight` checks local agent/MCP configuration without executing anything; `preflight` does the same for self-hosted security services.
2. **Before trusting CI** — `trustgate` joins GitHub Actions workflows with Terraform/CloudFormation IAM, proving workflow → subject → role reachability and generating least-privilege fixes.
3. **At runtime or during review** — `preflight-detect` replays attack/benign agent traces against tested detections (and can receive live OTLP JSON telemetry).
4. **During investigation** — `agent-identity-graph` maps agents → credentials → roles → resources into a blast-radius graph with unused-grant analysis, drift and least-privilege proposals.
5. **When something happens** — `agentir collect` hashes evidence into a custody vault, `verify` fails closed on tampering, `analyze` reconstructs a cross-harness timeline with 14 detections.
6. **Outside the perimeter** — `mcpmap` discovers external MCP/A2A/OAuth endpoints with passive-first, authorization-gated probing and a hash-chained audit log.
7. **Across artifacts** — `agent-catalog` merges MCPMap inventories, AIG snapshots, agent-preflight reports, AgentIR manifests and CycloneDX AI-BOMs into one registry with signing, expiry attestations and federation.
8. **Run all of it** — `agentsec` bundles the eight binaries with one versioned CLI, `agentsec scan` (merged JSON/SARIF, policy, baseline, annotations), MCP server, web GUI, Docker image and GitHub Action.

## Install

```sh
brew tap Amirhosseing/agentsec https://github.com/Amirhosseing/agentsec && brew install agentsec
scoop bucket add agentsec https://github.com/Amirhosseing/agentsec && scoop install agentsec
docker pull ghcr.io/amirhosseing/agentsec:0.9.0
# or download a release archive for your OS/arch and run `agentsec doctor --require-all`
```

Every tool ships its own Homebrew/Scoop manifests in-repo (`brew tap Amirhosseing/<tool>`, `scoop bucket add <tool>`), CycloneDX SBOMs, keyless cosign signatures, build-provenance attestations, a published JSON Schema validated in CI, and CodeQL/OpenSSF Scorecard workflows.

```sh
agentsec init .                     # scaffold .agentsec config, tokens, policy, baseline workflow
agentsec scan .                     # unified offline scan (JSON + SARIF + annotations)
agentsec scan . --baseline .agentsec/baseline-report.json --fail-on new
agentsec baseline create .          # refresh the baseline
agentsec baseline status            # expiry / finding counts
agentsec tui                        # terminal dashboard (tools, doctor, scan, policy)
agentsec web                        # offline web GUI with policy triage, baseline management and job diffs
```

## CI

- **Per repo:** tests on Ubuntu/Windows/macOS-15-intel, `go vet`, staticcheck, `govulncheck`, fuzz targets, demo jobs, CodeQL, OpenSSF Scorecard, Dependabot, package-manager validation workflows.
- **Cross-repo:** [stack-e2e](https://github.com/Amirhosseing/agentsec/actions/workflows/stack-e2e.yml) nightly builds all eight tools from `main`, assembles a bundle, runs the smoke/MCP/action tests and scans both demo repositories.
- **Demos:** [preflight-demo](https://github.com/Amirhosseing/preflight-demo) and [agent-preflight-demo](https://github.com/Amirhosseing/agent-preflight-demo) run the AgentSec scan Action with SARIF upload, baseline artifacts and sticky PR comments.
- **Release integrity:** SBOM per archive, cosign keyless signatures, GitHub build-provenance attestations, pre-publish verification of both.

## Reference docs

- [Policy-as-code (`agentsec.policy/v1`)](policy.md) — per-path thresholds, allow/override waivers with owner + expiry.
- [Code scanning, baselines and PR triage](code-scanning.md) — baseline artifact flow, annotations, matrix jobs, alert triage.
- [Distribution and verification](distribution.md) — install, cosign/attestation verification, MCP Registry and Marketplace publishing.
- [Web GUI and Docker](web.md) — GUI/API, roles, TLS, uploads, triage, job history.
- [Comparisons](../trustgate/docs/comparison.md) and per-tool `docs/comparison.md` — what each tool does and does not replace.

## Schema registry

Machine-readable contracts for the cross-tool artifacts (draft 2020-12, validated in each repo's CI):

| Document | Schema file |
|---|---|
| `agentsec.report/v1` | [schemas/agentsec.report.v1.schema.json](https://github.com/Amirhosseing/agentsec/blob/main/schemas/agentsec.report.v1.schema.json) |
| `agentsec.policy/v1` | [docs/policy.md](policy.md) |
| `agentsec.report.diff/v1` | [internal/scan/diff.go](https://github.com/Amirhosseing/agentsec/blob/main/internal/scan/diff.go) |
| `trustgate.report/v1` | [trustgate/schemas/](https://github.com/Amirhosseing/trustgate/tree/main/schemas) |
| `preflight-detect.report/v1` | [preflight-detect/schemas/](https://github.com/Amirhosseing/preflight-detect/tree/main/schemas) |
| `agent-identity-graph/v1` | [agent-identity-graph/schemas/](https://github.com/Amirhosseing/agent-identity-graph/tree/main/schemas) |
| `agentir.report/v1` | [agentir/schemas/](https://github.com/Amirhosseing/agentir/tree/main/schemas) |
| `mcpmap.inventory/v1` | [mcpmap/schemas/](https://github.com/Amirhosseing/mcpmap/tree/main/schemas) |
| `agent-catalog/v1` | [agent-catalog/schemas/](https://github.com/Amirhosseing/agent-catalog/tree/main/schemas) |

## Honesty / limits

These tools are not an EDR, cloud CSPM or replacement for zizmor, IAM Access Analyzer, Sigma or a full DFIR platform. Heuristic detections and path queries are investigative leads; the synthetic fixtures prove rule behavior, not real-world coverage. `mcpmap` active probing requires an authorized scope and is read-only; AgentSec's MCP server and web GUI are allowlisted tool surfaces with path confinement, not an OS sandbox. See each repository's limits and threat model, and [docs/benchmark.md](benchmark.md) for the reproducible evidence method.
