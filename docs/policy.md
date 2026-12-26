# Scan policy-as-code (`agentsec.policy/v1`)

`agentsec scan --policy FILE` reads a small YAML (or JSON) policy file that lets you:

- change the default **fail-on threshold**,
- set **per-path thresholds** (for example: fail on `critical` only under `examples/**`),
- **allow** (suppress) matching findings, or **override their severity** — always with an **owner** and an **expiry date**.

Everything stays offline and dependency-free: policies are parsed by AgentSec's own strict YAML-subset parser, validated before any scanner runs, and recorded in the scan report.

```sh
agentsec scan . --policy .agentsec/policy.yml
agentsec scan . --policy .agentsec/policy.yml --format json --output report.json --sarif-output agentsec.sarif
agentsec init .          # scaffolds .agentsec/policy.yml and a workflow that uses it
```

The same policy is available from the MCP server (`agentsec_scan` argument `policy`), the GitHub Action (`policy-file` input) and the web GUI **Policy & triage** panel.

## Example

```yaml
# .agentsec/policy.yml
version: agentsec.policy/v1
fail_on: high

# Per-path thresholds (first matching entry wins).
paths:
  - pattern: "examples/**"
    fail_on: critical
  - pattern: "fixtures/**"
    fail_on: none

# Allowlist / severity overrides. Each rule needs an owner and an expiry date.
rules:
  - id: demo-secret
    owner: security@example.com
    expires: 2027-06-30
    reason: "Synthetic fixture; not a real credential"
    tool: agent-preflight
    rule_id: "mcp/plaintext-secret"
    path: "examples/**"
  - id: downgrade-trustgate-demo
    owner: platform-team
    expires: 2027-01-15
    tool: trustgate
    rule_id: "TG-00?"
    severity: low
```

## File format

Policies are YAML using a **strict, documented subset** so AgentSec stays dependency-free (a JSON object starting with `{` is accepted too):

- block mappings (`key: value` or `key:` followed by an indented block), block sequences (`- value` / `- key: value`), plain / single-quoted / double-quoted scalars and flat flow lists (`[a, b]`);
- comments start with `#` outside quotes;
- **rejected with a line number:** tabs for indentation, anchors/aliases/tags (`&`, `*`, `!`), block scalars (`|`, `>`), flow mappings (`{a: b}`), nested flow collections, multi-document streams (`---`), duplicate keys and unknown fields.

Size and entry limits: 1 MiB per file, at most 200 `rules` and 100 `paths`.

### Top-level fields

| Field | Required | Description |
|---|---|---|
| `version` | yes | Must be `agentsec.policy/v1`. |
| `fail_on` | no | Default threshold: `critical`, `high`, `medium`, `low`, `info` or `none`. When omitted the built-in default is `high`. An explicit `--fail-on` overrides it (and all path thresholds). |
| `paths` | no | List of per-path threshold rules (see below). |
| `rules` | no | List of allowlist / severity-override rules (see below). |

### `paths[]` — per-path thresholds

| Field | Required | Description |
|---|---|---|
| `pattern` | yes | Workspace-relative glob (`**`, `*`, `?`). Must be relative, must not contain `.` or `..` segments or backslashes. |
| `fail_on` | yes | Threshold for findings matching this entry (`critical` … `none`). |
| `tools` | no | Restrict the entry to these scanners: `agent-preflight`, `preflight`, `trustgate`, `preflight-detect`, `aig`. |

Semantics:

- Entries are evaluated **in declaration order; the first matching entry wins** for each finding.
- A finding matches when its workspace-relative `file` matches `pattern` and its scanner is in `tools` (all scanners when `tools` is empty).
- Findings **without a file path** never match path-scoped entries, except `pattern: "**"` with a non-empty `tools` filter (a tool-wide threshold).
- Global threshold resolution for a finding: explicit `--fail-on` (if given on the command line / MCP call) → first matching `paths[]` entry → policy `fail_on` → built-in `high`.

### `rules[]` — allowlist and severity overrides

| Field | Required | Description |
|---|---|---|
| `id` | yes | Unique rule id: `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`. |
| `owner` | yes | Team or person accountable for the exception. |
| `expires` | yes | `YYYY-MM-DD`, **inclusive**, evaluated in UTC. An expired rule is ignored and reported. |
| `reason` | no | Why the exception is acceptable. |
| `tool` | no | Scanner name (exact match, case-insensitive). |
| `rule_id` | no | Scanner rule id pattern; `*` matches any run of characters, `?` one character (for example `mcp/*`, `TG-00?`). |
| `path` | no | Workspace-relative path glob (`examples/**`). |
| `severity` | no | When set, matching findings get this severity (`critical` … `info`) instead of being suppressed: a **severity override**. |

Semantics:

- At least one of `tool`, `rule_id` or `path` is required; all declared matchers must match (logical AND).
- Rules are evaluated **in declaration order; the first active matching rule wins**.
- `severity` empty → **allow** (the finding is suppressed: it no longer counts toward the exit code, gets a SARIF suppression, and is omitted from annotations).
- `severity` set → **override**: the finding keeps its place in the report, takes the new severity everywhere (summary counts, max severity, thresholds, SARIF level), and records the original severity.
- **Expiry:** a rule with `expires` before today's UTC date is ignored. Expired rule ids are listed in `report.policy.expired`, a warning is added to `report.policy.warnings`, printed in text output and logged as a progress line. Expired rules are never applied, so findings they used to cover fail again.

## What changes in the report

Reports keep schema `agentsec.report/v1`; policy fields are additive (see [`schemas/agentsec.report.v1.schema.json`](../schemas/agentsec.report.v1.schema.json)):

- Top-level `policy`: `{file, version, rules, path_rules, suppressed, overridden, expired[], warnings?}`. `file` is relative to the scan root when the policy is inside it.
- Each finding gains:
  - `fails: true` when the finding makes the scan exit 2 (not allowed; new when a baseline is used; at or above its effective threshold),
  - `policy: {rule_id, action: "allow"|"override", owner, reason?, expires, original_severity?}` when a rule matched.
- `summary` gains `suppressed`, `overridden` and `failing`. Severity counts use effective severities and include suppressed findings (so `findings == critical + high + medium + low + info` still holds); `max_severity` ignores suppressed findings.
- With `--baseline`, `baseline.new_*` counters and `new_max_severity` ignore allowed findings.
- **Exit code:** `1` if a scanner errored / no scanner ran; `2` if any finding has `fails: true`; otherwise `0`.
- **SARIF 2.1.0:** allowed findings get an external `suppressions` entry (`allowed by policy rule <id> (owner <owner>, expires <date>)`) and `properties.policy`; overridden findings keep their effective `level`, with `properties.originalSeverity`; run `properties.policy` carries the summary.
- **GitHub annotations:** allowed findings are skipped; failing findings become `::error` and other non-suppressed findings of severity `medium` or higher become `::warning` (see [code-scanning.md](code-scanning.md)).
- **Text output:** adds a `policy:` line, `policy warning:` lines for expired rules, `[allowed:<id>]` / `[policy:<id> <old>-><new>]` markers on findings, and `suppressed/overridden/failing` counts.

## Validation errors

A policy that fails to parse or validate is a setup error: the scan exits `1` **before any scanner runs**. Typical messages: missing `version`, unknown field, duplicate rule id, missing `owner`/`expires`, invalid date, invalid `fail_on`/`severity`, unknown tool, pattern containing `..` or an absolute path.

## Web GUI triage

The web GUI's **Policy & triage** panel reads and edits `.agentsec/policy.yml` through the API:

| Endpoint | Method | Description |
|---|---|---|
| `/api/policy` | `GET` | Policy state: `exists`, `valid`, `policy`, `rules` (with `active`), `expired`, `writable`. |
| `/api/policy/waivers` | `POST` | Add a waiver: `{tool?, rule_id?, path?, owner, reason?, expires, severity?, id?}`. Creates `.agentsec/policy.yml` if missing; writes canonical YAML atomically. |
| `/api/policy/waivers/{id}` | `DELETE` | Remove a waiver by id. |

Both write endpoints require an **operator** token (viewer tokens are rejected with `403`), are refused in `--read-only` mode, and are recorded in the audit log (`policy_waiver_add` / `policy_waiver_remove`) when `--audit-log` is configured. Use the same panel to compare two finished scan jobs side by side (`GET /api/jobs/{id}/diff?against={otherId}`, UI: **Compare jobs**): new, fixed, unchanged and changed (severity or policy) findings are listed.

## Limits

- Rules cannot be shared across files (no `include`), and the YAML subset has no anchors or multi-line strings.
- Patterns are case-sensitive and apply to workspace-relative POSIX paths only.
- Policy evaluation is deterministic per finding; there are no time windows, per-owner budgets or approval workflows beyond owner/expiry metadata.
- `agentsec verify` does not evaluate policies; `--fail-on` on the command line always overrides policy thresholds, including `paths[]`.
