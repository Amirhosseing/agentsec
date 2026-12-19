# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes (alpha) |
| < 0.1 | No |

AgentSec is alpha software. Fixes are applied to the latest release and `main`.

## Reporting a vulnerability

Please **do not open a public issue** for security vulnerabilities.

Use GitHub's private vulnerability reporting for this repository (**Security → Advisories → Report a vulnerability**). If unavailable, contact the maintainer through the GitHub profile linked in the repository sidebar.

Include:

- Affected version/commit and OS.
- Vulnerability description and impact.
- Minimal reproduction using fake helper binaries, synthetic paths and temp directories (no real inventories, configs, credentials or customer data).
- Whether the issue affects tool resolution, passthrough/argument handling, recipe execution, doctor aggregation, bundle packaging, release checksums or CI.

You can expect acknowledgment within a few days and a coordinated disclosure timeline after triage.

## In scope

- Command injection, shell invocation or argument injection through `agentsec <tool> ...`, aliases, recipes or binary resolution.
- Resolving an unintended executable (for example PATH hijacking beyond documented precedence, wrong OS extension handling, `AGENTSEC_BIN_DIR` surprises).
- Swallowing, altering or misreporting a tool's exit code or streams; recipes hiding commands or bypassing tool authorization gates.
- `doctor` marking failures as OK or skipping required tools with `--require-all`.
- Bundle assembly errors: wrong/missing binaries, checksum mismatches, release workflow supply-chain issues.
- Denial of service or panics from malformed CLI args/JSON outputs of child tools.

## Out of scope

- Vulnerabilities in the individual tools themselves (report to that tool's repository).
- Documented limitations (launcher rather than code merge; pinned versions; no signed bundle metadata yet; missing Windows arm64 bundle).
- Attacks requiring the operator to intentionally set `AGENTSEC_BIN_DIR` to an attacker-controlled directory.

## Safe harbor

We will not pursue legal action against researchers who make a good-faith effort to avoid privacy violations, service interruption and unauthorized target traffic while testing this project. Use only fake binaries, synthetic fixtures and temp directories.
