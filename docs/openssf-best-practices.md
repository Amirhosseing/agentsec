# OpenSSF Best Practices evidence

Status: **self-assessment not submitted yet**. The project has not been awarded an OpenSSF Best Practices badge. This page maps the criteria to repository evidence so the maintainer can complete the public self-assessment at <https://www.bestpractices.dev/> without overstating compliance.

| Criterion | Evidence / status |
|---|---|
| Public website and documentation | [README](../README.md), [docs/](.), and GitHub Pages. |
| FLOSS license | [LICENSE](../LICENSE) — Apache-2.0. |
| HTTPS project sites | GitHub and GitHub Pages use HTTPS. |
| Installation and usage documentation | README, [distribution](distribution.md), and [web](web.md) guides. |
| Public version control and releases | GitHub repository, semantic version tags, signed release archives, and [CHANGELOG](../CHANGELOG.md). |
| Bug reports and security reporting | Issue templates and [SECURITY.md](../SECURITY.md), including a private advisory link and response targets. |
| Build from source | [scripts/build-release.sh](../scripts/build-release.sh) and the release workflow. |
| Compiler warnings and lint | `go vet`, `staticcheck`, `govulncheck`, and syntax checks in CI. |
| Static analysis | CodeQL and `govulncheck`. |
| Automated tests and CI | Go tests, bundle smoke tests, MCP smoke tests, official SDK conformance, fuzz tests, and CI on Ubuntu, Windows, and macOS. |
| Dynamic analysis | Go race detector and bounded fuzz runs. |
| Cryptographic practices | Go standard library, TLS 1.2+, keyless Sigstore signing, and SHA-256 release checksums. |
| Signed releases | Cosign bundles and GitHub build provenance; provenance files are being added to release assets. |
| Security review | Not completed by an independent reviewer. |
| Statement/branch coverage | Not yet measured and published. |
| Accessibility | Not assessed for the web GUI. |
| Bus factor and continuity | Currently one primary maintainer; silver-level bus-factor and continuity criteria are not met. |
| Governance | [CODEOWNERS](../.github/CODEOWNERS), [CONTRIBUTING](../CONTRIBUTING.md), and [SECURITY.md](../SECURITY.md). |

Passing-level self-certification should only be submitted after each criterion is checked against the current repository. Silver and gold levels require additional evidence, including broader review, coverage, continuity, and reproducibility practices.
