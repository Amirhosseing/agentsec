# Security scan evidence

The [security scan workflow](../.github/workflows/security-scan.yml) runs on pull requests, pushes to `main`, weekly, and on demand. It records:

- `govulncheck ./...` — Go module and call-graph vulnerability scanning;
- `go vet ./...` — static Go checks;
- `go test -count=1 ./...` — the full unit and CLI test suite.

Raw outputs are uploaded as the `security-scan-report` workflow artifact. See the [workflow run history](https://github.com/Amirhosseing/agentsec/actions/workflows/security-scan.yml) for the latest result.

This is a Go-focused vulnerability and regression check. It does not cover MCP-specific prompt injection, tool poisoning, or unsafe tool descriptions. An independent MCP-specific scan report is not published yet; directory listings such as M8ven, Glama and PulseMCP are discovery aids, not security certifications.
