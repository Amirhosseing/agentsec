## Summary

<!-- What and why. Small, focused changes. -->

## Safety invariants checked

- [ ] Offline / no shell / passthrough args and exit codes preserved
- [ ] No real credentials or customer data in fixtures (synthetic only)
- [ ] Docs updated (README/docs/policy/code-scanning/distribution as relevant)
- [ ] Schema/version/changelog updated when the contract changes

## Verification

- [ ] `gofmt -l cmd internal`
- [ ] `go vet ./...`
- [ ] `go test ./...`
- [ ] `node --check internal/webui/static/app.js` (if UI changed)
- [ ] `python -m py_compile` on changed Python scripts
- [ ] Bundle smoke / MCP smoke / Action tests when behavior changed

## Links

Related issue / tool repo release notes:
