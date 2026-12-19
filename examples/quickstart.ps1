# AgentSec end-to-end example for Windows PowerShell (offline and synthetic).
#
# Usage: .\examples\quickstart.ps1 [-BundleDir <dir>]
#
#   -BundleDir  directory containing agentsec.exe, the eight tool binaries and
#               share/ (an extracted release archive or dist\bundle). When
#               omitted, agentsec.exe / agentsec is located on PATH and its
#               sibling share/ directory is used.
#
# The demo uses only reserved demo.test / acme synthetic fixtures from
# examples\fixtures plus the self-test data shipped in share/. Nothing is
# downloaded and no network requests are made. All work happens in a temporary
# directory that is removed on exit.
param([string]$BundleDir = "")

$ErrorActionPreference = "Stop"
if (Get-Variable PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
  $PSNativeCommandUseErrorActionPreference = $false
}

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Fix = Join-Path $Here "fixtures"

if ($BundleDir -ne "") {
  $bundle = (Resolve-Path -LiteralPath $BundleDir).Path
  $candidate = @((Join-Path $bundle "agentsec.exe"), (Join-Path $bundle "agentsec")) |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
  if (-not $candidate) { throw "quickstart: no agentsec binary in $BundleDir" }
  $As = $candidate
} else {
  $cmd = Get-Command agentsec.exe, agentsec -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $cmd) { throw "quickstart: agentsec not found on PATH; pass -BundleDir" }
  $As = $cmd.Source
}
$Share = Join-Path (Split-Path -Parent $As) "share"
if (-not (Test-Path -LiteralPath $Share -PathType Container)) {
  throw "quickstart: share\ not found beside agentsec ($Share); pass an extracted release bundle directory"
}

$Work = Join-Path ([IO.Path]::GetTempPath()) ("agentsec-quickstart-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $Work | Out-Null
try {
  Get-ChildItem -LiteralPath $Fix -Force | Copy-Item -Destination $Work -Recurse -Force
  Push-Location $Work

  $Now = "2026-12-19T00:00:00Z"
  $Rules = Join-Path $Share "preflight-detect\rules"
  $Fixtures = Join-Path $Share "preflight-detect\fixtures"
  $DemoHome = Join-Path $Share "agentir\examples\demo\home"
  $DemoSnapshot = Join-Path $Share "aig\examples\demo\snapshot.json"

  # Run one command through agentsec and fail the script if it exits non-zero.
  function Invoke-Checked {
    param([string]$Label, [string[]]$CommandArgs)
    & $As @CommandArgs
    if ($LASTEXITCODE -ne 0) { throw "agentsec $Label exited with $LASTEXITCODE" }
  }

  Write-Host "### 1. Discover the bundled tools"
  Invoke-Checked "tools" @("tools")

  Write-Host "`n### 2. Run every tool's offline doctor self-test"
  Invoke-Checked "doctor" @("doctor", "--require-all")

  Write-Host "`n### 3. mcpmap: offline plan for the synthetic demo.test scope (zero requests)"
  Invoke-Checked "mcpmap plan" @("mcpmap", "plan", "--scope", "mcpmap\scope.yaml",
    "--passive-fixture", "mcpmap\passive-fixture.json", "--now", $Now,
    "--save-inventory", "mcpmap-inventory.json", "--out", "text")

  Write-Host "`n### 4. agent-preflight: risky MCP config (literal secret, unpinned npx, plain HTTP)"
  & $As agent-preflight check -path agent-preflight\risky -format text
  Write-Host "-> exit code $LASTEXITCODE (1 = error-level finding, expected)"
  # The JSON report is reused by aig and the catalog recipe below.
  Invoke-Checked "agent-preflight check" @("agent-preflight", "check", "-path", "agent-preflight\risky",
    "-format", "json", "-fail-on", "none", "-output", "agent-preflight-report.json")

  Write-Host "`n### 5. preflight: weak Keycloak bootstrap password"
  Invoke-Checked "preflight check" @("preflight", "check", "-path", "keycloak", "-adapter", "keycloak",
    "-format", "text", "-fail-on", "none")

  Write-Host "`n### 6. trustgate: pull_request_target workflow reaching an admin AWS role"
  & $As trustgate scan trustgate --repo acme/payments --context trustgate\context.json --now $Now --out text
  Write-Host "-> exit code $LASTEXITCODE (2 = critical findings, expected)"

  Write-Host "`n### 7. aig: build a snapshot from the MCPMap inventory + agent-preflight report"
  Invoke-Checked "aig build" @("aig", "build", "--mcpmap", "mcpmap-inventory.json",
    "--agent-preflight", "agent-preflight-report.json", "--generated-at", $Now, "-o", "snapshot.json")
  Invoke-Checked "aig analyze" @("aig", "analyze", "snapshot.json", "--fail-on", "none", "--out", "text")
  Write-Host "-- bundled demo snapshot (summary) --"
  Invoke-Checked "aig analyze demo" @("aig", "analyze", $DemoSnapshot, "--fail-on", "none",
    "--out", "text", "--output", "aig-demo.txt")
  Get-Content aig-demo.txt -TotalCount 4

  Write-Host "`n### 8. agentsec run catalog: merge MCPMap + AIG + agent-preflight into one catalog"
  Invoke-Checked "run catalog" @("run", "catalog", "catalog.json", "mcpmap-inventory.json",
    "snapshot.json", "agent-preflight-report.json")

  Write-Host "`n### 9. agentir: collect the synthetic demo home, then run the incident recipe"
  Invoke-Checked "agentir collect" @("agentir", "collect", "--home", $DemoHome, "--case", "case-demo",
    "--now", "2026-12-17T00:00:00Z")
  Invoke-Checked "run incident" @("run", "incident", "case-demo", "--out-dir", "incident")
  Get-ChildItem incident | Select-Object Name, Length | Format-Table -AutoSize | Out-String | Write-Host

  Write-Host "`n### 10. preflight-detect: replay bundled fixtures and the AgentIR report"
  Invoke-Checked "preflight-detect test" @("preflight-detect", "test", "--rules", $Rules,
    "--fixtures", $Fixtures, "--out", "text", "-output", "pd-test.txt")
  Get-Content pd-test.txt -Tail 2
  & $As preflight-detect scan (Join-Path $Fixtures "attacks\claude-credential-exfil.jsonl") --rules $Rules --fail-on high --out text
  Write-Host "-> exit code $LASTEXITCODE (2 = high findings, expected)"
  Invoke-Checked "preflight-detect scan" @("preflight-detect", "scan", "incident\report.json",
    "--format", "agentir", "--rules", $Rules, "--fail-on", "none", "--out", "text", "-output", "pd-replay.txt")
  Get-Content pd-replay.txt -TotalCount 5

  Write-Host "`n### 11. agentsec run validate-preflight: clean agent config + catalog stats"
  Invoke-Checked "run validate-preflight" @("run", "validate-preflight", "agent-preflight\clean", "catalog.json")

  Write-Host "`nquickstart: done"
} finally {
  Pop-Location
  Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
}
