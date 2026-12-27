#!/usr/bin/env python3
"""Refresh Homebrew, Scoop and winget manifests from a release checksums.txt.

Usage:
  python3 scripts/update_packaging.py --version X.Y.Z --checksums FILE [--repo DIR]

The manifests live in this repository (so the repo doubles as a Homebrew tap
and a Scoop bucket):

  Formula/agentsec.rb                        brew tap Amirhosseing/agentsec https://github.com/Amirhosseing/agentsec
  bucket/agentsec.json                       scoop bucket add agentsec https://github.com/Amirhosseing/agentsec
  packaging/winget/Amirhosseing.Agentsec.yaml  winget manifest (submission via winget-pkgs is manual)

The release workflow runs this script after publishing a release and commits
any changes back to main. Output is deterministic, so a re-run is a no-op.
"""
import argparse
import json
import os
import re
import sys

REPO = "Amirhosseing/agentsec"
TOOL = "agentsec"
DESCRIPTION = "Unified CLI, bundle and MCP server for the Agent Security Stack"
LICENSE = "Apache-2.0"
TOOLS = ["agentsec", "mcpmap", "aig", "agentir", "trustgate", "preflight-detect", "agent-preflight", "preflight", "agent-catalog"]
TARGETS = [
    ("darwin", "arm64"),
    ("darwin", "amd64"),
    ("linux", "arm64"),
    ("linux", "amd64"),
    ("windows", "amd64"),
]


def parse_checksums(text):
    sums = {}
    for line in text.splitlines():
        m = re.match(r"^([0-9a-f]{64})\s+\*?(.+?)\s*$", line.strip())
        if m:
            sums[os.path.basename(m.group(2))] = m.group(1)
    return sums


def archive_name(version, goos, goarch):
    ext = "zip" if goos == "windows" else "tar.gz"
    return f"{TOOL}_{version}_{goos}_{goarch}.{ext}"


def release_url(version, name):
    return f"https://github.com/{REPO}/releases/download/v{version}/{name}"


def render_formula(version, sums):
    def block(goos, indent="    "):
        lines = []
        for arch, cond in (("arm64", "Hardware::CPU.arm?"), ("amd64", "else")):
            key = "if" if arch == "arm64" else "else"
            name = archive_name(version, goos, arch)
            lines.append(f"{indent}{key} {cond}" if arch == "arm64" else f"{indent}else")
            lines.append(f'{indent}  url "{release_url(version, name)}"')
            lines.append(f'{indent}  sha256 "{sums[name]}"')
        lines.append(f"{indent}end")
        return "\n".join(lines)

    return f'''class Agentsec < Formula
  desc "{DESCRIPTION}"
  homepage "https://github.com/{REPO}"
  version "{version}"
  license "{LICENSE}"

  on_macos do
{block("darwin")}
  end

  on_linux do
{block("linux")}
  end

  def install
    # Homebrew strips the archive's single top-level directory during staging.
    %w[agentsec mcpmap aig agentir trustgate preflight-detect agent-preflight preflight agent-catalog].each do |tool|
      bin.install tool => tool
    end
    # CI stages a source-built bundle in libexec to test the checkout rather
    # than the older launcher in the published release archive. End-user
    # installs use the release's top-level bin/ and share/ directories.
    if File.exist?(libexec/"bin/agentsec")
      bin.install Dir[libexec/"bin/*"].select {{ |path| File.file?(path) && File.executable?(path) }}
      bin.install_symlink libexec/"share" => "share"
    else
      bin.install "share"
    end
  end

  test do
    assert_match "agentsec {version}", shell_output("#{{bin}}/agentsec version")
  end
end
'''


def render_scoop(version, sums):
    name = archive_name(version, "windows", "amd64")
    doc = {
        "version": version,
        "description": DESCRIPTION,
        "homepage": f"https://github.com/{REPO}",
        "license": LICENSE,
        "architecture": {
            "64bit": {
                "url": release_url(version, name),
                "hash": sums[name],
                "extract_dir": f"{TOOL}_{version}_windows_amd64",
            }
        },
        "bin": [t + ".exe" for t in TOOLS],
        "checkver": {"github": f"https://github.com/{REPO}"},
        "autoupdate": {
            "architecture": {
                "64bit": {
                    "url": f"https://github.com/{REPO}/releases/download/v$version/{TOOL}_$version_windows_amd64.zip",
                    "extract_dir": f"{TOOL}_$version_windows_amd64",
                }
            }
        },
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def render_winget(version, sums):
    name = archive_name(version, "windows", "amd64")
    nested = "\n".join(
        f"      - RelativeFilePath: {TOOL}_{version}_windows_amd64\\{t}.exe\n        PortableCommandAlias: {t}" for t in TOOLS
    )
    return f'''# Refreshed by the release workflow (scripts/update_packaging.py) from checksums.txt.
# Submitting this manifest to microsoft/winget-pkgs is a manual step (wingetcreate submit).
PackageIdentifier: Amirhosseing.Agentsec
PackageVersion: {version}
PackageLocale: en-US
Publisher: Amirhosseing
PublisherUrl: https://github.com/Amirhosseing
PublisherSupportUrl: https://github.com/{REPO}/issues
PackageName: AgentSec
PackageUrl: https://github.com/{REPO}
License: {LICENSE}
LicenseUrl: https://github.com/{REPO}/blob/main/LICENSE
ShortDescription: {DESCRIPTION}
Description: >-
  AgentSec runs the eight tools of the Agent Security Stack from one offline
  CLI and versioned bundle: agent-preflight, preflight, trustgate,
  preflight-detect, Agent Identity Graph, AgentIR, MCPMap and Agent Catalog.
  It adds unified multi-scanner reports (JSON/SARIF), an MCP server, a web
  GUI, a Docker image and a GitHub Action.
Moniker: {TOOL}
Tags:
  - security
  - ai
  - mcp
  - agents
  - devsecops
  - sbom
ReleaseNotesUrl: https://github.com/{REPO}/releases/latest
Documentations:
  - DocumentLabel: Documentation
    DocumentUrl: https://github.com/{REPO}#readme
Installers:
  - Architecture: x64
    InstallerType: zip
    InstallerUrl: {release_url(version, name)}
    InstallerSha256: {sums[name]}
    NestedInstallerType: portable
    NestedInstallerFiles:
{nested}
ManifestType: singleton
ManifestVersion: 1.6.0
'''


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", required=True, help="release version without the leading v (for example 0.8.0)")
    ap.add_argument("--checksums", required=True, help="path to the release checksums.txt")
    ap.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))), help="repository root")
    args = ap.parse_args()
    version = args.version.strip().lstrip("v")
    if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?$", version):
        sys.exit(f"error: invalid version {args.version!r}")
    with open(args.checksums, encoding="utf-8") as fh:
        sums = parse_checksums(fh.read())
    missing = [archive_name(version, goos, arch) for goos, arch in TARGETS if archive_name(version, goos, arch) not in sums]
    if missing:
        sys.exit("error: checksums.txt is missing: " + ", ".join(missing))

    outputs = {
        os.path.join("Formula", "agentsec.rb"): render_formula(version, sums),
        os.path.join("bucket", "agentsec.json"): render_scoop(version, sums),
        os.path.join("packaging", "winget", "Amirhosseing.Agentsec.yaml"): render_winget(version, sums),
    }
    for rel, content in outputs.items():
        path = os.path.join(args.repo, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        old = open(path, encoding="utf-8", newline="").read() if os.path.exists(path) else None
        if old == content:
            print(f"unchanged {rel}")
            continue
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        print(f"updated {rel}")
    print(f"packaging manifests at {version}")


if __name__ == "__main__":
    main()
