#!/usr/bin/env python3
"""Update tools.lock and tools.sha256 from published GitHub releases.

Reads current versions from tools.lock, so unrelated pins are preserved.
The workflow runs this script, validates the updated bundle and opens a PR.
No credentials are needed for public release metadata.
"""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import re
import sys
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / "tools.lock"
DIGESTS = ROOT / "tools.sha256"
# lock key -> (GitHub repository, archive binary name, needs source tarball)
TOOLS = {
    "AGENT_CATALOG_VERSION": ("agent-catalog", "agent-catalog", False),
    "MCPMAP_VERSION": ("mcpmap", "mcpmap", False),
    "AGENT_IDENTITY_GRAPH_VERSION": ("agent-identity-graph", "aig", True),
    "AGENTIR_VERSION": ("agentir", "agentir", True),
    "TRUSTGATE_VERSION": ("trustgate", "trustgate", False),
    "PREFLIGHT_DETECT_VERSION": ("preflight-detect", "preflight-detect", True),
}
PLATFORMS = ("darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64", "windows_amd64")


def download(url):
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "agentsec-lock-updater"})
    with urllib.request.urlopen(request, timeout=90) as response:
        return response.read()


def update_tool(item):
    key, (repo, binary, source) = item
    with urllib.request.urlopen(urllib.request.Request(
        f"https://api.github.com/repos/Amirhosseing/{repo}/releases/latest",
        headers={"Accept": "application/vnd.github+json", "User-Agent": "agentsec-lock-updater"},
    ), timeout=45) as response:
        release = json.load(response)
    version = release["tag_name"].removeprefix("v")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError(f"{repo}: unsupported release tag {release['tag_name']}")
    assets = {asset["name"]: asset["browser_download_url"] for asset in release["assets"]}
    if "checksums.txt" not in assets:
        raise ValueError(f"{repo}: release has no checksums.txt")
    checksums = {}
    for line in download(assets["checksums.txt"]).decode().splitlines():
        fields = line.split()
        if len(fields) >= 2 and re.fullmatch(r"[0-9a-fA-F]{64}", fields[0]):
            checksums[fields[-1].rsplit("/", 1)[-1]] = fields[0].lower()
    replacements = {}
    for platform in PLATFORMS:
        extension = "zip" if platform == "windows_amd64" else "tar.gz"
        name = f"{binary}_{version}_{platform}.{extension}"
        if name not in assets or name not in checksums:
            raise ValueError(f"{repo}: missing archive/checksum for {name}")
        replacements[f"{binary}_OLD_{platform}.{extension}"] = (name, checksums[name])
    if source:
        name = f"{repo}-{version}.tar.gz"
        digest = hashlib.sha256(download(f"https://github.com/Amirhosseing/{repo}/archive/refs/tags/v{version}.tar.gz")).hexdigest()
        replacements[f"{repo}-OLD.tar.gz"] = (name, digest)
    return key, version, replacements


def main():
    original_lock = LOCK.read_text(encoding="utf-8")
    original_digests = DIGESTS.read_text(encoding="utf-8")
    lock = original_lock
    digests = original_digests
    changed = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(TOOLS)) as pool:
        results = list(pool.map(update_tool, TOOLS.items()))
    for key, version, replacements in results:
        match = re.search(rf"(?m)^{re.escape(key)}=(.+)$", lock)
        if not match:
            raise ValueError(f"missing {key} in tools.lock")
        old = match.group(1).strip()
        if old == version:
            continue
        changed.append(f"{key}: {old} -> {version}")
        lock = lock[:match.start(1)] + version + lock[match.end(1):]
        for placeholder, (name, digest) in replacements.items():
            pattern = placeholder.replace("_OLD_", f"_{re.escape(old)}_").replace("-OLD.", f"-{old}.")
            found = [line for line in digests.splitlines() if line.split()[-1] == pattern]
            if len(found) != 1:
                raise ValueError(f"expected one existing digest for {pattern}, got {len(found)}")
            digests = digests.replace(found[0], f"{digest}  {name}")
    if changed:
        LOCK.write_text(lock, encoding="utf-8", newline="\n")
        DIGESTS.write_text(digests, encoding="utf-8", newline="\n")
        print("Updated lockfile from verified release metadata:")
        print("\n".join(changed))
    else:
        print("All managed tool pins are current.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"update-tools: {error}", file=sys.stderr)
        sys.exit(1)
