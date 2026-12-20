#!/usr/bin/env python3
"""Generate a minimal CycloneDX 1.5 SBOM for an extracted AgentSec bundle.

Usage:
  python3 scripts/make-sbom.py --bundle DIR --version X [--platform OS/ARCH]
                               [--lock tools.lock] [--timestamp RFC3339]
                               [--output FILE]

The SBOM lists the agentsec launcher (metadata.component) and the eight pinned
tool binaries as components, each with its SHA-256 hash and size, plus the
source repository. versions come from tools.lock so the SBOM cannot drift from
the bundle manifest. Uses only the Python standard library.
"""
import argparse
import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timezone

TOOLS = [
    ("catalog", "agent-catalog", "AGENT_CATALOG_VERSION", "agent-catalog"),
    ("mcpmap", "mcpmap", "MCPMAP_VERSION", "mcpmap"),
    ("aig", "aig", "AGENT_IDENTITY_GRAPH_VERSION", "agent-identity-graph"),
    ("agentir", "agentir", "AGENTIR_VERSION", "agentir"),
    ("trustgate", "trustgate", "TRUSTGATE_VERSION", "trustgate"),
    ("preflight-detect", "preflight-detect", "PREFLIGHT_DETECT_VERSION", "preflight-detect"),
    ("agent-preflight", "agent-preflight", "AGENT_PREFLIGHT_VERSION", "agent-preflight"),
    ("preflight", "preflight", "PREFLIGHT_VERSION", "preflight"),
]


def read_lock(path):
    values = {}
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def digest_file(path):
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bundle", required=True, help="extracted bundle directory")
    parser.add_argument("--version", required=True, help="AgentSec version (leading v is stripped)")
    parser.add_argument("--platform", default="", help="optional platform label such as linux/amd64")
    parser.add_argument("--lock", default="", help="tools.lock path (default: <repo>/tools.lock)")
    parser.add_argument("--timestamp", default="", help="fixed RFC3339 timestamp (default: SOURCE_DATE_EPOCH or now)")
    parser.add_argument("--output", default="", help="output file (default: <bundle>/sbom.cdx.json)")
    args = parser.parse_args()

    version = args.version.lstrip("v")
    bundle = os.path.abspath(args.bundle)
    if not os.path.isdir(bundle):
        sys.exit("bundle directory not found: " + args.bundle)
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    lock_path = args.lock or os.path.join(repo_root, "tools.lock")
    lock = read_lock(lock_path)

    exe = ".exe" if os.path.isfile(os.path.join(bundle, "agentsec.exe")) else ""
    launcher_name = "agentsec" + exe
    launcher_path = os.path.join(bundle, launcher_name)

    components = []
    missing = []
    for name, binary, version_key, repo in TOOLS:
        path = os.path.join(bundle, binary + exe)
        if not os.path.isfile(path):
            missing.append(binary + exe)
            continue
        digest, size = digest_file(path)
        tool_version = lock.get(version_key)
        if not tool_version:
            sys.exit("tools.lock is missing " + version_key)
        components.append({
            "type": "application",
            "bom-ref": "tool/" + name + "@" + tool_version,
            "name": name,
            "version": tool_version,
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "properties": [
                {"name": "agentsec:bundle-binary", "value": binary + exe},
                {"name": "agentsec:size-bytes", "value": str(size)},
            ],
            "externalReferences": [{"type": "vcs", "url": "https://github.com/Amirhosseing/" + repo}],
        })
    if missing:
        sys.exit("bundle is missing tool binaries: " + ", ".join(missing))

    metadata_component = {
        "type": "application",
        "bom-ref": "agentsec@" + version,
        "name": "agentsec",
        "version": version,
        "licenses": [{"license": {"id": "Apache-2.0"}}],
        "externalReferences": [{"type": "vcs", "url": "https://github.com/Amirhosseing/agentsec"}],
    }
    if os.path.isfile(launcher_path):
        digest, size = digest_file(launcher_path)
        metadata_component["hashes"] = [{"alg": "SHA-256", "content": digest}]
        metadata_component["properties"] = [
            {"name": "agentsec:bundle-binary", "value": launcher_name},
            {"name": "agentsec:size-bytes", "value": str(size)},
        ]

    if args.timestamp:
        timestamp = args.timestamp
    elif os.environ.get("SOURCE_DATE_EPOCH"):
        timestamp = datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    seed = "https://github.com/Amirhosseing/agentsec/sbom/v1|%s|%s|%s|%s" % (
        version, args.platform, timestamp,
        ",".join(c["bom-ref"] + ":" + c["hashes"][0]["content"] for c in components),
    )
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, seed)),
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [{"type": "application", "name": "agentsec-make-sbom", "version": version}],
            },
            "component": metadata_component,
            "properties": [{"name": "agentsec:platform", "value": args.platform or "unknown"}],
        },
        "components": components,
    }
    output = args.output or os.path.join(bundle, "sbom.cdx.json")
    parent = os.path.dirname(os.path.abspath(output))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with open(output, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(sbom, fh, indent=2)
        fh.write("\n")
    print("SBOM written to %s (%d components, %s)" % (output, len(components) + (1 if "hashes" in metadata_component else 0), version))


if __name__ == "__main__":
    main()
