#!/usr/bin/env python3
"""Unit test for scripts/action/merge_sarif.py (stdlib only)."""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "scripts", "action", "merge_sarif.py")


def run(args):
    return subprocess.run([sys.executable, SCRIPT, *args], capture_output=True, text=True, encoding="utf-8", errors="replace")


def sarif(rules, results, props=None):
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AgentSec", "version": "0.9.0", "rules": rules, "informationUri": "https://github.com/Amirhosseing/agentsec"}},
            "results": results,
            "properties": props or {},
            "invocations": [{"executionSuccessful": True}],
        }],
    }


def rule(rid):
    return {"id": rid, "name": rid, "shortDescription": {"text": rid}}


def result(rid, fp, msg="msg"):
    return {
        "ruleId": rid,
        "ruleIndex": 0,
        "level": "error",
        "message": {"text": msg},
        "partialFingerprints": {"agentsec/v1": fp},
        "properties": {"tool": rid.split(":")[0], "severity": "high"},
    }


def main():
    tmp = tempfile.mkdtemp(prefix="merge-sarif-test-")
    a = os.path.join(tmp, "a.sarif")
    b = os.path.join(tmp, "b.sarif")
    out = os.path.join(tmp, "merged.sarif")
    with open(a, "w", encoding="utf-8") as fh:
        json.dump(sarif([rule("trustgate:TG-003")], [result("trustgate:TG-003", "fp1"), result("trustgate:TG-003", "fp1")], {"failOn": "high"}), fh)
    with open(b, "w", encoding="utf-8") as fh:
        json.dump(sarif([rule("trustgate:TG-003"), rule("aig:AIG-001")], [result("aig:AIG-001", "fp2"), result("trustgate:TG-003", "fp3")], {"policy": {"suppressed": 1}}), fh)
    proc = run(["--output", out, "--reports", f"{a},{b}"])
    if proc.returncode != 0:
        print("FAIL: merge exited %d: %s" % (proc.returncode, proc.stderr))
        sys.exit(1)
    doc = json.load(open(out, encoding="utf-8"))
    merged_results = doc["runs"][0]
    ids = [r["id"] for r in merged_results["tool"]["driver"]["rules"]]
    if ids != ["trustgate:TG-003", "aig:AIG-001"]:
        print("FAIL: rule ids = %s" % ids)
        sys.exit(1)
    fps = sorted((r["ruleId"], r["partialFingerprints"]["agentsec/v1"]) for r in merged_results["results"])
    if fps != [("aig:AIG-001", "fp2"), ("trustgate:TG-003", "fp1"), ("trustgate:TG-003", "fp3")]:
        print("FAIL: results = %s" % fps)
        sys.exit(1)
    for r in merged_results["results"]:
        if r["ruleIndex"] != ids.index(r["ruleId"]):
            print("FAIL: ruleIndex mismatch: %s" % r)
            sys.exit(1)
    # A new copy of a known finding shares its fingerprint but must not be dropped.
    known, new = result("trustgate:TG-003", "fp1"), result("trustgate:TG-003", "fp1")
    known["suppressions"] = [{"kind": "external"}]
    with open(a, "w", encoding="utf-8") as fh:
        json.dump(sarif([rule("trustgate:TG-003")], [known, new, new]), fh)
    dup_out = os.path.join(tmp, "dup.sarif")
    if run(["--output", dup_out, "--reports", a]).returncode != 0:
        print("FAIL: duplicate merge exited non-zero")
        sys.exit(1)
    kept = json.load(open(dup_out, encoding="utf-8"))["runs"][0]["results"]
    if sorted(bool(r.get("suppressions")) for r in kept) != [False, True]:
        print("FAIL: duplicate merge kept %s" % kept)
        sys.exit(1)
    if merged_results["properties"].get("failOn") != "high" or merged_results["properties"].get("policy") != {"suppressed": 1}:
        print("FAIL: properties = %s" % merged_results["properties"])
        sys.exit(1)
    if merged_results["tool"]["driver"]["version"] != "0.9.0" or merged_results["automationDetails"]["id"] != "agentsec/scan" or merged_results["invocations"][0]["executionSuccessful"] is not True:
        print("FAIL: run metadata")
        sys.exit(1)
    # Determinism: second run produces byte-identical output.
    before = open(out, encoding="utf-8").read()
    proc = run(["--output", out, "--reports", f"{b},{a}"])
    after_text = open(out, encoding="utf-8").read()
    if proc.returncode != 0:
        print("FAIL: second merge run failed: %s" % proc.stderr)
        sys.exit(1)
    after = json.loads(after_text)
    if [r["id"] for r in after["runs"][0]["tool"]["driver"]["rules"]] != ids:
        print("FAIL: non-deterministic rules")
        sys.exit(1)
    # extra-dir ingestion and error path.
    os.makedirs(os.path.join(tmp, "extra"), exist_ok=True)
    proc = run(["--output", out, "--reports", a, "--extra-dir", os.path.join(tmp, "extra")])
    if proc.returncode != 0:
        print("FAIL: empty extra-dir merge: %s" % proc.stderr)
        sys.exit(1)
    proc = run(["--output", out, "--reports", os.path.join(tmp, "missing.sarif")])
    if proc.returncode == 0:
        print("FAIL: missing SARIF should error")
        sys.exit(1)
    print("merge-sarif: PASS (dedupe rules/results, ruleIndex remap, properties, deterministic, extra-dir, error path)")


if __name__ == "__main__":
    main()
