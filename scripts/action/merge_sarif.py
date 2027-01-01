#!/usr/bin/env python3
"""Merge AgentSec SARIF reports from parallel GitHub Action jobs into one run.

Usage:
  python3 scripts/action/merge_sarif.py --output FILE --reports FILE[,FILE...] [--extra-dir DIR]

Merges the first run of each report (agentsec driver) by deduplicating reporting
descriptors by id and results by (ruleId, fingerprint or ruleId+message+location).
Keeps a single SARIF 2.1.0 run and merges run properties (baseline, changedOnly,
policy) when consistent. Deterministic ordering. Stdlib only.
"""
import argparse
import json
import os
import sys


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--output", required=True)
    ap.add_argument("--reports", required=True, help="comma-separated SARIF file paths")
    ap.add_argument("--extra-dir", default="")
    args = ap.parse_args()

    paths = [p.strip() for p in args.reports.split(",") if p.strip()]
    if args.extra_dir:
        if not os.path.isdir(args.extra_dir):
            sys.exit("extra-dir not found: " + args.extra_dir)
        for name in sorted(os.listdir(args.extra_dir)):
            if name.endswith(".sarif") or name.endswith(".json"):
                paths.append(os.path.join(args.extra_dir, name))
    if not paths:
        sys.exit("no SARIF files given")
    for p in paths:
        if not os.path.isfile(p):
            sys.exit("SARIF file not found: " + p)

    merged = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AgentSec", "fullName": "AgentSec - Agent Security Stack", "rules": []}},
            "results": [],
            "properties": {},
        }],
    }
    rule_index = {}
    rules = []
    results = []
    seen_results = set()
    props = {}
    for path in paths:
        doc = load(path)
        for run in doc.get("runs", []):
            driver = run.get("tool", {}).get("driver", {})
            if not merged["runs"][0]["tool"]["driver"].get("version") and driver.get("version"):
                merged["runs"][0]["tool"]["driver"]["version"] = driver["version"]
                merged["runs"][0]["tool"]["driver"]["semanticVersion"] = driver.get("semanticVersion", driver.get("version", "").lstrip("v"))
            merged["runs"][0]["tool"]["driver"]["informationUri"] = driver.get("informationUri", "https://github.com/Amirhosseing/agentsec")
            for rule in driver.get("rules", []):
                rid = rule.get("id")
                if rid not in rule_index:
                    rule_index[rid] = len(rules)
                    rules.append(rule)
            for result in run.get("results", []):
                fp = (result.get("partialFingerprints") or {}).get("agentsec/v1", "")
                # Identical findings share a fingerprint, so include the place and
                # whether the result is suppressed: a new copy must survive.
                key = (
                    result.get("ruleId"),
                    fp,
                    json.dumps(result.get("locations", []), sort_keys=True),
                    bool(result.get("suppressions")),
                ) if fp else (
                    result.get("ruleId"),
                    json.dumps(result.get("message", {}), sort_keys=True),
                    json.dumps(result.get("locations", []), sort_keys=True),
                )
                if key in seen_results:
                    continue
                seen_results.add(key)
                result["ruleIndex"] = rule_index[result.get("ruleId")]
                results.append(result)
            for key, value in (run.get("properties") or {}).items():
                if key not in props:
                    props[key] = value
    merged["runs"][0]["tool"]["driver"]["rules"] = rules
    results.sort(key=lambda r: (r.get("ruleId", ""), json.dumps(r.get("partialFingerprints", {}), sort_keys=True)))
    merged["runs"][0]["results"] = results
    merged["runs"][0]["automationDetails"] = {"id": "agentsec/scan"}
    merged["runs"][0]["invocations"] = [{"executionSuccessful": all(
        bool((load(p).get("runs", [{}])[0].get("invocations", [{}])[0].get("executionSuccessful", True))) for p in paths
    )}]
    merged["runs"][0]["properties"] = props
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(merged, fh, indent=2)
        fh.write("\n")
    print("merged %d SARIF files -> %d results, %d rules (%s)" % (len(paths), len(results), len(rules), args.output))


if __name__ == "__main__":
    main()
