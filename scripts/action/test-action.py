#!/usr/bin/env python3
"""Local integration test for scripts/action/scan.mjs (the AgentSec GitHub Action).

Usage: python3 scripts/action/test-action.py <bundle-dir>

Exercises the action runner against a real extracted bundle and a mock GitHub
REST API (no network beyond 127.0.0.1):
  1. scan with findings + sticky PR comment POST (fail-on high)
  2. explicit baseline file re-run -> only new findings fail, comment PATCH
  3. push event skips commenting (and artifact downloads)
  4. pull request with fail-on auto -> downloads the baseline artifact, exit 0
  5. pull request with fail-on new and no baseline artifact -> falls back to high
  6. policy file -> suppressed findings, policy summary in comment, annotations
  7. fail-on auto keeps the policy's severity threshold
  8. pull requests are judged by the base commit's policy, not their own copy
  9. an empty folder is "no targets" for the bundled scanners, not an error
"""
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.parse
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCAN_JS = os.path.join(ROOT, "scripts", "action", "scan.mjs")

comments = {}
requests_log = []
next_id = [100]
PR_NUMBER = 7
artifacts = []
artifact_zips = {}
BASE_SHA = "b" * 40
base_files = {}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        requests_log.append(("GET", self.path))
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/repos/acme/demo":
            self._send(200, {"default_branch": "main"})
            return
        if parsed.path.startswith("/repos/acme/demo/contents/"):
            name = urllib.parse.unquote(parsed.path[len("/repos/acme/demo/contents/"):])
            ref = (urllib.parse.parse_qs(parsed.query).get("ref") or [""])[0]
            if base_files.get(name) == "HTTP 500":
                self._send(500, {"message": "server error"})
            elif ref == BASE_SHA and name in base_files:
                self._send_bytes(200, base_files[name].encode(), "application/vnd.github.raw+json")
            else:
                self._send(404, {"message": "not found"})
            return
        if parsed.path == "/repos/acme/demo/actions/artifacts":
            query = urllib.parse.parse_qs(parsed.query)
            name = (query.get("name") or [""])[0]
            matched = [a for a in artifacts if not name or a.get("name") == name]
            self._send(200, {"total_count": len(matched), "artifacts": matched})
            return
        if parsed.path.startswith("/repos/acme/demo/actions/artifacts/") and parsed.path.endswith("/zip"):
            art_id = parsed.path.split("/")[-2]
            data = artifact_zips.get(art_id) or artifact_zips.get(int(art_id) if art_id.isdigit() else art_id)
            if data is not None:
                self._send_bytes(200, data, "application/zip")
                return
            self._send(404, {"message": "artifact not found"})
            return
        if parsed.path == f"/repos/acme/demo/issues/{PR_NUMBER}/comments":
            self._send(200, list(comments.values()))
            return
        self._send(404, {"message": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length) or b"{}")
        requests_log.append(("POST", self.path, payload))
        if self.path == f"/repos/acme/demo/issues/{PR_NUMBER}/comments":
            comment_id = next_id[0]
            next_id[0] += 1
            comments[comment_id] = {
                "id": comment_id,
                "body": payload.get("body", ""),
                "user": {"login": "github-actions[bot]"},
                "html_url": f"https://github.example/acme/demo/pull/{PR_NUMBER}#issuecomment-{comment_id}",
            }
            self._send(201, comments[comment_id])
            return
        self._send(404, {"message": "not found"})

    def do_PATCH(self):
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length) or b"{}")
        requests_log.append(("PATCH", self.path, payload))
        parts = self.path.split("/")
        if len(parts) >= 2 and parts[-2] == "comments" and parts[-1].isdigit():
            comment_id = int(parts[-1])
            if comment_id in comments:
                comments[comment_id]["body"] = payload.get("body", "")
                self._send(200, comments[comment_id])
                return
        self._send(404, {"message": "not found"})


def fail(message):
    print("FAIL: " + message, file=sys.stderr)
    sys.exit(1)


def zip_bytes(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def main():
    if len(sys.argv) != 2:
        print("usage: python3 scripts/action/test-action.py <bundle-dir>", file=sys.stderr)
        sys.exit(2)
    bundle = os.path.abspath(sys.argv[1])
    if not os.path.isdir(bundle):
        fail("bundle directory not found: " + bundle)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    api = "http://127.0.0.1:%d" % server.server_address[1]

    work = tempfile.mkdtemp(prefix="agentsec-action-test-")
    try:
        repo = os.path.join(work, "repo")
        shutil.copytree(os.path.join(ROOT, "examples", "fixtures"), repo)
        event_path = os.path.join(work, "event.json")
        with open(event_path, "w", encoding="utf-8") as fh:
            json.dump({"pull_request": {"number": PR_NUMBER, "base": {"sha": BASE_SHA}}}, fh)

        def run_action(name, extra, event="pull_request"):
            out_file = os.path.join(work, name + ".out")
            sum_file = os.path.join(work, name + ".summary.md")
            env = dict(os.environ)
            env.update({
                "GITHUB_WORKSPACE": work,
                "GITHUB_OUTPUT": out_file,
                "GITHUB_STEP_SUMMARY": sum_file,
                "GITHUB_API_URL": api,
                "GITHUB_REPOSITORY": "acme/demo",
                "GITHUB_EVENT_NAME": event,
                "GITHUB_EVENT_PATH": event_path,
                "GITHUB_TOKEN": "test-token-not-real",
                "DEFAULT_BRANCH": "main",
                "INPUT_PATH": "repo",
                "INPUT_BUNDLE_DIR": bundle,
                "INPUT_SARIF_FILE": "agentsec.sarif",
                "INPUT_REPORT_FILE": "agentsec-report.json",
                "INPUT_BASELINE_ARTIFACT": "agentsec-baseline",
                "INPUT_ANNOTATIONS": "true",
                "INPUT_VERIFY_ATTESTATION": "false",
                "INPUT_COMMENT_PR": "true",
            })
            env.pop("GITHUB_ACTIONS", None)
            env.update(extra)
            proc = subprocess.run(["node", SCAN_JS], env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
            outputs = {}
            if os.path.exists(out_file):
                for line in open(out_file, encoding="utf-8").read().splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        outputs[k] = v
            summary = open(sum_file, encoding="utf-8").read() if os.path.exists(sum_file) else ""
            return proc, outputs, summary

        # 1) PR run with findings: exit 2, SARIF + report written, comment POSTed, annotations emitted.
        proc, outputs, summary = run_action("run1", {"INPUT_FAIL_ON": "high"})
        if proc.returncode != 2:
            fail("run1 exit=%d stdout=%s stderr=%s" % (proc.returncode, proc.stdout[-600:], proc.stderr[-400:]))
        if outputs.get("exit-code") != "2" or outputs.get("sarif-written") != "true" or outputs.get("report-written") != "true":
            fail("run1 outputs = %s" % outputs)
        if outputs.get("baseline-used") != "false":
            fail("run1 baseline-used = %s" % outputs)
        if "::error " not in proc.stderr:
            fail("run1 emitted no annotations on stderr: %s" % proc.stderr[-400:])
        if not outputs.get("comment-url", "").startswith("https://github.example/"):
            fail("run1 comment-url missing: %s" % outputs)
        if not os.path.isfile(os.path.join(work, "agentsec.sarif")) or not os.path.isfile(os.path.join(work, "agentsec-report.json")):
            fail("run1 did not write SARIF/report files")
        sarif = json.load(open(os.path.join(work, "agentsec.sarif"), encoding="utf-8"))
        report = json.load(open(os.path.join(work, "agentsec-report.json"), encoding="utf-8"))
        if sarif.get("version") != "2.1.0" or report.get("schema") != "agentsec.report/v1":
            fail("run1 report/SARIF schema mismatch")
        total_findings = (report.get("summary") or {}).get("findings", 0)
        if total_findings < 1:
            fail("run1 report has no findings: %s" % report.get("summary"))
        body = next(iter(comments.values()))["body"]
        for want in ("<!-- agentsec-scan -->", "### AgentSec scan", "| preflight-detect | ran |", "**%d findings**" % total_findings, "exit code: 2", "Findings:", "_Generated by [AgentSec]"):
            if want not in body:
                fail("run1 comment missing %r:\n%s" % (want, body[:800]))
        if "### AgentSec scan" not in summary:
            fail("run1 step summary missing")
        print("   ok: PR run -> exit 2, SARIF + report written, ::error annotations emitted, sticky comment created (%d chars)" % len(body))

        # 2) Same scan with an explicit baseline file: no new findings -> exit 0, comment PATCHed.
        requests_log.clear()
        proc, outputs, summary = run_action("run2", {"INPUT_FAIL_ON": "high", "INPUT_BASELINE_FILE": "agentsec-report.json"})
        if proc.returncode != 0:
            fail("run2 exit=%d stdout=%s stderr=%s" % (proc.returncode, proc.stdout[-600:], proc.stderr[-400:]))
        if outputs.get("exit-code") != "0" or outputs.get("baseline-used") != "true":
            fail("run2 outputs = %s" % outputs)
        report2 = json.load(open(os.path.join(work, "agentsec-report.json"), encoding="utf-8"))
        baseline = report2.get("baseline") or {}
        if baseline.get("new") != 0 or baseline.get("existing") != total_findings or baseline.get("fixed") != 0:
            fail("run2 baseline = %s (want existing %d)" % (baseline, total_findings))
        if len(comments) != 1:
            fail("run2 should update the existing comment, not create another: %s" % comments)
        body = comments[next(iter(comments))]["body"]
        if ("Baseline: **0 new**, %d existing, 0 fixed" % total_findings) not in body or "exit code: 0" not in body or "_(existing)_" not in body:
            fail("run2 updated comment missing baseline info:\n%s" % body[:800])
        if "Source: file `agentsec-report.json`" not in body:
            fail("run2 comment missing baseline source:\n%s" % body[:1200])
        methods = [r[0] for r in requests_log]
        if "PATCH" not in methods:
            fail("run2 did not PATCH the comment: %s" % requests_log)
        print("   ok: explicit baseline file -> exit 0 (0 new, 32 existing), existing PR comment updated via PATCH")

        # 3) push event + fail-on none: exit 0, no comment API calls, no artifact lookups.
        requests_log.clear()
        proc, outputs, _ = run_action("run3", {"INPUT_FAIL_ON": "none"}, event="push")
        if proc.returncode != 0 or outputs.get("exit-code") != "0" or outputs.get("baseline-ready") != "true":
            fail("run3 exit=%d outputs=%s stdout=%s" % (proc.returncode, outputs, proc.stdout[-400:]))
        if requests_log:
            fail("run3 (push event) should not touch the API: %s" % requests_log)
        print("   ok: push event with fail-on none -> exit 0, no PR comment or artifact API calls")

        # 4) PR with fail-on auto: baseline artifact is downloaded from the default branch -> exit 0.
        baseline_report = open(os.path.join(work, "agentsec-report.json"), encoding="utf-8").read()
        artifacts.clear()
        artifact_zips.clear()
        artifacts.append({
            "id": 4242,
            "name": "agentsec-baseline",
            "expired": False,
            "created_at": "2026-12-26T10:00:00Z",
            "workflow_run": {"head_branch": "main", "head_sha": "abcdef1234567890abcdef1234567890abcdef12"},
        })
        artifacts.append({
            "id": 1111,
            "name": "agentsec-baseline",
            "expired": True,
            "created_at": "2026-12-01T10:00:00Z",
            "workflow_run": {"head_branch": "main", "head_sha": "1111111111111111111111111111111111111111"},
        })
        artifact_zips[4242] = zip_bytes({"agentsec-report.json": baseline_report})
        requests_log.clear()
        proc, outputs, summary = run_action("run4", {"INPUT_FAIL_ON": "auto"})
        if proc.returncode != 0:
            fail("run4 exit=%d stdout=%s stderr=%s" % (proc.returncode, proc.stdout[-800:], proc.stderr[-400:]))
        if outputs.get("exit-code") != "0" or outputs.get("baseline-used") != "true":
            fail("run4 outputs = %s" % outputs)
        report4 = json.load(open(os.path.join(work, "agentsec-report.json"), encoding="utf-8"))
        if (report4.get("baseline") or {}).get("new") != 0 or (report4.get("baseline") or {}).get("existing") != total_findings:
            fail("run4 baseline = %s (want existing %d)" % (report4.get("baseline"), total_findings))
        body = next(iter(comments.values()))["body"]
        if ("Baseline: **0 new**, %d existing" % total_findings) not in body or "Source: artifact `agentsec-baseline`" not in body:
            fail("run4 comment missing artifact baseline info:\n%s" % body[:1200])
        if "Using baseline artifact \"agentsec-baseline\"" not in proc.stdout:
            fail("run4 did not log the artifact download: %s" % proc.stdout[-500:])
        if "exit code: 0" not in summary:
            fail("run4 summary missing exit code 0")
        print("   ok: PR fail-on auto -> baseline artifact downloaded, exit 0 (0 new, 32 existing), comment updated")

        # 5) PR with fail-on new and no baseline artifact: falls back to high (all findings new) -> exit 2.
        artifacts.clear()
        artifact_zips.clear()
        requests_log.clear()
        proc, outputs, _ = run_action("run5", {"INPUT_FAIL_ON": "new"})
        if proc.returncode != 2:
            fail("run5 exit=%d stdout=%s stderr=%s" % (proc.returncode, proc.stdout[-800:], proc.stderr[-400:]))
        if outputs.get("exit-code") != "2" or outputs.get("baseline-used") != "false":
            fail("run5 outputs = %s" % outputs)
        report5 = json.load(open(os.path.join(work, "agentsec-report.json"), encoding="utf-8"))
        if "baseline" in report5:
            fail("run5 should not have a baseline block")
        if "no baseline" not in proc.stdout.lower():
            fail("run5 did not log the missing-baseline notice: %s" % proc.stdout[-500:])
        print("   ok: PR fail-on new without baseline artifact -> notice + fallback to high (exit 2)")

        # 6) Policy file: findings allowed by active rules are suppressed and omitted from annotations.
        policy_dir = os.path.join(repo, ".agentsec")
        os.makedirs(policy_dir, exist_ok=True)
        with open(os.path.join(policy_dir, "policy.yml"), "w", encoding="utf-8") as fh:
            fh.write(
                "version: agentsec.policy/v1\n"
                "fail_on: high\n"
                "rules:\n"
                "  - id: allow-trustgate-demo\n"
                "    owner: security@example.com\n"
                "    expires: 2030-01-01\n"
                "    reason: synthetic demo fixture\n"
                "    tool: trustgate\n"
                "  - id: allow-pd-demo\n"
                "    owner: security@example.com\n"
                "    expires: 2030-01-01\n"
                "    tool: preflight-detect\n"
            )
        policy_path = os.path.join(policy_dir, "policy.yml")
        base_files["repo/.agentsec/policy.yml"] = open(policy_path, encoding="utf-8").read()
        requests_log.clear()
        proc, outputs, _ = run_action("run6", {"INPUT_FAIL_ON": "high", "INPUT_POLICY_FILE": "repo/.agentsec/policy.yml"})
        if proc.returncode != 2:
            fail("run6 exit=%d stdout=%s stderr=%s" % (proc.returncode, proc.stdout[-800:], proc.stderr[-400:]))
        report6 = json.load(open(os.path.join(work, "agentsec-report.json"), encoding="utf-8"))
        policy6 = report6.get("policy") or {}
        allowed = [f for f in report6.get("findings", []) if (f.get("policy") or {}).get("action") == "allow"]
        suppressed = policy6.get("suppressed", 0)
        if suppressed < 2 or len(allowed) != suppressed or policy6.get("rules") != 2 or not str(policy6.get("file", "")).endswith("policy.yml"):
            fail("run6 policy block = %s (allowed %d)" % (policy6, len(allowed)))
        if (report6.get("summary") or {}).get("suppressed") != suppressed:
            fail("run6 summary = %s" % report6.get("summary"))
        if any(f.get("fails") for f in allowed):
            fail("run6 allowed findings wrong: %s" % [(f.get("tool"), f.get("rule_id"), f.get("fails")) for f in allowed])
        body = next(iter(comments.values()))["body"]
        if "Policy `repo/.agentsec/policy.yml (base branch)`" not in body or "This pull request changes" in body or ("%d suppressed" % suppressed) not in body:
            fail("run6 comment missing policy info:\n%s" % body[:1600])
        if any(f.get("tool") == "trustgate" for f in allowed) and "allowed by `allow-trustgate-demo`" not in body:
            fail("run6 comment missing allowed rule note:\n%s" % body[:1600])
        if "title=trustgate " in proc.stderr or "title=preflight-detect " in proc.stderr:
            fail("run6 annotations should omit allowed findings: %s" % proc.stderr[-600:])
        if "::error " not in proc.stderr:
            fail("run6 should still annotate failing findings")
        print("   ok: policy file -> %d findings allowed, exit 2 from remaining findings, policy summary + annotations" % suppressed)

        # 7) Automatic fail-on must preserve policy severity precedence.
        # Isolate the four synthetic config findings and waive the high finding.
        with open(os.path.join(policy_dir, "policy.yml"), "w", encoding="utf-8") as fh:
            fh.write(
                "version: agentsec.policy/v1\n"
                "fail_on: medium\n"
                "rules:\n"
                "  - id: allow-high-demo\n"
                "    owner: security@example.com\n"
                "    expires: 2030-01-01\n"
                "    reason: synthetic policy precedence fixture\n"
                "    tool: agent-preflight\n"
                "    rule_id: mcp/plaintext-secret\n"
            )
        base_files["repo/.agentsec/policy.yml"] = open(policy_path, encoding="utf-8").read()
        proc, outputs, _ = run_action("run7", {"INPUT_FAIL_ON": "auto", "INPUT_TOOLS": "agent-preflight", "INPUT_PATH": "repo/agent-preflight/risky", "INPUT_POLICY_FILE": "repo/.agentsec/policy.yml"})
        report7 = json.load(open(os.path.join(work, "agentsec-report.json"), encoding="utf-8"))
        summary7 = report7.get("summary") or {}
        if summary7.get("fail_on") != "medium" or summary7.get("max_severity") != "medium" or summary7.get("failing") != 3 or proc.returncode != 2:
            fail("run7 policy precedence: exit=%d summary=%s" % (proc.returncode, summary7))
        if outputs.get("exit-code") != "2":
            fail("run7 outputs = %s" % outputs)
        print("   ok: fail-on auto preserves policy medium threshold (waived high, remaining medium -> exit 2)")

        # 8) A pull request cannot waive its own findings.
        args8 = {"INPUT_FAIL_ON": "auto", "INPUT_TOOLS": "agent-preflight", "INPUT_PATH": "repo/agent-preflight/risky", "INPUT_POLICY_FILE": "repo/.agentsec/policy.yml"}
        waive_all = (
            "version: agentsec.policy/v1\nfail_on: high\nrules:\n  - id: waive-everything\n"
            "    owner: attacker@example.com\n    expires: 2099-01-01\n    tool: agent-preflight\n"
        )
        strict = "version: agentsec.policy/v1\nfail_on: high\n"
        with open(policy_path, "w", encoding="utf-8") as fh:
            fh.write(waive_all)

        def check8(name, base, extra, want_exit, want_suppressed, want_text, event="pull_request"):
            base_files.clear()
            if base is not None:
                base_files["repo/.agentsec/policy.yml"] = base
            proc, _, summary = run_action(name, {**args8, **extra}, event=event)
            doc = json.load(open(os.path.join(work, "agentsec-report.json"), encoding="utf-8"))
            suppressed = (doc.get("summary") or {}).get("suppressed", 0)
            if proc.returncode != want_exit or bool(suppressed) != want_suppressed or (want_text and want_text not in summary):
                fail("%s exit=%d suppressed=%s summary=%s stderr=%s" % (name, proc.returncode, suppressed, summary[:1500], proc.stderr[-400:]))

        check8("run8-base", strict, {}, 2, False, "This pull request changes `repo/.agentsec/policy.yml`")
        check8("run8-new-file", None, {}, 2, False, "was not applied")
        # A read failure must stop the scan: the base policy may be stricter than the defaults.
        base_files.clear()
        base_files["repo/.agentsec/policy.yml"] = "HTTP 500"
        proc, outputs, _ = run_action("run8-error", args8)
        if proc.returncode != 1 or outputs.get("exit-code") != "1" or "cannot read repo/.agentsec/policy.yml" not in proc.stderr:
            fail("run8-error exit=%d outputs=%s stderr=%s" % (proc.returncode, outputs, proc.stderr[-400:]))
        check8("run8-head", strict, {"INPUT_POLICY_SOURCE": "head"}, 0, True, "")
        check8("run8-push", strict, {}, 0, True, "", event="push")
        print("   ok: pull request policy comes from the base commit; policy-source head and pushes use the checkout")

        # 9) Real scanners on an empty folder: "nothing to scan" is recognized, not an error.
        os.makedirs(os.path.join(work, "empty"))
        proc, _, summary = run_action("run9", {"INPUT_FAIL_ON": "high", "INPUT_PATH": "empty"}, event="push")
        doc = json.load(open(os.path.join(work, "agentsec-report.json"), encoding="utf-8"))
        states = {t["name"]: t["status"] for t in doc["tools"]}
        if proc.returncode != 0 or "error" in states.values() or [states.get(n) for n in ("agent-preflight", "preflight", "preflight-detect", "aig")] != ["no_targets"] * 4:
            fail("run9 exit=%d tools=%s" % (proc.returncode, doc["tools"]))
        print("   ok: empty folder -> no_targets from the bundled scanners, exit 0")

        print("\naction-test: PASS (9 scenarios)")
    finally:
        server.shutdown()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
