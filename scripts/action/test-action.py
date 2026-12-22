#!/usr/bin/env python3
"""Local integration test for scripts/action/scan.mjs (the AgentSec GitHub Action).

Usage: python3 scripts/action/test-action.py <bundle-dir>

Exercises the action runner against a real extracted bundle and a mock GitHub
REST API (no network beyond 127.0.0.1): scan with findings + sticky PR comment
POST, baseline re-run that fails only on new findings + comment PATCH, a push
event that skips commenting, and the step outputs / summary files.
"""
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCAN_JS = os.path.join(ROOT, "scripts", "action", "scan.mjs")

comments = {}
requests_log = []
next_id = [100]
PR_NUMBER = 7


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

    def do_GET(self):
        requests_log.append(("GET", self.path))
        if self.path.startswith(f"/repos/acme/demo/issues/{PR_NUMBER}/comments"):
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
            json.dump({"pull_request": {"number": PR_NUMBER}}, fh)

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
                "INPUT_PATH": "repo",
                "INPUT_BUNDLE_DIR": bundle,
                "INPUT_SARIF_FILE": "agentsec.sarif",
                "INPUT_REPORT_FILE": "agentsec-report.json",
                "INPUT_VERIFY_ATTESTATION": "false",
                "INPUT_COMMENT_PR": "true",
            })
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

        # 1) PR run with findings: exit 2, SARIF + report written, comment POSTed.
        proc, outputs, summary = run_action("run1", {"INPUT_FAIL_ON": "high"})
        if proc.returncode != 2:
            fail("run1 exit=%d stdout=%s stderr=%s" % (proc.returncode, proc.stdout[-600:], proc.stderr[-400:]))
        if outputs.get("exit-code") != "2" or outputs.get("sarif-written") != "true":
            fail("run1 outputs = %s" % outputs)
        if not outputs.get("comment-url", "").startswith("https://github.example/"):
            fail("run1 comment-url missing: %s" % outputs)
        if not os.path.isfile(os.path.join(work, "agentsec.sarif")) or not os.path.isfile(os.path.join(work, "agentsec-report.json")):
            fail("run1 did not write SARIF/report files")
        sarif = json.load(open(os.path.join(work, "agentsec.sarif"), encoding="utf-8"))
        report = json.load(open(os.path.join(work, "agentsec-report.json"), encoding="utf-8"))
        if sarif.get("version") != "2.1.0" or report.get("schema") != "agentsec.report/v1":
            fail("run1 report/SARIF schema mismatch")
        body = next(iter(comments.values()))["body"]
        for want in ("<!-- agentsec-scan -->", "### AgentSec scan", "| preflight-detect | ran |", "**32 findings**", "exit code: 2", "Findings:", "_Generated by [AgentSec]"):
            if want not in body:
                fail("run1 comment missing %r:\n%s" % (want, body[:800]))
        if "### AgentSec scan" not in summary:
            fail("run1 step summary missing")
        print("   ok: PR run -> exit 2, SARIF + report written, sticky comment created (%d chars)" % len(body))

        # 2) Same scan with --baseline from run 1: no new findings -> exit 0, comment PATCHed.
        requests_log.clear()
        proc, outputs, summary = run_action("run2", {"INPUT_FAIL_ON": "high", "INPUT_BASELINE_FILE": "agentsec-report.json"})
        if proc.returncode != 0:
            fail("run2 exit=%d stdout=%s stderr=%s" % (proc.returncode, proc.stdout[-600:], proc.stderr[-400:]))
        if outputs.get("exit-code") != "0":
            fail("run2 outputs = %s" % outputs)
        report2 = json.load(open(os.path.join(work, "agentsec-report.json"), encoding="utf-8"))
        baseline = report2.get("baseline") or {}
        if baseline.get("new") != 0 or baseline.get("existing") != 32 or baseline.get("fixed") != 0:
            fail("run2 baseline = %s" % baseline)
        if len(comments) != 1:
            fail("run2 should update the existing comment, not create another: %s" % comments)
        body = comments[next(iter(comments))]["body"]
        if "Baseline: **0 new**, 32 existing, 0 fixed" not in body or "exit code: 0" not in body or "_(existing)_" not in body:
            fail("run2 updated comment missing baseline info:\n%s" % body[:800])
        methods = [r[0] for r in requests_log]
        if "PATCH" not in methods:
            fail("run2 did not PATCH the comment: %s" % requests_log)
        print("   ok: baseline re-run -> exit 0 (0 new, 32 existing), existing PR comment updated via PATCH")

        # 3) push event + fail-on none: exit 0, no comment API calls.
        requests_log.clear()
        proc, outputs, _ = run_action("run3", {"INPUT_FAIL_ON": "none"}, event="push")
        if proc.returncode != 0 or outputs.get("exit-code") != "0":
            fail("run3 exit=%d outputs=%s stdout=%s" % (proc.returncode, outputs, proc.stdout[-400:]))
        if requests_log:
            fail("run3 (push event) should not touch the comments API: %s" % requests_log)
        print("   ok: push event with fail-on none -> exit 0, no PR comment posted")

        print("\naction-test: PASS (3 scenarios)")
    finally:
        server.shutdown()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
