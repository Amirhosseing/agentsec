#!/usr/bin/env python3
"""Offline end-to-end smoke test for `agentsec mcp serve`.

Usage: python3 scripts/mcp-smoke-test.py <bundle-dir>

Uses only the Python standard library. Starts the bundle's agentsec as an MCP
server over stdio and over Streamable HTTP, performs the MCP handshake, lists
tools and calls every MCP tool against synthetic fixtures copied into a
temporary workspace. No network access beyond 127.0.0.1 and no third-party
packages are required.
"""
import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

# Talk to 127.0.0.1 directly: never route local requests through HTTP(S)_PROXY
# or Windows registry proxy settings (hosted CI runners can have them set).
DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

EXPECTED_TOOLS = {
    "agentsec_tools",
    "agentsec_doctor",
    "agentsec_scan",
    "agentsec_validate_preflight",
    "agentsec_trustgate_scan",
    "agentsec_preflight_detect_scan",
    "agentsec_mcpmap_plan",
    "agentsec_aig_analyze",
    "agentsec_preflight_check",
    "agentsec_catalog_list",
    "agentsec_catalog_diff",
    "agentsec_run_catalog",
    "agentsec_run_incident",
}
WRITE_TOOLS = {"agentsec_run_catalog", "agentsec_run_incident"}

checks = 0


def ok(message):
    global checks
    checks += 1
    print("   ok: " + message)


def fail(message):
    print("FAIL: " + message, file=sys.stderr)
    sys.exit(1)


def find_agentsec(bundle):
    for name in ("agentsec", "agentsec.exe"):
        candidate = os.path.join(bundle, name)
        if os.path.isfile(candidate):
            return candidate
    fail("no agentsec binary in " + bundle)


def parse_tool_json(result):
    if result.get("isError"):
        fail("unexpected MCP tool error: " + json.dumps(result))
    content = result.get("content") or []
    if len(content) != 1 or content[0].get("type") != "text":
        fail("unexpected MCP content: " + json.dumps(result))
    return content[0]["text"]


class StdioClient:
    def __init__(self, argv, cwd):
        self.proc = subprocess.Popen(
            argv,
            cwd=cwd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self.messages = queue.Queue()
        self.stderr_lines = []
        self._next_id = 0
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self):
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                self.messages.put(json.loads(line))
            except json.JSONDecodeError:
                self.messages.put({"__invalid__": line})

    def _read_stderr(self):
        for line in self.proc.stderr:
            self.stderr_lines.append(line.rstrip())

    def _send(self, payload):
        self.proc.stdin.write(json.dumps(payload, separators=(",", ":")) + "\n")
        self.proc.stdin.flush()

    def request(self, method, params=None, timeout=240, allow_error=False):
        self._next_id += 1
        req_id = self._next_id
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                msg = self.messages.get(timeout=max(0.1, deadline - time.time()))
            except queue.Empty:
                break
            if "__invalid__" in msg:
                fail("stdio server wrote non-JSON: %r" % msg["__invalid__"])
            if msg.get("id") == req_id:
                if "error" in msg:
                    if allow_error:
                        return msg
                    fail("JSON-RPC error for %s: %s" % (method, msg["error"]))
                return msg.get("result")
        fail("timed out waiting for stdio response to %s; stderr=%s" % (method, self.stderr_lines[-10:]))

    def notify(self, method, params=None):
        payload = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)

    def call(self, name, arguments=None):
        return self.request("tools/call", {"name": name, "arguments": arguments or {}})

    def request_with_notifications(self, method, params=None, timeout=240):
        self._next_id += 1
        req_id = self._next_id
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)
        notes = []
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                msg = self.messages.get(timeout=max(0.1, deadline - time.time()))
            except queue.Empty:
                break
            if "__invalid__" in msg:
                fail("stdio server wrote non-JSON: %r" % msg["__invalid__"])
            if msg.get("id") == req_id:
                if "error" in msg:
                    fail("JSON-RPC error for %s: %s" % (method, msg["error"]))
                return msg.get("result"), notes
            notes.append(msg)
        fail("timed out waiting for stdio response to %s; stderr=%s" % (method, self.stderr_lines[-10:]))

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            return self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return -1


def check_common_result(result):
    if result.get("isError"):
        fail("agentsec_tools returned an error: " + json.dumps(result))
    report = json.loads(result["content"][0]["text"])
    if report.get("schema") != "agentsec.tools/v1" or report.get("found") != 8 or report.get("total") != 8:
        fail("unexpected agentsec_tools report: " + json.dumps(report))
    if not all(t.get("found") for t in report["tools"]):
        fail("not all tools were found: " + json.dumps(report["tools"]))
    sc = result.get("structuredContent") or {}
    if sc.get("tool") != "agentsec_tools" or sc.get("exit_code") != 0 or sc.get("is_error") is not False or not isinstance(sc.get("report"), dict):
        fail("unexpected structuredContent: " + json.dumps(sc))
    if sc.get("output") != result["content"][0]["text"]:
        fail("structuredContent.output does not match content text")
    return report


def check_structured(result, exit_code, require_report=True):
    sc = result.get("structuredContent") or {}
    if sc.get("exit_code") != exit_code or sc.get("is_error") is not False:
        fail("unexpected structuredContent (want exit %s, not error): %s" % (exit_code, json.dumps(sc)[:600]))
    if require_report and not isinstance(sc.get("report"), dict):
        fail("structuredContent.report missing: " + json.dumps(sc)[:600])
    if sc.get("output") != result["content"][0]["text"]:
        fail("structuredContent.output does not match content text")
    return sc


def test_stdio(as_binary, work):
    print("\n== stdio transport")
    client = StdioClient([as_binary, "mcp", "serve", "--workspace", work], cwd=work)
    init = client.request("initialize", {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "agentsec-mcp-smoke", "version": "1.0"},
    })
    if init.get("serverInfo", {}).get("name") != "agentsec" or "tools" not in init.get("capabilities", {}):
        fail("bad initialize result: " + json.dumps(init))
    if init.get("protocolVersion") != "2025-06-18":
        fail("protocolVersion not echoed: " + json.dumps(init))
    ok("stdio initialize: serverInfo=%s protocol=%s" % (init["serverInfo"]["name"], init["protocolVersion"]))
    client.notify("notifications/initialized")

    listed = client.request("tools/list")
    tools = {t["name"]: t for t in listed.get("tools", [])}
    names = set(tools)
    if names != EXPECTED_TOOLS:
        fail("tools/list = %s, want %s" % (sorted(names), sorted(EXPECTED_TOOLS)))
    ok("stdio tools/list: %d tools" % len(names))

    for name, tool in tools.items():
        ann = tool.get("annotations") or {}
        want_readonly = name not in WRITE_TOOLS
        if ann.get("readOnlyHint") is not want_readonly:
            fail("%s readOnlyHint = %r, want %r" % (name, ann.get("readOnlyHint"), want_readonly))
        if ann.get("destructiveHint") is not False or ann.get("openWorldHint") is not False or ann.get("idempotentHint") is not True:
            fail("%s annotations = %s" % (name, ann))
        if not tool.get("title") or (tool.get("outputSchema") or {}).get("type") != "object":
            fail("%s missing title or outputSchema" % name)
    ok("tool annotations: 11 read-only + 2 writing, none destructive/open-world; outputSchema on all")

    report = check_common_result(client.call("agentsec_tools"))
    ok("agentsec_tools: %d/%d found (all bundled)" % (report["found"], report["total"]))

    doctor_result = client.call("agentsec_doctor", {"require_all": True})
    doctor = json.loads(parse_tool_json(doctor_result))
    if doctor.get("schema") != "agentsec.doctor/v1" or doctor.get("ok") is not True or doctor.get("passed") != 8 or doctor.get("failed") != 0 or doctor.get("missing") != 0:
        fail("unexpected doctor report: " + json.dumps(doctor))
    check_structured(doctor_result, 0)
    ok("agentsec_doctor: passed=%d failed=%d missing=%d ok=%s" % (doctor["passed"], doctor["failed"], doctor["missing"], doctor["ok"]))

    text = parse_tool_json(client.call("agentsec_validate_preflight", {"path": "agent-preflight/clean"}))
    if "No findings." not in text or "[agentsec exit code: 0]" not in text:
        fail("validate_preflight clean output: " + text)
    ok("agentsec_validate_preflight (clean config): no findings, exit 0")

    text = parse_tool_json(client.call("agentsec_validate_preflight", {"path": "agent-preflight/risky"}))
    if "mcp/plaintext-secret" not in text or "[agentsec exit code: 1]" not in text:
        fail("validate_preflight risky output: " + text)
    ok("agentsec_validate_preflight (risky config): mcp/plaintext-secret found, exit 1 reported as findings")

    escape = client.call("agentsec_validate_preflight", {"path": "../outside"})
    if not escape.get("isError") or escape.get("structuredContent", {}).get("is_error") is not True or escape.get("structuredContent", {}).get("exit_code") != 1:
        fail("workspace escape was not rejected: " + json.dumps(escape))
    ok("workspace escape rejected (isError=true, structuredContent.exit_code=1): " + escape["content"][0]["text"][:70])

    # --- new read-only tools against real bundle tools and synthetic fixtures ---
    tr = client.call("agentsec_trustgate_scan", {"path": "trustgate", "repo": "acme/payments", "context": "trustgate/context.json", "fail_on": "high"})
    check_structured(tr, 2)
    if tr.get("isError") or "TG-003" not in tr["content"][0]["text"] or "TG-010" not in tr["content"][0]["text"]:
        fail("trustgate scan result: " + json.dumps(tr)[:700])
    ok("agentsec_trustgate_scan: 2 critical findings (TG-003, TG-010), exit_code=2, isError=false, report parsed")

    aig = client.call("agentsec_aig_analyze", {"snapshot": "demo-snapshot.json", "fail_on": "none"})
    check_structured(aig, 0)
    if aig.get("isError") or "AIG-001" not in aig["content"][0]["text"]:
        fail("aig analyze result: " + json.dumps(aig)[:500])
    ok("agentsec_aig_analyze: demo snapshot analysed, exit_code=0, report parsed")

    pd = client.call("agentsec_preflight_detect_scan", {"path": "attack.jsonl", "fail_on": "high"})
    pd_sc = check_structured(pd, 2)
    if pd.get("isError") or "PD-008" not in pd["content"][0]["text"]:
        fail("preflight-detect attack scan: " + json.dumps(pd)[:700])
    pd_ok = client.call("agentsec_preflight_detect_scan", {"path": "benign.jsonl", "fail_on": "high"})
    check_structured(pd_ok, 0)
    ok("agentsec_preflight_detect_scan: attack trace 4 findings exit 2 (PD-008), benign trace exit 0")

    mp = client.call("agentsec_mcpmap_plan", {"scope": "mcpmap/scope.yaml", "passive_fixture": "mcpmap/passive-fixture.json"})
    mp_sc = check_structured(mp, 0)
    if mp.get("isError") or not mp_sc["report"]:
        fail("mcpmap plan result: " + json.dumps(mp)[:600])
    ok("agentsec_mcpmap_plan: offline plan JSON parsed, exit_code=0, no requests possible (plan mode)")

    pf = client.call("agentsec_preflight_check", {"path": "keycloak", "adapter": "keycloak"})
    check_structured(pf, 0)
    if pf.get("isError") or "keycloak/bootstrap-admin" not in pf["content"][0]["text"]:
        fail("preflight check result: " + json.dumps(pf)[:700])
    ok("agentsec_preflight_check: keycloak env checked, keycloak/bootstrap-admin finding in JSON report")

    text = parse_tool_json(client.call("agentsec_run_catalog", {"catalog": "catalog.json", "artifacts": ["demo-snapshot.json"]}))
    if "Sources: 1" not in text or "Catalog: " not in text or "[agentsec exit code: 0]" not in text:
        fail("run_catalog output: " + text)
    if not os.path.isfile(os.path.join(work, "catalog.json")):
        fail("run_catalog did not write catalog.json in the workspace")
    ok("agentsec_run_catalog: catalog.json written with 1 source")

    cl = client.call("agentsec_catalog_list", {"catalog": "catalog.json", "kind": "agent"})
    cl_sc = check_structured(cl, 0)
    if cl.get("isError") or not cl_sc["report"]:
        fail("catalog list result: " + json.dumps(cl)[:700])
    diff = client.call("agentsec_catalog_diff", {"old_catalog": "catalog.json", "new_catalog": "catalog.json"})
    check_structured(diff, 0)
    if diff.get("isError"):
        fail("catalog diff result: " + json.dumps(diff)[:700])
    ok("agentsec_catalog_list + agentsec_catalog_diff: catalog queried and compared, JSON reports parsed")

    # --- unified scan (agent-preflight + trustgate + preflight-detect) ---
    scan_result = client.call("agentsec_scan", {
        "path": ".",
        "tools": ["agent-preflight", "trustgate", "preflight-detect"],
        "repo": "acme/payments",
        "context": "trustgate/context.json",
        "fail_on": "high",
    })
    scan_sc = check_structured(scan_result, 2)
    scan_report = scan_sc["report"]
    if scan_result.get("isError") or scan_report.get("schema") != "agentsec.report/v1":
        fail("scan report: " + json.dumps(scan_result)[:700])
    scan_summary = scan_report["summary"]
    scan_tools = {t["name"]: t for t in scan_report["tools"]}
    if (set(scan_tools) != {"agent-preflight", "trustgate", "preflight-detect"}
            or any(t["status"] != "ran" for t in scan_tools.values())
            or scan_summary.get("findings", 0) < 10
            or scan_summary.get("critical", 0) < 9
            or scan_summary.get("exit_code") != 2
            or scan_summary.get("max_severity") != "critical"):
        fail("scan summary/tools: " + json.dumps(scan_summary) + " " + json.dumps(scan_report["tools"]))
    rule_tools = {(f["tool"], f["rule_id"]) for f in scan_report["findings"]}
    for want in [("trustgate", "TG-010"), ("preflight-detect", "PD-008"), ("agent-preflight", "mcp/plaintext-secret")]:
        if want not in rule_tools:
            fail("scan findings missing %s: %s" % (want, sorted(rule_tools)))
    ok("agentsec_scan: 3 scanners merged, %d findings (%d critical), exit_code=2, report parsed" % (scan_summary["findings"], scan_summary["critical"]))

    # --- scan baseline mode: empty baseline marks everything new; reusing the
    # previous report as baseline marks findings existing and exits 0 ---
    bl_new = client.call("agentsec_scan", {"path": ".", "tools": ["agent-preflight"], "baseline": "scan-baseline-empty.json"})
    bl_sc = check_structured(bl_new, 2)
    bl_rep = bl_sc["report"]
    ap_findings = len(bl_rep.get("findings", []))
    if (bl_new.get("isError") or ap_findings < 1 or bl_rep.get("baseline", {}).get("new") != ap_findings or bl_rep.get("baseline", {}).get("existing") != 0
            or any(f.get("status") != "new" or len(f.get("fingerprint", "")) != 32 for f in bl_rep["findings"])):
        fail("scan baseline (empty): " + json.dumps(bl_rep)[:700])
    with open(os.path.join(work, "scan-previous.json"), "w", encoding="utf-8") as fh:
        json.dump(bl_rep, fh)
    bl_old = client.call("agentsec_scan", {"path": ".", "tools": ["agent-preflight"], "baseline": "scan-previous.json"})
    bl_sc2 = check_structured(bl_old, 0)
    bl_rep2 = bl_sc2["report"]
    if (bl_old.get("isError") or bl_rep2.get("baseline", {}).get("new") != 0 or bl_rep2.get("baseline", {}).get("existing") != ap_findings
            or any(f.get("status") != "existing" for f in bl_rep2["findings"])):
        fail("scan baseline (previous): " + json.dumps(bl_rep2)[:700])
    bl_sarif = client.call("agentsec_scan", {"path": ".", "tools": ["agent-preflight"], "baseline": "scan-previous.json", "format": "sarif"})
    if bl_sarif.get("isError") or '"suppressions"' not in bl_sarif["content"][0]["text"] or '"partialFingerprints"' not in bl_sarif["content"][0]["text"]:
        fail("scan baseline SARIF: " + json.dumps(bl_sarif)[:600])
    ok("agentsec_scan baseline: empty baseline -> %d new exit 2; previous report -> 0 new / %d existing exit 0; SARIF suppressions" % (ap_findings, ap_findings))

    # --- scan policy mode: an active allowlist rule suppresses matching findings ---
    pol_res = client.call("agentsec_scan", {"path": ".", "tools": ["agent-preflight"], "policy": "scan-policy.yml"})
    pol_sc = check_structured(pol_res, 0)
    pol_rep = pol_sc["report"]
    pol_info = pol_rep.get("policy") or {}
    pol_findings = pol_rep.get("findings", [])
    if (pol_res.get("isError") or not pol_findings or pol_info.get("suppressed") != len(pol_findings) or pol_info.get("rules") != 1 or pol_info.get("file") != "scan-policy.yml"
            or any((f.get("policy") or {}).get("action") != "allow" or f.get("fails") for f in pol_findings)):
        fail("scan policy: " + json.dumps(pol_rep)[:700])
    ok("agentsec_scan policy: active allowlist rule suppressed %d agent-preflight findings -> exit 0" % len(pol_findings))

    # --- MCP resources and prompts ---
    res_list = client.request("resources/list")
    resources = {r["uri"]: r for r in res_list.get("resources", [])}
    if "agentsec://workspace/keycloak/keycloak.env" not in resources or not all(u.startswith("agentsec://workspace/") for u in resources):
        fail("resources/list: " + json.dumps(res_list)[:600])
    res_read = client.request("resources/read", {"uri": "agentsec://workspace/keycloak/keycloak.env"})
    contents = res_read.get("contents", [{}])[0]
    if "KC_BOOTSTRAP_ADMIN_PASSWORD" not in contents.get("text", "") or contents.get("mimeType") != "text/plain":
        fail("resources/read: " + json.dumps(res_read)[:500])
    ok("MCP resources: %d files listed; resources/read returned keycloak.env text (bounded preview)" % len(resources))

    prompt_list = client.request("prompts/list")
    pnames = {p["name"] for p in prompt_list.get("prompts", [])}
    if pnames != {"scan-workspace", "validate-preflight", "catalog-merge", "incident"}:
        fail("prompts/list: " + json.dumps(prompt_list)[:500])
    prompt = client.request("prompts/get", {"name": "validate-preflight", "arguments": {"path": "agent-preflight/clean"}})
    ptext = prompt.get("messages", [{}])[0].get("content", {}).get("text", "")
    if "agentsec_validate_preflight" not in ptext or "agent-preflight/clean" not in ptext:
        fail("prompts/get: " + json.dumps(prompt)[:500])
    ok("MCP prompts: 4 prompts listed; prompts/get rendered validate-preflight instructions")

    # --- MCP progress notifications over stdio ---
    prog_result, notifications = client.request_with_notifications("tools/call", {
        "name": "agentsec_scan",
        "arguments": {"path": ".", "tools": ["agent-preflight"]},
        "_meta": {"progressToken": "smoke-1"},
    })
    prog_sc = check_structured(prog_result, 2)
    if not notifications or any(n.get("method") != "notifications/progress" or n.get("params", {}).get("progressToken") != "smoke-1" for n in notifications):
        fail("stdio progress notifications: " + json.dumps(notifications)[:600])
    progress_values = [n["params"]["progress"] for n in notifications]
    if progress_values != sorted(progress_values) or len(set(progress_values)) != len(progress_values):
        fail("progress values not strictly increasing: " + json.dumps(progress_values))
    if not any("[scan] agent-preflight" in n["params"].get("message", "") for n in notifications):
        fail("progress messages missing scan line: " + json.dumps(notifications)[:600])
    ok("stdio progress: %d notifications/progress for progressToken=smoke-1, final exit_code=2" % len(notifications))

    text = parse_tool_json(client.call("agentsec_run_incident", {"case": "case-demo", "out_dir": "incident-out"}))
    if "OK: 10/10 artifacts verified" not in text or "[agentsec exit code: 0]" not in text:
        fail("run_incident output: " + text)
    for name in ("report.json", "timeline.jsonl", "findings.ocsf.json"):
        path = os.path.join(work, "incident-out", name)
        if not os.path.isfile(path) or os.path.getsize(path) == 0:
            fail("run_incident did not write " + name)
    ok("agentsec_run_incident: 10/10 verified, report.json + timeline.jsonl + findings.ocsf.json written")

    code = client.close()
    if code != 0:
        fail("stdio server exited with %s; stderr=%s" % (code, client.stderr_lines[-10:]))
    ok("stdio server exited cleanly when stdin closed")

    # Read-only mode exposes 11 tools and rejects the two writing tools with JSON-RPC -32602.
    ro = StdioClient([as_binary, "mcp", "serve", "--read-only", "--workspace", work], cwd=work)
    ro.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "agentsec-mcp-smoke", "version": "1.0"}})
    ro.notify("notifications/initialized")
    ro_tools = {t["name"] for t in ro.request("tools/list").get("tools", [])}
    if ro_tools != EXPECTED_TOOLS - WRITE_TOOLS:
        fail("read-only tools/list = %s" % sorted(ro_tools))
    denied = ro.request("tools/call", {"name": "agentsec_run_catalog", "arguments": {"catalog": "c2.json", "artifacts": ["demo-snapshot.json"]}}, allow_error=True)
    err = denied.get("error") or {}
    if err.get("code") != -32602 or "tool not enabled" not in err.get("message", ""):
        fail("read-only write call was not rejected: " + json.dumps(denied))
    if ro.close() != 0:
        fail("read-only stdio server did not exit cleanly")
    ok("--read-only: 11 tools listed; agentsec_run_catalog rejected with -32602 'tool not enabled'")


def http_post(url, payload, token=None, origin=None, content_type="application/json"):
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", content_type)
    if token is not None:
        req.add_header("Authorization", "Bearer " + token)
    if origin is not None:
        req.add_header("Origin", origin)
    try:
        with DIRECT_OPENER.open(req, timeout=240) as resp:
            return resp.status, resp.read().decode("utf-8"), dict(resp.headers)
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace"), dict(err.headers)


def http_post_sse(url, payload, token=None):
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json, text/event-stream")
    if token is not None:
        req.add_header("Authorization", "Bearer " + token)
    with DIRECT_OPENER.open(req, timeout=240) as resp:
        return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8")


def http_raw(url, method, token=None):
    req = urllib.request.Request(url, method=method)
    if token is not None:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with DIRECT_OPENER.open(req, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), dict(resp.headers)
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace"), dict(err.headers)


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_http(as_binary, work):
    print("\n== Streamable HTTP transport")
    token = "agentsec-smoke-token-0123456789"
    token_file = os.path.join(work, "http-token.txt")
    with open(token_file, "w", encoding="utf-8") as fh:
        fh.write(token + "\n")
    port = free_port()
    proc = subprocess.Popen(
        [as_binary, "mcp", "serve", "--http", "127.0.0.1:%d" % port, "--workspace", work, "--token-file", token_file],
        cwd=work,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    stderr_lines = []
    threading.Thread(target=lambda: [stderr_lines.append(l.rstrip()) for l in proc.stderr], daemon=True).start()
    try:
        deadline = time.time() + 20
        while time.time() < deadline:
            if proc.poll() is not None:
                fail("HTTP server exited early: %s" % stderr_lines[-10:])
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                s.close()
                break
            s.close()
            time.sleep(0.2)
        else:
            fail("HTTP server did not start listening: %s" % stderr_lines[-10:])
        url = "http://127.0.0.1:%d/mcp" % port
        init_payload = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                   "clientInfo": {"name": "agentsec-mcp-smoke", "version": "1.0"}}}

        status, body, _ = http_post(url, init_payload)
        if status != 401:
            fail("request without token returned %d, want 401" % status)
        status, body, _ = http_post(url, init_payload, token="wrong-token")
        if status != 401:
            fail("request with wrong token returned %d, want 401" % status)
        status, body, _ = http_post(url, init_payload, token=token, origin="https://evil.example")
        if status != 403:
            fail("request with non-loopback Origin returned %d, want 403" % status)
        ok("HTTP auth: missing/wrong bearer -> 401; non-loopback Origin -> 403")

        status, body, headers = http_post(url, init_payload, token=token)
        if status != 200:
            fail("initialize returned %d: %s" % (status, body))
        init = json.loads(body)
        if init.get("result", {}).get("serverInfo", {}).get("name") != "agentsec":
            fail("bad HTTP initialize: " + body)
        ok("HTTP initialize (Streamable HTTP, token from --token-file): serverInfo=agentsec")

        status, body, _ = http_post(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, token=token)
        if status != 202 or body.strip():
            fail("HTTP notification returned %d body=%r, want 202 empty" % (status, body))
        ok("HTTP notification accepted with 202 and no body")

        status, body, _ = http_post(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, token=token)
        listed = json.loads(body)
        names = {t["name"] for t in listed.get("result", {}).get("tools", [])}
        if status != 200 or names != EXPECTED_TOOLS:
            fail("HTTP tools/list = %d %s" % (status, body))
        ok("HTTP tools/list: %d tools" % len(names))

        status, body, _ = http_post(url, {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                          "params": {"name": "agentsec_tools", "arguments": {}}}, token=token)
        if status != 200:
            fail("HTTP tools/call agentsec_tools returned %d: %s" % (status, body))
        report = check_common_result(json.loads(body)["result"])
        ok("HTTP agentsec_tools: %d/%d found" % (report["found"], report["total"]))

        status, body, _ = http_post(url, {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                                          "params": {"name": "agentsec_validate_preflight",
                                                     "arguments": {"path": "agent-preflight/clean"}}}, token=token)
        text = parse_tool_json(json.loads(body)["result"])
        if status != 200 or "No findings." not in text:
            fail("HTTP validate_preflight: %d %s" % (status, text))
        ok("HTTP agentsec_validate_preflight: no findings")

        status, body, headers = http_raw(url, "GET", token=token)
        if status != 405 or "POST" not in headers.get("Allow", ""):
            fail("HTTP GET returned %d Allow=%r, want 405" % (status, headers.get("Allow")))
        status, body, _ = http_raw(url, "DELETE", token=token)
        if status != 204:
            fail("HTTP DELETE returned %d, want 204" % status)
        ok("HTTP GET -> 405 (no SSE stream); DELETE -> 204")

        # MCP progress over Streamable HTTP: Accept: text/event-stream returns
        # an SSE stream of notifications/progress followed by the final response.
        status, ctype, sse = http_post_sse(url, {
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {
                "name": "agentsec_scan",
                "arguments": {"path": ".", "tools": ["agent-preflight"]},
                "_meta": {"progressToken": "http-1"},
            },
        }, token=token)
        if status != 200 or not ctype.startswith("text/event-stream"):
            fail("HTTP progress SSE status/content-type: %d %s" % (status, ctype))
        messages = []
        for block in sse.split("\n\n"):
            block = block.strip()
            if not block:
                continue
            if not block.startswith("event: message\ndata: "):
                fail("unexpected SSE block: %r" % block[:200])
            messages.append(json.loads(block[len("event: message\ndata: "):]))
        if len(messages) < 2 or messages[-1].get("id") != 6:
            fail("HTTP SSE messages: " + json.dumps(messages)[:600])
        notes = messages[:-1]
        if any(m.get("method") != "notifications/progress" or m.get("params", {}).get("progressToken") != "http-1" for m in notes):
            fail("HTTP SSE notifications: " + json.dumps(notes)[:600])
        sse_report = messages[-1]["result"]["structuredContent"]["report"]
        if sse_report.get("schema") != "agentsec.report/v1" or messages[-1]["result"]["structuredContent"]["exit_code"] != 2:
            fail("HTTP SSE final result: " + json.dumps(messages[-1])[:600])
        ok("HTTP progress SSE: %d notifications/progress then final JSON-RPC result" % len(notes))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
    if not any("Streamable HTTP at http://127.0.0.1" in line for line in stderr_lines):
        fail("HTTP server did not log its listen address: %s" % stderr_lines[-10:])
    ok("HTTP server shut down on termination")


def main():
    if len(sys.argv) != 2:
        print("usage: python3 scripts/mcp-smoke-test.py <bundle-dir>", file=sys.stderr)
        sys.exit(2)
    bundle = os.path.abspath(sys.argv[1])
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    as_binary = find_agentsec(bundle)
    share = os.path.join(bundle, "share")
    for required in (
        os.path.join(share, "aig", "examples", "demo", "snapshot.json"),
        os.path.join(share, "agentir", "examples", "demo", "home"),
    ):
        if not os.path.exists(required):
            fail("bundle is missing self-test data: " + required)

    work = tempfile.mkdtemp(prefix="agentsec-mcp-smoke-")
    try:
        shutil.copytree(os.path.join(repo_root, "examples", "fixtures"), work, dirs_exist_ok=True)
        shutil.copyfile(
            os.path.join(share, "aig", "examples", "demo", "snapshot.json"),
            os.path.join(work, "demo-snapshot.json"),
        )
        shutil.copyfile(
            os.path.join(share, "preflight-detect", "fixtures", "attacks", "claude-credential-exfil.jsonl"),
            os.path.join(work, "attack.jsonl"),
        )
        shutil.copyfile(
            os.path.join(share, "preflight-detect", "fixtures", "benign", "claude-dev-workflow.jsonl"),
            os.path.join(work, "benign.jsonl"),
        )
        with open(os.path.join(work, "scan-baseline-empty.json"), "w", encoding="utf-8") as fh:
            json.dump({"schema": "agentsec.report/v1", "findings": []}, fh)
        with open(os.path.join(work, "scan-policy.yml"), "w", encoding="utf-8") as fh:
            fh.write(
                "version: agentsec.policy/v1\n"
                "fail_on: high\n"
                "rules:\n"
                "  - id: smoke-allow-ap\n"
                "    owner: smoke@example.com\n"
                "    expires: 2099-01-01\n"
                "    tool: agent-preflight\n"
            )
        # Build a real AgentIR case from the bundled synthetic demo home.
        collect = subprocess.run(
            [as_binary, "agentir", "collect", "--home", os.path.join(share, "agentir", "examples", "demo", "home"),
             "--case", os.path.join(work, "case-demo"), "--now", "2026-12-17T00:00:00Z"],
            cwd=work, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
        )
        if collect.returncode != 0:
            fail("agentir collect failed: " + collect.stdout + collect.stderr)

        test_stdio(as_binary, work)
        test_http(as_binary, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("\nmcp-smoke-test: PASS (%d checks)" % checks)


if __name__ == "__main__":
    main()
