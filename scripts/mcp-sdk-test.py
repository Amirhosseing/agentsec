#!/usr/bin/env python3
"""MCP conformance test for `agentsec mcp serve` using the official Python SDK.

Usage: python3 scripts/mcp-sdk-test.py <bundle-dir>

Requires the official Model Context Protocol Python SDK (`pip install mcp==2.4.0`).
Runs against a real bundle in an isolated temporary workspace and exercises both
transports through the SDK's typed client:

  * stdio: initialize, tools/list + annotations/outputSchema, structuredContent,
    tools/call (clean preflight and unified scan), progress notifications,
    resources/list + resources/read, prompts/list + prompts/get.
  * Streamable HTTP with a role tokens file: operator calls, scan progress over
    an SSE response, viewer tool filtering and role enforcement, resources.

Everything is offline and uses only synthetic fixtures from examples/fixtures.
"""
import asyncio
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

try:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
    from mcp.shared.exceptions import MCPError
except ImportError as exc:  # pragma: no cover - exercised only without the SDK
    print("FAIL: the official Python MCP SDK is required (pip install mcp==2.4.0): %s" % exc, file=sys.stderr)
    sys.exit(2)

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


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def text_of(result):
    for block in result.content:
        if getattr(block, "type", None) == "text":
            return block.text
    return ""


def check_model_listed(tools, want_count):
    names = {t.name for t in tools}
    if len(tools) != want_count:
        fail("tools/list returned %d tools, want %d" % (len(tools), want_count))
    for name in ("agentsec_tools", "agentsec_scan", "agentsec_doctor", "agentsec_validate_preflight", "agentsec_run_catalog"):
        if name not in names:
            fail("tools/list missing " + name)
    return names


async def check_stdio(as_binary, work):
    print("\n== stdio transport (official MCP SDK)")
    params = StdioServerParameters(command=as_binary, args=["mcp", "serve", "--workspace", work], cwd=work)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            caps = init.capabilities
            if init.server_info.name != "agentsec" or not (caps.tools and caps.resources and caps.prompts):
                fail("initialize: serverInfo=%s capabilities=%s" % (init.server_info, caps))
            ok("SDK initialize: server=%s version=%s protocol=%s (tools/resources/prompts advertised)" % (
                init.server_info.name, init.server_info.version, init.protocol_version))

            listed = await session.list_tools()
            check_model_listed(listed.tools, 13)
            for tool in listed.tools:
                ann = tool.annotations
                want_readonly = tool.name not in ("agentsec_run_catalog", "agentsec_run_incident")
                if ann is None or ann.read_only_hint is not want_readonly or ann.destructive_hint is not False or ann.open_world_hint is not False:
                    fail("%s annotations = %s" % (tool.name, ann))
                if not tool.title or not isinstance(tool.output_schema, dict) or tool.output_schema.get("type") != "object":
                    fail("%s missing title or outputSchema" % tool.name)
            ok("SDK tools/list: 13 tools, annotations + outputSchema parsed; 11 read-only + 2 writing")

            res = await session.call_tool("agentsec_tools", {})
            report = res.structured_content.get("report", {})
            if res.is_error or report.get("found") != 8 or report.get("total") != 8 or res.structured_content.get("exit_code") != 0:
                fail("agentsec_tools via SDK: %s" % json.dumps(res.structured_content)[:500])
            ok("SDK tools/call agentsec_tools: 8/8 found, structuredContent validated")

            res = await session.call_tool("agentsec_validate_preflight", {"path": "agent-preflight/clean"})
            if res.is_error or "No findings." not in text_of(res) or "[agentsec exit code: 0]" not in text_of(res):
                fail("validate_preflight via SDK: %r" % text_of(res))
            ok("SDK tools/call agentsec_validate_preflight: clean config, exit 0")

            # Progress notifications for a scan call (the SDK attaches a progressToken).
            progress = []

            async def on_progress(value, total, message):
                progress.append((value, total, message))

            res = await session.call_tool("agentsec_scan", {"path": ".", "tools": ["agent-preflight"], "fail_on": "high"}, progress_callback=on_progress)
            sc = res.structured_content or {}
            scan_report = sc.get("report") or {}
            if res.is_error or sc.get("exit_code") != 2 or scan_report.get("schema") != "agentsec.report/v1" or scan_report.get("summary", {}).get("findings") != 4:
                fail("agentsec_scan via SDK: %s" % json.dumps(sc)[:600])
            if not progress or any(msg is None for _, _, msg in progress) or not any("[scan] agent-preflight" in msg for _, _, msg in progress):
                fail("scan progress notifications via SDK: %s" % progress)
            values = [p[0] for p in progress]
            if values != sorted(values) or len(set(values)) != len(values):
                fail("progress values not strictly increasing: %s" % values)
            ok("SDK tools/call agentsec_scan: exit 2, report parsed, %d notifications/progress streamed" % len(progress))

            resources = await session.list_resources()
            uris = {str(r.uri) for r in resources.resources}
            if "agentsec://workspace/keycloak/keycloak.env" not in uris or not all(u.startswith("agentsec://workspace/") for u in uris):
                fail("resources/list via SDK: %s" % sorted(uris)[:10])
            read = await session.read_resource("agentsec://workspace/keycloak/keycloak.env")
            content = read.contents[0]
            if "KC_BOOTSTRAP_ADMIN_PASSWORD" not in getattr(content, "text", ""):
                fail("resources/read via SDK: %s" % content)
            ok("SDK resources: %d workspace files listed; read_resource(keycloak.env) returned bounded text" % len(uris))

            prompts = await session.list_prompts()
            pnames = {p.name for p in prompts.prompts}
            if pnames != {"scan-workspace", "validate-preflight", "catalog-merge", "incident"}:
                fail("prompts/list via SDK: %s" % pnames)
            prompt = await session.get_prompt("validate-preflight", {"path": "agent-preflight/clean"})
            ptext = prompt.messages[0].content.text
            if "agentsec_validate_preflight" not in ptext or "agent-preflight/clean" not in ptext:
                fail("prompts/get via SDK: %s" % ptext)
            ok("SDK prompts: 4 prompts listed; get_prompt(validate-preflight) rendered instructions")


async def run_http(as_binary, work, port, operator_token, viewer_token):
    print("\n== Streamable HTTP transport with role tokens (official MCP SDK)")
    base_url = "http://127.0.0.1:%d/mcp" % port

    async def connect(token):
        http_client = create_mcp_http_client(headers={"Authorization": "Bearer " + token})
        return http_client

    # --- operator ---
    op_client = await connect(operator_token)
    try:
        async with streamable_http_client(base_url, http_client=op_client) as (read, write):
            async with ClientSession(read, write) as session:
                init = await session.initialize()
                if init.server_info.name != "agentsec":
                    fail("HTTP initialize: %s" % init.server_info)
                listed = await session.list_tools()
                check_model_listed(listed.tools, 13)
                ok("SDK HTTP operator: initialize + tools/list (13 tools) over Streamable HTTP")

                res = await session.call_tool("agentsec_tools", {})
                if res.is_error or (res.structured_content or {}).get("report", {}).get("found") != 8:
                    fail("HTTP agentsec_tools: %s" % json.dumps(res.structured_content)[:500])
                ok("SDK HTTP operator: tools/call agentsec_tools -> 8/8 found")

                progress = []

                async def on_progress(value, total, message):
                    progress.append((value, total, message))

                res = await session.call_tool("agentsec_scan", {"path": ".", "tools": ["agent-preflight"], "fail_on": "high"}, progress_callback=on_progress)
                sc = res.structured_content or {}
                if res.is_error or sc.get("exit_code") != 2 or (sc.get("report") or {}).get("schema") != "agentsec.report/v1":
                    fail("HTTP agentsec_scan: %s" % json.dumps(sc)[:600])
                if not progress or not any(msg and "[scan] agent-preflight" in msg for _, _, msg in progress):
                    fail("HTTP scan progress via SDK: %s" % progress)
                ok("SDK HTTP operator: agentsec_scan streamed %d progress notifications over an SSE response" % len(progress))

                read = await session.read_resource("agentsec://workspace/keycloak/keycloak.env")
                if "KC_BOOTSTRAP_ADMIN_PASSWORD" not in getattr(read.contents[0], "text", ""):
                    fail("HTTP resources/read: %s" % read.contents[0])
                ok("SDK HTTP operator: resources/read over Streamable HTTP")
    finally:
        try:
            await op_client.aclose()
        except Exception:
            pass

    # --- viewer (read-only role) ---
    v_client = await connect(viewer_token)
    try:
        async with streamable_http_client(base_url, http_client=v_client) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                listed = await session.list_tools()
                names = {t.name for t in listed.tools}
                if len(listed.tools) != 11 or "agentsec_run_catalog" in names or "agentsec_run_incident" in names or "agentsec_scan" not in names:
                    fail("viewer tools/list: %d tools %s" % (len(listed.tools), sorted(names)))
                ok("SDK HTTP viewer: tools/list filtered to 11 read-only tools")

                try:
                    denied = await session.call_tool("agentsec_run_catalog", {"catalog": "c.json", "artifacts": ["demo-snapshot.json"]})
                    if not denied.is_error:
                        fail("viewer write tool call was not rejected: %s" % denied)
                except MCPError as exc:
                    if exc.code != -32602 or "role viewer" not in exc.message:
                        fail("viewer write tool error = %s code=%s" % (exc.message, exc.code))
                ok("SDK HTTP viewer: agentsec_run_catalog rejected with JSON-RPC -32602 (role viewer)")

                res = await session.call_tool("agentsec_validate_preflight", {"path": "agent-preflight/clean"})
                if res.is_error or "No findings." not in text_of(res):
                    fail("viewer read-only tool call: %r" % text_of(res))
                ok("SDK HTTP viewer: read-only tool call succeeds")
    finally:
        try:
            await v_client.aclose()
        except Exception:
            pass


async def run_async(as_binary, work, bundle):
    await check_stdio(as_binary, work)

    operator_token = "sdk-operator-token-0123456789"
    viewer_token = "sdk-viewer-token-0123456789"
    tokens_path = os.path.join(work, "sdk-tokens.json")
    tokens = {
        "tokens": [
            {"name": "sdk-operator", "role": "operator", "token": operator_token},
            {"name": "sdk-viewer", "role": "viewer", "sha256": hashlib.sha256(viewer_token.encode()).hexdigest()},
        ]
    }
    with open(tokens_path, "w", encoding="utf-8") as fh:
        json.dump(tokens, fh)

    port = free_port()
    proc = subprocess.Popen(
        [as_binary, "mcp", "serve", "--http", "127.0.0.1:%d" % port, "--workspace", work, "--tokens-file", tokens_path],
        cwd=work,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        deadline = time.time() + 20
        while time.time() < deadline:
            if proc.poll() is not None:
                fail("HTTP MCP server exited early: %s" % proc.stderr.read())
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                s.close()
                break
            s.close()
            time.sleep(0.2)
        else:
            fail("HTTP MCP server did not start listening")
        await run_http(as_binary, work, port, operator_token, viewer_token)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def main():
    if len(sys.argv) != 2:
        print("usage: python3 scripts/mcp-sdk-test.py <bundle-dir>", file=sys.stderr)
        sys.exit(2)
    bundle = os.path.abspath(sys.argv[1])
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    as_binary = find_agentsec(bundle)
    work = tempfile.mkdtemp(prefix="agentsec-mcp-sdk-")
    try:
        shutil.copytree(os.path.join(repo_root, "examples", "fixtures"), work, dirs_exist_ok=True)
        shutil.copyfile(
            os.path.join(bundle, "share", "aig", "examples", "demo", "snapshot.json"),
            os.path.join(work, "demo-snapshot.json"),
        )
        asyncio.run(run_async(as_binary, work, bundle))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("\nmcp-sdk-test: PASS (%d SDK checks)" % checks)


if __name__ == "__main__":
    main()
