"use strict";

(function () {
  const TOKEN_KEY = "agentsec.web.token";
  const MAX_UPLOAD_BYTES = 2 * 1024 * 1024;
  const MAX_RECONNECTS = 6;
  const state = {
    token: "",
    version: "",
    workspace: "",
    readOnly: false,
    role: "operator",
    actor: "anonymous",
    defs: [],
    lastOutput: "",
    lastReport: null,
    lastTool: "agentsec",
    currentJobId: null,
    currentAbort: null,
    lastEventId: "",
    progressLines: 0,
    browserOpen: false,
    browserPath: ".",
    jobHistory: [],
  };

  const $ = (id) => document.getElementById(id);
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  function loadStoredToken() {
    try {
      state.token = sessionStorage.getItem(TOKEN_KEY) || "";
    } catch (err) {
      state.token = "";
    }
    if (location.hash && location.hash.startsWith("#token=")) {
      try {
        const fromHash = decodeURIComponent(location.hash.slice("#token=".length));
        if (fromHash) {
          state.token = fromHash;
          sessionStorage.setItem(TOKEN_KEY, fromHash);
        }
      } catch (err) {
        /* ignore malformed fragment */
      }
      history.replaceState(null, "", location.pathname + location.search);
    }
  }

  function saveToken(token) {
    state.token = token || "";
    try {
      if (state.token) sessionStorage.setItem(TOKEN_KEY, state.token);
      else sessionStorage.removeItem(TOKEN_KEY);
    } catch (err) {
      /* sessionStorage can be unavailable in hardened browsers */
    }
  }

  // Minimal DOM builder; all dynamic strings go through textContent.
  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const key of Object.keys(attrs)) {
        const value = attrs[key];
        if (value === undefined || value === null || value === false) continue;
        if (key === "class") node.className = value;
        else if (key === "text") node.textContent = value;
        else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
        else if (value === true) node.setAttribute(key, "");
        else node.setAttribute(key, value);
      }
    }
    for (const child of children.flat()) {
      if (child === undefined || child === null || child === false) continue;
      node.appendChild(typeof child === "string" || typeof child === "number" ? document.createTextNode(String(child)) : child);
    }
    return node;
  }

  function authHeaders(extra) {
    const headers = Object.assign({}, extra || {});
    if (state.token) headers["Authorization"] = "Bearer " + state.token;
    return headers;
  }

  async function api(path, options) {
    options = options || {};
    const headers = authHeaders(options.headers);
    const init = { method: options.method || (options.body !== undefined ? "POST" : "GET"), headers };
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(options.body);
    }
    let resp;
    try {
      resp = await fetch(path, init);
    } catch (err) {
      const netErr = new Error("Network error: cannot reach the AgentSec server");
      netErr.network = true;
      throw netErr;
    }
    const text = await resp.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (err) {
        data = { raw: text };
      }
    }
    if (resp.status === 401) {
      const authErr = new Error("unauthorized");
      authErr.unauthorized = true;
      throw authErr;
    }
    if (!resp.ok) {
      const msg = data && data.error ? data.error : "HTTP " + resp.status;
      const httpErr = new Error(msg);
      httpErr.status = resp.status;
      throw httpErr;
    }
    return data;
  }

  function showAuth(message) {
    $("app").classList.add("hidden");
    $("auth").classList.remove("hidden");
    const err = $("auth-error");
    if (message) {
      err.textContent = message;
      err.classList.remove("hidden");
    } else {
      err.textContent = "";
      err.classList.add("hidden");
    }
    $("auth-token").value = state.token || "";
    $("auth-token").focus();
  }

  function hideAuth() {
    $("auth").classList.add("hidden");
    $("app").classList.remove("hidden");
  }

  function showBanner(message) {
    const banner = $("banner");
    if (!message) {
      banner.textContent = "";
      banner.classList.add("hidden");
      return;
    }
    banner.textContent = message;
    banner.classList.remove("hidden");
  }

  function updateSignout() {
    $("signout").classList.toggle("hidden", !state.token);
  }

  function canWrite() {
    return !state.readOnly && state.role === "operator";
  }

  function textOf(result) {
    const content = result && Array.isArray(result.content) ? result.content : [];
    const part = content.find((c) => c && c.type === "text");
    if (part && typeof part.text === "string") return part.text;
    if (result && result.structuredContent) return JSON.stringify(result.structuredContent, null, 2);
    return "(no output)";
  }

  function pillForExit(exitCode) {
    if (exitCode === 0) return { cls: "ok", label: "exit 0 · OK" };
    if (exitCode === 1) return { cls: "warn", label: "exit 1 · findings or error" };
    if (exitCode === 2) return { cls: "warn", label: "exit 2 · findings" };
    if (exitCode === 124) return { cls: "err", label: "exit 124 · canceled or timeout" };
    return { cls: "", label: "exit " + exitCode };
  }

  function safeName(name) {
    return String(name || "agentsec").toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "") || "agentsec";
  }

  function downloadText(filename, text, mime) {
    const blob = new Blob([text], { type: mime || "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  function setResultButtons(stateName) {
    const running = stateName === "running";
    $("cancel-run").classList.toggle("hidden", !running);
    $("copy-output").disabled = running || !state.lastOutput;
    $("download-output").disabled = running || !state.lastOutput;
    $("download-report").classList.toggle("hidden", running || !state.lastReport);
  }

  function showResult(title, result, elapsedMs, toolName) {
    state.lastOutput = textOf(result);
    const sc = (result && result.structuredContent) || {};
    state.lastReport = sc.report !== undefined && sc.report !== null ? sc.report : null;
    state.lastTool = toolName || sc.tool || "agentsec";
    state.currentJobId = null;
    state.currentAbort = null;
    $("result-section").classList.remove("hidden");
    $("result-title").textContent = title;
    const badge = $("result-badge");
    badge.className = "pill";
    if (result && result.isError) {
      badge.classList.add("err");
      badge.textContent = "tool error" + (sc.exit_code !== undefined ? " · exit " + sc.exit_code : "");
    } else if (sc.exit_code !== undefined) {
      const p = pillForExit(sc.exit_code);
      if (p.cls) badge.classList.add(p.cls);
      badge.textContent = p.label;
    } else {
      badge.classList.add("ok");
      badge.textContent = "done";
    }
    $("result-time").textContent = elapsedMs !== undefined ? elapsedMs + " ms" : "";
    $("result-output").textContent = state.lastOutput;
    const details = $("report-details");
    if (state.lastReport !== null) {
      $("result-report").textContent = JSON.stringify(state.lastReport, null, 2);
      details.classList.remove("hidden");
      details.open = false;
    } else {
      $("result-report").textContent = "";
      details.classList.add("hidden");
    }
    setResultButtons("done");
    $("result-section").scrollIntoView({ behavior: "smooth", block: "start" });
    refreshHistory();
  }

  function showResultError(title, message) {
    showResult(title, { isError: true, content: [{ type: "text", text: message }] }, undefined, state.lastTool);
  }

  function showRunning(title, toolName) {
    state.lastOutput = "";
    state.lastReport = null;
    state.lastTool = toolName || "agentsec";
    state.progressLines = 0;
    state.lastEventId = "";
    $("result-section").classList.remove("hidden");
    $("result-title").textContent = title;
    const badge = $("result-badge");
    badge.className = "pill running";
    badge.textContent = "running…";
    $("result-time").textContent = "";
    $("result-output").textContent = "Starting…\n";
    $("report-details").classList.add("hidden");
    setResultButtons("running");
    $("result-section").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function appendProgressLine(line) {
    const out = $("result-output");
    if (state.progressLines === 0) out.textContent = "";
    if (state.progressLines > 4000) return;
    state.progressLines += 1;
    out.textContent += line + "\n";
    out.scrollTop = out.scrollHeight;
  }

  function markReconnecting(jobId, attempt) {
    if (state.currentJobId !== jobId) return;
    const badge = $("result-badge");
    badge.className = "pill warn";
    badge.textContent = "reconnecting (" + attempt + ")…";
  }

  function markStreamAlive(jobId) {
    if (state.currentJobId !== jobId) return;
    const badge = $("result-badge");
    if (badge.textContent.startsWith("reconnecting")) {
      badge.className = "pill running";
      badge.textContent = "running…";
    }
  }

  // Stream Server-Sent Events from /api/jobs/<id>/events using fetch so the
  // bearer token can be sent in the Authorization header (EventSource cannot).
  // The last SSE id is tracked and sent back as Last-Event-ID after a dropped
  // connection so the server resumes exactly where the stream stopped.
  async function streamJob(jobId, onLine) {
    const controller = new AbortController();
    state.currentAbort = controller;
    state.lastEventId = "";
    let result = null;
    let attempts = 0;
    for (;;) {
      const headers = authHeaders();
      if (state.lastEventId) headers["Last-Event-ID"] = state.lastEventId;
      let resp;
      try {
        resp = await fetch("/api/jobs/" + encodeURIComponent(jobId) + "/events", {
          headers,
          signal: controller.signal,
        });
      } catch (err) {
        if (controller.signal.aborted) return null;
        attempts += 1;
        if (attempts > MAX_RECONNECTS) throw err;
        markReconnecting(jobId, attempts);
        await sleep(Math.min(1000 * attempts, 5000));
        continue;
      }
      if (resp.status === 401) {
        const e = new Error("unauthorized");
        e.unauthorized = true;
        throw e;
      }
      if (resp.status === 404) {
        const e = new Error("job is no longer available on the server");
        e.gone = true;
        throw e;
      }
      if (!resp.ok || !resp.body) {
        attempts += 1;
        if (attempts > MAX_RECONNECTS) throw new Error("event stream failed with HTTP " + resp.status);
        markReconnecting(jobId, attempts);
        await sleep(Math.min(1000 * attempts, 5000));
        continue;
      }
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let done = false;
      try {
        while (!done) {
          const chunk = await reader.read();
          if (chunk.done) break;
          buffer += decoder.decode(chunk.value, { stream: true });
          let idx;
          while ((idx = buffer.indexOf("\n\n")) >= 0) {
            const frame = buffer.slice(0, idx);
            buffer = buffer.slice(idx + 2);
            let event = "message";
            let data = "";
            let frameId = "";
            for (const rawLine of frame.split("\n")) {
              if (rawLine.startsWith("id:")) frameId = rawLine.slice(3).trim();
              else if (rawLine.startsWith("event:")) event = rawLine.slice(6).trim();
              else if (rawLine.startsWith("data:")) data += rawLine.slice(5).trim();
            }
            if (!data) continue;
            let parsed;
            try {
              parsed = JSON.parse(data);
            } catch (err) {
              continue;
            }
            markStreamAlive(jobId);
            if (event === "progress" && typeof parsed === "string") {
              onLine(parsed);
            } else if (event === "result") {
              result = parsed;
            }
            if (frameId) state.lastEventId = frameId;
            if (event === "done") {
              done = true;
              attempts = 0;
              try {
                await reader.cancel();
              } catch (err) {
                /* ignore */
              }
              return result;
            }
          }
        }
      } catch (err) {
        if (controller.signal.aborted) return null;
      }
      if (done) return result;
      if (controller.signal.aborted) return null;
      // The connection ended before "done": resume from the last event id.
      attempts += 1;
      if (attempts > MAX_RECONNECTS) throw new Error("event stream ended unexpectedly");
      markReconnecting(jobId, attempts);
      await sleep(Math.min(1000 * attempts, 5000));
    }
  }

  async function runTool(name, title, args) {
    const started = performance.now();
    const elapsed = () => Math.round(performance.now() - started);
    showRunning(title, name);
    let job;
    try {
      job = await api("/api/jobs", { body: { tool: name, arguments: args || {} } });
    } catch (err) {
      if (err.unauthorized) {
        showAuth("That token was rejected. Enter a valid token to continue.");
        return null;
      }
      if (err.status !== 404 && err.status !== 405) {
        showResultError(title, err.message || String(err));
        return null;
      }
      // Server without the async jobs API: fall back to the synchronous call.
      try {
        const res = await api("/api/tool/" + encodeURIComponent(name), { body: args || {} });
        showResult(title, res, elapsed(), name);
        return res;
      } catch (err2) {
        if (err2.unauthorized) {
          showAuth("That token was rejected. Enter a valid token to continue.");
          return null;
        }
        showResultError(title, err2.message || String(err2));
        return null;
      }
    }
    state.currentJobId = job.id;
    $("cancel-run").classList.remove("hidden");
    $("cancel-run").disabled = false;
    refreshHistory();
    let result = null;
    try {
      result = await streamJob(job.id, appendProgressLine);
    } catch (err) {
      if (err.unauthorized) {
        showAuth("That token was rejected. Enter a valid token to continue.");
        return null;
      }
      showResultError(title, err.gone ? err.message : "Progress stream failed: " + (err.message || String(err)));
      return null;
    }
    if (result) {
      showResult(title, result, elapsed(), name);
    } else if (state.currentJobId) {
      // Canceled client-side before a result arrived.
      showResultError(title, "Run canceled before a result was received.");
    }
    return result;
  }

  // Attach to an existing running job (for example after a page reload).
  async function attachJob(jobId, tool) {
    const started = performance.now();
    showRunning(tool + " — live job", tool);
    state.currentJobId = jobId;
    $("cancel-run").classList.remove("hidden");
    $("cancel-run").disabled = false;
    try {
      const result = await streamJob(jobId, appendProgressLine);
      if (result) {
        showResult(tool, result, Math.round(performance.now() - started), tool);
      } else if (state.currentJobId) {
        showResultError(tool, "Job stream was interrupted before a result arrived.");
      }
    } catch (err) {
      if (err.unauthorized) {
        showAuth("That token was rejected. Enter a valid token to continue.");
        return;
      }
      showResultError(tool, err.message || String(err));
    }
  }

  // ---------------------------------------------------------------------
  // Job history
  // ---------------------------------------------------------------------

  function renderJobHistory() {
    const wrap = $("job-history");
    const list = $("job-history-list");
    list.textContent = "";
    if (!state.jobHistory.length) {
      wrap.classList.add("hidden");
      return;
    }
    wrap.classList.remove("hidden");
    for (const j of state.jobHistory.slice(0, 12)) {
      const running = j.status === "running";
      const exit = j.exit_code !== undefined ? j.exit_code : "?";
      const label = j.tool.replace(/^agentsec_/, "") + (running ? " · running" : " · exit " + exit);
      const chip = el("button", {
        class: "btn small ghost job-chip" + (j.id === state.currentJobId ? " active" : ""),
        type: "button",
        text: label,
        title: "Job " + j.id,
      });
      chip.addEventListener("click", async () => {
        if (running) {
          if (j.id === state.currentJobId) return;
          attachJob(j.id, j.tool);
          return;
        }
        try {
          const snap = await api("/api/jobs/" + encodeURIComponent(j.id));
          if (snap && snap.result) showResult(snap.tool, snap.result, undefined, snap.tool);
          else if (snap && snap.status === "running") attachJob(snap.id, snap.tool);
          else showResultError(snap ? snap.tool : "job", "Job snapshot has no result.");
        } catch (err) {
          if (err.unauthorized) {
            showAuth("That token was rejected. Enter a valid token to continue.");
            return;
          }
          showBanner("Cannot load job: " + (err.message || String(err)));
        }
      });
      list.appendChild(chip);
    }
  }

  async function refreshHistory() {
    try {
      const data = await api("/api/jobs");
      state.jobHistory = data && Array.isArray(data.jobs) ? data.jobs : [];
      renderJobHistory();
    } catch (err) {
      /* older servers or transient errors: the history strip is optional */
    }
  }

  // ---------------------------------------------------------------------
  // Stack health
  // ---------------------------------------------------------------------

  function renderStack(report) {
    const grid = $("tool-grid");
    grid.textContent = "";
    if (!report || !Array.isArray(report.tools)) {
      $("stack-summary").textContent = "Tool status unavailable";
      return;
    }
    for (const t of report.tools) {
      const ok = !!t.found;
      const card = el("div", { class: "tool-card" + (ok ? "" : " missing") },
        el("div", { class: "tool-head" },
          el("span", { class: "tool-name", text: t.name }),
          el("span", { class: "dot " + (ok ? "ok" : "missing"), title: ok ? "available" : "missing" })
        ),
        el("div", { class: "tool-sub", text: (t.display_name || "") + (t.binary ? " · " + t.binary : "") }),
        el("div", { class: "tool-sub mono", text: ok ? (t.version || "version unknown") : "not found" }),
        el("div", { class: "tool-sub", text: ok ? (t.source || "") + " · " + (t.path || "") : "install it in the bundle or bin dir" })
      );
      grid.appendChild(card);
    }
    $("stack-summary").textContent = report.found + "/" + report.total + " tools available";
    $("tools-pill").textContent = report.found + "/" + report.total + " tools";
  }

  async function loadStack() {
    try {
      const res = await api("/api/tool/agentsec_tools", { body: {} });
      const report = res && res.structuredContent ? res.structuredContent.report : null;
      renderStack(report);
      showBanner("");
    } catch (err) {
      if (err.unauthorized) {
        showAuth("");
        return;
      }
      showBanner("Could not load tool status: " + (err.message || String(err)));
    }
  }

  // ---------------------------------------------------------------------
  // Workspace browser, preview and upload
  // ---------------------------------------------------------------------

  function formatBytes(n) {
    if (typeof n !== "number") return "";
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KiB";
    return (n / (1024 * 1024)).toFixed(1) + " MiB";
  }

  function hidePreview() {
    $("preview-panel").classList.add("hidden");
    $("preview-text").textContent = "";
    $("preview-path").textContent = "";
    $("preview-meta").textContent = "";
  }

  async function previewFile(path) {
    const panel = $("preview-panel");
    const pre = $("preview-text");
    const meta = $("preview-meta");
    $("preview-path").textContent = path;
    meta.textContent = "";
    pre.textContent = "Loading…";
    panel.classList.remove("hidden");
    try {
      const data = await api("/api/preview?path=" + encodeURIComponent(path));
      let info = formatBytes(data.size);
      if (data.truncated) info += " · truncated to 64 KiB";
      if (data.binary) {
        meta.textContent = info + " · binary";
        pre.textContent = "(binary file — preview not available)";
      } else {
        meta.textContent = info;
        pre.textContent = data.text && data.text.length ? data.text : "(empty file)";
      }
    } catch (err) {
      if (err.unauthorized) {
        showAuth("That token was rejected. Enter a valid token to continue.");
        panel.classList.add("hidden");
        return;
      }
      meta.textContent = "preview unavailable";
      pre.textContent = err.message || String(err);
    }
  }

  function renderBrowser(entries, truncated) {
    const list = $("browser-list");
    list.textContent = "";
    if (!entries || entries.length === 0) {
      list.appendChild(el("div", { class: "browser-empty muted", text: "Empty directory." }));
      return;
    }
    for (const e of entries) {
      const row = el("div", { class: "browser-row" });
      if (e.dir) {
        const open = el("button", { class: "browser-name dir", type: "button", text: e.name + "/" });
        open.addEventListener("click", () => loadWorkspace(e.path));
        row.appendChild(open);
        row.appendChild(el("span", { class: "muted", text: "folder" }));
      } else {
        row.appendChild(el("span", { class: "browser-name", text: e.name + (e.symlink ? " (symlink)" : "") }));
        row.appendChild(el("span", { class: "muted", text: e.symlink ? "not followed" : formatBytes(e.size) }));
        if (!e.symlink) {
          const preview = el("button", { class: "btn small ghost", type: "button", text: "Preview" });
          preview.addEventListener("click", () => previewFile(e.path));
          row.appendChild(preview);
          const copy = el("button", { class: "btn small ghost", type: "button", text: "Copy path" });
          copy.addEventListener("click", async () => {
            try {
              await navigator.clipboard.writeText(e.path);
              copy.textContent = "Copied";
              setTimeout(() => { copy.textContent = "Copy path"; }, 1200);
            } catch (err) {
              $("upload-status").textContent = "Path: " + e.path;
            }
          });
          row.appendChild(copy);
        }
      }
      list.appendChild(row);
    }
    if (truncated) {
      list.appendChild(el("div", { class: "browser-empty muted", text: "… list truncated at 1000 entries" }));
    }
  }

  async function loadWorkspace(path) {
    try {
      const data = await api("/api/workspace?path=" + encodeURIComponent(path || "."));
      state.browserPath = data.path || ".";
      $("browser-path").textContent = state.browserPath === "." ? "/ (workspace root)" : "/" + state.browserPath;
      $("browser-up").disabled = state.browserPath === ".";
      hidePreview();
      renderBrowser(data.entries, data.truncated);
    } catch (err) {
      if (err.unauthorized) {
        showAuth("");
        return;
      }
      $("upload-status").textContent = "Cannot list workspace: " + (err.message || String(err));
    }
  }

  async function toggleBrowser() {
    state.browserOpen = !state.browserOpen;
    $("browser-section").classList.toggle("hidden", !state.browserOpen);
    $("browse-toggle").textContent = state.browserOpen ? "Hide files" : "Browse files";
    if (state.browserOpen) {
      $("upload-controls").classList.toggle("hidden", !canWrite());
      await loadWorkspace(state.browserPath || ".");
    } else {
      hidePreview();
    }
  }

  async function uploadFile() {
    const input = $("upload-file");
    const status = $("upload-status");
    const file = input.files && input.files[0];
    if (!file) {
      status.textContent = "Choose a file first.";
      return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      status.textContent = "File is larger than the 2 MiB upload limit.";
      return;
    }
    const rel = state.browserPath === "." ? file.name : state.browserPath + "/" + file.name;
    status.textContent = "Uploading " + rel + "…";
    let resp;
    try {
      resp = await fetch("/api/upload?path=" + encodeURIComponent(rel), {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/octet-stream" }),
        body: await file.arrayBuffer(),
      });
    } catch (err) {
      status.textContent = "Upload failed: " + (err.message || String(err));
      return;
    }
    let data = {};
    try {
      data = await resp.json();
    } catch (err) {
      data = {};
    }
    if (resp.status === 401) {
      showAuth("That token was rejected. Enter a valid token to continue.");
      return;
    }
    if (!resp.ok) {
      status.textContent = "Upload failed: " + (data.error || "HTTP " + resp.status);
      return;
    }
    status.textContent = "Uploaded " + data.path + " (" + formatBytes(data.size) + ")";
    input.value = "";
    await loadWorkspace(state.browserPath);
  }

  // ---------------------------------------------------------------------
  // Forms generated from MCP inputSchema
  // ---------------------------------------------------------------------

  function buildField(toolName, key, schema, required) {
    const id = "field-" + toolName + "-" + key;
    const label = el("label", { for: id }, key + (required ? " *" : ""));
    const help = el("span", { class: "help", text: schema.description || "" });
    let control;
    let type;
    if (Array.isArray(schema.enum)) {
      type = "enum";
      control = el("select", { id, name: key },
        el("option", { value: "", text: "(default)" }),
        ...schema.enum.map((v) => el("option", { value: String(v), text: String(v) }))
      );
    } else if (schema.type === "boolean") {
      type = "boolean";
      control = el("input", { id, name: key, type: "checkbox" });
      const checkWrap = el("label", { class: "check", for: id }, control, schema.description || key);
      return { key, type, control, node: el("div", { class: "field" }, checkWrap) };
    } else if (schema.type === "array") {
      type = "array";
      control = el("textarea", { id, name: key, rows: "3", placeholder: "One item per line", spellcheck: "false" });
    } else {
      type = "string";
      control = el("input", { id, name: key, type: "text", spellcheck: "false", autocomplete: "off", placeholder: "relative path inside workspace" });
    }
    return { key, type, control, schema, required, node: el("div", { class: "field" }, label, control, help) };
  }

  function collectArgs(fields) {
    const args = {};
    const missing = [];
    for (const f of fields) {
      if (f.type === "boolean") {
        if (f.control.checked) args[f.key] = true;
        continue;
      }
      if (f.type === "array") {
        const items = f.control.value.split(/\r?\n/).map((s) => s.trim()).filter((s) => s.length > 0);
        if (items.length > 0) args[f.key] = items;
        else if (f.required) missing.push(f.key);
        continue;
      }
      const value = f.control.value.trim();
      if (value !== "") args[f.key] = value;
      else if (f.required) missing.push(f.key);
    }
    return { args, missing };
  }

  function renderActions() {
    const grid = $("actions-grid");
    grid.textContent = "";
    const actions = state.defs.filter((d) => d.name !== "agentsec_tools" && d.name !== "agentsec_doctor");
    if (!actions.length) {
      grid.appendChild(el("div", { class: "card muted", text: "No actions are enabled on this server." }));
      return;
    }
    for (const tool of actions) {
      const schema = tool.inputSchema || {};
      const props = schema.properties || {};
      const required = new Set(schema.required || []);
      const keys = Object.keys(props).sort((a, b) => Number(required.has(b)) - Number(required.has(a)));
      const fields = keys.map((key) => buildField(tool.name, key, props[key], required.has(key)));
      const formError = el("p", { class: "form-error hidden" });
      const submit = el("button", { class: "btn primary", type: "submit", text: "Run " + (tool.title || tool.name) });
      const readOnly = !!(tool.annotations && tool.annotations.readOnlyHint);
      const form = el("form", { class: "tool-form" }, ...fields.map((f) => f.node), formError, submit);

      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const collected = collectArgs(fields);
        if (collected.missing.length) {
          formError.textContent = "Required: " + collected.missing.join(", ");
          formError.classList.remove("hidden");
          return;
        }
        formError.classList.add("hidden");
        const original = submit.textContent;
        submit.disabled = true;
        submit.textContent = "Running…";
        try {
          await runTool(tool.name, tool.title || tool.name, collected.args);
        } finally {
          submit.disabled = false;
          submit.textContent = original;
        }
      });

      const card = el("div", { class: "card action-card" },
        el("div", { class: "action-head" },
          el("div", null,
            el("div", { class: "action-title", text: tool.title || tool.name }),
            el("div", { class: "tool-sub mono", text: tool.name })
          ),
          el("span", { class: "pill " + (readOnly ? "read" : "write"), text: readOnly ? "read-only" : "writes workspace" })
        ),
        el("p", { class: "action-desc", text: tool.description || "" }),
        form
      );
      grid.appendChild(card);
    }
  }

  // ---------------------------------------------------------------------
  // Doctor
  // ---------------------------------------------------------------------

  function renderDoctorChips(report) {
    const chips = $("doctor-chips");
    chips.textContent = "";
    if (!report) return;
    chips.appendChild(el("span", { class: "pill ok", text: "passed " + report.passed }));
    chips.appendChild(el("span", { class: "pill " + (report.failed ? "err" : ""), text: "failed " + report.failed }));
    chips.appendChild(el("span", { class: "pill " + (report.missing ? "warn" : ""), text: "missing " + report.missing }));
    chips.appendChild(el("span", { class: "pill " + (report.ok ? "ok" : "err"), text: report.ok ? "status OK" : "status FAILED" }));
  }

  async function runDoctor() {
    const btn = $("doctor-run");
    const original = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Running…";
    try {
      const args = { require_all: $("doctor-require-all").checked };
      const res = await runTool("agentsec_doctor", "Doctor — offline self-tests", args);
      if (res && res.structuredContent) renderDoctorChips(res.structuredContent.report);
    } finally {
      btn.disabled = false;
      btn.textContent = original;
    }
  }

  // ---------------------------------------------------------------------
  // Boot
  // ---------------------------------------------------------------------

  function applyInfo(info) {
    state.defs = info.tools || [];
    state.version = info.version || "";
    state.workspace = info.workspace || "";
    state.readOnly = !!info.read_only;
    state.role = info.role || "operator";
    state.actor = info.actor || "anonymous";
    $("version-pill").textContent = "v" + state.version;
    $("workspace").textContent = state.workspace;
    if (state.role === "viewer") {
      $("mode-pill").textContent = "viewer · read-only";
      $("mode-pill").className = "pill read";
    } else {
      $("mode-pill").textContent = state.readOnly ? "read-only" : "read + workspace writes";
      $("mode-pill").className = "pill " + (state.readOnly ? "read" : "write");
    }
    const rolePill = $("role-pill");
    if (state.token) {
      rolePill.textContent = state.role + " · " + state.actor;
      rolePill.className = "pill " + (state.role === "viewer" ? "read" : "write");
    } else {
      rolePill.className = "pill hidden";
    }
  }

  async function boot() {
    updateSignout();
    try {
      const info = await api("/api/tools");
      applyInfo(info);
      hideAuth();
      renderActions();
      await loadStack();
      await refreshHistory();
    } catch (err) {
      if (err.unauthorized) {
        showAuth(state.token ? "That token was rejected. Enter a valid token to continue." : "");
        return;
      }
      showAuth(err.message || String(err));
    }
  }

  function wire() {
    $("auth-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const token = $("auth-token").value.trim();
      if (!token) {
        showAuth("Enter the access token printed or configured for this server.");
        return;
      }
      state.token = token;
      const btn = $("auth-submit");
      btn.disabled = true;
      btn.textContent = "Connecting…";
      try {
        const info = await api("/api/tools");
        saveToken(token);
        applyInfo(info);
        hideAuth();
        updateSignout();
        renderActions();
        await loadStack();
        await refreshHistory();
      } catch (err) {
        state.token = "";
        showAuth(err.unauthorized ? "That token was rejected. Check the token or tokens file." : (err.message || String(err)));
      } finally {
        btn.disabled = false;
        btn.textContent = "Connect";
      }
    });

    $("doctor-run").addEventListener("click", runDoctor);
    $("signout").addEventListener("click", () => {
      saveToken("");
      state.token = "";
      location.hash = "";
      location.reload();
    });
    $("copy-output").addEventListener("click", async () => {
      if (!state.lastOutput) return;
      try {
        await navigator.clipboard.writeText(state.lastOutput);
        const btn = $("copy-output");
        const old = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = old; }, 1200);
      } catch (err) {
        /* clipboard needs a secure context; ignore */
      }
    });
    $("download-output").addEventListener("click", () => {
      if (!state.lastOutput) return;
      downloadText(safeName(state.lastTool) + "-output.txt", state.lastOutput, "text/plain;charset=utf-8");
    });
    $("download-report").addEventListener("click", () => {
      if (state.lastReport === null) return;
      downloadText(safeName(state.lastTool) + "-report.json", JSON.stringify(state.lastReport, null, 2) + "\n", "application/json;charset=utf-8");
    });
    $("cancel-run").addEventListener("click", async () => {
      if (!state.currentJobId) return;
      const btn = $("cancel-run");
      btn.disabled = true;
      try {
        await api("/api/jobs/" + encodeURIComponent(state.currentJobId), { method: "DELETE" });
      } catch (err) {
        if (err.unauthorized) showAuth("That token was rejected. Enter a valid token to continue.");
        else showBanner("Cancel failed: " + (err.message || String(err)));
      } finally {
        btn.disabled = false;
      }
    });
    $("browse-toggle").addEventListener("click", toggleBrowser);
    $("browser-refresh").addEventListener("click", () => loadWorkspace(state.browserPath));
    $("browser-up").addEventListener("click", () => {
      if (state.browserPath === ".") return;
      const parts = state.browserPath.split("/");
      parts.pop();
      loadWorkspace(parts.length ? parts.join("/") : ".");
    });
    $("upload-btn").addEventListener("click", uploadFile);
    $("preview-close").addEventListener("click", hidePreview);
  }

  document.addEventListener("DOMContentLoaded", () => {
    loadStoredToken();
    wire();
    boot();
  });
})();
