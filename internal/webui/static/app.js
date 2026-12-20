"use strict";

(function () {
  const TOKEN_KEY = "agentsec.web.token";
  const state = {
    token: "",
    version: "",
    workspace: "",
    readOnly: false,
    defs: [],
    lastOutput: "",
  };

  const $ = (id) => document.getElementById(id);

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

  async function api(path, options) {
    options = options || {};
    const headers = Object.assign({}, options.headers || {});
    if (state.token) headers["Authorization"] = "Bearer " + state.token;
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
    if (exitCode === 124) return { cls: "err", label: "exit 124 · timeout" };
    return { cls: "", label: "exit " + exitCode };
  }

  function showResult(title, result, elapsedMs) {
    state.lastOutput = textOf(result);
    $("result-section").classList.remove("hidden");
    $("result-title").textContent = title;
    const badge = $("result-badge");
    badge.className = "pill";
    const sc = (result && result.structuredContent) || {};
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
    if (sc.report !== undefined && sc.report !== null) {
      $("result-report").textContent = JSON.stringify(sc.report, null, 2);
      details.classList.remove("hidden");
      details.open = false;
    } else {
      $("result-report").textContent = "";
      details.classList.add("hidden");
    }
    $("copy-output").disabled = !state.lastOutput;
    $("result-section").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function showResultError(title, message) {
    showResult(title, { isError: true, content: [{ type: "text", text: message }] }, undefined);
  }

  async function runTool(name, title, args) {
    const started = performance.now();
    const elapsed = () => Math.round(performance.now() - started);
    try {
      const res = await api("/api/tool/" + encodeURIComponent(name), { body: args || {} });
      showResult(title, res, elapsed());
      return res;
    } catch (err) {
      if (err.unauthorized) {
        showAuth("That token was rejected. Enter a valid token to continue.");
        return null;
      }
      showResultError(title, err.message || String(err));
      return null;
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
      control = el("input", { id, name: key, type: "text", spellcheck: "false", autocomplete: "off", placeholder: "relative path" });
      control.setAttribute("placeholder", "relative path inside workspace");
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

  async function boot() {
    updateSignout();
    try {
      const info = await api("/api/tools");
      state.defs = info.tools || [];
      state.version = info.version || "";
      state.workspace = info.workspace || "";
      state.readOnly = !!info.read_only;
      $("version-pill").textContent = "v" + state.version;
      $("workspace").textContent = state.workspace;
      $("mode-pill").textContent = state.readOnly ? "read-only" : "read + workspace writes";
      $("mode-pill").className = "pill " + (state.readOnly ? "read" : "write");
      hideAuth();
      renderActions();
      await loadStack();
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
        state.defs = info.tools || [];
        state.version = info.version || "";
        state.workspace = info.workspace || "";
        state.readOnly = !!info.read_only;
        $("version-pill").textContent = "v" + state.version;
        $("workspace").textContent = state.workspace;
        $("mode-pill").textContent = state.readOnly ? "read-only" : "read + workspace writes";
        $("mode-pill").className = "pill " + (state.readOnly ? "read" : "write");
        hideAuth();
        updateSignout();
        renderActions();
        await loadStack();
      } catch (err) {
        state.token = "";
        showAuth(err.unauthorized ? "That token was rejected. Check AGENTSEC_WEB_TOKEN." : (err.message || String(err)));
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
  }

  document.addEventListener("DOMContentLoaded", () => {
    loadStoredToken();
    wire();
    boot();
  });
})();
