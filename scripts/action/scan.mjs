#!/usr/bin/env node
// Composite GitHub Action runner for Amirhosseing/agentsec.
//
// Downloads (and SHA-256 + provenance verifies) the pinned release bundle for
// the runner platform, runs `agentsec scan` with JSON + SARIF outputs, writes a
// job summary and optional sticky PR comment, and exposes step outputs.
// Zero npm dependencies; Node 20+.
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";

const env = process.env;
const workspace = env.GITHUB_WORKSPACE || process.cwd();
const inputPath = (env.INPUT_PATH || ".").trim();
const version = (env.INPUT_VERSION || "").trim().replace(/^v/, "");
const bundleDirInput = (env.INPUT_BUNDLE_DIR || "").trim();
const tools = (env.INPUT_TOOLS || "").trim();
const sarifRel = (env.INPUT_SARIF_FILE || "agentsec.sarif").trim();
const reportRel = (env.INPUT_REPORT_FILE || "agentsec-report.json").trim();
const baselineRel = (env.INPUT_BASELINE_FILE || "").trim();
const baselineArtifact = (env.INPUT_BASELINE_ARTIFACT || "agentsec-baseline").trim() || "agentsec-baseline";
const baselineTtl = (env.INPUT_BASELINE_TTL || "").trim();
const changedOnly = String(env.INPUT_CHANGED_ONLY ?? "false").trim().toLowerCase() === "true";
const requireAll = String(env.INPUT_REQUIRE_ALL ?? "true").trim().toLowerCase() !== "false";
const changedSince = (env.INPUT_CHANGED_SINCE || "").trim();
const policyRel = (env.INPUT_POLICY_FILE || "").trim();
const policySource = (env.INPUT_POLICY_SOURCE || "auto").trim().toLowerCase();
const annotations = String(env.INPUT_ANNOTATIONS ?? "true").trim().toLowerCase() !== "false";
const defaultBranch = (env.DEFAULT_BRANCH || "").trim();
const verifyAttestation = String(env.INPUT_VERIFY_ATTESTATION ?? "true").trim().toLowerCase() !== "false";
const commentPr = String(env.INPUT_COMMENT_PR ?? "true").trim().toLowerCase() !== "false";
const apiUrl = (env.GITHUB_API_URL || "https://api.github.com").replace(/\/+$/, "");
const repository = env.GITHUB_REPOSITORY || "";
const ghToken = env.GITHUB_TOKEN || "";
const tempDirs = [];

function log(msg) {
  process.stdout.write(msg + "\n");
}

function setOutput(key, value) {
  if (!env.GITHUB_OUTPUT) return;
  fs.appendFileSync(env.GITHUB_OUTPUT, `${key}=${value}\n`);
}

function platformTag() {
  const osMap = { linux: "linux", darwin: "darwin", win32: "windows" };
  const archMap = { x64: "amd64", arm64: "arm64" };
  const osName = osMap[process.platform];
  const arch = archMap[process.arch];
  if (!osName || !arch) {
    throw new Error(`unsupported platform ${process.platform}/${process.arch} (AgentSec bundles: linux/darwin amd64+arm64, windows amd64)`);
  }
  if (osName === "windows" && arch !== "amd64") {
    throw new Error(`no AgentSec release bundle for ${osName}/${arch}`);
  }
  return { osName, arch, ext: osName === "windows" ? "zip" : "tar.gz" };
}

function binaryIn(dir) {
  for (const name of ["agentsec", "agentsec.exe"]) {
    const candidate = path.join(dir, name);
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

function download(url, dest, redirects = 0) {
  return new Promise((resolve, reject) => {
    if (redirects > 6) {
      reject(new Error("too many redirects downloading " + url));
      return;
    }
    const req = https.get(
      url,
      { headers: { "User-Agent": "agentsec-action" } },
      (res) => {
        if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) {
          res.resume();
          const next = new URL(res.headers.location, url).toString();
          download(next, dest, redirects + 1).then(resolve, reject);
          return;
        }
        if (res.statusCode !== 200) {
          res.resume();
          reject(new Error(`HTTP ${res.statusCode} downloading ${url}`));
          return;
        }
        const out = fs.createWriteStream(dest);
        out.on("error", reject);
        out.on("finish", () => out.close(() => resolve()));
        res.pipe(out);
      },
    );
    req.on("error", reject);
  });
}

function sha256File(file) {
  const hash = createHash("sha256");
  const fd = fs.openSync(file, "r");
  try {
    const buf = Buffer.alloc(1 << 20);
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      hash.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

function verifyProvenance(archive, asset) {
  if (!verifyAttestation) return;
  log(`Verifying GitHub build-provenance attestation for ${asset} (gh attestation verify)`);
  const childEnv = { ...process.env };
  if (!childEnv.GH_TOKEN && childEnv.GITHUB_TOKEN) childEnv.GH_TOKEN = childEnv.GITHUB_TOKEN;
  const args = [
    "attestation", "verify", archive,
    "--repo", "Amirhosseing/agentsec",
    "--signer-workflow", "Amirhosseing/agentsec/.github/workflows/release.yml",
  ];
  const res = spawnSync("gh", args, {
    encoding: "utf8",
    env: childEnv,
    maxBuffer: 16 << 20,
  });
  if (res.error) {
    throw new Error(
      `verify-attestation needs the GitHub CLI (gh) and network access (${res.error.message}); ` +
        `set verify-attestation: false or pass bundle-dir to skip`,
    );
  }
  if (res.status !== 0) {
    const tail = String(res.stderr || res.stdout || "").trim().split(/\r?\n/).slice(-6).join(" | ");
    throw new Error(`gh attestation verify failed for ${asset} (exit ${res.status}): ${tail}`);
  }
  log("Build-provenance attestation verified");
}

async function ensureBundle() {
  if (bundleDirInput) {
    const dir = path.resolve(workspace, bundleDirInput);
    const bin = binaryIn(dir);
    if (!bin) throw new Error(`bundle-dir ${dir} does not contain an agentsec binary`);
    log(`Using local AgentSec bundle: ${dir}`);
    return bin;
  }
  if (!/^[0-9A-Za-z._-]+$/.test(version)) throw new Error(`invalid version ${JSON.stringify(version)}`);
  const { osName, arch, ext } = platformTag();
  const asset = `agentsec_${version}_${osName}_${arch}.${ext}`;
  const base = `https://github.com/Amirhosseing/agentsec/releases/download/v${version}`;
  const cacheDir = env.RUNNER_TOOL_CACHE
    ? path.join(env.RUNNER_TOOL_CACHE, "agentsec", version, `${osName}-${arch}`)
    : path.join(os.tmpdir(), "agentsec-action-cache", version, `${osName}-${arch}`);
  const cachedArchive = path.join(cacheDir, asset);

  // Only the release archive is cached, never extracted binaries. Every run
  // copies it, verifies the copy and extracts that, so a cache changed by an
  // earlier job on a self-hosted runner cannot run.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agentsec-action-"));
  tempDirs.push(tmp);
  const archive = path.join(tmp, asset);
  const sumsFile = path.join(tmp, "checksums.txt");
  await download(`${base}/checksums.txt`, sumsFile);
  const sums = new Map();
  for (const line of fs.readFileSync(sumsFile, "utf8").split(/\r?\n/)) {
    const m = line.trim().match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (m) sums.set(path.basename(m[2].trim()), m[1].toLowerCase());
  }
  const want = sums.get(asset);
  if (!want) throw new Error(`checksums.txt for v${version} has no entry for ${asset}`);

  let fromCache = false;
  try {
    fs.copyFileSync(cachedArchive, archive);
    fromCache = sha256File(archive) === want;
    log(fromCache ? `Using cached ${asset}` : `::warning::agentsec: cached ${asset} does not match checksums.txt; downloading it again`);
  } catch {
    /* not cached */
  }
  if (!fromCache) {
    log(`Downloading ${base}/${asset}`);
    await download(`${base}/${asset}`, archive);
    const got = sha256File(archive);
    if (got !== want) throw new Error(`SHA-256 mismatch for ${asset}: got ${got}, want ${want}`);
  }
  log(`Verified ${asset} (sha256 ${want.slice(0, 16)}…)`);
  verifyProvenance(archive, asset);

  const extractDir = path.join(tmp, "extract");
  fs.mkdirSync(extractDir, { recursive: true });
  const tarArgs = ext === "zip" ? ["-xf", archive, "-C", extractDir] : ["-xzf", archive, "-C", extractDir];
  const tar = spawnSync("tar", tarArgs, { stdio: ["ignore", "inherit", "inherit"] });
  if (tar.error || tar.status !== 0) {
    throw new Error(`cannot extract ${asset} with tar: ${tar.error ? tar.error.message : "exit " + tar.status}`);
  }
  const entries = fs.readdirSync(extractDir).filter((n) => fs.statSync(path.join(extractDir, n)).isDirectory());
  if (entries.length !== 1) throw new Error(`unexpected archive layout in ${asset}`);
  const bin = binaryIn(path.join(extractDir, entries[0]));
  if (!bin) throw new Error(`bundle ${asset} does not contain an agentsec binary`);

  if (!fromCache) {
    // The cache only saves a download, so failing to write it is not an error.
    try {
      fs.mkdirSync(cacheDir, { recursive: true });
      const partial = `${cachedArchive}.${process.pid}`;
      fs.copyFileSync(archive, partial);
      fs.renameSync(partial, cachedArchive);
    } catch (err) {
      log(`Could not cache ${asset}: ${err.message}`);
    }
  }
  return bin;
}

function readReport(reportPath) {
  try {
    return JSON.parse(fs.readFileSync(reportPath, "utf8"));
  } catch {
    return null;
  }
}

function buildSummaryMarkdown(report, exitCode, meta = {}) {
  const lines = [];
  lines.push("### AgentSec scan", "");
  if (!report) {
    lines.push(`AgentSec scan finished with exit code ${exitCode}, but no JSON report was written.`, "");
    return lines.join("\n");
  }
  lines.push("| Scanner | Status | Findings |", "|---|---|---|");
  for (const t of report.tools || []) {
    lines.push(`| ${t.name} | ${t.status}${t.incomplete ? " (incomplete)" : ""} | ${t.findings} |`);
  }
  for (const t of (report.tools || []).filter((t) => t.incomplete)) {
    lines.push("", `> **Incomplete scan:** ${t.name} ${t.message}`);
  }
  const s = report.summary || {};
  lines.push("");
  lines.push(
    `**${s.findings} findings** (critical ${s.critical}, high ${s.high}, medium ${s.medium}, low ${s.low}, info ${s.info}) · ` +
      `max severity: ${s.max_severity} · fail-on: ${s.fail_on} · exit code: ${exitCode}`,
  );
  if (report.policy) {
    const p = report.policy;
    let policyLine = `Policy \`${meta.policyLabel || p.file}\` (${p.version}, ${p.rules} rule(s), ${p.path_rules} path rule(s)): ` +
      `${p.suppressed} suppressed, ${p.overridden} overridden, ${(p.expired || []).length} expired.`;
    if (p.expired && p.expired.length) policyLine += ` Expired (ignored): ${p.expired.map((id) => `\`${id}\``).join(", ")}.`;
    lines.push("", policyLine);
  }
  if (meta.policyNote) lines.push("", `> ${meta.policyNote}`);
  if (report.baseline) {
    const b = report.baseline;
    let baselineLine =
      `Baseline: **${b.new} new**, ${b.existing} existing, ${b.fixed} fixed, ${b.unverified || 0} unverified (baseline had ${b.baseline_findings} findings; new max severity: ${b.new_max_severity}).`;
    if (meta.baselineSource) baselineLine += ` Source: ${meta.baselineSource}.`;
    lines.push("", baselineLine);
  }
  if (report.baseline_expired) {
    lines.push("", `Baseline expired (${report.baseline_expired}) and was ignored: every finding is treated as new.`);
  }
  if (report.changed_only) {
    const c = report.changed_only;
    lines.push(`Changed-only since \`${c.since}\`: ${c.files.length} changed file(s), ${c.dropped_findings} finding(s) outside changed files dropped.`);
  }
  const findings = report.findings || [];
  if (findings.length > 0) {
    lines.push("", "Findings:", "");
    for (const f of findings.slice(0, 15)) {
      const loc = f.file ? ` (${f.file}${f.line ? ":" + f.line : ""})` : "";
      const tag = f.status === "new" ? " **[new]**" : f.status === "existing" ? " _(existing)_" : "";
      let line = `- **[${f.severity}]**${tag} \`${f.tool}\` ${f.rule_id}: ${f.title || f.message}${loc}`;
      if (f.policy && f.policy.action === "allow") {
        line = `- ~~**[${f.severity}]**${tag} \`${f.tool}\` ${f.rule_id}: ${f.title || f.message}${loc}~~ _(allowed by \`${f.policy.rule_id}\`, owner ${f.policy.owner}, expires ${f.policy.expires})_`;
      } else if (f.policy && f.policy.action === "override" && f.policy.original_severity) {
        line += ` _(policy \`${f.policy.rule_id}\`: ${f.policy.original_severity} → ${f.severity})_`;
      }
      lines.push(line);
    }
    if (findings.length > 15) lines.push(`- … and ${findings.length - 15} more (see the SARIF/JSON report)`);
  }
  lines.push("", "_Generated by [AgentSec](https://github.com/Amirhosseing/agentsec)._", "");
  return lines.join("\n");
}

function prNumberFromEvent() {
  if (!env.GITHUB_EVENT_PATH || !fs.existsSync(env.GITHUB_EVENT_PATH)) return null;
  try {
    const ev = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
    if (ev.pull_request && typeof ev.pull_request.number === "number") return ev.pull_request.number;
    if (typeof ev.number === "number" && ["pull_request", "pull_request_target"].includes(env.GITHUB_EVENT_NAME || "")) return ev.number;
  } catch {
    /* ignore malformed event payloads */
  }
  return null;
}

async function postPrComment(markdown) {
  if (!commentPr) {
    log("PR comment disabled (comment-pr: false)");
    return;
  }
  const eventName = env.GITHUB_EVENT_NAME || "";
  if (!["pull_request", "pull_request_target"].includes(eventName)) {
    log(`PR comment skipped (event ${eventName || "unknown"} is not a pull request)`);
    return;
  }
  const pr = prNumberFromEvent();
  if (!pr || !repository || !ghToken) {
    log("::warning::agentsec: PR comment skipped (missing pull request number, repository or token)");
    return;
  }
  const base = `${apiUrl}/repos/${repository}`;
  const headers = {
    Authorization: `Bearer ${ghToken}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "agentsec-action",
    "Content-Type": "application/json",
  };
  const marker = "<!-- agentsec-scan -->";
  const body = `${marker}\n${markdown}`;
  try {
    let existing = null;
    for (let page = 1; page <= 5 && !existing; page++) {
      const res = await fetch(`${base}/issues/${pr}/comments?per_page=100&page=${page}`, { headers });
      if (!res.ok) throw new Error(`list comments returned HTTP ${res.status}`);
      const comments = await res.json();
      if (!Array.isArray(comments) || comments.length === 0) break;
      existing =
        comments.find(
          (c) => c && c.user && c.user.login === "github-actions[bot]" && typeof c.body === "string" && c.body.includes(marker),
        ) || null;
    }
    if (existing) {
      const res = await fetch(`${base}/issues/comments/${existing.id}`, { method: "PATCH", headers, body: JSON.stringify({ body }) });
      if (!res.ok) throw new Error(`update comment returned HTTP ${res.status}`);
      const updated = await res.json();
      setOutput("comment-url", updated.html_url || "");
      log(`Updated sticky PR comment ${updated.html_url || existing.id}`);
    } else {
      const res = await fetch(`${base}/issues/${pr}/comments`, { method: "POST", headers, body: JSON.stringify({ body }) });
      if (!res.ok) throw new Error(`create comment returned HTTP ${res.status}`);
      const created = await res.json();
      setOutput("comment-url", created.html_url || "");
      log(`Posted PR comment ${created.html_url || ""}`);
    }
  } catch (err) {
    log(`::warning::agentsec: could not post PR comment: ${err.message}`);
  }
}

function apiHeaders() {
  return {
    Authorization: `Bearer ${ghToken}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "agentsec-action",
  };
}

// extractZipArchive extracts a zip file using only Node's zlib (stored and
// deflate entries), so baseline artifacts work on Linux, macOS and Windows
// runners without relying on an external unzip/tar that may not support zip.
// Entry paths are confined to destDir and sizes are bounded.
function extractZipArchive(zipPath, destDir) {
  const buf = fs.readFileSync(zipPath);
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 65535); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error("invalid zip: end of central directory not found");
  const total = buf.readUInt16LE(eocd + 10);
  const cdSize = buf.readUInt32LE(eocd + 12);
  const cdOffset = buf.readUInt32LE(eocd + 16);
  if (total > 512) throw new Error(`zip has too many entries (${total})`);
  if (cdOffset + cdSize > buf.length) throw new Error("invalid zip: central directory out of range");
  const root = path.resolve(destDir);
  let p = cdOffset;
  let totalOut = 0;
  for (let n = 0; n < total; n++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) throw new Error("invalid zip: bad central directory entry");
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const uncompSize = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localOffset = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString("utf8");
    p += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith("/")) continue;
    if (!name || name.includes("\0") || name.startsWith("/") || name.includes("\\") || /^[A-Za-z]:/.test(name)) {
      throw new Error("invalid zip entry path");
    }
    const parts = name.split("/");
    if (parts.some((seg) => seg === ".." || seg === "." || seg === "")) throw new Error("invalid zip entry path");
    if (uncompSize > 32 * 1024 * 1024) throw new Error("zip entry too large");
    totalOut += uncompSize;
    if (totalOut > 64 * 1024 * 1024) throw new Error("zip contents too large");
    if (localOffset + 30 > buf.length || buf.readUInt32LE(localOffset) !== 0x04034b50) throw new Error("invalid zip: bad local header");
    const lNameLen = buf.readUInt16LE(localOffset + 26);
    const lExtraLen = buf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    if (dataStart + compSize > buf.length) throw new Error("invalid zip: entry data out of range");
    const raw = buf.subarray(dataStart, dataStart + compSize);
    let data;
    if (method === 0) {
      data = Buffer.from(raw);
    } else if (method === 8) {
      data = zlib.inflateRawSync(raw, { maxOutputLength: uncompSize + 1 });
    } else {
      throw new Error(`unsupported zip compression method ${method}`);
    }
    if (data.length !== uncompSize) throw new Error("zip entry size mismatch");
    const outPath = path.resolve(root, ...parts);
    if (!outPath.startsWith(root + path.sep)) throw new Error("zip entry escapes destination");
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, data);
  }
}

function findReportFile(dir) {
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const ent of entries) {
    const p = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      const nested = findReportFile(p);
      if (nested) return nested;
    } else if (ent.name.endsWith(".json")) {
      try {
        const doc = JSON.parse(fs.readFileSync(p, "utf8"));
        if (doc && doc.schema === "agentsec.report/v1" && Array.isArray(doc.findings)) return p;
      } catch {
        /* not a JSON report */
      }
    }
  }
  return "";
}

// downloadBaselineArtifact downloads the newest non-expired artifact named
// baselineArtifact produced on the default branch and returns the path of the
// agentsec.report/v1 JSON file inside it (or "" when unavailable).
async function downloadBaselineArtifact() {
  if (!repository || !ghToken) {
    log(`::warning::agentsec: baseline artifact "${baselineArtifact}" skipped (missing repository or GITHUB_TOKEN)`);
    return "";
  }
  try {
    const headers = apiHeaders();
    let branch = defaultBranch;
    if (!branch) {
      const repoRes = await fetch(`${apiUrl}/repos/${repository}`, { headers });
      if (repoRes.ok) {
        const repoDoc = await repoRes.json();
        branch = (repoDoc && repoDoc.default_branch) || "";
      }
    }
    let chosen = null;
    for (let page = 1; page <= 3 && !chosen; page++) {
      const res = await fetch(
        `${apiUrl}/repos/${repository}/actions/artifacts?name=${encodeURIComponent(baselineArtifact)}&per_page=50&page=${page}`,
        { headers },
      );
      if (!res.ok) throw new Error(`list artifacts returned HTTP ${res.status}`);
      const data = await res.json();
      const list = Array.isArray(data.artifacts) ? data.artifacts : [];
      const candidates = list
        .filter((a) => a && !a.expired && (!branch || !a.workflow_run || a.workflow_run.head_branch === branch))
        .sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")) || (b.id || 0) - (a.id || 0));
      chosen = candidates[0] || null;
      if (list.length < 50) break;
    }
    if (!chosen) {
      log(`No baseline artifact "${baselineArtifact}" found${branch ? ` for ${branch}` : ""}; continuing without a baseline`);
      return "";
    }
    const zipRes = await fetch(`${apiUrl}/repos/${repository}/actions/artifacts/${chosen.id}/zip`, { headers, redirect: "follow" });
    if (!zipRes.ok) throw new Error(`download artifact returned HTTP ${zipRes.status}`);
    const bytes = Buffer.from(await zipRes.arrayBuffer());
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agentsec-baseline-"));
    tempDirs.push(tmp);
    const zipPath = path.join(tmp, "baseline.zip");
    fs.writeFileSync(zipPath, bytes);
    const extractDir = path.join(tmp, "extract");
    fs.mkdirSync(extractDir, { recursive: true });
    extractZipArchive(zipPath, extractDir);
    const reportFile = findReportFile(extractDir);
    if (!reportFile) throw new Error("baseline artifact does not contain an agentsec.report/v1 JSON report");
    const sha = chosen.workflow_run && chosen.workflow_run.head_sha ? `, commit ${String(chosen.workflow_run.head_sha).slice(0, 7)}` : "";
    log(`Using baseline artifact "${baselineArtifact}" (id ${chosen.id}${sha})`);
    return reportFile;
  } catch (err) {
    log(`::warning::agentsec: could not download baseline artifact "${baselineArtifact}": ${err.message}; continuing without a baseline`);
    return "";
  }
}

// resolvePolicy picks the policy file to enforce. On pull requests the default
// is the base commit's copy, so a pull request cannot waive its own findings.
// If the base commit has no policy the scan runs without one. Any other failure
// stops the scan, because the base policy may be stricter than the defaults.
async function resolvePolicy(isPr) {
  if (!["auto", "base", "head"].includes(policySource)) {
    throw new Error(`invalid policy-source ${JSON.stringify(policySource)} (use auto, base or head)`);
  }
  if (!policyRel) return { path: "", label: "", note: "" };
  const headPath = path.resolve(workspace, policyRel);
  if (policySource === "head" || !isPr) return { path: headPath, label: "", note: "" };

  const rel = path.relative(workspace, headPath).split(path.sep).join("/");
  if (!rel || rel === ".." || rel.startsWith("../") || path.isAbsolute(rel)) {
    throw new Error(`policy-file ${policyRel} is outside the workspace; set policy-source: head to use it on pull requests`);
  }
  let base = "";
  try {
    base = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, "utf8")).pull_request.base.sha;
  } catch {
    /* handled below */
  }
  let text = null;
  const cannotRead = (why) =>
    new Error(`cannot read ${policyRel} from the base branch (${why}); check contents: read, or set policy-source: head`);
  if (!/^[0-9a-f]{40,64}$/.test(String(base)) || !repository || !ghToken) {
    throw cannotRead("the base commit, repository or token is missing");
  }
  const url = `${apiUrl}/repos/${repository}/contents/${rel.split("/").map(encodeURIComponent).join("/")}?ref=${base}`;
  let res;
  try {
    res = await fetch(url, { headers: { ...apiHeaders(), Accept: "application/vnd.github.raw+json" } });
    if (res.ok) text = await res.text();
  } catch (err) {
    throw cannotRead(err.message);
  }
  if (!res.ok && res.status !== 404) throw cannotRead(`GitHub returned HTTP ${res.status}`);
  if (text === null) {
    const note = `Policy \`${policyRel}\` was not applied because the base branch does not have it. Policy changes take effect after they are merged.`;
    log(`::warning::agentsec: ${note}`);
    return { path: "", label: "", note };
  }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agentsec-policy-"));
  tempDirs.push(tmp);
  const basePath = path.join(tmp, path.basename(headPath));
  fs.writeFileSync(basePath, text);
  const normalize = (s) => s.replace(/\r\n/g, "\n");
  const headText = fs.existsSync(headPath) ? fs.readFileSync(headPath, "utf8") : "";
  let note = "";
  if (normalize(headText) !== normalize(text)) {
    note = `This pull request changes \`${policyRel}\`. The scan used the base branch copy; the changes take effect after they are merged.`;
    log(`::notice::agentsec: ${note}`);
  }
  return { path: basePath, label: `${policyRel} (base branch)`, note };
}

async function main() {
  const eventName = env.GITHUB_EVENT_NAME || "";
  const isPr = ["pull_request", "pull_request_target"].includes(eventName);
  const failOnInput = (env.INPUT_FAIL_ON || "auto").trim().toLowerCase();
  const failOnAllowed = ["auto", "new", "critical", "high", "medium", "low", "info", "none"];
  if (!failOnAllowed.includes(failOnInput)) {
    throw new Error(`invalid fail-on ${JSON.stringify(failOnInput)} (use auto, new, critical, high, medium, low, info or none)`);
  }
  // Automatic baseline selection must not bypass policy severity thresholds.
  // An explicit user-supplied severity remains an override in the Go engine.
  const isAutomaticThreshold = failOnInput === "auto" || failOnInput === "new";
  const failOn = isAutomaticThreshold ? "" : failOnInput;

  // Resolve the baseline: an explicit file, or the baseline artifact for pull
  // requests when fail-on is auto/new or baseline-file is "auto".
  let baselinePath = "";
  let baselineSource = "";
  const wantArtifact = baselineRel === "auto" || (baselineRel === "" && (failOnInput === "new" || (failOnInput === "auto" && isPr)));
  if (baselineRel && baselineRel !== "auto") {
    baselinePath = path.resolve(workspace, baselineRel);
    baselineSource = `file \`${baselineRel}\``;
  }
  if (!baselinePath && wantArtifact) {
    const downloaded = await downloadBaselineArtifact();
    if (downloaded) {
      baselinePath = downloaded;
      baselineSource = `artifact \`${baselineArtifact}\``;
    }
  }
  if (baselineRel && baselineRel !== "auto" && !fs.existsSync(baselinePath)) {
    throw new Error(`baseline-file ${baselineRel} does not exist`);
  }
  if ((failOnInput === "auto" || failOnInput === "new") && !baselinePath) {
    log(`::notice::agentsec: no baseline available, so every finding is treated as new; the policy threshold or built-in high floor applies`);
  }

  const policy = await resolvePolicy(isPr);
  const bin = await ensureBundle();
  const sarifPath = path.resolve(workspace, sarifRel);
  const sarifAbs = path.isAbsolute(sarifRel) ? sarifRel : path.resolve(workspace, sarifRel);
  const reportPath = path.resolve(workspace, reportRel);
  fs.mkdirSync(path.dirname(sarifPath), { recursive: true });
  fs.mkdirSync(path.dirname(reportPath), { recursive: true });
  const args = ["scan", inputPath, "--format", "json", "--output", reportPath, "--sarif-output", sarifPath];
  if (failOn) args.push("--fail-on", failOn);
  if (requireAll) args.push("--require-all");
  if (tools) args.push("--tools", tools);
  if (policy.path) args.push("--policy", policy.path);
  if (baselinePath) args.push("--baseline", baselinePath);
  if (baselineTtl) args.push("--baseline-ttl", baselineTtl);
  if (changedOnly) {
    args.push("--changed-only");
    if (changedSince) args.push("--since", changedSince);
  }
  args.push(annotations ? "--annotations" : "--no-annotations");
  log(`Running: ${path.basename(bin)} ${args.join(" ")}`);
  const res = spawnSync(bin, args, { cwd: workspace, stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  const exitCode = res.error ? 1 : res.status === null ? 1 : res.status;
  if (res.error) log(`agentsec scan failed to start: ${res.error.message}`);
  const sarifWritten = fs.existsSync(sarifPath) && fs.statSync(sarifPath).size > 0;
  const reportWritten = fs.existsSync(reportPath) && fs.statSync(reportPath).size > 0;
  setOutput("exit-code", String(exitCode));
  setOutput("sarif-file", sarifRel);
  setOutput("report-file", reportRel);
  setOutput("sarif-written", sarifWritten ? "true" : "false");
  setOutput("report-written", reportWritten ? "true" : "false");
  const report = readReport(reportPath);
  setOutput("baseline-used", baselinePath && !report?.baseline_expired ? "true" : "false");
  const baselineReady = [0, 2].includes(exitCode) && report?.schema === "agentsec.report/v1" &&
    !report.changed_only && report.summary?.tools_missing === 0 && report.summary.tools_error === 0;
  setOutput("baseline-ready", baselineReady ? "true" : "false");
  const markdown = buildSummaryMarkdown(report, exitCode, { baselineSource, policyLabel: policy.label, policyNote: policy.note });
  if (env.GITHUB_STEP_SUMMARY && report) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, markdown + "\n");
  await postPrComment(markdown);
  for (const dir of tempDirs) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      /* best effort */
    }
  }
  const reportSummary = report && report.summary ? report.summary : {};
  const effectiveFailOn = reportSummary.fail_on || (failOn || "high");
  log(`AgentSec scan finished with exit code ${exitCode} (0 clean, 2 findings at/above ${effectiveFailOn}${baselinePath ? " vs baseline" : ""}, 1 scanner error)`);
  process.exit(exitCode);
}

main().catch((err) => {
  process.stderr.write(`agentsec action error: ${err && err.message ? err.message : String(err)}\n`);
  setOutput("exit-code", "1");
  process.exit(1);
});
