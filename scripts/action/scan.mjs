#!/usr/bin/env node
// Composite GitHub Action runner for Amirhosseing/agentsec.
//
// Downloads (and SHA-256 verifies) the pinned release bundle for the runner
// platform, runs `agentsec scan` with JSON + SARIF outputs, writes a job
// summary and exposes step outputs. Zero npm dependencies; Node 20+.
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";

const env = process.env;
const workspace = env.GITHUB_WORKSPACE || process.cwd();
const inputPath = (env.INPUT_PATH || ".").trim();
const version = (env.INPUT_VERSION || "").trim().replace(/^v/, "");
const bundleDirInput = (env.INPUT_BUNDLE_DIR || "").trim();
const failOn = (env.INPUT_FAIL_ON || "high").trim();
const tools = (env.INPUT_TOOLS || "").trim();
const sarifRel = (env.INPUT_SARIF_FILE || "agentsec.sarif").trim();
const reportRel = (env.INPUT_REPORT_FILE || "agentsec-report.json").trim();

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
  const cacheRoot = env.RUNNER_TOOL_CACHE
    ? path.join(env.RUNNER_TOOL_CACHE, "agentsec", version, `${osName}-${arch}`)
    : path.join(os.tmpdir(), "agentsec-action-cache", version, `${osName}-${arch}`);
  const cached = binaryIn(cacheRoot);
  if (cached) {
    log(`Using cached AgentSec ${version} bundle: ${cacheRoot}`);
    return cached;
  }

  const asset = `agentsec_${version}_${osName}_${arch}.${ext}`;
  const base = `https://github.com/Amirhosseing/agentsec/releases/download/v${version}`;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agentsec-action-"));
  try {
    const archive = path.join(tmp, asset);
    const sumsFile = path.join(tmp, "checksums.txt");
    log(`Downloading ${base}/${asset}`);
    await Promise.all([download(`${base}/${asset}`, archive), download(`${base}/checksums.txt`, sumsFile)]);
    const sums = new Map();
    for (const line of fs.readFileSync(sumsFile, "utf8").split(/\r?\n/)) {
      const m = line.trim().match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
      if (m) sums.set(path.basename(m[2].trim()), m[1].toLowerCase());
    }
    const want = sums.get(asset);
    if (!want) throw new Error(`checksums.txt for v${version} has no entry for ${asset}`);
    const got = sha256File(archive);
    if (got !== want) throw new Error(`SHA-256 mismatch for ${asset}: got ${got}, want ${want}`);
    log(`Verified ${asset} (sha256 ${got.slice(0, 16)}…)`);

    const extractDir = path.join(tmp, "extract");
    fs.mkdirSync(extractDir, { recursive: true });
    const tarArgs = ext === "zip" ? ["-xf", archive, "-C", extractDir] : ["-xzf", archive, "-C", extractDir];
    const tar = spawnSync("tar", tarArgs, { stdio: ["ignore", "inherit", "inherit"] });
    if (tar.error || tar.status !== 0) {
      throw new Error(`cannot extract ${asset} with tar: ${tar.error ? tar.error.message : "exit " + tar.status}`);
    }
    const entries = fs.readdirSync(extractDir).filter((n) => fs.statSync(path.join(extractDir, n)).isDirectory());
    if (entries.length !== 1) throw new Error(`unexpected archive layout in ${asset}`);
    const rootDir = path.join(extractDir, entries[0]);
    fs.mkdirSync(path.dirname(cacheRoot), { recursive: true });
    try {
      fs.renameSync(rootDir, cacheRoot);
    } catch (err) {
      // Another process may have populated the cache concurrently.
      if (!binaryIn(cacheRoot)) throw err;
    }
    const bin = binaryIn(cacheRoot);
    if (!bin) throw new Error(`bundle ${asset} does not contain an agentsec binary`);
    return bin;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function writeSummary(reportRelPath, exitCode) {
  if (!env.GITHUB_STEP_SUMMARY) return;
  let report;
  try {
    report = JSON.parse(fs.readFileSync(reportRelPath, "utf8"));
  } catch {
    return;
  }
  const lines = [];
  lines.push("### AgentSec scan", "");
  lines.push("| Scanner | Status | Findings |", "|---|---|---|");
  for (const t of report.tools || []) {
    lines.push(`| ${t.name} | ${t.status} | ${t.findings} |`);
  }
  const s = report.summary || {};
  lines.push("");
  lines.push(
    `**${s.findings} findings** (critical ${s.critical}, high ${s.high}, medium ${s.medium}, low ${s.low}, info ${s.info}) · ` +
      `max severity: ${s.max_severity} · fail-on: ${s.fail_on} · exit code: ${exitCode}`,
  );
  lines.push("");
  if ((report.findings || []).length > 0) {
    lines.push("Top findings:", "");
    for (const f of report.findings.slice(0, 15)) {
      const loc = f.file ? ` (${f.file}${f.line ? ":" + f.line : ""})` : "";
      lines.push(`- **[${f.severity}]** \`${f.tool}\` ${f.rule_id}: ${f.title || f.message}${loc}`);
    }
    if (report.findings.length > 15) lines.push(`- … and ${report.findings.length - 15} more (see the SARIF/JSON report)`);
    lines.push("");
  }
  fs.appendFileSync(env.GITHUB_STEP_SUMMARY, lines.join("\n") + "\n");
}

async function main() {
  const bin = await ensureBundle();
  const sarifPath = path.resolve(workspace, sarifRel);
  const reportPath = path.resolve(workspace, reportRel);
  fs.mkdirSync(path.dirname(sarifPath), { recursive: true });
  fs.mkdirSync(path.dirname(reportPath), { recursive: true });
  const args = ["scan", inputPath, "--format", "json", "--output", reportPath, "--sarif-output", sarifPath, "--fail-on", failOn];
  if (tools) args.push("--tools", tools);
  log(`Running: ${path.basename(bin)} ${args.join(" ")}`);
  const res = spawnSync(bin, args, { cwd: workspace, stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  const exitCode = res.error ? 1 : res.status === null ? 1 : res.status;
  if (res.error) log(`agentsec scan failed to start: ${res.error.message}`);
  const sarifWritten = fs.existsSync(sarifPath) && fs.statSync(sarifPath).size > 0;
  setOutput("exit-code", String(exitCode));
  setOutput("sarif-file", sarifRel);
  setOutput("report-file", reportRel);
  setOutput("sarif-written", sarifWritten ? "true" : "false");
  writeSummary(reportPath, exitCode);
  log(`AgentSec scan finished with exit code ${exitCode} (0 clean, 2 findings at/above ${failOn}, 1 scanner error)`);
  process.exit(exitCode);
}

main().catch((err) => {
  process.stderr.write(`agentsec action error: ${err && err.message ? err.message : String(err)}\n`);
  setOutput("exit-code", "1");
  process.exit(1);
});
