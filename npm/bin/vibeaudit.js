#!/usr/bin/env node
// `npx @ashin06/vibeaudit scan .` for people who do not use Python: runs the vibeaudit release with this package's
// version from PyPI. It tries uvx, then pipx, then a private virtual environment it creates once in the
// user's cache folder. vibeaudit itself has no runtime dependencies; only Python 3.11+ is needed.
"use strict";

const { spawnSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const VERSION = require("../package.json").version;
if (!/^[0-9A-Za-z._+-]+$/.test(String(VERSION))) {
  console.error("vibeaudit: invalid package version");
  process.exit(2);
}
const SPEC = `vibeaudit==${VERSION}`;
const args = process.argv.slice(2);
const win = process.platform === "win32";
// the next step a scan suggests has to work for someone who has no `vibeaudit` command
process.env.VIBEAUDIT_COMMAND = process.env.VIBEAUDIT_COMMAND || "npx @ashin06/vibeaudit";

function has(cmd, probe) {
  const r = spawnSync(cmd, probe || ["--version"], { stdio: "ignore", shell: false });
  return r.status === 0;
}

function run(cmd, cmdArgs) {
  const r = spawnSync(cmd, cmdArgs, { stdio: "inherit", shell: false });
  if (r.error) return null;
  return r.status === null ? 1 : r.status;
}

function python() {
  for (const cmd of win ? ["py", "python", "python3"] : ["python3", "python"]) {
    const probe = cmd === "py" ? ["-3", "-c", "import sys; sys.exit(sys.version_info < (3, 11))"]
      : ["-c", "import sys; sys.exit(sys.version_info < (3, 11))"];
    if (has(cmd, probe)) return cmd === "py" ? ["py", "-3"] : [cmd];
  }
  return null;
}

function cacheDir() {
  const base = process.env.XDG_CACHE_HOME || (win ? process.env.LOCALAPPDATA : null) || path.join(os.homedir(), ".cache");
  return path.join(base, "vibeaudit-npm", VERSION);
}

function main() {
  if (has("uvx")) {
    const code = run("uvx", ["--from", SPEC, "vibeaudit", ...args]);
    if (code !== null) return code;
  }
  if (has("pipx")) {
    const code = run("pipx", ["run", "--spec", SPEC, "vibeaudit", ...args]);
    if (code !== null) return code;
  }
  const py = python();
  if (!py) {
    console.error("vibeaudit needs Python 3.11 or newer (https://www.python.org/downloads/), or uv (https://docs.astral.sh/uv/).");
    return 2;
  }
  const venv = cacheDir();
  const bin = path.join(venv, win ? "Scripts" : "bin");
  const exe = path.join(bin, win ? "vibeaudit.exe" : "vibeaudit");
  if (!fs.existsSync(exe)) {
    const parent = path.dirname(venv);
    fs.mkdirSync(parent, win ? { recursive: true } : { recursive: true, mode: 0o700 });
    const tmp = `${venv}.tmp.${process.pid}.${Date.now()}`;
    const tmpBin = path.join(tmp, win ? "Scripts" : "bin");
    const tmpPip = path.join(tmpBin, win ? "python.exe" : "python");
    console.error(`vibeaudit: setting up ${SPEC} in ${venv} (once)`);
    try {
      if (run(py[0], [...py.slice(1), "-m", "venv", tmp]) !== 0) return 2;
      if (run(tmpPip, ["-m", "pip", "install", "--quiet", "--no-input", "--disable-pip-version-check", SPEC]) !== 0) return 2;
      try {
        fs.renameSync(tmp, venv);
      } catch (err) {
        if (!fs.existsSync(exe) && (!err || !["EEXIST", "ENOTEMPTY", "EPERM"].includes(err.code))) throw err;
      }
    } finally {
      try {
        fs.rmSync(tmp, { recursive: true, force: true });
      } catch (_err) {
        // best-effort cleanup
      }
    }
  }
  const code = run(exe, args);
  return code === null ? 2 : code;
}

process.exit(main());
