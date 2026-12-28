// Pure Node.js server resolution and document selector helpers for the VS Code / Cursor client.
// Never searches or executes anything inside the opened workspace folder.
"use strict";

const { execFile } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const LANGUAGES = [
  "python", "javascript", "javascriptreact", "typescript", "typescriptreact", "vue", "svelte",
  "go", "java", "kotlin", "csharp", "rust", "php", "ruby", "dart", "swift", "elixir",
];

// Include a glob fallback for languages whose IDs are not built into VS Code so files still
// receive diagnostics, hover, and code actions when third-party language extensions are absent.
const DOCUMENT_SELECTOR = [
  ...LANGUAGES.map((language) => ({ scheme: "file", language })),
  { scheme: "file", pattern: "**/*.{vue,svelte,kt,kts,ex,exs}" },
];

function compareVersionNamesDesc(a, b) {
  return String(b).localeCompare(String(a), undefined, { numeric: true });
}

function defaultIsFile(filePath) {
  try {
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function defaultReaddir(dirPath) {
  try {
    return fs.readdirSync(dirPath);
  } catch {
    return [];
  }
}

function userScriptCandidates(opts = {}) {
  const platform = opts.platform || process.platform;
  const homeDir = opts.homeDir !== undefined ? opts.homeDir : os.homedir();
  const env = opts.env || process.env;
  const isFile = opts.isFile || defaultIsFile;
  const readdir = opts.readdir || defaultReaddir;
  const p = platform === "win32" ? path.win32 : path.posix;

  const raw = [];
  if (platform === "win32") {
    if (homeDir) {
      raw.push(p.join(homeDir, ".local", "bin", "vibeaudit.exe"));
      raw.push(p.join(homeDir, "pipx", "venvs", "vibeaudit", "Scripts", "vibeaudit.exe"));
    }
    if (env.LOCALAPPDATA) {
      raw.push(p.join(env.LOCALAPPDATA, "uv", "tools", "vibeaudit", "Scripts", "vibeaudit.exe"));
      const programsPy = p.join(env.LOCALAPPDATA, "Programs", "Python");
      const dirs = readdir(programsPy)
        .filter((name) => /^Python/i.test(name))
        .sort(compareVersionNamesDesc);
      for (const name of dirs) {
        raw.push(p.join(programsPy, name, "Scripts", "vibeaudit.exe"));
      }
    }
    if (env.APPDATA) {
      const roamingPy = p.join(env.APPDATA, "Python");
      const dirs = readdir(roamingPy)
        .filter((name) => /^Python/i.test(name))
        .sort(compareVersionNamesDesc);
      for (const name of dirs) {
        raw.push(p.join(roamingPy, name, "Scripts", "vibeaudit.exe"));
      }
    }
  } else {
    if (homeDir) {
      raw.push(p.join(homeDir, ".local", "bin", "vibeaudit"));
    }
    if (platform === "darwin") {
      if (homeDir) {
        const libPy = p.join(homeDir, "Library", "Python");
        const dirs = readdir(libPy).slice().sort(compareVersionNamesDesc);
        for (const name of dirs) {
          raw.push(p.join(libPy, name, "bin", "vibeaudit"));
        }
      }
      raw.push("/opt/homebrew/bin/vibeaudit");
    }
    raw.push("/usr/local/bin/vibeaudit");
  }

  const seen = new Set();
  const found = [];
  for (const candidate of raw) {
    if (!seen.has(candidate)) {
      seen.add(candidate);
      if (isFile(candidate)) {
        found.push(candidate);
      }
    }
  }
  return found;
}

function pythonFallbacks(platform = process.platform) {
  if (platform === "win32") {
    return [
      { command: "python", prefix: [] },
      { command: "py", prefix: ["-3"] },
      { command: "python3", prefix: [] },
    ];
  }
  return [
    { command: "python3", prefix: [] },
    { command: "python", prefix: [] },
  ];
}

function canRun(command, args, timeoutMs = 4000) {
  return new Promise((resolve) => {
    execFile(
      command,
      args,
      { timeout: timeoutMs, windowsHide: true, maxBuffer: 64 * 1024 },
      (err) => resolve(!err)
    );
  });
}

async function resolveServer({ rawCommand, rawArgs } = {}, opts = {}) {
  const command = typeof rawCommand === "string" && rawCommand.trim() ? rawCommand.trim() : "vibeaudit";
  const args = Array.isArray(rawArgs) && rawArgs.every((a) => typeof a === "string") ? rawArgs : ["lsp"];
  if (command !== "vibeaudit") {
    return { command, args, source: "configured" };
  }

  const probe = opts.probe || canRun;
  const platform = opts.platform || process.platform;

  if (await probe("vibeaudit", ["--version"])) {
    return { command: "vibeaudit", args, source: "path" };
  }

  for (const candidate of userScriptCandidates(opts)) {
    if (await probe(candidate, ["--version"])) {
      return { command: candidate, args, source: "user-scripts" };
    }
  }

  for (const { command: pyCmd, prefix } of pythonFallbacks(platform)) {
    if (await probe(pyCmd, [...prefix, "-m", "vibeaudit", "--version"])) {
      return { command: pyCmd, args: [...prefix, "-m", "vibeaudit", ...args], source: "python-module" };
    }
  }

  return null;
}

module.exports = {
  LANGUAGES,
  DOCUMENT_SELECTOR,
  compareVersionNamesDesc,
  userScriptCandidates,
  pythonFallbacks,
  canRun,
  resolveServer,
};
