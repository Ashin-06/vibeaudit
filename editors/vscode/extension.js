// Thin VS Code / Cursor client: starts `vibeaudit lsp` and lets vscode-languageclient do the rest
// (diagnostics, quick fixes, "fix all"). All analysis happens in the Python language server.
"use strict";

const vscode = require("vscode");
const { LanguageClient, TransportKind } = require("vscode-languageclient/node");
const { DOCUMENT_SELECTOR, resolveServer } = require("./server");

let client;

async function notifyMissingServer(detail) {
  const message = detail
    ? `vibeaudit: could not start the language server (${detail}). Install it with \`pip install vibeaudit\` or set vibeaudit.serverCommand.`
    : "vibeaudit: could not find the vibeaudit language server on PATH, in standard user script directories, or via `python -m vibeaudit`. Install it with `pip install vibeaudit` or set vibeaudit.serverCommand.";
  const choice = await vscode.window.showErrorMessage(message, "Retry", "Open Settings");
  if (choice === "Retry") {
    await vscode.commands.executeCommand("vibeaudit.restart");
  } else if (choice === "Open Settings") {
    await vscode.commands.executeCommand("workbench.action.openSettings", "vibeaudit.serverCommand");
  }
}

async function start(context) {
  if (vscode.workspace.isTrusted === false) {
    return;
  }
  const config = vscode.workspace.getConfiguration("vibeaudit");
  // machine-scoped settings: a cloned repository's .vscode/settings.json cannot change the program run here
  const rawCommand = config.get("serverCommand", "vibeaudit");
  const rawArgs = config.get("serverArgs", ["lsp"]);
  const resolved = await resolveServer({ rawCommand, rawArgs });
  if (!resolved) {
    client = undefined;
    await notifyMissingServer("");
    return;
  }
  client = new LanguageClient(
    "vibeaudit",
    "vibeaudit",
    { command: resolved.command, args: resolved.args, transport: TransportKind.stdio },
    { documentSelector: DOCUMENT_SELECTOR }
  );
  try {
    await client.start();
  } catch (err) {
    client = undefined;
    await notifyMissingServer(err && err.message ? err.message : String(err));
  }
}

async function activate(context) {
  context.subscriptions.push(
    vscode.commands.registerCommand("vibeaudit.restart", async () => {
      if (client) {
        await client.stop();
        client = undefined;
      }
      await start(context);
    })
  );
  await start(context);
}

function deactivate() {
  return client ? client.stop() : undefined;
}

module.exports = { activate, deactivate };
