"use strict";
// Runs test/electron/suite.js inside a real VS Code with this extension loaded from source.
//
//   npm install --no-save @vscode/test-electron      (in editors/vscode; or put it on NODE_PATH)
//   VSCODE_EXECUTABLE=/path/to/Code node test/electron/run.js
//
// VSCODE_EXECUTABLE: an installed VS Code to use; without it, @vscode/test-electron downloads the current stable one
// into VSCODE_TEST_CACHE (default: .vscode-test in the current folder).
// TETRASCRIBE_TEST_PYTHON: a Python with the tetrascribe package; default, the repository's .venv.
// TETRASCRIBE_E2E_EXTENSIONS_DIR: an extensions folder to load (for example one with redhat.vscode-yaml installed by
// code --extensions-dir <folder> --install-extension redhat.vscode-yaml); the suite then also checks the schema in the
// YAML extension. Without it every other extension is turned off.
// The run uses a fresh user data folder and opens a temporary workspace.

const fs = require("fs");
const os = require("os");
const path = require("path");
const {runTests} = require("@vscode/test-electron");

const EXT = path.resolve(__dirname, "..", "..");
const REPO = path.resolve(EXT, "..", "..");

async function main() {
  const python = process.env.TETRASCRIBE_TEST_PYTHON || [
    path.join(REPO, ".venv", "Scripts", "python.exe"), path.join(REPO, ".venv", "bin", "python"),
  ].find(p => fs.existsSync(p));
  if (!python) throw new Error("set TETRASCRIBE_TEST_PYTHON to a Python with the tetrascribe package");
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tsv-electron-"));
  const workspace = path.join(tmp, "workspace");
  fs.mkdirSync(path.join(workspace, ".vscode"), {recursive: true});
  fs.writeFileSync(path.join(workspace, ".vscode", "settings.json"), JSON.stringify({"tetrascribe.pythonPath": python}, null, 2));
  for (const f of ["egress-private-only.enforce.yaml", "cron-write.audit.yaml"]) {
    fs.copyFileSync(path.join(REPO, "cookbook", f), path.join(workspace, f));
  }
  const userDir = path.join(tmp, "user-data");
  fs.mkdirSync(path.join(userDir, "User"), {recursive: true});
  fs.writeFileSync(path.join(userDir, "User", "settings.json"), JSON.stringify({"redhat.telemetry.enabled": false}));
  const extensions = process.env.TETRASCRIBE_E2E_EXTENSIONS_DIR;
  try {
    await runTests({
      vscodeExecutablePath: process.env.VSCODE_EXECUTABLE || undefined,
      cachePath: process.env.VSCODE_TEST_CACHE || undefined,
      extensionDevelopmentPath: EXT,
      extensionTestsPath: path.join(__dirname, "suite.js"),
      extensionTestsEnv: {TETRASCRIBE_TEST_PYTHON: python},
      launchArgs: [workspace, ...(extensions ? ["--extensions-dir", extensions]
        : ["--disable-extensions", "--extensions-dir", path.join(tmp, "extensions")]),
        "--disable-workspace-trust", "--skip-welcome", "--skip-release-notes", "--disable-gpu", "--user-data-dir", userDir],
    });
  } finally {
    fs.rmSync(tmp, {recursive: true, force: true});
  }
}

main().catch(e => { console.error(e && e.message ? e.message : e); process.exit(1); });
