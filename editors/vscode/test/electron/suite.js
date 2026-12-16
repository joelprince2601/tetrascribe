"use strict";
// Runs inside VS Code (see run.js). Each check throws on failure, which fails the run.

const assert = require("assert");
const path = require("path");
const vscode = require("vscode");

const ID = "tetrascribe.tetrascribe-vscode";

async function waitFor(what, fn, ms = 90000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise(r => setTimeout(r, 250));
  }
}

const results = [];
async function check(name, fn) {
  const t = Date.now();
  await fn();
  results.push(`ok ${name} (${Date.now() - t} ms)`);
  console.log(`ok ${name}`);
}

async function run() {
  const folder = vscode.workspace.workspaceFolders[0].uri.fsPath;
  const fileUri = vscode.Uri.file(path.join(folder, "egress-private-only.enforce.yaml"));

  await check("the extension activates on a YAML file", async () => {
    const doc = await vscode.workspace.openTextDocument(fileUri);
    await vscode.window.showTextDocument(doc);
    assert.strictEqual(doc.languageId, "yaml");
    const ext = vscode.extensions.getExtension(ID);
    await waitFor("activation", () => ext.isActive);
  });

  await check("commands are registered", async () => {
    const all = await vscode.commands.getCommands(true);
    for (const c of ["tetrascribe.verify", "tetrascribe.showReadback", "tetrascribe.diffWithHead", "tetrascribe.openInStudio", "tetrascribe.copyStudioLink"]) {
      assert.ok(all.includes(c), c);
    }
  });

  await check("the checker runs on open and the status bar shows the verdict", async () => {
    const api = vscode.extensions.getExtension(ID).exports;
    const r = await waitFor("a check result", () => api.results.get(fileUri.toString()));
    assert.ok(!r.error, r.error);
    assert.strictEqual(r.verdict.status, "ok");
    assert.strictEqual(api.status.text, "$(pass) TetraScribe: OK");
  });

  await check("diagnostics appear for a broken edit after Verify policy", async () => {
    const editor = vscode.window.activeTextEditor;
    const text = editor.document.getText();
    const at = text.indexOf("  kprobes:");
    await editor.edit(e => e.replace(new vscode.Range(editor.document.positionAt(at), editor.document.positionAt(at + "  kprobes:".length)), "  kprobe:"));
    await vscode.commands.executeCommand("tetrascribe.verify");
    const diags = await waitFor("diagnostics", () => {
      const d = vscode.languages.getDiagnostics(fileUri).filter(x => x.source === "TetraScribe");
      return d.length ? d : null;
    });
    assert.strictEqual(diags[0].code.value, "crd-schema");
    assert.strictEqual(diags[0].severity, vscode.DiagnosticSeverity.Error);
    assert.strictEqual(editor.document.lineAt(diags[0].range.start.line).text.trim(), "kprobe:");
    assert.strictEqual(vscode.extensions.getExtension(ID).exports.status.text, "$(error) TetraScribe: broken");
    await vscode.commands.executeCommand("undo");
    await vscode.commands.executeCommand("tetrascribe.verify");
    await waitFor("the findings to clear", () => vscode.languages.getDiagnostics(fileUri).filter(x => x.source === "TetraScribe").length === 0);
  });

  await check("hover on the policy name gives the read-back", async () => {
    const doc = vscode.window.activeTextEditor.document;
    const line = doc.getText().split("\n").findIndex(l => /^\s+name:/.test(l));
    const hovers = await vscode.commands.executeCommand("vscode.executeHoverProvider", fileUri, new vscode.Position(line, 4));
    const text = hovers.map(h => h.contents.map(c => (typeof c === "string" ? c : c.value)).join("\n")).join("\n");
    assert.match(text, /TetraScribe read\\?-back/);
    assert.match(text, /Kill the process \\?\(SIGKILL\\?\)/);
  });

  await check("snippets for hooks and recipes are offered", async () => {
    const doc = await vscode.workspace.openTextDocument({language: "yaml", content: "tetragon"});
    await vscode.window.showTextDocument(doc);
    const list = await vscode.commands.executeCommand("vscode.executeCompletionItemProvider", doc.uri, new vscode.Position(0, 8));
    const labels = list.items.map(i => (typeof i.label === "string" ? i.label : i.label.label));
    for (const want of ["tetragon-hook-tcp_connect", "tetragon-kprobe-security_file_permission", "tetragon-shadow-file-read", "tetragon-shadow-file-read-enforce"]) {
      assert.ok(labels.includes(want), `${want} not in ${labels.slice(0, 20).join(", ")}`);
    }
    await vscode.commands.executeCommand("workbench.action.revertAndCloseActiveEditor");
  });

  await check("Show read-back opens the report", async () => {
    await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(fileUri));
    const uri = await vscode.commands.executeCommand("tetrascribe.showReadback");
    assert.ok(uri, "no report");
    const report = (await vscode.workspace.openTextDocument(uri)).getText();
    assert.match(report, /# TetraScribe report: egress-private-only\.enforce\.yaml/);
    assert.match(report, /What it does:/);
  });

  await check("the Studio link carries the policy", async () => {
    await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(fileUri));
    const api = vscode.extensions.getExtension(ID).exports;
    const url = api.studioLink(vscode.window.activeTextEditor.document);
    assert.ok(url.startsWith("https://joelprince2601.github.io/tetrascribe/studio.html#p="));
    // the string VS Code hands to the browser for this Uri (see OpenerService): encodeURI of the unencoded form
    assert.strictEqual(encodeURI(vscode.Uri.parse(url).toString(true)), url);
  });

  if (vscode.extensions.getExtension("redhat.vscode-yaml")) {
    await yamlExtensionChecks(folder);
  } else {
    console.log("skipped the schema checks: redhat.vscode-yaml is not loaded (see TETRASCRIBE_E2E_EXTENSIONS_DIR in run.js)");
  }
  // let checks started by opening files finish, so that each removes its temporary folder before VS Code closes
  await waitFor("checks to finish", () => vscode.extensions.getExtension(ID).exports.pendingCount() === 0);
  console.log(results.join("\n"));
}

async function openWith(file, text) {
  require("fs").mkdirSync(path.dirname(file), {recursive: true});
  require("fs").writeFileSync(file, text);
  const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(file));
  await vscode.window.showTextDocument(doc);
  return doc;
}

const schemaProblems = uri => vscode.languages.getDiagnostics(uri).filter(d => d.source !== "TetraScribe");

async function yamlExtensionChecks(folder) {
  await waitFor("the YAML extension", async () => {
    const yaml = vscode.extensions.getExtension("redhat.vscode-yaml");
    if (!yaml.isActive) await yaml.activate();
    return yaml.isActive;
  });

  await check("yamlValidation: kind values are offered in a *.tracingpolicy.yaml file", async () => {
    const doc = await openWith(path.join(folder, "policies", "new.tracingpolicy.yaml"), "apiVersion: cilium.io/v1alpha1\nkind: \n");
    const labels = await waitFor("kind completions", async () => {
      const list = await vscode.commands.executeCommand("vscode.executeCompletionItemProvider", doc.uri, new vscode.Position(1, 6));
      const l = list.items.map(i => (typeof i.label === "string" ? i.label : i.label.label));
      return l.includes("TracingPolicy") ? l : null;
    }, 60000);
    assert.ok(labels.includes("TracingPolicyNamespaced"));
  });

  await check("the schema contributor: a misspelled field in any file with a TracingPolicy kind", async () => {
    const doc = await openWith(path.join(folder, "any-name.yaml"),
      "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: x\nspec:\n  kprobe: []\n");
    const found = await waitFor("a schema problem", () => {
      const d = schemaProblems(doc.uri).filter(x => /kprobe is not allowed/.test(x.message));
      return d.length ? d : null;
    }, 60000);
    assert.strictEqual(found[0].range.start.line, 5);
  });

  await check("a Deployment is left alone", async () => {
    const doc = await openWith(path.join(folder, "deploy.yaml"), "apiVersion: apps/v1\nkind: Deployment\nspec:\n  kprobe: []\n");
    await new Promise(r => setTimeout(r, 4000));
    assert.deepStrictEqual(schemaProblems(doc.uri).map(d => d.message), []);
  });
}

module.exports = {run};
