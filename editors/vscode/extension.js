"use strict";
// TetraScribe for VS Code: the TetraScribe checker, read-back and policy diff on Tetragon TracingPolicy YAML.
// Everything runs locally through the configured Python (python -m tetrascribe.ci, tetrascribe.explain,
// tetrascribe.policy_diff and python/tetrascribe_vscode.py). Nothing is sent anywhere, except that "Open in TetraScribe
// Studio" opens a browser with the policy in the link's fragment. No telemetry.

const fs = require("fs");
const os = require("os");
const path = require("path");
const core = require("./lib/core");
const {run: runProcess, limiter} = require("./lib/run");

const SCHEMA_SCHEME = "tetrascribe-schema";
const SCHEMA_URI = `${SCHEMA_SCHEME}://schema/tracingpolicy`;
const REPORT_SCHEME = "tetrascribe-report";
const CHECKABLE_SCHEMES = new Set(["file", "untitled"]);
// a line that names a policy or starts a hook entry; other lines never get a hover, so no process is started for them
const HOVER_LINE = /^\s*(?:-\s+)?(?:["']?(?:name|call|hook|event|subsystem|path)["']?\s*:)|^\s*-\s/;
const POLICY_KIND = /^\s*(?:-\s+)?["']?kind["']?\s*:\s*["']?TracingPolicy(?:Namespaced)?["']?\s*(?:#.*)?$/m;

function create(vscode, options = {}) {
  const run = options.run || runProcess;
  const extensionPath = options.extensionPath || __dirname;
  const tmpRoot = options.tmpdir || os.tmpdir();
  const queue = limiter(options.parallel || 2);

  const disposables = [];
  const results = new Map(); // uri -> {version, findings, verdict, headline, time} or {version, error}
  const pending = new Map(); // uri -> AbortController of the running check
  const outlines = new Map(); // uri -> {version, promise}
  const reports = new Map(); // report uri -> markdown text
  const shownErrors = new Set();
  const reportChanged = new vscode.EventEmitter();
  let reportCount = 0;

  const diagnostics = vscode.languages.createDiagnosticCollection("tetrascribe");
  const output = vscode.window.createOutputChannel("TetraScribe");
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  status.name = "TetraScribe verdict";
  status.command = "tetrascribe.verify";
  disposables.push(diagnostics, output, status, reportChanged);

  const config = uri => vscode.workspace.getConfiguration("tetrascribe", uri);
  const log = line => output.appendLine(`[${new Date().toLocaleTimeString()}] ${line}`);
  const trusted = () => vscode.workspace.isTrusted !== false;
  const key = doc => doc.uri.toString();

  function python(uri) {
    const folders = (vscode.workspace.workspaceFolders || []).map(f => f.uri.fsPath);
    return core.resolvePython(config(uri).get("pythonPath", ""), folders, process.platform);
  }

  const env = () => ({...process.env, PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1"});
  const timeout = uri => Math.max(5, Number(config(uri).get("timeoutSeconds", 60)) || 60) * 1000;

  const TEMP_PREFIX = "tetrascribe-vscode-";
  function tempDir() {
    return fs.mkdtempSync(path.join(tmpRoot, TEMP_PREFIX));
  }

  // A run cut short by VS Code closing leaves its temporary folder; remove this extension's folders older than an hour.
  function sweepTemp(now = Date.now()) {
    let names = [];
    try { names = fs.readdirSync(tmpRoot).filter(n => n.startsWith(TEMP_PREFIX)); } catch (e) { return 0; }
    let removed = 0;
    for (const n of names) {
      const dir = path.join(tmpRoot, n);
      try {
        if (now - fs.statSync(dir).mtimeMs > 3600 * 1000) { fs.rmSync(dir, {recursive: true, force: true}); removed++; }
      } catch (e) { log(`could not remove ${dir}: ${e.message}`); }
    }
    return removed;
  }

  function removeDir(dir) {
    try { fs.rmSync(dir, {recursive: true, force: true}); } catch (e) { log(`could not remove ${dir}: ${e.message}`); }
  }

  async function runPython(uri, args, opts = {}) {
    const py = python(uri);
    log(`${py.command} ${args.join(" ")}`);
    const res = await run(py.command, args, {env: env(), timeoutMs: timeout(uri), ...opts});
    if (res.code !== 0 && !(opts.okCodes || []).includes(res.code) && !res.aborted) {
      log(`exit ${res.code}${res.error ? ` (${res.error.message})` : ""}${res.timedOut ? " (timed out)" : ""}\n${res.stderr.trim()}`);
    }
    return {res, python: py.command};
  }

  function notifyOnce(message) {
    if (shownErrors.has(message)) return;
    shownErrors.add(message);
    vscode.window.showErrorMessage(`TetraScribe: ${message}`, "Open settings", "Show log").then(choice => {
      if (choice === "Open settings") vscode.commands.executeCommand("workbench.action.openSettings", "tetrascribe.pythonPath");
      if (choice === "Show log") output.show(true);
    });
  }

  function restricted() {
    vscode.window.showWarningMessage("TetraScribe runs Python to check policies, which is off in Restricted Mode. "
      + "Trust this workspace to use it.");
  }

  // ---------------------------------------------------------------- checking (python -m tetrascribe.ci)

  function wanted(doc, force) {
    if (!CHECKABLE_SCHEMES.has(doc.uri.scheme)) return false;
    if (force) return true;
    return doc.languageId === "yaml" && core.mayBePolicy(doc.getText());
  }

  function forget(doc) {
    const k = key(doc);
    diagnostics.delete(doc.uri);
    results.delete(k);
    outlines.delete(k);
    if (pending.has(k)) pending.get(k).abort();
    pending.delete(k);
  }

  function toDiagnostics(findings, showAllowed) {
    const severity = {
      error: vscode.DiagnosticSeverity.Error, warning: vscode.DiagnosticSeverity.Warning,
      information: vscode.DiagnosticSeverity.Information, hint: vscode.DiagnosticSeverity.Hint,
    };
    return findings.filter(f => showAllowed || !f.allowed).map(f => {
      const d = new vscode.Diagnostic(new vscode.Range(f.line, f.character, f.line, f.endCharacter),
        core.diagnosticMessage(f), severity[f.severity]);
      d.source = "TetraScribe";
      d.code = f.helpUri ? {value: f.code, target: vscode.Uri.parse(f.helpUri)} : f.code;
      return d;
    });
  }

  // Checks the text of the document as it is in the editor (saved or not) and returns the stored result.
  async function check(doc, {force = false} = {}) {
    if (!trusted() || !wanted(doc, force)) {
      if (!wanted(doc, force)) forget(doc);
      return null;
    }
    const k = key(doc);
    if (pending.has(k)) pending.get(k).abort();
    const abort = new AbortController();
    pending.set(k, abort);
    const version = doc.version;
    const text = doc.getText();
    updateStatus();
    return queue(async () => {
      if (abort.signal.aborted) return null;
      const dir = tempDir();
      try {
        fs.writeFileSync(path.join(dir, "policy.yaml"), text, "utf8");
        const sarifPath = path.join(dir, "result.sarif");
        const {res, python: py} = await runPython(doc.uri,
          ["-m", "tetrascribe.ci", "--root", dir, "policy.yaml", "--fail-on", "never", "--sarif", sarifPath],
          {cwd: dir, signal: abort.signal});
        if (res.aborted) return null;
        let result;
        if (res.code === 0 && fs.existsSync(sarifPath)) {
          const lines = text.split(/\r\n|\r|\n/);
          const findings = core.findingsFromSarif(JSON.parse(fs.readFileSync(sarifPath, "utf8")), lines);
          const parsed = core.parseCheckerLog(res.stdout);
          result = {version, findings, verdict: core.verdict(parsed, findings), headline: parsed.headline, time: new Date()};
          diagnostics.set(doc.uri, toDiagnostics(findings, config(doc.uri).get("showAllowedFindings", true)));
        } else {
          result = {version, error: core.explainFailure(res, py), time: new Date()};
          diagnostics.delete(doc.uri);
          notifyOnce(result.error);
        }
        results.set(k, result);
        return result;
      } catch (e) {
        const result = {version, error: `the checker's output could not be read (${e.message})`, time: new Date()};
        log(result.error);
        results.set(k, result);
        return result;
      } finally {
        removeDir(dir);
        if (pending.get(k) === abort) pending.delete(k);
        updateStatus();
      }
    });
  }

  // ---------------------------------------------------------------- status bar

  function updateStatus() {
    const editor = vscode.window.activeTextEditor;
    const doc = editor && editor.document;
    if (!doc || !CHECKABLE_SCHEMES.has(doc.uri.scheme)) { status.hide(); return; }
    const k = key(doc);
    const r = results.get(k);
    if (pending.has(k)) {
      status.text = "$(sync~spin) TetraScribe: checking";
      status.tooltip = "Running python -m tetrascribe.ci on this file.";
      status.show();
      return;
    }
    if (!r) { status.hide(); return; }
    const when = r.time.toLocaleTimeString();
    if (r.error) {
      status.text = "$(error) TetraScribe: checker failed";
      status.tooltip = `${r.error}\nLast run ${when}. Click to try again.`;
    } else {
      status.text = core.statusText(r.verdict);
      const head = r.headline ? r.headline.text : `${r.verdict.count} policies`;
      const stale = r.version !== doc.version ? " The file has changed since; save it to check again." : "";
      status.tooltip = `${head}.\nChecked ${when} against the Tetragon v1.8.0 schema, the hook catalog and the blast-radius lint.${stale}\nClick to check again.`;
    }
    status.show();
  }

  // ---------------------------------------------------------------- hover (python/tetrascribe_vscode.py outline)

  function outlineOf(doc) {
    const k = key(doc);
    const cached = outlines.get(k);
    if (cached && cached.version === doc.version) return cached.promise;
    const text = doc.getText();
    const promise = (async () => {
      const script = path.join(extensionPath, "python", "tetrascribe_vscode.py");
      const {res} = await runPython(doc.uri, [script, "outline"], {input: text, cwd: tmpRoot});
      if (res.code !== 0) return null;
      try { return JSON.parse(res.stdout); } catch (e) { log(`outline: ${e.message}`); return null; }
    })();
    outlines.set(k, {version: doc.version, promise});
    return promise;
  }

  function problemsIn(doc, policy) {
    const r = results.get(key(doc));
    if (!r || !r.findings) return null;
    const inside = r.findings.filter(f => !f.allowed && (!f.policy || (f.line >= policy.range.start.line && f.line <= policy.range.end.line)));
    return {errors: inside.filter(f => f.severity === "error").length, warnings: inside.filter(f => f.severity === "warning").length};
  }

  async function provideHover(doc, pos, token) {
    if (!trusted() || !config(doc.uri).get("hover.enabled", true) || !CHECKABLE_SCHEMES.has(doc.uri.scheme)) return null;
    if (!HOVER_LINE.test(doc.lineAt(pos.line).text) || !core.mayBePolicy(doc.getText())) return null;
    const outline = await outlineOf(doc);
    if (!outline || (token && token.isCancellationRequested)) return null;
    const target = core.hoverTarget(outline, {line: pos.line, character: pos.character});
    if (!target) return null;
    const md = new vscode.MarkdownString();
    md.isTrusted = {enabledCommands: ["tetrascribe.showReadback"]};
    const esc = core.escapeMarkdown;
    for (const part of core.hoverParts(target, problemsIn(doc, target.policy))) {
      if (part.strong) md.appendMarkdown(`**${esc(part.strong)}**\n\n`);
      if (part.text) md.appendMarkdown(`${esc(part.text)}\n\n`);
      if (part.list) md.appendMarkdown(part.list.map(line => `- ${esc(line)}\n`).join("") + "\n");
      if (part.note) md.appendMarkdown(`*${esc(part.note)}*\n\n`);
    }
    md.appendMarkdown("[Full report: every verifier layer and the risks](command:tetrascribe.showReadback)");
    const r = target.range;
    const lineLength = doc.lineAt(r.end.line).text.length;
    return new vscode.Hover(md, new vscode.Range(r.start.line, r.start.character, r.end.line, Math.min(r.end.character, lineLength)));
  }

  // ---------------------------------------------------------------- reports (Markdown preview of a virtual document)

  // Reports stay readable while VS Code shows them; the oldest go once there are more than MAX_REPORTS.
  const MAX_REPORTS = 40;
  function keepReport(uri, text) {
    reports.set(uri.toString(), text);
    while (reports.size > MAX_REPORTS) reports.delete(reports.keys().next().value);
  }

  async function showReport(title, markdown) {
    const safe = title.replace(/[^\w.-]+/g, "-").slice(0, 80) || "report";
    const uri = vscode.Uri.parse(`${REPORT_SCHEME}:/${++reportCount}/${safe}.md`);
    keepReport(uri, markdown);
    reportChanged.fire(uri);
    try {
      await vscode.commands.executeCommand("markdown.showPreview", uri);
    } catch (e) {
      await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(uri), {preview: true});
    }
    return uri;
  }

  function activeDocument() {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
      vscode.window.showInformationMessage("TetraScribe: open a TracingPolicy YAML file first.");
      return null;
    }
    return editor.document;
  }

  function baseName(doc) {
    return doc.uri.scheme === "file" ? path.basename(doc.uri.fsPath) : (doc.uri.path.split("/").pop() || "untitled");
  }

  // ---------------------------------------------------------------- commands

  async function verifyCommand() {
    const doc = activeDocument();
    if (!doc) return null;
    if (!trusted()) { restricted(); return null; }
    const r = await check(doc, {force: true});
    if (!r) return null;
    if (r.error) return r; // already shown
    const head = r.headline ? r.headline.text : "";
    if (!r.verdict.count) {
      vscode.window.showInformationMessage("TetraScribe: no TracingPolicy or TracingPolicyNamespaced was found in this file.");
    } else if (r.findings.some(f => !f.allowed)) {
      vscode.window.showWarningMessage(`TetraScribe: ${head}.`, "Show Problems").then(choice => {
        if (choice) vscode.commands.executeCommand("workbench.actions.view.problems");
      });
    } else {
      vscode.window.showInformationMessage(`TetraScribe: ${head}.`);
    }
    return r;
  }

  async function readbackCommand() {
    const doc = activeDocument();
    if (!doc) return null;
    if (!trusted()) { restricted(); return null; }
    const name = baseName(doc);
    const {res, python: py} = await vscode.window.withProgress(
      {location: vscode.ProgressLocation.Window, title: "TetraScribe: explaining the policy"},
      () => runPython(doc.uri, ["-m", "tetrascribe.explain", "-", "--format", "markdown", "--label", name],
        {input: doc.getText(), cwd: tmpRoot, okCodes: [1]}));
    if (res.code !== 0 && res.code !== 1) {
      const msg = res.code === 2 ? (res.stderr.trim() || "the input could not be read") : core.explainFailure(res, py);
      vscode.window.showErrorMessage(`TetraScribe: ${msg}`);
      return null;
    }
    const body = res.stdout.trim() || "No TracingPolicy was found in this file.";
    return showReport(`read-back ${name}`, `# TetraScribe report: ${name}\n\nFrom \`python -m tetrascribe.explain\` on the text in `
      + `the editor (saved or not), ${new Date().toLocaleString()}. Replays go through a simulator of the policy language, `
      + `not a kernel.\n\n${body}\n`);
  }

  async function git(args, cwd) {
    return run("git", args, {cwd, env: process.env, timeoutMs: 30000});
  }

  async function diffCommand() {
    const doc = activeDocument();
    if (!doc) return null;
    if (!trusted()) { restricted(); return null; }
    if (doc.uri.scheme !== "file") {
      vscode.window.showInformationMessage("TetraScribe: save the file in a git repository to compare it with HEAD.");
      return null;
    }
    const file = doc.uri.fsPath;
    const top = await git(["rev-parse", "--show-toplevel"], path.dirname(file));
    if (top.error && top.error.code === "ENOENT") {
      vscode.window.showErrorMessage("TetraScribe: git was not found on the PATH.");
      return null;
    }
    if (top.code !== 0) {
      vscode.window.showInformationMessage("TetraScribe: this file is not in a git repository.");
      return null;
    }
    const root = top.stdout.trim();
    let rel = path.relative(fs.realpathSync.native ? fs.realpathSync.native(root) : root,
      fs.realpathSync.native ? fs.realpathSync.native(file) : file);
    rel = rel.split(path.sep).join("/");
    const old = await git(["show", `HEAD:${rel}`], root);
    if (old.code !== 0) {
      vscode.window.showInformationMessage(`TetraScribe: ${rel} is not in git HEAD (a new or untracked file), so there is nothing to compare with.`);
      return null;
    }
    const name = path.basename(file);
    const dir = tempDir();
    try {
      fs.mkdirSync(path.join(dir, "HEAD"));
      fs.mkdirSync(path.join(dir, "editor"));
      fs.writeFileSync(path.join(dir, "HEAD", name), old.stdout, "utf8");
      fs.writeFileSync(path.join(dir, "editor", name), doc.getText(), "utf8");
      const {res, python: py} = await vscode.window.withProgress(
        {location: vscode.ProgressLocation.Window, title: "TetraScribe: comparing with HEAD"},
        () => runPython(doc.uri, ["-m", "tetrascribe.policy_diff", `HEAD/${name}`, `editor/${name}`, "--markdown", "--fail-on", "none"],
          {cwd: dir, okCodes: [1]}));
      if (res.code === 2) {
        const why = res.stderr.trim().replace(/^cannot compare: /, "") || "the policies cannot be compared";
        vscode.window.showErrorMessage(`TetraScribe: cannot compare with HEAD: ${why}`);
        return null;
      }
      if (res.code !== 0 && res.code !== 1) {
        vscode.window.showErrorMessage(`TetraScribe: ${core.explainFailure(res, py)}`);
        return null;
      }
      const headUri = vscode.Uri.parse(`${REPORT_SCHEME}:/${++reportCount}/HEAD/${encodeURIComponent(name)}`);
      keepReport(headUri, old.stdout);
      const uri = await showReport(`diff ${name}`, `# TetraScribe policy diff: ${rel}\n\nWhat changes in behavior from git HEAD to `
        + `the text in the editor (saved or not), from \`python -m tetrascribe.policy_diff\`.\n\n${res.stdout.trim()}\n`);
      vscode.window.showInformationMessage(`TetraScribe: compared ${name} with HEAD.`, "Open text diff").then(choice => {
        if (choice) vscode.commands.executeCommand("vscode.diff", headUri, doc.uri, `${name} (HEAD) and editor`);
      });
      return uri;
    } finally {
      removeDir(dir);
    }
  }

  function studioLink(doc) {
    const c = config(doc.uri);
    return core.studioUrl(doc.getText(), c.get("studio.url", core.STUDIO_URL), c.get("studio.linkFormat", "both"));
  }

  async function studioCommand() {
    const doc = activeDocument();
    if (!doc) return null;
    let url;
    try { url = studioLink(doc); } catch (e) { vscode.window.showErrorMessage(`TetraScribe: ${e.message}`); return null; }
    const opened = await vscode.env.openExternal(vscode.Uri.parse(url));
    const note = "The policy is in the part of the link after #, which the browser does not send to the server.";
    vscode.window.showInformationMessage(opened ? `TetraScribe: opened the policy in TetraScribe Studio. ${note}`
      : `TetraScribe: the browser did not open. ${note}`, "Copy link").then(choice => {
      if (choice) vscode.env.clipboard.writeText(url);
    });
    return url;
  }

  async function copyStudioLinkCommand() {
    const doc = activeDocument();
    if (!doc) return null;
    let url;
    try { url = studioLink(doc); } catch (e) { vscode.window.showErrorMessage(`TetraScribe: ${e.message}`); return null; }
    await vscode.env.clipboard.writeText(url);
    vscode.window.showInformationMessage(`TetraScribe: copied a Studio link (${url.length.toLocaleString()} characters).`);
    return url;
  }

  // ---------------------------------------------------------------- schema for the Red Hat YAML extension

  function schemaText() {
    return fs.readFileSync(path.join(extensionPath, "schemas", "tracingpolicy.schema.json"), "utf8");
  }

  // Files that the yamlValidation patterns in package.json do not reach get the schema when they contain a
  // TracingPolicy kind. The contributor is asked before the file patterns, and they apply when it answers nothing.
  async function registerYamlSchema() {
    const ext = vscode.extensions.getExtension("redhat.vscode-yaml");
    if (!ext) return false;
    let api;
    try { api = ext.isActive ? ext.exports : await ext.activate(); } catch (e) { log(`YAML extension: ${e.message}`); return false; }
    if (!api || typeof api.registerContributor !== "function") return false;
    api.registerContributor(SCHEMA_SCHEME, resource => {
      if (!config().get("schema.detectByContent", true)) return undefined;
      const doc = vscode.workspace.textDocuments.find(d => d.uri.toString() === resource);
      return doc && POLICY_KIND.test(doc.getText()) ? SCHEMA_URI : undefined;
    }, uri => (uri === SCHEMA_URI ? schemaText() : undefined), "Tetragon TracingPolicy (TetraScribe)");
    log("registered the TracingPolicy schema with the YAML extension");
    return true;
  }

  // ---------------------------------------------------------------- wiring

  const openTimers = new Map();
  function checkSoon(doc) {
    if (!config(doc.uri).get("checkOnOpen", true) || !wanted(doc, false)) return;
    const k = key(doc);
    clearTimeout(openTimers.get(k));
    openTimers.set(k, setTimeout(() => { openTimers.delete(k); check(doc); }, 250));
  }

  function checkOpenDocuments() {
    for (const doc of vscode.workspace.textDocuments) checkSoon(doc);
  }

  disposables.push(
    vscode.workspace.registerTextDocumentContentProvider(REPORT_SCHEME, {
      onDidChange: reportChanged.event,
      provideTextDocumentContent: uri => reports.get(uri.toString()) || "This report is no longer available. Run the command again.",
    }),
    vscode.languages.registerHoverProvider({language: "yaml"}, {provideHover}),
    vscode.commands.registerCommand("tetrascribe.verify", verifyCommand),
    vscode.commands.registerCommand("tetrascribe.showReadback", readbackCommand),
    vscode.commands.registerCommand("tetrascribe.diffWithHead", diffCommand),
    vscode.commands.registerCommand("tetrascribe.openInStudio", studioCommand),
    vscode.commands.registerCommand("tetrascribe.copyStudioLink", copyStudioLinkCommand),
    vscode.workspace.onDidOpenTextDocument(checkSoon),
    vscode.workspace.onDidSaveTextDocument(doc => { if (config(doc.uri).get("checkOnSave", true)) check(doc); }),
    vscode.workspace.onDidCloseTextDocument(doc => { clearTimeout(openTimers.get(key(doc))); forget(doc); }),
    vscode.window.onDidChangeActiveTextEditor(updateStatus),
    vscode.workspace.onDidChangeConfiguration(e => {
      if (!e.affectsConfiguration("tetrascribe")) return;
      shownErrors.clear();
      outlines.clear();
      checkOpenDocuments();
    }),
  );
  if (vscode.workspace.onDidGrantWorkspaceTrust) disposables.push(vscode.workspace.onDidGrantWorkspaceTrust(checkOpenDocuments));
  disposables.push({dispose: () => { for (const t of openTimers.values()) clearTimeout(t); for (const a of pending.values()) a.abort(); }});

  return {
    disposables, check, outlineOf, sweepTemp, pendingCount: () => pending.size, provideHover, updateStatus, registerYamlSchema, checkOpenDocuments, studioLink,
    results, reports, diagnostics, status, output,
    commands: {verifyCommand, readbackCommand, diffCommand, studioCommand, copyStudioLinkCommand},
  };
}

let instance = null;

function activate(context) {
  const vscode = require("vscode");
  instance = create(vscode, {extensionPath: context.extensionPath});
  context.subscriptions.push(...instance.disposables);
  instance.sweepTemp();
  instance.registerYamlSchema();
  instance.checkOpenDocuments();
  return instance;
}

function deactivate() {
  instance = null;
}

module.exports = {activate, deactivate, create, POLICY_KIND, HOVER_LINE, SCHEMA_URI};
