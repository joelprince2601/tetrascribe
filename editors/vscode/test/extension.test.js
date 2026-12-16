"use strict";
// Drives extension.js through the mocked vscode module, with the real Python and the real tetrascribe package: the
// diagnostics, status bar, hover and commands come from python -m tetrascribe.ci, tetrascribe.explain,
// tetrascribe.policy_diff and python/tetrascribe_vscode.py.
//
// Python: TETRASCRIBE_TEST_PYTHON, else the repository's .venv. Without one, these tests are skipped.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const {spawnSync} = require("child_process");
const mock = require("./vscode-mock");
const lz = require("../lib/lzstring");
const {run: realRun} = require("../lib/run");

const EXT = path.resolve(__dirname, "..");
const REPO = path.resolve(EXT, "..", "..");
const PYTHON = process.env.TETRASCRIBE_TEST_PYTHON || [
  path.join(REPO, ".venv", "Scripts", "python.exe"), path.join(REPO, ".venv", "bin", "python"),
].find(p => fs.existsSync(p));
const HAVE_GIT = spawnSync("git", ["--version"]).status === 0;
const skip = PYTHON ? false : "no Python with tetrascribe (set TETRASCRIBE_TEST_PYTHON)";

const RISKY = `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "kill-every-exec"
spec:
  kprobes:
  - call: "security_bprm_check"
    syscall: false
    args:
    - index: 0
      type: "linux_binprm"
    selectors:
    - matchActions:
      - action: Sigkill
---
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "lsm"
spec:
  lsmhooks:
  - hook: "bprm_check_security"
`;
const BROKEN = `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "typo"
spec:
  kprobe:
  - call: "tcp_connect"
`;
const COOKBOOK = path.join(REPO, "cookbook");
const TEMP_DIRS = [];
test.after(() => { for (const d of TEMP_DIRS) fs.rmSync(d, {recursive: true, force: true}); });

function setup({trusted = true, config = {}, runSpy = null} = {}) {
  const {vscode, rec, status} = mock.create();
  vscode.workspace.isTrusted = trusted;
  rec.config = {pythonPath: PYTHON, ...config};
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tsv-test-"));
  TEMP_DIRS.push(tmp);
  const run = runSpy ? (...a) => { runSpy.push(a); return realRun(...a); } : realRun;
  const restore = mock.install(vscode);
  const ext = require("../extension").create(vscode, {extensionPath: EXT, tmpdir: tmp, run});
  restore();
  const open = (text, file = path.join(tmp, "policy.yaml"), languageId = "yaml") => {
    const doc = new mock.TextDocument(mock.Uri.file(file), text, languageId);
    vscode.workspace.textDocuments.push(doc);
    vscode.window.activeTextEditor = {document: doc};
    return doc;
  };
  return {vscode, rec, status, ext, tmp, open};
}

test("commands in package.json are the commands the extension registers", () => {
  const {rec} = setup();
  const pkg = JSON.parse(fs.readFileSync(path.join(EXT, "package.json"), "utf8"));
  assert.deepStrictEqual([...rec.commands.keys()].sort(), pkg.contributes.commands.map(c => c.command).sort());
});

test("diagnostics, codes and the status bar come from python -m tetrascribe.ci", {skip}, async () => {
  const {rec, status, ext, open} = setup();
  const doc = open(RISKY);
  const r = await ext.check(doc);
  assert.ok(!r.error, r.error);
  const list = rec.diagnostics.get(doc.uri.toString());
  const got = list.map(d => [d.code.value, d.severity, d.range.start.line, d.range.start.character, d.range.end.character]).sort();
  assert.deepStrictEqual(got, [
    ["U_EXEC_ALL", 1, 12, 6, 19], ["U_UNSCOPED", 1, 12, 6, 19], ["not-modeled", 2, 20, 2, 11],
  ].sort());
  assert.ok(list.every(d => d.source === "TetraScribe" && /github-action\.md/.test(d.code.target.toString())));
  assert.match(list.find(d => d.code.value === "U_EXEC_ALL").message, /exec enforcement on every exec\.\n/);
  assert.strictEqual(r.verdict.status, "risky");
  assert.strictEqual(status.text, "$(warning) TetraScribe: needs a decision");
  assert.ok(status.visible);
  assert.match(status.tooltip, /2 policies in 1 file scanned: 0 ok, 1 accepted but partly checked, 1 risky, 0 broken/);
});

test("a broken policy, checked from the unsaved text in the editor", {skip}, async () => {
  const {rec, status, ext, open} = setup();
  const doc = open(fs.readFileSync(path.join(COOKBOOK, "cron-write.audit.yaml"), "utf8"));
  assert.strictEqual((await ext.check(doc)).verdict.status, "ok");
  assert.strictEqual(rec.diagnostics.get(doc.uri.toString()).length, 0);
  assert.strictEqual(status.text, "$(pass) TetraScribe: OK");
  doc.setText(BROKEN); // not saved: the file on disk does not exist at all
  await rec.commands.get("tetrascribe.verify")();
  const [d] = rec.diagnostics.get(doc.uri.toString());
  assert.strictEqual(d.code.value, "crd-schema");
  assert.strictEqual(d.severity, 0);
  assert.deepStrictEqual([d.range.start.line, d.range.start.character], [5, 2]);
  assert.match(d.message, /Did you mean 'kprobes'/);
  assert.strictEqual(status.text, "$(error) TetraScribe: broken");
  assert.ok(rec.messages.some(([kind, text]) => kind === "warning" && /1 broken/.test(text)));
});

test("YAML that is not a TracingPolicy is not checked, and closing a file clears its findings", {skip}, async () => {
  const calls = [];
  const {rec, ext, open} = setup({runSpy: calls});
  const doc = open("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n");
  assert.strictEqual(await ext.check(doc), null);
  assert.strictEqual(calls.length, 0);
  const pol = open(BROKEN, path.join(os.tmpdir(), "other.yaml"));
  await ext.check(pol);
  assert.strictEqual(rec.diagnostics.get(pol.uri.toString()).length, 1);
  for (const l of rec.events.close) l(pol);
  assert.strictEqual(rec.diagnostics.has(pol.uri.toString()), false);
});

test("hover on the policy name and on a kprobes entry gives the read-back", {skip}, async () => {
  const {rec, ext, open} = setup();
  const text = fs.readFileSync(path.join(COOKBOOK, "egress-private-only.enforce.yaml"), "utf8");
  const doc = open(text);
  await ext.check(doc);
  const lines = text.split("\n");
  const nameLine = lines.findIndex(l => /^\s+name:/.test(l));
  const callLine = lines.findIndex(l => /- call:/.test(l));
  const [provider] = rec.hoverProviders;
  const plain = md => md.value.replace(/\\(.)/g, "$1"); // undo appendText's escapes
  const h1 = await provider.provideHover(doc, new mock.Position(nameLine, 4));
  assert.match(h1.contents.value, /^\*\*TetraScribe read\\-back: TracingPolicy egress\\-private\\-only\\-enforce\*\*/);
  assert.match(plain(h1.contents), /Kill the process \(SIGKILL\) when any process opens a TCP connection/);
  assert.match(h1.contents.value, /command:tetrascribe\.showReadback/);
  assert.deepStrictEqual(h1.contents.isTrusted, {enabledCommands: ["tetrascribe.showReadback"]});
  const h2 = await provider.provideHover(doc, new mock.Position(callLine, 6));
  assert.match(plain(h2.contents), /kprobes\[0\] tcp_connect/);
  assert.match(plain(h2.contents), /This entry on its own, as part of policy egress-private-only-enforce/);
  assert.strictEqual(h2.range.start.line, callLine);
  assert.strictEqual(await provider.provideHover(doc, new mock.Position(0, 3)), null); // apiVersion line
  const valueLine = lines.findIndex(l => /- "10\.0\.0\.0\/8"/.test(l));
  assert.strictEqual(await provider.provideHover(doc, new mock.Position(valueLine, 10)), null);
});

test("Show read-back opens the report from tetrascribe.explain", {skip}, async () => {
  const {rec, ext, open} = setup();
  open(fs.readFileSync(path.join(COOKBOOK, "shadow-file-read.enforce.yaml"), "utf8"));
  const uri = await rec.commands.get("tetrascribe.showReadback")();
  assert.ok(uri, JSON.stringify(rec.messages));
  const preview = rec.executed.find(([id]) => id === "markdown.showPreview");
  assert.strictEqual(preview[1].toString(), uri.toString());
  const report = ext.reports.get(uri.toString());
  assert.match(report, /^# TetraScribe report: policy\.yaml/);
  assert.match(report, /### shadow-file-read-enforce: review/);
  assert.match(report, /\*\*What it does:\*\* Block the call/);
  assert.match(report, /disable\\?-kprobe\\?-multi/);
  // the virtual document serves the same text
  assert.strictEqual(rec.contentProviders.get("tetrascribe-report").provideTextDocumentContent(uri), report);
});

test("Diff with git HEAD reports what changes in behavior", {skip: skip || (!HAVE_GIT && "git is not installed")}, async () => {
  const {rec, ext, tmp, open} = setup();
  const repo = path.join(tmp, "repo");
  fs.mkdirSync(path.join(repo, "policies"), {recursive: true});
  const file = path.join(repo, "policies", "egress.yaml");
  fs.writeFileSync(file, fs.readFileSync(path.join(COOKBOOK, "egress-private-only.audit.yaml"), "utf8"));
  const git = (...args) => {
    const r = spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], {cwd: repo});
    assert.strictEqual(r.status, 0, String(r.stderr));
  };
  git("init", "-q");
  git("add", ".");
  git("commit", "-q", "-m", "audit");
  const doc = open(fs.readFileSync(path.join(COOKBOOK, "egress-private-only.enforce.yaml"), "utf8"), file);
  rec.answers.push(undefined); // the "Open text diff" question
  const uri = await rec.commands.get("tetrascribe.diffWithHead")();
  assert.ok(uri, JSON.stringify(rec.messages));
  const report = ext.reports.get(uri.toString());
  assert.match(report, /# TetraScribe policy diff: policies\/egress\.yaml/);
  assert.match(report, /### Policy diff: escalated/);
  assert.match(report, /\| action \| tcp\\_connect \| Post \| Sigkill \|/);
  // a file that is not in HEAD
  const fresh = path.join(repo, "new.yaml");
  fs.writeFileSync(fresh, "kind: TracingPolicy\n");
  open("kind: TracingPolicy\n", fresh);
  assert.strictEqual(await rec.commands.get("tetrascribe.diffWithHead")(), null);
  assert.ok(rec.messages.some(([, text]) => /new\.yaml is not in git HEAD/.test(text)));
  assert.ok(doc);
});

test("Open in TetraScribe Studio puts the policy in the fragment", async () => {
  const {rec, open} = setup();
  const text = fs.readFileSync(path.join(COOKBOOK, "cron-write.audit.yaml"), "utf8");
  open(text);
  const url = await rec.commands.get("tetrascribe.openInStudio")();
  const [, opened] = rec.executed.find(([id]) => id === "openExternal");
  assert.strictEqual(opened, url);
  assert.ok(url.startsWith("https://joelprince2601.github.io/tetrascribe/studio.html#p="));
  assert.strictEqual(lz.decompressFromEncodedURIComponent(/#p=([^&]+)/.exec(url)[1]), text);
  await rec.commands.get("tetrascribe.copyStudioLink")();
  assert.strictEqual(rec.clipboard, url);
});

test("Restricted Mode runs no Python", async () => {
  const calls = [];
  const {rec, ext, status, open} = setup({trusted: false, runSpy: calls});
  const doc = open(RISKY);
  assert.strictEqual(await ext.check(doc), null);
  await rec.commands.get("tetrascribe.verify")();
  await rec.commands.get("tetrascribe.showReadback")();
  assert.strictEqual(await rec.hoverProviders[0].provideHover(doc, new mock.Position(3, 4)), null);
  assert.strictEqual(calls.length, 0);
  assert.ok(rec.messages.some(([kind, text]) => kind === "warning" && /Restricted Mode/.test(text)));
  assert.strictEqual(status.visible, false);
});

test("a missing Python is reported once, with what to do", async () => {
  const missing = path.join(os.tmpdir(), "no-such-dir", "python-missing");
  const {rec, ext, status, open} = setup({config: {pythonPath: missing}});
  const doc = open(RISKY);
  const r = await ext.check(doc);
  assert.match(r.error, /Python was not found at ".*python-missing"\. Set tetrascribe\.pythonPath/);
  await ext.check(doc);
  assert.strictEqual(rec.messages.filter(([kind]) => kind === "error").length, 1);
  assert.strictEqual(status.text, "$(error) TetraScribe: checker failed");
});

test("a newer check replaces one that is still running", {skip}, async () => {
  const {rec, ext, open} = setup();
  const doc = open(RISKY);
  const first = ext.check(doc);
  doc.setText(BROKEN);
  const second = ext.check(doc);
  assert.strictEqual(await first, null);
  assert.strictEqual((await second).verdict.status, "broken");
  assert.strictEqual(rec.diagnostics.get(doc.uri.toString())[0].code.value, "crd-schema");
});

test("stale temporary folders of this extension are removed, others are not", () => {
  const {ext, tmp} = setup();
  const old = path.join(tmp, "tetrascribe-vscode-old");
  const fresh = path.join(tmp, "tetrascribe-vscode-fresh");
  const other = path.join(tmp, "someone-else-old");
  for (const d of [old, fresh, other]) fs.mkdirSync(d);
  const hours = h => new Date(Date.now() - h * 3600 * 1000);
  fs.utimesSync(old, hours(2), hours(2));
  fs.utimesSync(other, hours(2), hours(2));
  assert.strictEqual(ext.sweepTemp(), 1);
  assert.deepStrictEqual([fs.existsSync(old), fs.existsSync(fresh), fs.existsSync(other)], [false, true, true]);
});

test("the YAML extension gets the schema for files with a TracingPolicy kind", async () => {
  const {vscode, ext, open} = setup();
  const contributors = [];
  vscode.extensions.getExtension = id => (id === "redhat.vscode-yaml"
    ? {isActive: true, exports: {registerContributor: (...a) => contributors.push(a)}} : undefined);
  assert.strictEqual(await ext.registerYamlSchema(), true);
  const [[scheme, requestSchema, requestContent]] = contributors;
  assert.strictEqual(scheme, "tetrascribe-schema");
  const pol = open("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicyNamespaced\n", path.join(os.tmpdir(), "a.yaml"));
  const dep = open("kind: Deployment\n", path.join(os.tmpdir(), "b.yaml"));
  const uri = requestSchema(pol.uri.toString());
  assert.strictEqual(uri, "tetrascribe-schema://schema/tracingpolicy");
  assert.strictEqual(requestSchema(dep.uri.toString()), undefined);
  assert.strictEqual(JSON.parse(requestContent(uri)).definitions.policy.title, "Tetragon TracingPolicy");
});
