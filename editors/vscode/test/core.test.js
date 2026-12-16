"use strict";
const test = require("node:test");
const assert = require("node:assert");
const path = require("path");
const zlib = require("zlib");
const core = require("../lib/core");
const lz = require("../lib/lzstring");

test("mayBePolicy follows tetrascribe.ci", () => {
  assert.ok(core.mayBePolicy("kind: TracingPolicy\n"));
  assert.ok(core.mayBePolicy("apiVersion: cilium.io/v1alpha1\n"));
  assert.ok(core.mayBePolicy('kind: "Tracing\\x50olicy"\n'));
  assert.ok(!core.mayBePolicy("apiVersion: apps/v1\nkind: Deployment\n"));
});

test("escapeMarkdown keeps the text as written and keeps spaces", () => {
  const raw = "Kill (SIGKILL) *all* [x](command:evil) <b>&amp; a_b `c` #1 1.2 - ~ | !";
  const esc = core.escapeMarkdown(raw);
  assert.ok(!esc.includes("&nbsp;"));
  assert.strictEqual(esc.replace(/\\(.)/g, "$1"), raw);
  assert.ok(!/(^|[^\\])[[\]()<>*_`&]/.test(esc), esc); // every Markdown character is escaped
  assert.strictEqual(core.escapeMarkdown("a\nb"), "a b");
});

test("code point columns become UTF-16 columns", () => {
  assert.strictEqual(core.codePointColumnToUtf16("abc", 1), 0);
  assert.strictEqual(core.codePointColumnToUtf16("abc", 3), 2);
  assert.strictEqual(core.codePointColumnToUtf16("😀x", 2), 2); // the emoji is two UTF-16 units
  assert.strictEqual(core.codePointColumnToUtf16("ab", 9), 2);
});

test("a finding covers its key and value, not a trailing comment", () => {
  assert.deepStrictEqual(core.findingSpan("  - call: \"tcp_connect\"   # egress", 2), [2, 23]);
  assert.deepStrictEqual(core.findingSpan("metadata:", 0), [0, 9]);
  assert.deepStrictEqual(core.findingSpan("  name: x", 9), [2, 9]); // at the end: the whole line
  assert.deepStrictEqual(core.findingSpan("", 0), [0, 0]);
});

const SARIF = {
  runs: [{
    tool: {driver: {rules: [
      {id: "yaml-parse", help: {text: "Fix the syntax."}, helpUri: "https://example.invalid/docs"},
      {id: "U_UNSCOPED", help: {text: "Add a podSelector."}, helpUri: "https://example.invalid/docs"},
      {id: "not-modeled", help: {text: "Review it by hand."}, helpUri: "https://example.invalid/docs"},
    ]}},
    results: [
      {ruleId: "U_UNSCOPED", ruleIndex: 1, level: "warning", message: {text: "Sigkill on {{every}} process"},
        locations: [{physicalLocation: {region: {startLine: 3, startColumn: 5}}, logicalLocations: [{name: "p1"}]}]},
      {ruleId: "not-modeled", ruleIndex: 2, level: "note", message: {text: "lsmhooks are not modeled"},
        locations: [{physicalLocation: {region: {startLine: 2, startColumn: 1}}, logicalLocations: [{name: "p1"}]}]},
      {ruleId: "U_UNSCOPED", ruleIndex: 1, level: "warning", message: {text: "allowed one"},
        suppressions: [{kind: "inSource", justification: "build nodes only"}],
        locations: [{physicalLocation: {region: {startLine: 1, startColumn: 1}}}]},
    ],
  }],
};
const LINES = ["kind: TracingPolicy", "spec:", "  - call: x  # c"];

test("SARIF results become findings with ranges, severities and codes", () => {
  const f = core.findingsFromSarif(SARIF, LINES);
  assert.strictEqual(f.length, 3);
  assert.deepStrictEqual([f[0].line, f[0].character, f[0].endCharacter], [2, 4, 11]);
  assert.strictEqual(f[0].severity, "warning");
  assert.strictEqual(f[0].code, "U_UNSCOPED");
  assert.strictEqual(f[0].message, "Sigkill on {every} process");
  assert.strictEqual(f[0].help, "Add a podSelector.");
  assert.strictEqual(f[0].policy, "p1");
  assert.strictEqual(f[1].severity, "information");
  assert.strictEqual(f[2].severity, "hint");
  assert.strictEqual(f[2].allowed, "build nodes only");
  assert.match(core.diagnosticMessage(f[0]), /^Sigkill on \{every\} process\nAdd a podSelector\.$/);
  assert.match(core.diagnosticMessage(f[2]), /Allowed in the file: build nodes only/);
  assert.throws(() => core.findingsFromSarif({}, LINES), /no SARIF run/);
});

const LOG = [
  "policy web-egress (policy.yaml:2): Needs a decision",
  "    Applies to pods with app=web.",
  "policy other (policy.yaml:30): OK",
  "2 policies in 1 file scanned: 1 ok, 0 accepted but partly checked, 1 risky, 0 broken.",
  "Result: passed (fails on: never).",
].join("\n");

test("the checker's log gives each policy's status and the headline", () => {
  const p = core.parseCheckerLog(LOG);
  assert.deepStrictEqual(p.policies.map(x => [x.name, x.line, x.status]), [["web-egress", 2, "risky"], ["other", 30, "ok"]]);
  assert.strictEqual(p.headline.policies, 2);
  assert.strictEqual(p.headline.risky, 1);
  assert.strictEqual(p.headline.text, "2 policies in 1 file scanned: 1 ok, 0 accepted but partly checked, 1 risky, 0 broken");
});

test("the verdict is the worst status", () => {
  const findings = core.findingsFromSarif(SARIF, LINES);
  assert.deepStrictEqual(core.verdict(core.parseCheckerLog(LOG), findings), {status: "risky", count: 2});
  assert.deepStrictEqual(core.verdict(core.parseCheckerLog("0 policies in 1 file scanned: 0 ok, 0 accepted but partly checked, 0 risky, 0 broken."), []),
    {status: "no policy", count: 0});
  // an unreadable document is broken whatever the log says
  const parse = {severity: "error", code: "yaml-parse", policy: "", allowed: ""};
  assert.strictEqual(core.verdict(core.parseCheckerLog(LOG), [parse]).status, "broken");
  assert.strictEqual(core.statusText({status: "risky"}), "$(warning) TetraScribe: needs a decision");
  assert.strictEqual(core.statusText({status: "ok"}), "$(pass) TetraScribe: OK");
});

const OUTLINE = {policies: [{
  kind: "TracingPolicy", name: "p", range: {start: {line: 0, character: 0}, end: {line: 20, character: 0}},
  name_range: {start: {line: 3, character: 2}, end: {line: 3, character: 9}},
  readback: "Kill the process when ...", described: ["Applies to every pod."],
  hooks: [{section: "kprobes", index: 0, call: "tcp_connect", range: {start: {line: 6, character: 4}, end: {line: 12, character: 2}},
    call_range: {start: {line: 6, character: 4}, end: {line: 6, character: 23}}, readback: null, described: ["Applies to every pod.", "When ..."]}],
}]};

test("hovers find the policy name and the hook entry", () => {
  assert.strictEqual(core.hoverTarget(OUTLINE, {line: 3, character: 5}).kind, "policy");
  const h = core.hoverTarget(OUTLINE, {line: 6, character: 2});
  assert.strictEqual(h.kind, "hook");
  assert.strictEqual(h.hook.call, "tcp_connect");
  assert.strictEqual(core.hoverTarget(OUTLINE, {line: 8, character: 6}), null); // inside the entry, not its first line
  assert.strictEqual(core.hoverTarget(OUTLINE, {line: 3, character: 0}), null); // left of the name key
  const parts = core.hoverParts(h, {errors: 1, warnings: 0});
  assert.ok(parts.some(p => p.list && p.list[1] === "When ..."));
  assert.ok(parts.some(p => p.note && /1 error in this file/.test(p.note)));
  const pp = core.hoverParts(core.hoverTarget(OUTLINE, {line: 3, character: 5}), null);
  assert.ok(pp.some(p => p.text === "Kill the process when ..."));
});

test("with two entries on one line (flow style), the hover picks the one under the pointer", () => {
  // spec: {kprobes: [{call: a}, {call: b}]} on line 2
  const hook = (call, start, callStart) => ({section: "kprobes", index: 0, call, readback: null, described: [],
    range: {start: {line: 2, character: start}, end: {line: 2, character: start + 9}},
    call_range: {start: {line: 2, character: callStart}, end: {line: 2, character: callStart + 7}}});
  const outline = {policies: [{kind: "TracingPolicy", name: "p", name_range: null, readback: null, described: [],
    range: {start: {line: 0, character: 0}, end: {line: 3, character: 0}}, hooks: [hook("a", 17, 18), hook("b", 29, 30)]}]};
  assert.strictEqual(core.hoverTarget(outline, {line: 2, character: 32}).hook.call, "b"); // on "call: b"
  assert.strictEqual(core.hoverTarget(outline, {line: 2, character: 20}).hook.call, "a");
  assert.strictEqual(core.hoverTarget(outline, {line: 2, character: 26}).hook.call, "a"); // after a, before b
  assert.strictEqual(core.hoverTarget(outline, {line: 2, character: 3}), null);
});

const POLICY = "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: \"é-x\"\n";

test("the Studio link carries the policy in the fragment", () => {
  const url = core.studioUrl(POLICY, "https://example.invalid/studio.html#old", "both");
  assert.ok(url.startsWith("https://example.invalid/studio.html#p="));
  const fragment = url.split("#")[1];
  const p = /(?:^|&)p=([^&]+)/.exec(fragment)[1];
  assert.strictEqual(lz.decompressFromEncodedURIComponent(p), POLICY);
  // the form that docs/studio/logic.js decodeShare reads: s=z.<raw deflate of {"t": text}, base64url>
  const s = /(?:^#?|&)s=([zu])\.([A-Za-z0-9_-]+)/.exec(fragment);
  assert.strictEqual(s[1], "z");
  const json = zlib.inflateRawSync(Buffer.from(s[2].replace(/-/g, "+").replace(/_/g, "/"), "base64")).toString("utf8");
  assert.deepStrictEqual(JSON.parse(json), {t: POLICY});
  assert.strictEqual(core.studioUrl(POLICY, "", "lz-string").split("#")[1], "p=" + lz.compressToEncodedURIComponent(POLICY));
  assert.ok(core.studioUrl(POLICY, "", "studio-share").startsWith(core.STUDIO_URL + "#s=z."));
  assert.throws(() => core.studioUrl("x".repeat(core.MAX_LINK_CHARS + 1), "", "both"), /at most/);
});

test("Python: the setting, then a workspace virtual environment, then the default", () => {
  const ws = path.join("w", "repo");
  const exists = p => p === path.join(ws, ".venv", "Scripts", "python.exe") || p === path.join(ws, "venv", "bin", "python");
  assert.deepStrictEqual(core.resolvePython("  /opt/py/bin/python ", [ws], "linux", exists), {command: "/opt/py/bin/python", source: "setting"});
  assert.strictEqual(core.resolvePython("~/py", [ws], "linux", exists, "/home/u").command, path.join("/home/u", "py"));
  assert.strictEqual(core.resolvePython("${workspaceFolder}/.venv/bin/python", [ws], "linux", exists).command, `${ws}/.venv/bin/python`);
  assert.deepStrictEqual(core.resolvePython("", [ws], "win32", exists), {command: path.join(ws, ".venv", "Scripts", "python.exe"), source: "workspace"});
  assert.deepStrictEqual(core.resolvePython("", [ws], "linux", exists), {command: path.join(ws, "venv", "bin", "python"), source: "workspace"});
  assert.deepStrictEqual(core.resolvePython("", [], "linux", exists), {command: "python3", source: "default"});
  assert.deepStrictEqual(core.resolvePython("", [], "win32", exists), {command: "python", source: "default"});
});

test("failures say what to do", () => {
  assert.match(core.explainFailure({error: {code: "ENOENT"}}, "py"), /Python was not found at "py"/);
  assert.match(core.explainFailure({code: 1, stderr: "C:\\py.exe: No module named tetrascribe.ci"}, "py"), /does not have the tetrascribe package/);
  assert.match(core.explainFailure({code: 1, stderr: "ModuleNotFoundError: No module named 'jsonschema'"}, "py"), /missing the module jsonschema/);
  assert.match(core.explainFailure({code: null, timedOut: true, stderr: ""}, "py"), /did not finish in time/);
  assert.match(core.explainFailure({code: 3, stderr: "trace\ntetrascribe.ci: the check itself failed"}, "py"), /exit 3\): tetrascribe.ci: the check itself failed/);
});
