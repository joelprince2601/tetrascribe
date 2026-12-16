"use strict";
// Drives yaml-language-server, the server inside the Red Hat YAML extension, with schemas/tracingpolicy.schema.json.
//
//   node test/yaml-language-server.check.js <folder that has node_modules/yaml-language-server>
//
// That folder also needs vscode-languageserver-textdocument (npm install yaml-language-server
// vscode-languageserver-textdocument). Exit status 0 when every check holds, 1 otherwise.

const assert = require("assert");
const fs = require("fs");
const path = require("path");

const dir = process.argv[2];
if (!dir) {
  console.error("usage: node test/yaml-language-server.check.js <folder with node_modules/yaml-language-server>");
  process.exit(2);
}
const {getLanguageService} = require(path.join(dir, "node_modules", "yaml-language-server"));
const {TextDocument} = require(path.join(dir, "node_modules", "vscode-languageserver-textdocument"));
const EXT = path.resolve(__dirname, "..");
const schema = fs.readFileSync(path.join(EXT, "schemas", "tracingpolicy.schema.json"), "utf8");
const SCHEMA_URI = "file:///tracingpolicy.schema.json";

const ls = getLanguageService({
  schemaRequestService: uri => (uri === SCHEMA_URI ? Promise.resolve(schema) : Promise.reject(new Error(`no ${uri}`))),
  workspaceContext: {resolveRelativePath: (p, r) => new URL(p, r).toString()},
  clientCapabilities: {textDocument: {completion: {completionItem: {snippetSupport: true}}, hover: {contentFormat: ["markdown"]}}},
});
ls.configure({validate: true, completion: true, hover: true, schemas: [{uri: SCHEMA_URI, fileMatch: ["*.yaml"]}]});
let n = 0;
const doc = text => TextDocument.create(`file:///t${n++}.yaml`, "yaml", 1, text);
const labels = async (text, line, character) => (await ls.doComplete(doc(text), {line, character}, false)).items.map(i => i.label);
const POLICY = "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: x\nspec:\n";

async function main() {
  const cookbook = path.resolve(EXT, "..", "..", "cookbook");
  for (const f of fs.readdirSync(cookbook).filter(x => x.endsWith(".yaml"))) {
    const problems = await ls.doValidation(doc(fs.readFileSync(path.join(cookbook, f), "utf8")), false);
    assert.deepStrictEqual(problems.map(p => p.message), [], f);
  }
  const typo = await ls.doValidation(doc(POLICY + "  kprobe:\n  - call: tcp_connect\n"), false);
  assert.deepStrictEqual(typo.map(p => [p.range.start.line, p.message]), [[5, "Property kprobe is not allowed."]]);
  const badAction = await ls.doValidation(doc(POLICY + "  kprobes:\n  - call: tcp_connect\n    selectors:\n    - matchActions:\n      - action: Kill\n"), false);
  assert.ok(badAction.some(p => p.range.start.line === 9 && /Value is not accepted/.test(p.message)), JSON.stringify(badAction));
  assert.deepStrictEqual(await ls.doValidation(doc("apiVersion: apps/v1\nkind: Deployment\nspec:\n  replicas: 1\n"), false), []);
  const spec = await labels(POLICY + "  \n", 5, 2);
  for (const k of ["kprobes", "tracepoints", "lsmhooks", "podSelector", "options"]) assert.ok(spec.includes(k), `spec key ${k}`);
  assert.deepStrictEqual((await labels("apiVersion: cilium.io/v1alpha1\nkind: \n", 1, 6)).sort(), ["TracingPolicy", "TracingPolicyNamespaced"]);
  assert.deepStrictEqual((await labels("apiVersion: cilium.io/v1alpha1\nkind: Trac\n", 1, 10)).sort(), ["TracingPolicy", "TracingPolicyNamespaced"]);
  const actions = await labels(POLICY + "  kprobes:\n  - call: tcp_connect\n    selectors:\n    - matchActions:\n      - action: \n", 9, 16);
  for (const a of ["Post", "Sigkill", "Override", "NoPost"]) assert.ok(actions.includes(a), `action ${a}`);
  const hover = await ls.doHover(doc(POLICY + "  kprobes:\n  - call: tcp_connect\n"), {line: 5, character: 4});
  assert.match(hover.contents.value, /A list of kprobe specs/);
  console.log("yaml-language-server: every check holds");
}

main().catch(e => { console.error(e.message || e); process.exit(1); });
