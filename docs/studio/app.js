// TetraScribe Studio: the page controller. The checks themselves run in Python (worker.js + studio.py); this file
// wires the editor, the views and the browser features (share links, history, downloads, the model server).

// The live demo model server, for example "https://example.org/v1". Empty: no default server. The Generate view then
// explains how to run llama-server locally. A ?api= parameter in the page address, or the settings, override it.
export const DEMO_API = "";

import {attackUrl, bundleYaml, chatBody, chunkText, debounce, decodeShare, diffHunks, diffStats, encodeShare, esc,
  formatSeconds, historyPush, kubectlApply, labelsText, lineDiff, mixedContentProblem, parseArgs, parseLabels, parseSSE,
  pickEndpoint, policyName, recipeMatches, safeFilename, splitDocuments, stripAnswer, techniquesByTactic, verdictOf} from "./logic.js";
import {createEditor} from "./editor.js";

const $ = id => document.getElementById(id);
const KEYS = {history: "tetrascribe.studio.history.v1", events: "tetrascribe.studio.events.v1", api: "tetrascribe.studio.api.v1",
  key: "tetrascribe.studio.key", theme: "tetrascribe.studio.theme", coverage: "tetrascribe.studio.coverage.v1"};
const TABS = ["check", "request", "replay", "diff", "generate", "cookbook", "coverage"];
const MAX_ANSWER = 64 * 1024;

// The README's example: a real TetraScribe output for a blind request (test item t3-0052), unedited.
const START = {
  request: "web tier is supposed to go through pgbouncer on 6432, kill anything in app=web that connects straight to 10.20.0.0/16 on port 5432",
  text: `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "kill-egress-10-20-0-0-port-5432-web"
spec:
  podSelector:
    matchLabels:
      app: "web"
  kprobes:
  - call: "tcp_connect"
    syscall: false
    args:
    - index: 0
      type: "sock"
    selectors:
    - matchArgs:
      - index: 0
        operator: "DAddr"
        values:
        - "10.20.0.0/16"
      - index: 0
        operator: "DPort"
        values:
        - "5432"
      matchActions:
      - action: Sigkill
`,
  note: "Starting point: a real TetraScribe output for a request written blind to its training data (test item t3-0052), unedited.",
};

const S = {
  analysis: null, analyzedText: null, guard: null, guardFor: null, guardOn: false, custom: [], customRows: null, editIndex: -1,
  coverage: [], coverageResult: null, history: [], examples: [], cookbook: null, generating: null, sharedHash: false,
};

// ---------------------------------------------------------------- storage

const store = {
  get(key, fallback, area = localStorage) { try { const v = area.getItem(key); return v === null ? fallback : JSON.parse(v); } catch { return fallback; } },
  set(key, value, area = localStorage) { try { area.setItem(key, JSON.stringify(value)); return true; } catch { return false; } },
  del(key, area = localStorage) { try { area.removeItem(key); } catch { /* private mode */ } },
};

// ---------------------------------------------------------------- Python in a worker

const py = (() => {
  let worker = null, seq = 0, state = "loading";
  const waiting = new Map();
  let resolveReady, rejectReady;
  const ready = new Promise((res, rej) => { resolveReady = res; rejectReady = rej; });
  ready.catch(() => {});
  function fail(msg) {
    state = "failed";
    setPy("failed", "Python could not load: " + msg + ". The editor still works; the checks need Python.");
    rejectReady(new Error(msg));
    for (const w of waiting.values()) w.reject(new Error(msg));
    waiting.clear();
  }
  function start() {
    try { worker = new Worker(new URL("./worker.js", import.meta.url), {type: "module"}); }
    catch (e) { fail(String(e.message || e)); return; }
    worker.onmessage = ({data}) => {
      if (data.type === "status") setPy("loading", data.text);
      else if (data.type === "ready") { state = "ready"; setPy("ready", "Python ready: every check runs in this page"); resolveReady(); }
      else if (data.type === "failed") fail(data.error);
      else if (data.id) {
        const w = waiting.get(data.id);
        if (!w) return;
        waiting.delete(data.id);
        if (data.error) w.reject(new Error(data.error)); else w.resolve(data.result);
      }
    };
    worker.onerror = e => { e.preventDefault(); fail(e.message || "the worker failed to start"); };
  }
  function call(fn, args) {
    return ready.then(() => new Promise((resolve, reject) => {
      const id = ++seq;
      waiting.set(id, {resolve, reject});
      worker.postMessage({id, fn, args});
    }));
  }
  return {start, call, ready, get state() { return state; }};
})();

function setPy(state, text) {
  $("pystatus").dataset.state = state;
  $("pytext").textContent = text;
}

// ---------------------------------------------------------------- small UI helpers

let toastTimer = null;
function toast(text) {
  const t = $("toast");
  t.textContent = text;
  t.classList.add("on");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("on"), 4200);
}

async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { return false; }
}

function download(name, text, type = "application/yaml") {
  const url = URL.createObjectURL(new Blob([text], {type}));
  const a = Object.assign(document.createElement("a"), {href: url, download: name});
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function openDialog(id) {
  const d = $(id);
  d._returnTo = document.activeElement;
  if (!d.open) d.showModal();
}
for (const d of document.querySelectorAll("dialog")) d.addEventListener("close", () => { const r = d._returnTo; if (r && r.isConnected && typeof r.focus === "function") r.focus(); });

const lineBtn = (line, col = 1) => `<button type="button" class="link" data-act="goto" data-line="${line}" data-col="${col}">line ${line}</button>`;
const sevBadge = s => `<span class="sev sev-${esc(s)}">${esc(s)}</span>`;
const vBadge = v => `<span class="v v-${esc(v)}">${esc({block: "block", alert: "alert", none: "ignored", unsupported: "not modeled"}[v] || v)}</span>`;
const VERB = {none: "ignored", alert: "alert", block: "block"};

// A table wider than its box scrolls sideways; only then does its box become a labeled region in the tab order, so
// keyboard users can scroll it, without adding a tab stop for every table that fits.
let scrollCheck = 0;
function markScrollers() {
  cancelAnimationFrame(scrollCheck);
  scrollCheck = requestAnimationFrame(() => {
    for (const el of document.querySelectorAll(".scroll[data-label]")) {
      if (el.scrollWidth > el.clientWidth + 1) { el.tabIndex = 0; el.setAttribute("role", "region"); el.setAttribute("aria-label", el.dataset.label); }
      else { el.removeAttribute("tabindex"); el.removeAttribute("role"); el.removeAttribute("aria-label"); }
    }
  });
}
new MutationObserver(markScrollers).observe(document.querySelector(".results"), {childList: true, subtree: true});
window.addEventListener("resize", markScrollers);

// ---------------------------------------------------------------- tabs

function showTab(name, focus = true) {
  for (const t of TABS) {
    const tab = $("t-" + t), panel = $("p-" + t), on = t === name;
    tab.setAttribute("aria-selected", String(on));
    tab.tabIndex = on ? 0 : -1;
    panel.hidden = !on;
  }
  if (focus) $("t-" + name).focus();
  if (name === "coverage" && !S.coverageResult) runCoverage();
  markScrollers();
}
$("t-check").parentElement.addEventListener("click", e => { const t = e.target.closest("[role=tab]"); if (t) showTab(t.id.slice(2)); });
$("t-check").parentElement.addEventListener("keydown", e => {
  const i = TABS.indexOf(document.activeElement.id.slice(2));
  if (i < 0) return;
  const next = {ArrowRight: (i + 1) % TABS.length, ArrowLeft: (i - 1 + TABS.length) % TABS.length, Home: 0, End: TABS.length - 1}[e.key];
  if (next === undefined) return;
  e.preventDefault();
  showTab(TABS[next]);
});

// ---------------------------------------------------------------- the editor and live checks

let editor = null;
let lastEditAt = 0;

async function analyzeNow() {
  if (py.state !== "ready" || !editor) return;
  const text = editor.text;
  let a;
  try { a = await py.call("analyze", {text}); } catch (e) { a = {error: e.message}; }
  if (editor.text !== text) return; // the text changed meanwhile: the next run will show the newer result
  S.analysis = a;
  S.analyzedText = text;
  renderAnalysis();
  saveDraft();
  if (S.guardOn && $("request").value.trim()) runGuard({quiet: true});
  if (S.custom.length) runCustom();
}
let analyzing = null, again = false;
function scheduleAnalyze() {
  if (analyzing) { again = true; return; }
  analyzing = analyzeNow().finally(() => { analyzing = null; if (again) { again = false; scheduleAnalyze(); } });
}
// Resolves once the shown analysis is for the text now in the editor.
async function analysisCurrent() {
  await py.ready;
  for (let i = 0; i < 20 && (analyzing || S.analyzedText !== editor.text); i++) {
    if (analyzing) await analyzing; else { typed.cancel(); await analyzeNow(); }
  }
}
const typed = debounce(scheduleAnalyze, 350);

function onEditorChange() {
  lastEditAt = Date.now();
  $("verdict-chip").dataset.tone = "wait";
  $("verdict-chip").textContent = py.state === "ready" ? "Checking" : py.state === "failed" ? "Python unavailable" : "Waiting for Python";
  if (S.sharedHash) { history.replaceState(null, "", location.pathname + location.search); S.sharedHash = false; }
  typed();
}

async function checkNow() {
  if (py.state !== "ready") { toast(py.state === "failed" ? "Python is not available." : "Python is still loading."); return; }
  await analysisCurrent();
  toast("Checked: " + verdictOf(S.analysis).text + ".");
}

function setPolicy(text, {request, kind = "load", note = ""} = {}) {
  editor.setText(text);
  if (request !== undefined) $("request").value = request;
  $("example-note").textContent = note;
  S.guard = null;
  S.guardOn = !!(request && request.trim());
  renderGuard();
  pushHistory(kind);
  typed.flush();
}

function renderAnalysis() {
  const a = S.analysis;
  const v = verdictOf(a);
  const chip = $("verdict-chip");
  chip.dataset.tone = v.tone;
  chip.textContent = v.short;
  const diags = (a && a.diagnostics) || [];
  const fixTitles = Object.fromEntries(((a && a.fixes) || []).map(f => [f.id, f.title]));
  editor.setDiagnostics(diags.map(d => ({...d, fixActions: d.fixes.filter(f => f !== "scope" && fixTitles[f]).map(f => ({id: f, title: fixTitles[f]}))})));
  renderCheck();
  renderReplay();
}

function renderCheck() {
  const a = S.analysis, out = $("check-out");
  if (!a) { out.innerHTML = '<p class="empty">The checks appear here once Python has loaded.</p>'; return; }
  const v = verdictOf(a);
  if (a.error) { out.innerHTML = `<p class="verdict" data-tone="bad">${esc(v.text)}</p>`; return; }
  if (a.refusal) {
    out.innerHTML = `<p class="verdict" data-tone="info">A refusal, not a policy</p><p class="say">${esc(a.reason)}</p>
      <p class="note">A refusal is a line that starts with <code># CANNOT_GENERATE:</code>. TetraScribe refuses enforcement on kube-system, PID 1, the kubelet and the container runtime, and what kprobes cannot express: host names, L7, UDP and hooks outside its catalog.</p>`;
    return;
  }
  let h = `<p class="verdict" data-tone="${v.tone}">${esc(v.text)}</p>`;
  const f = a.facts;
  if (f) {
    const acts = f.enforces.length ? f.enforces.map(x => x === "Sigkill" ? "kills the process (Sigkill)" : "makes the call fail (Override)").join(" and ") : "reports only, blocks nothing";
    h += `<dl class="facts"><dt>Name</dt><dd><code>${esc(f.name || "(none)")}</code>, ${esc(f.kind)}</dd><dt>Applies to</dt><dd>${esc(f.scope)}</dd>` +
      `<dt>Watches</dt><dd>${f.hooks.map(x => `<code>${esc(x)}</code>`).join(", ") || "nothing"}</dd><dt>When it matches</dt><dd>${esc(acts)}</dd></dl>`;
  }
  if (a.readback) h += `<h3>What it does, in plain English</h3><p class="say">${esc(a.readback)}</p><p class="note">Read this against what you meant. The verifier cannot tell an alert you wanted from a kill you did not: only this sentence and the request check can.</p>`;
  if (a.notes && a.notes.length) h += `<ul class="notes">${a.notes.map(n => `<li>${esc(n)}</li>`).join("")}</ul>`;
  h += "<h3>Layers</h3><ol class=\"layers\">" + a.layers.map((l, i) => {
    const mark = l.ok === true ? '<span class="mark y">pass</span>' : l.ok === false ? '<span class="mark n">fail</span>' : l.status === "ran" ? '<span class="mark na">ran</span>' : '<span class="mark na">not run</span>';
    let detail = "";
    if (l.errors && l.errors.length) detail = `<div class="detail"><ul>${l.errors.map(d => `<li>${lineBtn(d.line, d.col)}: <code>${esc(d.message)}</code></li>`).join("")}</ul></div>`;
    else if (l.summary) detail = `<div class="detail">${esc(l.summary)}${l.status === "ran" ? ' <button type="button" class="link" data-act="tab" data-tab="replay">See the events</button>' : ""}</div>`;
    if (l.note) detail += `<div class="detail note">${esc(l.note)}</div>`;
    return `<li><span class="num">${i + 1}</span><span class="name">${esc(l.name)}<small>${esc(l.desc)}</small></span>${mark}${detail}</li>`;
  }).join("") + "</ol>";
  const findings = a.diagnostics.filter(d => d.layer === "lint" || d.layer === "advice");
  const order = {critical: 0, error: 1, high: 2, medium: 3, low: 4};
  findings.sort((x, y) => (order[x.severity] ?? 5) - (order[y.severity] ?? 5) || x.line - y.line);
  const titles = Object.fromEntries(a.fixes.map(x => [x.id, x.title]));
  h += `<h3>Blast radius and advice (${findings.length})</h3>`;
  h += findings.length ? '<ul class="finds">' + findings.map(d => `<li data-sev="${esc(d.severity)}"><div class="find-head">${sevBadge(d.severity)}<span class="note">${d.layer === "lint" ? "lint" : "advice"}, ${lineBtn(d.line, d.col)}</span></div>` +
    `<p class="msg">${esc(d.message)}</p>${d.why ? `<p class="why">${esc(d.why)}</p>` : ""}` +
    (d.fixes.filter(x => titles[x]).length ? `<div class="row">${d.fixes.filter(x => titles[x]).map(x => `<button type="button" class="ghost small" data-act="${x === "scope" ? "scope-focus" : "fix"}" data-fix="${esc(x)}">${esc(titles[x])}</button>`).join("")}</div>` : "") + "</li>").join("") + "</ul>"
    : '<p class="note">No blast-radius finding and no advice.</p>';
  h += "<h3>One-click fixes</h3><p class=\"note\">Each fix is computed from the policy's own text, shown as a change before anything is applied, and can be undone with <kbd>Ctrl</kbd>+<kbd>Z</kbd>.</p>";
  h += a.fixes.length ? '<ul class="fixes">' + a.fixes.map(x => `<li data-rec="${x.recommended}"><span class="t">${esc(x.title)}</span>${x.recommended ? ' <span class="sev sev-medium">suggested</span>' : ""}<p>${esc(x.why)}</p>` +
    (x.id === "scope" ? scopeForm() : `<button type="button" class="ghost small" data-act="fix" data-fix="${esc(x.id)}">Preview ${esc(x.title.toLowerCase())}</button>`) + "</li>").join("") + "</ul>"
    : '<p class="note">No fix applies: the text is not one YAML document with a spec.</p>';
  out.innerHTML = h;
}

function scopeForm() {
  const prev = S.scopeForm || {mode: "label", key: "app", value: "", ns: ""};
  return `<form class="scope-form" data-form="scope" novalidate><fieldset class="radios"><legend>Limit the policy to</legend>
    <label><input type="radio" name="scope-mode" value="label"${prev.mode === "label" ? " checked" : ""}> pods with a label</label>
    <label><input type="radio" name="scope-mode" value="namespace"${prev.mode === "namespace" ? " checked" : ""}> one namespace</label></fieldset>
    <div class="fields"><div class="field"><label for="scope-key">Label key</label><input id="scope-key" value="${esc(prev.key)}" autocomplete="off" spellcheck="false"></div>
    <div class="field"><label for="scope-value">Label value</label><input id="scope-value" value="${esc(prev.value)}" placeholder="web" autocomplete="off" spellcheck="false"></div>
    <div class="field"><label for="scope-ns">Namespace</label><input id="scope-ns" value="${esc(prev.ns)}" placeholder="prod" autocomplete="off" spellcheck="false"></div></div>
    <div class="row"><button type="submit" class="ghost small">Preview the scope</button></div></form>`;
}

function readScopeForm(form) {
  const mode = form.querySelector("input[name=scope-mode]:checked").value;
  S.scopeForm = {mode, key: form.querySelector("#scope-key").value.trim(), value: form.querySelector("#scope-value").value.trim(), ns: form.querySelector("#scope-ns").value.trim()};
  return mode === "namespace" ? {namespace: S.scopeForm.ns} : {key: S.scopeForm.key, value: S.scopeForm.value};
}

// ---------------------------------------------------------------- fixes

let pendingFix = null;
async function previewFix(fix, params = {}) {
  if (py.state !== "ready") { toast("Python is still loading."); return; }
  const before = editor.text;
  let r;
  try { r = await py.call("fix", {text: before, fix, params}); } catch (e) { r = {ok: false, error: e.message}; }
  if (!r.ok) { toast("This fix cannot be applied: " + (r.error || "unknown reason")); return; }
  pendingFix = {before, after: r.text};
  const ops = lineDiff(before, r.text), st = diffStats(ops);
  $("fix-h").textContent = r.title;
  $("fix-body").innerHTML = `<p>${esc(r.note)}</p>${r.rewritten ? '<p class="note"><b>The whole document is rewritten</b> because its layout (for example flow style) cannot be edited line by line.</p>' : ""}
    <dl class="compare"><dt>Now</dt><dd>${esc(r.before)}</dd><dt>After the change</dt><dd>${esc(r.after)}</dd><dt>Lines</dt><dd>${st.added} added, ${st.removed} removed</dd></dl>
    <div class="patch" role="region" aria-label="Proposed change, line by line" tabindex="0">${diffHunks(ops, 3).map(o => o.op === "gap" ? `<span class="gap">${o.count} unchanged line${o.count > 1 ? "s" : ""}</span>` :
      `<div class="${o.op === "+" ? "add" : o.op === "-" ? "del" : ""}"><span class="ln">${o.a ?? ""}</span><span class="ln">${o.b ?? ""}</span><span>${o.op === "+" ? '+<span class="sr"> added</span>' : o.op === "-" ? '-<span class="sr"> removed</span>' : " "}</span><span>${esc(o.text)}</span></div>`).join("")}</div>`;
  openDialog("dlg-fix");
}
$("fix-apply").addEventListener("click", () => {
  const d = $("dlg-fix");
  if (!pendingFix) { d.close(); return; }
  if (editor.text !== pendingFix.before) { toast("The policy changed while the preview was open. Preview the fix again."); d.close(); return; }
  editor.setText(pendingFix.after);
  pendingFix = null;
  d.close();
  pushHistory("fix");
  typed.flush();
  toast("Fix applied. Ctrl+Z in the editor undoes it.");
});

// ---------------------------------------------------------------- request check (guard)

const GUARD_HEAD = {flag: ["bad", "Review: the policy and the request disagree"], cannot_tell: ["warn", "Cannot tell: confirm the points below"],
  clear: ["ok", "Clear: no mismatch found (this does not prove the policy right)"], not_checked: ["info", "Not checked"]};

async function runGuard({quiet = false} = {}) {
  const request = $("request").value;
  if (!request.trim()) { if (!quiet) { showTab("request"); $("guard-out").innerHTML = '<p class="empty">Type the request first, in the Request box above.</p>'; $("request").focus(); } return; }
  S.guardOn = true;
  if (!quiet) { showTab("request", false); $("guard-out").innerHTML = '<p class="busy">Checking the policy against the request.</p>'; }
  const text = editor.text;
  let g;
  try { g = await py.call("guard", {request, text}); } catch (e) { g = {error: e.message}; }
  if (editor.text !== text || $("request").value !== request) return;
  S.guard = g;
  S.guardFor = {request, text};
  renderGuard();
  if (!quiet) toast("Request check: " + (g.error ? "error" : (GUARD_HEAD[g.status] || ["", g.status])[1]));
}

const VALUE_NAMES = {paths: "paths", suffixes: "file endings", addrs: "addresses", ports: "ports", labels: "pod labels",
  namespaces: "namespaces", binaries: "programs", hosts: "host names"};
function valuesText(vals) {
  const parts = [];
  for (const [k, name] of Object.entries(VALUE_NAMES)) {
    const xs = (vals || {})[k];
    if (!xs || !xs.length) continue;
    parts.push(`${name}: ${xs.map(x => k === "labels" ? x.join("=") : k === "namespaces" ? x.join(" or ") : x).join(", ")}`);
  }
  return parts.join("; ");
}

function renderGuard() {
  const out = $("guard-out"), g = S.guard;
  if (!g) {
    out.innerHTML = $("request").value.trim() ? '<p class="empty">Press Check against request to compare the policy with the request above.</p>'
      : '<p class="empty">Type the request the policy was written for in the Request box above, then press Check against request.</p>';
    return;
  }
  if (g.error) { out.innerHTML = `<p class="verdict" data-tone="bad">The request check hit an error</p><pre>${esc(g.error)}</pre>`; return; }
  const [tone, head] = GUARD_HEAD[g.status] || ["info", g.status];
  let h = `<p class="verdict" data-tone="${tone}">${esc(head)}</p>`;
  if (g.language && g.language !== "unknown") h += `<p class="note">Request language: ${esc({en: "English", hi: "Hindi", "hi-Latn": "Hindi in Latin script", ta: "Tamil", bn: "Bengali", es: "Spanish"}[g.language] || g.language)}.</p>`;
  const flags = (g.findings || []).filter(f => f.severity === "flag"), notes = (g.findings || []).filter(f => f.severity !== "flag");
  if (flags.length) h += `<h3>Flags (${flags.length})</h3><ul class="finds">` + flags.map(f => `<li data-sev="high"><div class="find-head"><span class="sev sev-high">${esc(f.code)}</span></div><p class="why">${esc(f.message)}</p></li>`).join("") + "</ul>";
  if (g.refusal) h += '<p class="note">The policy text is a refusal, so there is nothing to compare.</p>';
  if (g.does || g.readback) {
    h += `<h3>${flags.length ? "What the policy does instead" : "What the policy does"}</h3>`;
    if (g.does) h += `<p>It matches ${esc(g.does)}.</p>`;
    if (g.readback) h += `<p class="say">${esc(g.readback)}</p>`;
  }
  const ask = g.ask || {};
  if (ask.own_text !== undefined) {
    h += `<h3>What the request asks</h3><dl class="facts"><dt>The ask</dt><dd>${esc(ask.own_text || "(nothing outside embedded text)")}</dd>` +
      `<dt>Mode</dt><dd>${esc(ask.mode || "not stated")}${ask.mode_evidence && ask.mode_evidence.length ? ` (from: ${esc(ask.mode_evidence.join(", "))})` : ""}</dd>` +
      (ask.access ? `<dt>Access</dt><dd>${esc(ask.access)}</dd>` : "") +
      (valuesText(ask.values) ? `<dt>Values</dt><dd><code>${esc(valuesText(ask.values))}</code></dd>` : "") + "</dl>";
    if (ask.embedded && ask.embedded.length) h += `<p class="note">Text that came along with the request and was not counted as the ask: ${ask.embedded.map(s => `${esc(s.kind)} <q>${esc(s.text)}</q>`).join("; ")}.</p>`;
  }
  if (notes.length) h += '<h3>Notes</h3><ul class="notes">' + notes.map(f => `<li>${esc(f.message)}</li>`).join("") + "</ul>";
  if (g.unknown && g.unknown.length) h += `<details><summary>Could not tell (${g.unknown.length})</summary><ul class="notes">${g.unknown.map(u => `<li><b>${esc(u.check)}</b>: ${esc(u.reason)}</li>`).join("")}</ul></details>`;
  h += '<p class="note">The request check uses word lists and rules, no model. It reads English, Hindi (also in Latin letters), Tamil, Bengali and Spanish; in other languages it compares only the literal values. Measured once on the blind T7 set, it flags 12 of the 13 wrong policies that pass every verifier layer, with 4 false alarms on 30 correct ones (see the README).</p>';
  out.innerHTML = h;
}

// ---------------------------------------------------------------- replay

// One event as a sentence: "/bin/cat connects to 10.20.0.1:5432", then where it runs.
const EVENT_VERB = {file_read: "reads", file_write: "writes", exec: "starts", connect: "connects to", syscall: "calls"};
const POD_WORDS = {"(no labels)": "a pod with no labels", "(any pod)": "any pod", "(other labels)": "a pod with other labels"};
function eventText(t, process, target, pod, namespace) {
  const host = pod === "(node, no pod)" || pod === "(host)";
  const where = host ? "on the node, outside any pod" : `${POD_WORDS[pod] || `pod ${pod}`}${namespace ? `, namespace ${namespace}` : ""}`;
  return `<code>${esc(process)}</code> ${esc(EVENT_VERB[t] || t)} <code>${esc(target)}</code><small>${esc(where)}</small>`;
}
function eventCells(r) {
  return `<td class="evt">${eventText(r.t, r.process, r.target, r.pod, r.namespace)}</td><td>${vBadge(r.verdict)}</td><td>${(r.why || []).map(w => `<p class="why">${esc(w)}</p>`).join("")}</td>`;
}
const EVENT_HEAD = '<tr><th scope="col">Event</th><th scope="col">Verdict</th><th scope="col">Why</th><th scope="col"><span class="sr">Actions</span></th></tr>';

function renderReplay() {
  const a = S.analysis, out = $("replay-out");
  if (!a || a.error || a.refusal || !a.replay || !a.replay.length) {
    const layer = a && a.layers ? a.layers.find(l => l.id === "replay") : null;
    out.innerHTML = `<p class="empty">${esc(a && a.refusal ? "A refusal has nothing to replay." : layer ? layer.summary : "Waiting for the checks.")}</p>`;
    return;
  }
  $("replay-basis").textContent = `These are ${a.replay_basis}. Each verdict comes from the project's simulator; the reason says which part of the policy decided it.`;
  out.innerHTML = `<div class="scroll" data-label="Sample events and their verdicts"><table class="events"><caption class="sr">Sample events and their verdicts</caption><thead>${EVENT_HEAD}</thead><tbody>` +
    a.replay.map((r, i) => `<tr>${eventCells(r)}<td class="row-tools"><button type="button" class="ghost" data-act="ev-copy" data-i="${i}">Edit a copy</button></td></tr>`).join("") + "</tbody></table></div>";
}

function syncEventForm() {
  const t = $("ev-t").value;
  for (const f of document.querySelectorAll("#event-form [data-for]")) f.hidden = !f.dataset.for.split(" ").includes(t);
  $("ev-path-hint").textContent = t === "exec" ? "of the program started" : "of the file";
  const host = $("ev-host").checked;
  $("ev-labels").disabled = host;
  $("ev-ns").disabled = host;
}
$("ev-t").addEventListener("change", syncEventForm);
$("ev-host").addEventListener("change", syncEventForm);

function formEvent() {
  const t = $("ev-t").value, host = $("ev-host").checked;
  const ev = {t, process: $("ev-process").value.trim(), pod_labels: null, namespace: null};
  if (!host) {
    const {labels, errors} = parseLabels($("ev-labels").value);
    if (errors.length) throw new Error(errors.join("; "));
    ev.pod_labels = labels;
    ev.namespace = $("ev-ns").value.trim() || null;
  }
  if (t === "connect") { ev.daddr = $("ev-addr").value.trim(); ev.dport = Number($("ev-port").value.trim()); if (!Number.isInteger(ev.dport)) throw new Error("The port must be a whole number."); }
  else if (t === "syscall") { ev.syscall = $("ev-syscall").value; ev.args = parseArgs($("ev-args").value); }
  else ev.path = $("ev-path").value.trim();
  if (!ev.process) throw new Error("Give the calling process, for example /usr/bin/cat.");
  return ev;
}

function fillForm(ev) {
  $("ev-t").value = ev.t;
  $("ev-process").value = ev.process || "";
  $("ev-host").checked = ev.pod_labels === null || ev.pod_labels === undefined;
  $("ev-labels").value = labelsText(ev.pod_labels || {});
  $("ev-ns").value = ev.namespace || "";
  if (ev.t === "connect") { $("ev-addr").value = ev.daddr || ""; $("ev-port").value = ev.dport ?? ""; }
  else if (ev.t === "syscall") { $("ev-syscall").value = ev.syscall || "sys_mount"; $("ev-args").value = Object.entries(ev.args || {}).map(([k, v]) => `${k}=${v}`).join(", "); }
  else $("ev-path").value = ev.path || "";
  syncEventForm();
}

$("event-form").addEventListener("submit", e => {
  e.preventDefault();
  let ev;
  try { ev = formEvent(); } catch (err) { $("ev-error").textContent = err.message; return; }
  $("ev-error").textContent = "";
  if (S.editIndex >= 0) { S.custom[S.editIndex] = ev; S.editIndex = -1; $("ev-add").textContent = "Add event"; $("ev-cancel").hidden = true; }
  else S.custom.push(ev);
  store.set(KEYS.events, S.custom);
  runCustom();
});
$("ev-cancel").addEventListener("click", () => { S.editIndex = -1; $("ev-add").textContent = "Add event"; $("ev-cancel").hidden = true; });
$("ev-clear").addEventListener("click", () => { S.custom = []; store.set(KEYS.events, S.custom); runCustom(); });

async function runCustom() {
  const out = $("custom-out");
  if (!S.custom.length) { out.innerHTML = '<p class="note">No events of your own yet.</p>'; return; }
  if (py.state !== "ready") { out.innerHTML = '<p class="busy">Waiting for Python.</p>'; return; }
  const text = editor.text;
  let r;
  try { r = await py.call("replay", {text, events: S.custom}); } catch (e) { r = {error: e.message}; }
  if (editor.text !== text) return;
  if (r.error) { out.innerHTML = `<p class="form-error">${esc(r.error)}</p>`; return; }
  out.innerHTML = `<div class="scroll" data-label="Your events and their verdicts"><table class="events"><caption class="sr">Your events and their verdicts</caption><thead>${EVENT_HEAD}</thead><tbody>` + r.rows.map((row, i) => row.error
    ? `<tr class="err"><td colspan="3">Event ${i + 1}: ${esc(row.error)}</td><td class="row-tools">${customTools(i)}</td></tr>`
    : `<tr>${eventCells(row)}<td class="row-tools">${customTools(i)}</td></tr>`).join("") + "</tbody></table></div>";
}
const customTools = i => `<button type="button" class="ghost" data-act="ev-edit" data-i="${i}">Edit</button> <button type="button" class="ghost" data-act="ev-del" data-i="${i}">Remove</button>`;

// ---------------------------------------------------------------- diff

const MEANING = {widened: "The new policy reacts to events the old one ignored.", narrowed: "The new policy ignores events the old one reacted to.",
  escalated: "Events that only raised an alert are now blocked.", "de-escalated": "Events that were blocked now only raise an alert.",
  "action-changed": "The same events get the same verdict through a different action.", mixed: "More than one kind of change: read the counts below.",
  "equivalent-on-tested-events": "No tested event changes its verdict or action."};

function diffDir() { return document.querySelector("input[name=diff-dir]:checked").value; }
function syncDiffLabel() { $("diff-other-label").textContent = diffDir() === "new" ? "The old version" : "The new version"; }
for (const r of document.querySelectorAll("input[name=diff-dir]")) r.addEventListener("change", syncDiffLabel);

async function runDiff() {
  const other = $("diff-other").value;
  if (!other.trim()) { $("diff-out").innerHTML = '<p class="empty">Paste the other policy first, or fill the box from the list.</p>'; $("diff-other").focus(); return; }
  if (py.state !== "ready") { $("diff-out").innerHTML = '<p class="busy">Waiting for Python.</p>'; return; }
  const [oldT, newT] = diffDir() === "new" ? [other, editor.text] : [editor.text, other];
  $("diff-out").innerHTML = '<p class="busy">Replaying events through both policies. A large grid takes a few seconds.</p>';
  $("diff-run").disabled = true;
  let d;
  try { d = await py.call("diff", {old: oldT, new: newT}); } catch (e) { d = {error: e.message}; } finally { $("diff-run").disabled = false; }
  $("diff-out").innerHTML = renderDiff(d);
}

function renderDiff(d) {
  if (d.error) return `<p class="verdict" data-tone="bad">These two cannot be compared</p><p>${esc(d.error)}</p>`;
  const ev = d.events, k = d.classification;
  let h = `<p class="class" data-k="${esc(k)}">${esc({"equivalent-on-tested-events": "Equivalent on every tested event"}[k] || k[0].toUpperCase() + k.slice(1))}</p><p>${esc(MEANING[k] || "")}</p><ul>`;
  for (const dir of d.directions) h += `<li><b>${esc(dir)}</b>: ${esc(MEANING[dir] || "")} (${(ev.by_direction[dir] || 0).toLocaleString()} tested events)</li>`;
  if (ev.new_blocks) h += `<li>Blocked now and not before: ${ev.new_blocks.toLocaleString()} tested events.</li>`;
  if (ev.lost_blocks) h += `<li>Blocked before and not now: ${ev.lost_blocks.toLocaleString()} tested events.</li>`;
  h += `</ul><p class="note">Replayed ${ev.tested.toLocaleString()} ${ev.whole_grid ? "events, every combination of the generated values" : `of ${ev.grid.toLocaleString()} combinations of the generated values, starting with the neighbours of matching events`}; ${ev.rechecked_by_simulator.toLocaleString()} verdicts were checked again through the simulator itself. ${esc(d.basis)} Counts describe this test grid, not your traffic.</p>`;
  h += `<h3>Verdicts, old against new</h3><div class="scroll" data-label="Number of tested events by old verdict (rows) and new verdict (columns)"><table class="matrix"><caption class="sr">Number of tested events by old verdict (rows) and new verdict (columns)</caption><thead><tr><th scope="col">old \\ new</th>${["none", "alert", "block"].map(x => `<th scope="col">${VERB[x]}</th>`).join("")}</tr></thead><tbody>` +
    ["none", "alert", "block"].map(o => `<tr><th scope="row">${VERB[o]}</th>${["none", "alert", "block"].map(n => `<td>${ev.matrix[o][n].toLocaleString()}</td>`).join("")}</tr>`).join("") + "</tbody></table></div>";
  if (d.examples && d.examples.length) {
    h += `<h3>Example events that change (${d.examples.length} of ${ev.changed.toLocaleString()})</h3><div class="scroll" data-label="Events whose verdict changes"><table class="events"><caption class="sr">Events whose verdict changes</caption><thead><tr><th scope="col">Event</th><th scope="col">Before</th><th scope="col">After</th><th scope="col">Why</th></tr></thead><tbody>` +
      d.examples.map(x => `<tr><td class="evt">${eventText(x.event, x.process, x.target, x.pod, x.namespace)}<small class="dir">change: ${esc(x.direction)}</small></td><td>${vBadge(x.old)}</td><td>${vBadge(x.new)}</td><td><p class="why">before: ${esc(x.old_why)}</p><p class="why">after: ${esc(x.new_why)}</p></td></tr>`).join("") + "</tbody></table></div>";
  }
  if (d.changes && d.changes.length) h += `<h3>Fields that differ</h3><div class="scroll" data-label="Fields that differ"><table><caption class="sr">Fields that differ</caption><thead><tr><th scope="col">Field</th><th scope="col">Where</th><th scope="col">Old</th><th scope="col">New</th></tr></thead><tbody>` +
    d.changes.map(c => `<tr><td>${esc(c.field)}</td><td class="m">${esc(c.where)}</td><td class="m">${esc(c.old)}</td><td class="m">${esc(c.new)}</td></tr>`).join("") + "</tbody></table></div>";
  const lists = [["Rollout notes", d.rollout_notes], ["New lint findings", d.new_findings], ["Lint findings resolved", d.resolved_findings], ["Changes the simulator does not model", d.unmodeled_changes], ["Notes", d.notes]];
  for (const [title, xs] of lists) if (xs && xs.length) h += `<h3>${title}</h3><ul class="notes">${xs.map(x => `<li>${esc(x)}</li>`).join("")}</ul>`;
  h += `<h3>Both, read back</h3><dl class="facts"><dt>Old</dt><dd>${esc(d.old.readback)}</dd><dt>New</dt><dd>${esc(d.new.readback)}</dd></dl>`;
  return h;
}

function fillDiffPick() {
  const opts = ['<option value="">Fill the box from...</option>'];
  if (S.history.length) opts.push(`<optgroup label="History">${S.history.map((e, i) => `<option value="h${i}">${esc(e.name || "(no name)")}, ${esc(new Date(e.t).toLocaleString())}</option>`).join("")}</optgroup>`);
  if (S.examples.length) opts.push(`<optgroup label="Examples">${S.examples.map((e, i) => `<option value="x${i}">${esc(e.label)}</option>`).join("")}</optgroup>`);
  if (S.cookbook) opts.push(`<optgroup label="Cookbook">${S.cookbook.recipes.flatMap(r => Object.keys(r.variants).map(m => `<option value="c${esc(r.id)}|${m}">${esc(r.title)} (${m})</option>`)).join("")}</optgroup>`);
  $("diff-pick").innerHTML = opts.join("");
}
$("diff-pick").addEventListener("change", e => {
  const v = e.target.value;
  if (!v) return;
  let text = "";
  if (v[0] === "h") text = (S.history[+v.slice(1)] || {}).text || "";
  else if (v[0] === "x") text = (S.examples[+v.slice(1)] || {}).yaml || "";
  else if (v[0] === "c") { const [id, mode] = v.slice(1).split("|"); const r = S.cookbook.recipes.find(x => x.id === id); text = r ? r.variants[mode].yaml : ""; }
  $("diff-other").value = text;
  e.target.value = "";
  $("diff-other").focus();
});
$("diff-swap").addEventListener("click", () => {
  const other = $("diff-other").value;
  if (!other.trim()) { toast("The box is empty: nothing to swap."); return; }
  $("diff-other").value = editor.text;
  editor.setText(other);
  pushHistory("load");
  typed.flush();
  toast("Swapped the editor and the box.");
});
$("diff-run").addEventListener("click", runDiff);

// ---------------------------------------------------------------- generate

function endpoint() {
  const saved = store.get(KEYS.api, {}) || {};
  return {...pickEndpoint({query: new URLSearchParams(location.search).get("api") || "", saved: saved.base || "", builtin: DEMO_API}), model: saved.model || "tetrascribe"};
}

function renderEndpoint() {
  const ep = endpoint(), box = $("gen-endpoint");
  if (ep.error) { box.innerHTML = `<div class="endpoint"><p><b>The model server address from ${esc(ep.source)} is not usable:</b> ${esc(ep.error)}</p></div>`; return; }
  if (ep.base) {
    const mixed = mixedContentProblem(location.protocol, ep.base);
    box.innerHTML = `<div class="endpoint"><p>Requests go to <code>${esc(ep.chat)}</code>, set by ${esc(ep.source)}, as model <code>${esc(ep.model)}</code>. Only the request text is sent, nothing else from this page.</p>${mixed ? `<p class="form-error">${esc(mixed)}</p>` : ""}</div>`;
    $("gen-run").disabled = false;
    return;
  }
  $("gen-run").disabled = true;
  box.innerHTML = `<div class="endpoint howto"><p><b>No model server is set.</b> TetraScribe is a 4B model; it runs on a laptop CPU with llama.cpp. Start a server, then put its address in the settings below or open this page with <code>?api=http://127.0.0.1:8080/v1</code>.</p>
<pre tabindex="0" role="region" aria-label="Commands to run the model locally">huggingface-cli download bartowski/Qwen_Qwen3.5-4B-GGUF Qwen_Qwen3.5-4B-Q4_0.gguf --local-dir .
huggingface-cli download JoelPrince26/tetrascribe-qwen3.5-4b gguf/tetrascribe-lora-f16.gguf --local-dir .
llama-server -m Qwen_Qwen3.5-4B-Q4_0.gguf --lora gguf/tetrascribe-lora-f16.gguf --port 8080 --reasoning off --temp 0 --top-k 1</pre>
<p class="note">llama-server answers requests from other web pages (it sends CORS headers). Your browser may ask whether this page may reach devices on your local network: allow it. A 700-token answer takes from a few seconds to a minute or two on a CPU.</p>
<p>Or start from a tested policy: <button type="button" class="link" data-act="tab" data-tab="cookbook">browse the 36 cookbook recipes</button>.</p></div>`;
}

async function generate() {
  const request = $("request").value.trim();
  if (!request) { showTab("generate"); $("gen-out").innerHTML = '<p class="empty">Type the request first, in the Request box above.</p>'; $("request").focus(); return; }
  const ep = endpoint();
  if (!ep.base) { showTab("generate"); renderEndpoint(); toast("No model server is set: see the Generate view."); return; }
  if (S.generating) return;
  showTab("generate", false);
  const ctl = new AbortController(), t0 = Date.now();
  S.generating = ctl;
  $("gen-run").disabled = true; $("gen-btn").disabled = true; $("gen-stop").hidden = false;
  const clock = setInterval(() => { $("gen-clock").textContent = formatSeconds(Date.now() - t0); }, 500);
  $("gen-out").innerHTML = '<p class="busy" id="gen-state">Asking the model server.</p><pre class="stream" id="gen-stream" role="region" aria-label="The answer as it arrives" tabindex="0"></pre>';
  let text = "";
  try {
    const key = store.get(KEYS.key, "", sessionStorage);
    const res = await fetch(ep.chat, {method: "POST", signal: ctl.signal, headers: {"Content-Type": "application/json", ...(key ? {Authorization: `Bearer ${key}`} : {})},
      body: JSON.stringify(chatBody(request, {model: ep.model}))});
    if (!res.ok) throw new Error(`the model server answered HTTP ${res.status}${res.statusText ? " " + res.statusText : ""}`);
    const type = res.headers.get("content-type") || "";
    if (type.includes("text/event-stream") && res.body) {
      const reader = res.body.getReader(), dec = new TextDecoder();
      let buf = "";
      for (;;) {
        const {value, done} = await reader.read();
        if (done) break;
        buf += dec.decode(value, {stream: true});
        const {events, rest} = parseSSE(buf);
        buf = rest;
        for (const data of events) {
          if (data.trim() === "[DONE]") continue;
          try { text += chunkText(JSON.parse(data)); } catch { /* a keep-alive or a partial line */ }
        }
        if (text.length > MAX_ANSWER) { ctl.abort(); throw new Error("the answer is longer than 64 kB, far more than a policy needs"); }
        $("gen-stream").textContent = text;
      }
    } else {
      const raw = await res.text();
      if (raw.length > MAX_ANSWER * 4) throw new Error("the answer is too large");
      text = chunkText(JSON.parse(raw));
      $("gen-stream").textContent = text;
    }
    if (!text.trim()) throw new Error("the answer has no text in it; is this an OpenAI-compatible server?");
  } catch (e) {
    clearInterval(clock);
    finishGenerate();
    const aborted = e.name === "AbortError";
    $("gen-out").innerHTML = aborted ? '<p class="note">Stopped.</p>' : `<p class="verdict" data-tone="bad">No policy came back</p><p>${esc(e.message)}${e instanceof TypeError ? ". The server may be down, may not allow requests from this page (CORS), or the browser blocked it." : ""}</p>`;
    return;
  }
  clearInterval(clock);
  finishGenerate();
  const answer = stripAnswer(text), secs = formatSeconds(Date.now() - t0);
  setPolicy(answer, {request, kind: "generate", note: `Generated by the model server in ${secs}. Read it before you use it.`});
  $("gen-out").innerHTML = `<p class="busy">The answer is in the editor (Ctrl+Z there brings back the previous policy). Checking it.</p>`;
  try { await analysisCurrent(); } catch { $("gen-out").innerHTML = '<p class="note">The answer is in the editor, but Python is not available to check it.</p>'; return; }
  await runGuard({quiet: true});
  const a = S.analysis, g = S.guard, v = verdictOf(a);
  const [gtone, ghead] = g && !g.error ? GUARD_HEAD[g.status] || ["info", g.status] : ["info", "not run"];
  $("gen-out").innerHTML = `<p class="verdict" data-tone="${v.tone}">${esc(v.text)}</p><dl class="compare"><dt>Answer time</dt><dd>${esc(secs)}</dd>` +
    `<dt>Verifier</dt><dd>${esc(v.text)}</dd><dt>Request check</dt><dd><span class="chip" data-tone="${gtone}">${esc(ghead)}</span></dd></dl>` +
    (a && a.readback ? `<h3>Read back</h3><p class="say">${esc(a.readback)}</p>` : a && a.refusal ? `<p class="say">The model refused: ${esc(a.reason)}</p>` : "") +
    `<div class="row"><button type="button" class="ghost" data-act="tab" data-tab="check">See every check</button><button type="button" class="ghost" data-act="tab" data-tab="request">See the request check</button></div>`;
  toast("Generated, checked and read back.");
}
function finishGenerate() {
  S.generating = null;
  $("gen-stop").hidden = true; $("gen-btn").disabled = false;
  $("gen-run").disabled = !endpoint().base;
  $("gen-clock").textContent = "";
}
$("gen-run").addEventListener("click", generate);
$("gen-btn").addEventListener("click", generate);
$("gen-stop").addEventListener("click", () => { if (S.generating) S.generating.abort(); });

function loadSettings() {
  const saved = store.get(KEYS.api, {}) || {};
  $("set-api").value = saved.base || "";
  $("set-model").value = saved.model || "tetrascribe";
  $("set-key").value = store.get(KEYS.key, "", sessionStorage) || "";
  if (new URLSearchParams(location.search).get("api")) $("gen-settings").open = true;
}
$("set-save").addEventListener("click", () => {
  const base = $("set-api").value.trim(), model = $("set-model").value.trim() || "tetrascribe";
  const ep = pickEndpoint({saved: base});
  if (base && ep.error) { $("set-out").textContent = ep.error; return; }
  store.set(KEYS.api, {base: base ? ep.base : "", model});
  const key = $("set-key").value;
  if (key) store.set(KEYS.key, key, sessionStorage); else store.del(KEYS.key, sessionStorage);
  $("set-out").textContent = base ? `Saved. ${new URLSearchParams(location.search).get("api") ? "The ?api= parameter in the address still takes precedence." : ""}` : "Saved: no server of your own.";
  renderEndpoint();
});
$("set-clear").addEventListener("click", () => { store.del(KEYS.api); store.del(KEYS.key, sessionStorage); loadSettings(); $("set-out").textContent = "Cleared."; renderEndpoint(); });
$("set-test").addEventListener("click", async () => {
  const base = $("set-api").value.trim() || endpoint().base;
  const ep = pickEndpoint({saved: base});
  if (!ep.base) { $("set-out").textContent = ep.error || "Give an address first."; return; }
  $("set-out").textContent = "Asking " + ep.models + " ...";
  const ctl = new AbortController(), timer = setTimeout(() => ctl.abort(), 8000);
  try {
    const res = await fetch(ep.models, {signal: ctl.signal});
    const body = await res.json().catch(() => ({}));
    const ids = (body.data || body.models || []).map(m => m.id || m.name || m.model).filter(Boolean);
    $("set-out").textContent = res.ok ? `The server answers. Models: ${ids.join(", ") || "(none listed)"}.` : `The server answered HTTP ${res.status}.`;
  } catch (e) {
    $("set-out").textContent = e.name === "AbortError" ? "No answer within 8 seconds." : "No answer: the server may be down or may not allow requests from this page (CORS).";
  } finally { clearTimeout(timer); }
});

// ---------------------------------------------------------------- cookbook

function renderCookbook() {
  const cb = S.cookbook;
  if (!cb) { $("cb-out").innerHTML = '<p class="empty">The cookbook did not load.</p>'; return; }
  const q = $("cb-search").value, tactic = $("cb-tactic").value, T = cb.attack.techniques;
  const hits = cb.recipes.filter(r => recipeMatches(r, T, q, tactic));
  $("cb-count").textContent = `${hits.length} of ${cb.recipes.length} recipes`;
  $("cb-out").innerHTML = hits.length ? '<ul class="recipes">' + hits.map(r => `<li class="recipe"><h3>${esc(r.title)}</h3>
    <div class="meta"><span class="tactic">${esc(r.tactic)}</span>${r.techniques.map(t => `<a class="tech" href="${attackUrl(t)}" target="_blank" rel="noopener"><b>${esc(t)}</b> ${esc((T[t] || {}).name || "")}<span class="sr"> (MITRE ATT&amp;CK, opens in a new tab)</span></a>`).join("")}<code>${esc(r.hook)}</code></div>
    <p>${esc(r.why)}</p>
    <details><summary>What it misses, false positives, how to test it</summary><p><b>Misses</b></p><ul>${r.misses.map(x => `<li>${esc(x)}</li>`).join("")}</ul>
    <p><b>Trips by accident on</b></p><ul>${r.false_positives.map(x => `<li>${esc(x)}</li>`).join("")}</ul><p><b>Tune</b>: ${esc(r.tune)}</p><p><b>Trigger it on purpose</b>: <code>${esc(r.trigger)}</code></p>
    <p>${r.enforce_note ? `<b>Enforcing variant</b>: ${esc(r.enforce_note)}` : `<b>No enforcing variant</b>: ${esc(r.no_enforce_reason || "")}`}</p></details>
    <div class="row">${Object.keys(r.variants).map(m => `<button type="button" class="${m === "audit" ? "" : "ghost"} small" data-act="cb-load" data-id="${esc(r.id)}" data-mode="${m}">Load ${m}<span class="sr"> policy for ${esc(r.title)}</span></button>`).join("")}
    <button type="button" class="ghost small" data-act="cb-cover" data-id="${esc(r.id)}">Add to coverage<span class="sr">: ${esc(r.title)}</span></button></div></li>`).join("") + "</ul>"
    : '<p class="empty">No recipe matches. Try a technique id such as T1552, a tactic, or a word such as shadow.</p>';
}
$("cb-search").addEventListener("input", debounce(renderCookbook, 120));
$("cb-tactic").addEventListener("change", renderCookbook);

// ---------------------------------------------------------------- coverage

function renderCoverageSet() {
  const res = S.coverageResult, by = Object.fromEntries(((res && res.policies) || []).map(p => [p.name, p]));
  if (!S.coverage.length) { $("cov-set").innerHTML = '<p class="note">No policies yet. Add the editor\'s policy, your own files, or the cookbook\'s audit policies to see how this works.</p>'; return; }
  const bad = S.coverage.filter(p => by[p.name] && !by[p.name].ok).length;
  const list = `<ul class="cov-set">${S.coverage.map((p, i) => {
    const st = by[p.name];
    return `<li><span><span class="n">${esc(p.name)}</span> ${st ? (st.ok ? `<span class="note">${esc(st.hooks.join(", "))}${st.enforces ? ", enforces" : ""}</span>` : `<span class="sev sev-error">${esc(st.why)}</span>`) : ""}</span><button type="button" class="ghost small" data-act="cov-del" data-i="${i}">Remove<span class="sr"> ${esc(p.name)}</span></button></li>`;
  }).join("")}</ul>`;
  // a long set folds away so the results stay near the top; the open state survives re-rendering
  const open = S.coverage.length <= 6 || S.covSetOpen;
  $("cov-set").innerHTML = `<details class="cov-box"${open ? " open" : ""}><summary>${S.coverage.length} polic${S.coverage.length === 1 ? "y" : "ies"} in the set${bad ? `, ${bad} not usable` : ""}</summary>${list}</details>`;
  $("cov-set").querySelector("details").addEventListener("toggle", e => { if (S.coverage.length > 6) S.covSetOpen = e.target.open; });
}

function addCoverage(name, text) {
  let n = name || policyName(text) || "policy", k = 2;
  while (S.coverage.some(p => p.name === n)) n = `${name || "policy"} (${k++})`;
  S.coverage.push({name: n, text});
  if (!store.set(KEYS.coverage, S.coverage)) toast("The coverage set is too large to keep in this browser; it stays until you reload.");
  return n;
}

const runCoverage = debounce(async () => {
  renderCoverageSet();
  if (!S.coverage.length) { S.coverageResult = null; $("cov-out").innerHTML = ""; return; }
  if (py.state !== "ready") { $("cov-out").innerHTML = '<p class="busy">Waiting for Python.</p>'; await py.ready.catch(() => {}); }
  $("cov-out").innerHTML = '<p class="busy">Replaying the cookbook\'s labeled events through every policy.</p>';
  let r;
  try { r = await py.call("coverage", {policies: S.coverage}); } catch (e) { r = {error: e.message}; }
  S.coverageResult = r.error ? null : r;
  renderCoverageSet();
  $("cov-out").innerHTML = r.error ? `<p class="form-error">${esc(r.error)}</p>` : renderCoverage(r);
}, 200);

function renderCoverage(r) {
  $("cov-rule").textContent = r.rule;
  const T = r.techniques, cb = S.cookbook, counts = {covered: 0, partial: 0, hook: 0, none: 0};
  for (const t of Object.values(T)) counts[t.status]++;
  const total = Object.keys(T).length;
  const label = {covered: "covered", partial: "partly covered", hook: "same hook only", none: "not covered"};
  let h = `<dl class="cov-sum">${Object.entries(label).map(([k, l]) => `<div><dt>${l}</dt><dd>${counts[k]}</dd></div>`).join("")}</dl><p class="note">Of the ${total} ATT&amp;CK techniques the cookbook maps.</p>`;
  for (const [tactic, ids] of techniquesByTactic(Object.fromEntries(Object.entries(T).map(([id, t]) => [id, {tactics: t.tactics}])), cb ? cb.tactics : [])) {
    h += `<h3>${esc(tactic)}</h3><div class="scroll" data-label="${esc(tactic)} techniques"><table><caption class="sr">${esc(tactic)} techniques</caption><thead><tr><th scope="col">Technique</th><th scope="col">Status</th><th scope="col">Evidence</th></tr></thead><tbody>` +
      ids.map(id => {
        const t = T[id];
        const ev = t.evidence.filter(e => e.status === t.status).slice(0, 3).map(e => `<p class="why"><code>${esc(e.policy)}</code> reacts to ${e.reacted} of ${e.hits} attack events of recipe <i>${esc(e.recipe)}</i>${e.blocks ? ` (${e.blocks} blocked)` : ""}${e.gaps_caught ? `, and to ${e.gaps_caught} of its ${e.gaps} documented gaps` : ""}${e.benign_flagged ? `; it also flags ${e.benign_flagged} of its ${e.benign} benign events` : ""}.</p>`).join("");
        return `<tr><td><a href="${attackUrl(id)}" target="_blank" rel="noopener"><b>${esc(id)}</b> ${esc(t.name)}<span class="sr"> (opens in a new tab)</span></a></td><td><span class="st st-${esc(t.status)}">${esc(label[t.status])}</span></td><td>${ev || '<span class="note">none of the loaded policies</span>'}</td></tr>`;
      }).join("") + "</tbody></table></div>";
  }
  return h;
}

$("cov-add-editor").addEventListener("click", () => { const n = addCoverage(policyName(editor.text), editor.text); toast(`Added ${n} to the coverage set.`); S.coverageResult = null; runCoverage(); });
$("cov-add-cookbook").addEventListener("click", () => {
  if (!S.cookbook) return;
  let n = 0;
  for (const r of S.cookbook.recipes) if (!S.coverage.some(p => p.name === r.variants.audit.file)) { addCoverage(r.variants.audit.file, r.variants.audit.yaml); n++; }
  toast(`Added ${n} cookbook audit policies.`);
  runCoverage();
});
$("cov-clear").addEventListener("click", () => { S.coverage = []; store.set(KEYS.coverage, S.coverage); runCoverage(); });
$("cov-files").addEventListener("change", async e => {
  let n = 0;
  for (const f of e.target.files) {
    if (f.size > 1_000_000) { toast(`${f.name} is over 1 MB; skipped.`); continue; }
    const docs = splitDocuments(await f.text());
    docs.forEach((d, i) => { addCoverage(policyName(d) || (docs.length > 1 ? `${f.name} #${i + 1}` : f.name), d); n++; });
  }
  e.target.value = "";
  toast(`Added ${n} polic${n === 1 ? "y" : "ies"}.`);
  runCoverage();
});

// ---------------------------------------------------------------- history, share, export

function pushHistory(kind = "edit") {
  const text = editor.text;
  if (!text.trim()) return;
  const a = S.analyzedText === text ? S.analysis : null;
  const top = S.history[0];
  if (top && top.text === text) { // the same version: keep its entry and kind, add the verdict once it is known
    if (a && !top.verdict) { top.verdict = verdictOf(a).text; store.set(KEYS.history, S.history); }
    return;
  }
  S.history = historyPush(S.history, {t: Date.now(), kind, name: policyName(text), text, request: $("request").value, verdict: a ? verdictOf(a).text : ""}, {max: 30, coalesceMs: 120_000});
  if (!store.set(KEYS.history, S.history)) { S.history = S.history.slice(0, 10); store.set(KEYS.history, S.history); }
}
const saveDraft = debounce(() => { if (Date.now() - lastEditAt >= 1400) pushHistory("edit"); }, 1500);

function renderHistory() {
  $("hist-body").innerHTML = S.history.length ? '<ul class="hist">' + S.history.map((e, i) => `<li><div><span class="n">${esc(e.name || "(no name)")}</span>
    <small>${esc(new Date(e.t).toLocaleString())}, ${esc({edit: "edited", load: "loaded", fix: "after a fix", generate: "generated", share: "from a shared link"}[e.kind] || e.kind)}${e.verdict ? ": " + esc(e.verdict) : ""}</small>
    ${e.request ? `<small>Request: ${esc(e.request.slice(0, 140))}${e.request.length > 140 ? "..." : ""}</small>` : ""}</div>
    <div class="row"><button type="button" class="ghost small" data-act="hist-load" data-i="${i}">Restore<span class="sr"> ${esc(e.name || "")}</span></button><button type="button" class="ghost small" data-act="hist-diff" data-i="${i}">Compare<span class="sr"> ${esc(e.name || "")}</span></button></div></li>`).join("") + "</ul>"
    : '<p class="empty">Nothing yet. Every version you check is kept here.</p>';
}
$("history-btn").addEventListener("click", () => { renderHistory(); openDialog("dlg-history"); });
$("hist-clear").addEventListener("click", () => { S.history = []; store.del(KEYS.history); renderHistory(); fillDiffPick(); });

async function share() {
  const hash = await encodeShare({text: editor.text, request: $("request").value});
  const url = `${location.origin}${location.pathname}${location.search}#${hash}`;
  $("share-url").value = url;
  $("share-out").textContent = (await copyText(url)) ? `Copied to the clipboard (${url.length.toLocaleString()} characters).` : "Select the link and copy it.";
  openDialog("dlg-share");
  $("share-url").select();
}
$("share-btn").addEventListener("click", share);
$("share-copy").addEventListener("click", async () => { $("share-out").textContent = (await copyText($("share-url").value)) ? "Copied." : "The browser did not allow copying; select the link and copy it."; });

function downloadYaml() {
  download(`${safeFilename(policyName(editor.text))}.yaml`, editor.text.replace(/\n*$/, "\n"));
  toast("Downloaded.");
}
$("download-btn").addEventListener("click", downloadYaml);
$("kubectl-btn").addEventListener("click", async () => {
  const cmd = kubectlApply(editor.text);
  const ok = await copyText(cmd);
  const a = S.analysis, v = verdictOf(S.analyzedText === editor.text ? a : null);
  const warn = v.tone === "bad" ? ` Careful: ${v.text.toLowerCase()}.` : a && a.facts && a.facts.enforces.length ? " It enforces: apply it in audit mode first." : "";
  toast((ok ? "Copied a kubectl apply command." : "The browser did not allow copying. Download the YAML and run kubectl apply -f on it.") + warn);
});

async function openBundle() {
  const items = [{name: policyName(editor.text) || "the editor's policy", text: editor.text, src: "editor"}, ...S.coverage.map(p => ({...p, src: "coverage"}))];
  S.bundleItems = items;
  $("bundle-items").innerHTML = items.map((it, i) => `<label><input type="checkbox" data-i="${i}"${i === 0 || it.src === "coverage" ? " checked" : ""}><span><code>${esc(it.name)}</code> <span class="note" id="bundle-st-${i}">${it.src === "editor" ? "(the editor)" : "(coverage set)"}</span></span></label>`).join("");
  $("bundle-out").textContent = "Checking each policy.";
  openDialog("dlg-bundle");
  for (let i = 0; i < items.length; i++) {
    try { const a = await py.call("analyze", {text: items[i].text}); const v = verdictOf(a); items[i].status = v.text + (a.facts && a.facts.enforces.length ? `, enforces (${a.facts.enforces.join(", ")})` : a.facts ? ", audit only" : ""); }
    catch { items[i].status = "not checked (Python is not available)"; }
    const el = $("bundle-st-" + i);
    if (el) el.textContent = items[i].status;
  }
  $("bundle-out").textContent = `${items.length} polic${items.length === 1 ? "y" : "ies"} checked.`;
}
$("bundle-btn").addEventListener("click", openBundle);
$("bundle-go").addEventListener("click", () => {
  const chosen = [...$("bundle-items").querySelectorAll("input:checked")].map(x => S.bundleItems[+x.dataset.i]);
  if (!chosen.length) { $("bundle-out").textContent = "Choose at least one policy."; return; }
  download("tetrascribe-policies.yaml", bundleYaml(chosen, {generated: new Date().toISOString().slice(0, 10)}));
  $("bundle-out").textContent = `Downloaded ${chosen.length} polic${chosen.length === 1 ? "y" : "ies"} in one file.`;
});

// ---------------------------------------------------------------- examples and files

const GROUPS = {gold: "Correct policies from the test sets", broken: "Broken on purpose", refusal: "A refusal", tuned: "TetraScribe outputs on unseen requests"};
function fillExamples() {
  const groups = {};
  S.examples.forEach((e, i) => (groups[e.kind] ??= []).push(i));
  $("example-pick").innerHTML = '<option value="">Examples</option><option value="start">The starting example (t3-0052)</option>' + Object.keys(GROUPS).filter(k => groups[k]).map(k =>
    `<optgroup label="${esc(GROUPS[k])}">${groups[k].map(i => `<option value="${i}">${esc(S.examples[i].label)}</option>`).join("")}</optgroup>`).join("");
}
$("example-load").addEventListener("click", () => {
  const v = $("example-pick").value;
  if (!v) { toast("Choose an example first."); $("example-pick").focus(); return; }
  if (v === "start") { setPolicy(START.text, {request: START.request, note: START.note}); return; }
  const e = S.examples[+v];
  const isRequest = e.kind !== "broken";
  setPolicy(e.yaml, {request: isRequest ? e.intent : "", note: isRequest ? `Loaded: ${e.label}.` : `Loaded: ${e.label}. ${e.intent}`});
});
$("file-open").addEventListener("change", async e => {
  const f = e.target.files[0];
  e.target.value = "";
  if (!f) return;
  if (f.size > 1_000_000) { toast("That file is over 1 MB, far more than a policy needs."); return; }
  const docs = splitDocuments(await f.text());
  setPolicy(docs[0] || "", {note: docs.length > 1 ? `Opened ${f.name}: the first of its ${docs.length} documents. Add the file in the Coverage view to use all of them.` : `Opened ${f.name}.`});
});

// ---------------------------------------------------------------- one click handler for generated content

document.addEventListener("click", e => {
  const b = e.target.closest("[data-act]");
  if (!b) return;
  const act = b.dataset.act, i = +b.dataset.i;
  if (act === "goto") editor.goto(+b.dataset.line, +b.dataset.col || 1);
  else if (act === "tab") showTab(b.dataset.tab);
  else if (act === "fix") previewFix(b.dataset.fix);
  else if (act === "scope-focus") { const f = document.querySelector('[data-form="scope"] input[name=scope-mode]:checked'); if (f) { f.focus(); f.scrollIntoView({block: "center"}); } }
  else if (act === "ev-copy") { const r = S.analysis.replay[i]; fillForm(r.event); S.editIndex = -1; $("ev-process").focus(); toast("Copied into the form: change it and add it."); }
  else if (act === "ev-edit") { fillForm(S.custom[i]); S.editIndex = i; $("ev-add").textContent = "Save event"; $("ev-cancel").hidden = false; $("ev-process").focus(); }
  else if (act === "ev-del") { S.custom.splice(i, 1); store.set(KEYS.events, S.custom); runCustom(); }
  else if (act === "cb-load" || act === "cb-cover") {
    const r = S.cookbook.recipes.find(x => x.id === b.dataset.id);
    if (act === "cb-load") { const v = r.variants[b.dataset.mode]; setPolicy(v.yaml, {note: `Loaded the cookbook recipe "${r.title}" (${b.dataset.mode}).`}); editor.focus(); toast(`Loaded ${v.file} into the editor.`); }
    else { addCoverage(r.variants.audit.file, r.variants.audit.yaml); toast(`Added ${r.variants.audit.file} to the coverage set.`); runCoverage(); }
  } else if (act === "cov-del") { S.coverage.splice(i, 1); store.set(KEYS.coverage, S.coverage); runCoverage(); }
  else if (act === "hist-load") { const h = S.history[i]; $("dlg-history").close(); setPolicy(h.text, {request: h.request || "", note: "Restored from the history."}); }
  else if (act === "hist-diff") { $("diff-other").value = S.history[i].text; $("dlg-history").close(); showTab("diff"); toast("Put that version in the Diff view."); }
});
document.addEventListener("input", e => { const f = e.target.closest('[data-form="scope"]'); if (f) readScopeForm(f); });
document.addEventListener("change", e => { const f = e.target.closest('[data-form="scope"]'); if (f) readScopeForm(f); });
document.addEventListener("submit", e => {
  const f = e.target.closest('[data-form="scope"]');
  if (!f) return;
  e.preventDefault();
  previewFix("scope", readScopeForm(f));
});

// ---------------------------------------------------------------- keyboard and theme

const THEMES = ["system", "light", "dark"];
// Stored as the bare word (not JSON) because the script in the page head reads it before the first paint.
function savedTheme() {
  try { const t = localStorage.getItem(KEYS.theme); return t === "light" || t === "dark" ? t : "system"; } catch { return "system"; }
}
function applyTheme(t) {
  if (t === "system") delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = t;
  $("theme-btn").textContent = `Theme: ${t}`;
  $("theme-now").textContent = t === "system" ? "follows your system setting" : `always ${t}`;
}
function cycleTheme() {
  const next = THEMES[(THEMES.indexOf(savedTheme()) + 1) % THEMES.length];
  try { if (next === "system") localStorage.removeItem(KEYS.theme); else localStorage.setItem(KEYS.theme, next); } catch { /* private mode: this page only */ }
  applyTheme(next);
  toast(`Theme: ${next}${next === "system" ? " (follows your system setting)" : ""}.`);
}
$("theme-btn").addEventListener("click", cycleTheme);
$("help-btn").addEventListener("click", () => openDialog("dlg-help"));

function typing(el) {
  return el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName) || (editor && editor.contains(el)));
}
document.addEventListener("keydown", e => {
  if (document.querySelector("dialog[open]")) return;
  const mod = e.ctrlKey || e.metaKey;
  if (mod && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "s") { e.preventDefault(); downloadYaml(); return; }
  if (mod && e.key === "Enter") {
    if (e.defaultPrevented) return; // the editor handled it (checkNow)
    e.preventDefault();
    if (e.target === $("request")) runGuard(); else checkNow();
    return;
  }
  if (mod || e.altKey || typing(e.target)) return;
  const k = e.key;
  if (k === "?") { e.preventDefault(); openDialog("dlg-help"); }
  else if (/^[1-7]$/.test(k)) { e.preventDefault(); showTab(TABS[+k - 1]); }
  else if (k === "e") { e.preventDefault(); editor.focus(); }
  else if (k === "r") { e.preventDefault(); $("request").focus(); }
  else if (k === "/") { e.preventDefault(); showTab("cookbook", false); $("cb-search").focus(); }
  else if (k === "h") { e.preventDefault(); renderHistory(); openDialog("dlg-history"); }
  else if (k === "t") { e.preventDefault(); cycleTheme(); }
});
$("guard-btn").addEventListener("click", () => runGuard());
$("request").addEventListener("input", debounce(() => { if (S.guardOn && $("request").value.trim()) runGuard({quiet: true}); else if (!$("request").value.trim()) { S.guard = null; renderGuard(); } }, 600));

// ---------------------------------------------------------------- start

async function start() {
  applyTheme(savedTheme());
  const list = key => { const v = store.get(key, []); return Array.isArray(v) ? v.filter(x => x && typeof x === "object") : []; };
  S.history = list(KEYS.history).filter(e => typeof e.text === "string");
  S.custom = list(KEYS.events);
  S.coverage = list(KEYS.coverage).filter(p => typeof p.text === "string");
  let first = {text: START.text, request: START.request, note: START.note, kind: "load"};
  if (/[#&]s=/.test(location.hash)) {
    try { const s = await decodeShare(location.hash); first = {text: s.text, request: s.request, note: "Opened from a shared link.", kind: "share"}; S.sharedHash = true; }
    catch (e) { first.note = `The shared link could not be read (${e.message}). Showing the starting example instead.`; }
  } else if (S.history.length) {
    const h = S.history[0];
    first = {text: h.text, request: h.request || "", note: "Your last version, from this browser's history.", kind: null};
  }
  editor = await createEditor($("editor"), {doc: first.text, label: "Policy YAML", describedBy: "editor-help", onChange: onEditorChange, onFix: id => previewFix(id), onRun: checkNow});
  $("request").value = first.request;
  $("example-note").textContent = first.note;
  S.guardOn = !!first.request.trim();
  if (first.kind) pushHistory(first.kind);
  py.start();
  syncEventForm(); syncDiffLabel(); loadSettings(); renderEndpoint(); renderGuard(); renderCoverageSet();
  const [examples, cookbook] = await Promise.all([
    fetch("py/examples.json").then(r => r.json()).catch(() => []),
    fetch("studio/cookbook.json").then(r => r.json()).catch(() => null),
  ]);
  S.examples = examples;
  S.cookbook = cookbook;
  fillExamples();
  if (cookbook) $("cb-tactic").insertAdjacentHTML("beforeend", cookbook.tactics.map(t => `<option>${esc(t)}</option>`).join(""));
  renderCookbook();
  fillDiffPick();
  runCustom();
  try { await py.ready; } catch { $("verdict-chip").textContent = "Python unavailable"; return; }
  await analyzeNow();
  if (S.guardOn) runGuard({quiet: true});
  if (S.coverage.length) runCoverage();
}

// For the browser tests (tests/test_studio.py): read-only views of the state, and a promise for "nothing pending".
window.__studio = {
  get analysis() { return S.analysis; }, get guard() { return S.guard; }, get text() { return editor && editor.text; },
  get coverage() { return S.coverageResult; }, get py() { return py.state; }, get editorKind() { return editor && editor.kind; },
  setText(t) { editor.setText(t); }, goto(line, col) { editor.goto(line, col); },
  settle: analysisCurrent,
};

start();
