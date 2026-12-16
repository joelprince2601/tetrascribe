// TetraScribe Studio: pure functions with no DOM, shared by the page (app.js) and the node tests (tests/test_studio.py).

export const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));

export function debounce(fn, ms) {
  let t = null;
  const d = (...args) => { clearTimeout(t); t = setTimeout(() => { t = null; fn(...args); }, ms); };
  d.cancel = () => { clearTimeout(t); t = null; };
  d.flush = (...args) => { d.cancel(); fn(...args); };
  return d;
}

// ---------------------------------------------------------------- share links (policy and request in the URL fragment)

export const MAX_SHARE_CHARS = 200_000; // a TracingPolicy needs a few kB; this bounds what a link can make the page decode

export function b64urlEncode(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(str) {
  if (!/^[A-Za-z0-9_-]*$/.test(str)) throw new Error("not base64url");
  const b = atob(str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4));
  return Uint8Array.from(b, c => c.charCodeAt(0));
}

async function through(bytes, stream) {
  const out = new Response(new Blob([bytes]).stream().pipeThrough(stream));
  return new Uint8Array(await out.arrayBuffer());
}

// "#s=z.<deflate-raw, base64url>" when the browser has CompressionStream, "#s=u.<utf-8, base64url>" otherwise.
export async function encodeShare({text, request = ""}) {
  const json = new TextEncoder().encode(JSON.stringify(request ? {t: text, r: request} : {t: text}));
  if (typeof CompressionStream === "function") return "s=z." + b64urlEncode(await through(json, new CompressionStream("deflate-raw")));
  return "s=u." + b64urlEncode(json);
}

export async function decodeShare(hash) {
  const m = /(?:^#?|&)s=([zu])\.([A-Za-z0-9_-]+)/.exec(hash || "");
  if (!m) return null;
  let bytes = b64urlDecode(m[2]);
  if (bytes.length > MAX_SHARE_CHARS) throw new Error("the shared link is too long");
  if (m[1] === "z") {
    if (typeof DecompressionStream !== "function") throw new Error("this browser cannot read compressed links");
    bytes = await through(bytes, new DecompressionStream("deflate-raw"));
  }
  if (bytes.length > MAX_SHARE_CHARS * 4) throw new Error("the shared policy is too large");
  const obj = JSON.parse(new TextDecoder().decode(bytes));
  if (typeof obj !== "object" || obj === null || typeof obj.t !== "string") throw new Error("the shared link has no policy");
  if (obj.t.length > MAX_SHARE_CHARS) throw new Error("the shared policy is too large");
  return {text: obj.t, request: typeof obj.r === "string" ? obj.r.slice(0, 20_000) : ""};
}

// ---------------------------------------------------------------- line diff (for fix previews)

export function splitLines(text) {
  const lines = String(text).split("\n");
  if (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();
  return lines;
}

// [{op: " " | "-" | "+", text, a, b}] where a and b are 1-based line numbers in the old and new text (null if absent).
export function lineDiff(oldText, newText) {
  const A = splitLines(oldText), B = splitLines(newText);
  let pre = 0;
  while (pre < A.length && pre < B.length && A[pre] === B[pre]) pre++;
  let suf = 0;
  while (suf < A.length - pre && suf < B.length - pre && A[A.length - 1 - suf] === B[B.length - 1 - suf]) suf++;
  const a = A.slice(pre, A.length - suf), b = B.slice(pre, B.length - suf);
  const mid = [];
  if (a.length * b.length > 4_000_000) {
    a.forEach((t, i) => mid.push({op: "-", text: t, ai: i, bi: null}));
    b.forEach((t, j) => mid.push({op: "+", text: t, ai: null, bi: j}));
  } else {
    const n = a.length, m = b.length, w = m + 1;
    const L = new Int32Array((n + 1) * (m + 1));
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--)
      L[i * w + j] = a[i] === b[j] ? L[(i + 1) * w + j + 1] + 1 : Math.max(L[(i + 1) * w + j], L[i * w + j + 1]);
    let i = 0, j = 0;
    while (i < n || j < m) {
      if (i < n && j < m && a[i] === b[j]) { mid.push({op: " ", text: a[i], ai: i, bi: j}); i++; j++; }
      else if (i < n && (j >= m || L[(i + 1) * w + j] >= L[i * w + j + 1])) { mid.push({op: "-", text: a[i], ai: i, bi: null}); i++; }
      else { mid.push({op: "+", text: b[j], ai: null, bi: j}); j++; }
    }
  }
  const out = [];
  for (let k = 0; k < pre; k++) out.push({op: " ", text: A[k], a: k + 1, b: k + 1});
  for (const x of mid) out.push({op: x.op, text: x.text, a: x.ai === null ? null : pre + x.ai + 1, b: x.bi === null ? null : pre + x.bi + 1});
  for (let k = suf; k > 0; k--) out.push({op: " ", text: A[A.length - k], a: A.length - k + 1, b: B.length - k + 1});
  return out;
}

// The changed lines with `context` unchanged lines around them; runs of hidden lines become {op: "gap", count}.
export function diffHunks(ops, context = 3) {
  const keep = new Array(ops.length).fill(false);
  ops.forEach((o, i) => { if (o.op !== " ") for (let k = Math.max(0, i - context); k <= Math.min(ops.length - 1, i + context); k++) keep[k] = true; });
  const out = [];
  let hidden = 0;
  ops.forEach((o, i) => {
    if (keep[i]) { if (hidden) out.push({op: "gap", count: hidden}); hidden = 0; out.push(o); }
    else hidden++;
  });
  if (hidden) out.push({op: "gap", count: hidden});
  return out;
}

export function diffStats(ops) {
  return {added: ops.filter(o => o.op === "+").length, removed: ops.filter(o => o.op === "-").length};
}

// ---------------------------------------------------------------- export

export function policyName(text) {
  const m = /^metadata:[ \t]*(?:#.*)?\n((?:[ \t]+.*\n?|[ \t]*\n)*)/m.exec(String(text));
  const block = m ? m[1] : "";
  const n = /^[ \t]+name:[ \t]*["']?([^"'\s#]+)["']?/m.exec(block) || /^metadata:\s*\{[^}]*\bname:\s*["']?([^"',}\s]+)/m.exec(String(text));
  return n ? n[1] : "";
}

export function safeFilename(name, fallback = "policy") {
  const s = String(name || "").toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^[-.]+|[-.]+$/g, "").slice(0, 80);
  return s || fallback;
}

export function heredocDelimiter(text) {
  const lines = new Set(String(text).split(/\r?\n/).map(l => l.trim()));
  let d = "TETRASCRIBE_EOF";
  for (let i = 2; lines.has(d); i++) d = `TETRASCRIBE_EOF_${i}`;
  return d;
}

// A shell command that applies the policy as written, with a quoted heredoc so nothing in it is expanded.
export function kubectlApply(text) {
  const body = String(text).replace(/\r\n/g, "\n").replace(/\n+$/, "");
  const d = heredocDelimiter(body);
  return `kubectl apply -f - <<'${d}'\n${body}\n${d}\n`;
}

// Several policies as one multi-document YAML file for kubectl apply -f. Each item: {name, text, status}.
export function bundleYaml(items, {generated = "", tool = "TetraScribe Studio"} = {}) {
  const head = [`# Kubernetes manifest bundle written by ${tool}${generated ? ` on ${generated}` : ""}.`,
    `# ${items.length} polic${items.length === 1 ? "y" : "ies"}. Apply with: kubectl apply -f <this file>`,
    "# Review each policy and run it in audit mode before enforcing. Status per policy, from the in-browser checks:"];
  for (const it of items) head.push(`#   ${it.name || "(no name)"}: ${it.status || "not checked"}`);
  const docs = items.map(it => {
    const body = String(it.text).replace(/\r\n/g, "\n").replace(/^---[ \t]*\n/, "").replace(/\n(\.\.\.|---)[ \t]*\n*$/, "\n").replace(/\n+$/, "");
    return `---\n${body}\n`;
  });
  return head.join("\n") + "\n" + docs.join("");
}

// Split a file that holds several YAML documents (separated by --- lines) into their texts, dropping empty ones.
export function splitDocuments(text) {
  const parts = String(text).replace(/\r\n/g, "\n").split(/^---[ \t]*(?:#.*)?$/m);
  return parts.map(p => p.replace(/^\n+/, "").replace(/\n\.\.\.[ \t]*\n*$/, "\n")).filter(p => p.replace(/^\s*#.*$/gm, "").trim());
}

// ---------------------------------------------------------------- model server

// The chat completions URL for a base such as http://127.0.0.1:8080/v1, as the MCP server builds it (llama_url).
export function chatEndpoint(base) {
  let u;
  try { u = new URL(String(base).trim()); } catch { throw new Error("The model server address must look like http://127.0.0.1:8080/v1"); }
  if (!/^https?:$/.test(u.protocol)) throw new Error("The model server address must start with http:// or https://");
  if (u.username || u.password) throw new Error("Do not put a user name or password in the address");
  if (u.search || u.hash) throw new Error("The model server address cannot have a query or a fragment");
  const path = u.pathname.replace(/\/+$/, "") || "/v1";
  const root = `${u.protocol}//${u.host}${path}`;
  return {base: root, chat: `${root}/chat/completions`, models: `${root}/models`};
}

export function isLocalHost(hostname) {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]" || hostname === "::1" || hostname.endsWith(".localhost");
}

// Browsers block http:// requests from an https:// page, except to the loopback address.
export function mixedContentProblem(pageProtocol, base) {
  if (pageProtocol !== "https:") return "";
  const u = new URL(base);
  if (u.protocol === "http:" && !isLocalHost(u.hostname))
    return "This page is served over HTTPS, so the browser only lets it call an http:// model server on localhost or 127.0.0.1. Use an https:// address, or run the page locally.";
  return "";
}

// Which model server to use: the ?api= parameter, then the address saved in settings, then the built-in default.
export function pickEndpoint({query = "", saved = "", builtin = ""} = {}) {
  for (const [value, source] of [[query, "the ?api= parameter in the address bar"], [saved, "your settings"], [builtin, "the studio's default"]]) {
    if (value && String(value).trim()) {
      try { return {...chatEndpoint(value), source, error: ""}; } catch (e) { return {base: "", chat: "", models: "", source, error: e.message}; }
    }
  }
  return {base: "", chat: "", models: "", source: "", error: ""};
}

// The request body the evaluation and the MCP server send: the bare request, greedy, thinking off.
export function chatBody(request, {model = "tetrascribe", stream = true, maxTokens = 700} = {}) {
  return {model, messages: [{role: "user", content: request}], temperature: 0, top_k: 1, max_tokens: maxTokens,
    chat_template_kwargs: {enable_thinking: false}, stream};
}

// Server-sent events: complete "data:" payloads in `buffer` and the unfinished rest.
export function parseSSE(buffer) {
  const events = [];
  const norm = buffer.replace(/\r\n/g, "\n");
  const blocks = norm.split("\n\n");
  const rest = blocks.pop();
  for (const block of blocks) {
    const data = block.split("\n").filter(l => l.startsWith("data:")).map(l => l.slice(5).replace(/^ /, "")).join("\n");
    if (data) events.push(data);
  }
  return {events, rest};
}

// The text in one streamed chunk or one whole answer of an OpenAI-compatible server ("" if none).
export function chunkText(obj) {
  const c = obj && Array.isArray(obj.choices) ? obj.choices[0] : null;
  if (!c) return "";
  const t = (c.delta && c.delta.content) ?? (c.message && c.message.content) ?? c.text ?? "";
  return typeof t === "string" ? t : "";
}

// What tetrascribe.verify.syntax.strip_fence does: drop a leading <think> block and one surrounding code fence.
export function stripAnswer(text) {
  let t = String(text).replace(/^\s*<think>[\s\S]*?<\/think>\s*/, "").trim();
  const lines = t.split("\n");
  if (lines.length >= 3 && /^```[a-zA-Z]*\s*$/.test(lines[0]) && lines[lines.length - 1].trim() === "```") t = lines.slice(1, -1).join("\n");
  return t.trim() + "\n";
}

// ---------------------------------------------------------------- history

// Newest first, one entry per distinct text. Typing keeps replacing the newest "edit" entry for `coalesceMs`, so a
// session of small edits is one entry, not thirty.
export function historyPush(list, entry, {max = 30, coalesceMs = 0} = {}) {
  let rest = (list || []).filter(e => e && typeof e.text === "string");
  const top = rest[0];
  if (top && coalesceMs && top.kind === "edit" && entry.kind === "edit" && entry.t - top.t >= 0 && entry.t - top.t < coalesceMs)
    rest = rest.slice(1);
  rest = rest.filter(e => e.text !== entry.text);
  return [entry, ...rest].slice(0, max);
}

// ---------------------------------------------------------------- custom events

// "app=web, tier=db" -> {labels: {app: "web", tier: "db"}, errors: []}
export function parseLabels(text) {
  const labels = {}, errors = [];
  for (const part of String(text || "").split(/[,\n]/).map(s => s.trim()).filter(Boolean)) {
    const m = /^([^=:\s]+)\s*[=:]\s*(.*)$/.exec(part);
    if (!m) { errors.push(`"${part}" is not key=value`); continue; }
    if (!/^([a-z0-9]([-a-z0-9.]*[a-z0-9])?\/)?[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$/.test(m[1])) { errors.push(`"${m[1]}" is not a valid label key`); continue; }
    if (!/^([A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?)?$/.test(m[2].trim())) { errors.push(`"${m[2].trim()}" is not a valid label value`); continue; }
    labels[m[1]] = m[2].trim();
  }
  return {labels, errors};
}

export function labelsText(labels) {
  return Object.entries(labels || {}).map(([k, v]) => `${k}=${v}`).join(", ");
}

// "0=/dev/sda1, 1=/mnt" -> {"0": "/dev/sda1", "1": "/mnt"}
export function parseArgs(text) {
  const out = {};
  for (const part of String(text || "").split(",").map(s => s.trim()).filter(Boolean)) {
    const m = /^(\d+)\s*=\s*(.*)$/.exec(part);
    if (m) out[m[1]] = m[2].trim();
  }
  return out;
}

// ---------------------------------------------------------------- cookbook

export function recipeText(recipe, techniques) {
  const tech = (recipe.techniques || []).map(t => `${t} ${(techniques[t] || {}).name || ""} ${((techniques[t] || {}).tactics || []).join(" ")}`);
  return [recipe.id, recipe.title, recipe.tactic, recipe.hook, recipe.why, ...tech].join(" ").toLowerCase();
}

// Every word of the query must appear; a technique id like t1552 also matches its sub-techniques (T1552.001).
export function recipeMatches(recipe, techniques, query = "", tactic = "") {
  if (tactic && recipe.tactic !== tactic && !(recipe.techniques || []).some(t => ((techniques[t] || {}).tactics || []).includes(tactic))) return false;
  const words = String(query).toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return true;
  const hay = recipeText(recipe, techniques);
  return words.every(w => hay.includes(w));
}

export function techniquesByTactic(techniques, order) {
  const groups = new Map((order || []).map(t => [t, []]));
  for (const [id, info] of Object.entries(techniques)) {
    const tactic = (info.tactics || [])[0] || "Other";
    if (!groups.has(tactic)) groups.set(tactic, []);
    groups.get(tactic).push(id);
  }
  for (const ids of groups.values()) ids.sort();
  return [...groups.entries()].filter(([, ids]) => ids.length);
}

export function attackUrl(id) {
  return `https://attack.mitre.org/techniques/${String(id).replace(".", "/")}/`;
}

// ---------------------------------------------------------------- what the analysis says, in one line

export function verdictOf(a) {
  if (!a) return {tone: "wait", short: "Checking", text: "Checking the policy"};
  if (a.error) return {tone: "bad", short: "Error", text: "The checker hit an error: " + a.error};
  if (a.refusal) return {tone: "info", short: "Refusal", text: "A refusal, not a policy"};
  const failed = (a.layers || []).filter(l => l.ok === false && l.id !== "lint").map(l => l.name);
  const lint = (a.diagnostics || []).filter(d => d.layer === "lint");
  const advice = (a.diagnostics || []).filter(d => d.layer === "advice" && d.severity !== "low");
  if (failed.length) return {tone: "bad", short: `Fails ${failed.length === 1 ? failed[0] : failed.length + " layers"}`, text: `Fails: ${failed.join(", ")}`};
  if (lint.length) return {tone: "bad", short: `${lint.length} blast-radius finding${lint.length > 1 ? "s" : ""}`, text: `Valid, but the blast-radius lint has ${lint.length} finding${lint.length > 1 ? "s" : ""}`};
  if (advice.length) return {tone: "warn", short: "Passes, with advice", text: "Passes every layer, with advice to read"};
  return {tone: "ok", short: "Passes", text: "Passes every layer"};
}

export function formatSeconds(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`;
}
