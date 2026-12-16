"use strict";
// Logic of the TetraScribe extension that does not need VS Code: reading the checker's SARIF and log, positions,
// verdicts, the Studio link and the choice of Python. extension.js adds the VS Code parts. test/core.test.js tests this.

const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const lz = require("./lzstring");

// The same test as tetrascribe.ci (_MAY_BE_POLICY): only a file that matches can hold a TracingPolicy. A double-quoted
// YAML value can spell a letter with an escape, so a file with such an escape is checked too.
const MAY_BE_POLICY = /TracingPolic|cilium\.io|\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|\n)/;
const STUDIO_URL = "https://joelprince2601.github.io/tetrascribe/studio.html";
const MAX_LINK_CHARS = 200000; // Studio refuses a shared policy longer than this (docs/studio/logic.js MAX_SHARE_CHARS)
const STATUSES = ["ok", "partly checked", "risky", "broken"]; // tetrascribe.ci Policy.status, from best to worst

function mayBePolicy(text) {
  return MAY_BE_POLICY.test(text);
}

// ---------------------------------------------------------------- positions

// SARIF columns count Unicode code points (columnKind unicodeCodePoints); VS Code counts UTF-16 code units.
function codePointColumnToUtf16(lineText, column1) {
  let units = 0;
  let points = 1;
  for (const ch of lineText) {
    if (points >= column1) break;
    units += ch.length;
    points++;
  }
  return units;
}

// The part of a line a finding is shown on: from its column to the end of the line, without a trailing comment or
// spaces. A finding at the end of a line, or on an empty line, covers the whole line.
function findingSpan(lineText, start) {
  let end = lineText.length;
  const comment = lineText.slice(start).search(/\s#/);
  if (comment >= 0) end = start + comment;
  while (end > start && /\s/.test(lineText[end - 1])) end--;
  if (end <= start) {
    const first = lineText.search(/\S/);
    return first < 0 ? [0, lineText.length] : [first, lineText.trimEnd().length];
  }
  return [start, end];
}

// ---------------------------------------------------------------- SARIF from python -m tetrascribe.ci --sarif

const SEVERITY = {error: "error", warning: "warning", note: "information", none: "hint"};

// SARIF message text doubles braces (they are placeholders in SARIF); undo that for display.
function sarifText(t) {
  return String(t || "").replace(/\{\{/g, "{").replace(/\}\}/g, "}");
}

// Every result as {line, character, endCharacter, severity, code, message, help, helpUri, policy, allowed}, with
// 0-based lines and UTF-16 columns. lines is the text of the document, split into lines.
function findingsFromSarif(sarif, lines) {
  const run = sarif && Array.isArray(sarif.runs) ? sarif.runs[0] : null;
  if (!run) throw new Error("the checker wrote no SARIF run");
  const rules = (run.tool && run.tool.driver && run.tool.driver.rules) || [];
  const out = [];
  for (const r of run.results || []) {
    const loc = (r.locations || [])[0] || {};
    const region = (loc.physicalLocation && loc.physicalLocation.region) || {};
    const line = Math.max(0, Math.min((region.startLine || 1) - 1, Math.max(lines.length - 1, 0)));
    const text = lines[line] || "";
    const character = codePointColumnToUtf16(text, region.startColumn || 1);
    const [start, end] = findingSpan(text, character);
    const rule = rules[r.ruleIndex] && rules[r.ruleIndex].id === r.ruleId ? rules[r.ruleIndex] : rules.find(x => x.id === r.ruleId);
    const suppression = (r.suppressions || [])[0];
    out.push({
      line, character: start, endCharacter: end,
      severity: suppression ? "hint" : SEVERITY[r.level] || "warning",
      code: r.ruleId,
      message: sarifText(r.message && r.message.text),
      help: rule && rule.help ? sarifText(rule.help.text) : "",
      helpUri: rule && rule.helpUri ? rule.helpUri : "",
      policy: ((loc.logicalLocations || [])[0] || {}).name || "",
      allowed: suppression ? sarifText(suppression.justification) : "",
    });
  }
  return out;
}

// The message shown in the Problems view: what is wrong, then what to do about it.
function diagnosticMessage(f) {
  if (f.allowed) return `${f.message} Allowed in the file: ${f.allowed}`;
  return f.help ? `${f.message}\n${f.help}` : f.message;
}

// ---------------------------------------------------------------- the checker's log

// "policy NAME (FILE:LINE): STATUS" lines and the headline ("2 policies in 1 file scanned: 1 ok, ...").
// The words are tetrascribe.ci's _STATUS.
const POLICY_LINE = /^policy (.*) \((.*):(\d+)\): (OK|Accepted, partly checked|Needs a decision|Broken)$/;
const STATUS_WORD = {"OK": "ok", "Accepted, partly checked": "partly checked", "Needs a decision": "risky", "Broken": "broken"};
const HEADLINE = /^(\d+) polic(?:y|ies) in (\d+) files? scanned: (\d+) ok, (\d+) accepted but partly checked, (\d+) risky, (\d+) broken(?:, (\d+) unreadable)?/m;

function parseCheckerLog(stdout) {
  const policies = [];
  for (const line of String(stdout).split(/\r?\n/)) {
    const m = POLICY_LINE.exec(line);
    if (m) policies.push({name: m[1], line: Number(m[3]), status: STATUS_WORD[m[4]]});
  }
  const h = HEADLINE.exec(String(stdout));
  const headline = h ? {
    text: h[0], policies: +h[1], files: +h[2], ok: +h[3], partly: +h[4], risky: +h[5], broken: +h[6], unreadable: +(h[7] || 0),
  } : null;
  return {policies, headline};
}

// The verdict for a file: the worst policy status, from the log, with the SARIF findings as a check.
function verdict(log, findings) {
  const live = findings.filter(f => !f.allowed);
  const fileErrors = live.some(f => f.severity === "error" && !f.policy);
  let worst = null;
  for (const p of log.policies) if (worst === null || STATUSES.indexOf(p.status) > STATUSES.indexOf(worst)) worst = p.status;
  // the log and the SARIF come from the same run; if the log was not readable, the findings decide
  if (worst === null && live.length) {
    worst = live.some(f => f.severity === "error") ? "broken" : live.some(f => f.severity === "warning") ? "risky"
      : live.some(f => f.code === "not-modeled" || f.code === "placeholder") ? "partly checked" : null;
  }
  if (fileErrors) worst = "broken";
  const count = log.headline ? log.headline.policies : log.policies.length;
  if (worst === null) return count ? {status: "ok", count} : {status: "no policy", count: 0};
  return {status: worst, count};
}

const STATUS_ICON = {"ok": "$(pass)", "partly checked": "$(info)", "risky": "$(warning)", "broken": "$(error)", "no policy": "$(circle-slash)"};
// What the status bar says, in the checker's words
const STATUS_LABEL = {"ok": "OK", "partly checked": "partly checked", "risky": "needs a decision", "broken": "broken", "no policy": "no policy"};

function statusText(v) {
  return `${STATUS_ICON[v.status] || "$(shield)"} TetraScribe: ${STATUS_LABEL[v.status] || v.status}`;
}

// ---------------------------------------------------------------- outline from python/tetrascribe_vscode.py

function inRange(r, pos) {
  if (!r) return false;
  const after = pos.line > r.start.line || (pos.line === r.start.line && pos.character >= r.start.character);
  const before = pos.line < r.end.line || (pos.line === r.end.line && pos.character <= r.end.character);
  return after && before;
}

// What a hover at pos is about: the policy name, or one hook entry (its first line or its call line). null otherwise.
function hoverTarget(outline, pos) {
  for (const policy of (outline && outline.policies) || []) {
    if (!inRange(policy.range, pos) && !inRange(policy.name_range, pos)) continue;
    if (policy.name_range && pos.line === policy.name_range.start.line && inRange(policy.name_range, pos)) {
      return {kind: "policy", policy, range: policy.name_range};
    }
    const hooks = policy.hooks || [];
    const onCall = hooks.find(h => h.call_range && inRange(h.call_range, pos));
    if (onCall) return {kind: "hook", policy, hook: onCall, range: onCall.call_range};
    // on an entry's first line, from the "- " before it; with several entries on one line (flow style), the last one
    // that starts before the pointer
    let best = null;
    for (const h of hooks) {
      if (pos.line === h.range.start.line && pos.character >= h.range.start.character - 2
          && (!best || h.range.start.character > best.range.start.character)) best = h;
    }
    if (best) {
      const line = best.range.start.line;
      return {kind: "hook", policy, hook: best,
        range: {start: {line, character: Math.max(0, best.range.start.character - 2)}, end: {line, character: Number.MAX_SAFE_INTEGER}}};
    }
  }
  return null;
}

// Text that Markdown shows as written. Unlike MarkdownString.appendText, spaces stay spaces, so long lines wrap.
function escapeMarkdown(s) {
  return String(s).replace(/[\\`*_{}[\]()#+\-.!|<>~&]/g, ch => "\\" + ch).replace(/\r?\n/g, " ");
}

// Markdown-free pieces of a hover; extension.js escapes them into a MarkdownString.
function hoverParts(target, problems) {
  const p = target.policy;
  const parts = [];
  const name = p.name || "(no name)";
  if (target.kind === "policy") {
    parts.push({strong: `TetraScribe read-back: ${p.kind} ${name}`});
    if (p.readback) parts.push({text: p.readback});
    else if (p.described.length) parts.push({list: p.described});
    else parts.push({text: "This policy cannot be put into words until its fields have the right types."});
    if (!p.readback && p.described.length) {
      parts.push({note: "The strict read-back covers kprobes on the hooks in the verifier's catalog; this is the checker's general description."});
    }
  } else {
    const h = target.hook;
    parts.push({strong: `TetraScribe read-back: ${h.section}[${h.index}] ${h.call || ""}`.trim()});
    if (h.readback) parts.push({text: h.readback});
    else if (h.described.length) parts.push({list: h.described});
    if (!h.readback && h.described.length) {
      parts.push({note: "The strict read-back covers kprobes on the hooks in the verifier's catalog; this is the checker's general description."});
    }
    parts.push({note: `This entry on its own, as part of policy ${name}.`});
  }
  if (problems && problems.errors) {
    parts.push({note: `The checker found ${problems.errors} error${problems.errors === 1 ? "" : "s"} in this file: the read-back says what the fields say, not that Tetragon accepts them.`});
  } else if (problems && problems.warnings) {
    parts.push({note: `The checker found ${problems.warnings} warning${problems.warnings === 1 ? "" : "s"} in this file (see Problems).`});
  }
  return parts;
}

// ---------------------------------------------------------------- Studio link

function base64url(buf) {
  return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// The fragment that carries a policy to TetraScribe Studio.
//   p=<lz-string compressToEncodedURIComponent of the policy text>        format "lz-string"
//   s=z.<base64url of raw DEFLATE of the JSON {"t": text}>                format "studio-share", what the Studio's own
//                                                                         Share button writes (docs/studio/logic.js)
//   p=...&s=z....                                                         format "both" (the default)
function studioFragment(text, format) {
  const p = "p=" + lz.compressToEncodedURIComponent(text);
  const s = "s=z." + base64url(zlib.deflateRawSync(Buffer.from(JSON.stringify({t: text}), "utf8"), {level: 9}));
  if (format === "lz-string") return p;
  if (format === "studio-share") return s;
  return `${p}&${s}`;
}

function studioUrl(text, base, format) {
  if (text.length > MAX_LINK_CHARS) {
    throw new Error(`the policy has ${text.length} characters; Studio links carry at most ${MAX_LINK_CHARS}`);
  }
  const url = String(base || STUDIO_URL).replace(/#.*$/, "");
  return `${url}#${studioFragment(text, format)}`;
}

// ---------------------------------------------------------------- Python

// The Python to run: the setting if it is set (a leading ~ and ${workspaceFolder} are expanded), else a virtual
// environment in a workspace folder (.venv or venv), else python (Windows) or python3.
function resolvePython(setting, folders, platform, exists = fs.existsSync, home = require("os").homedir()) {
  const win = platform === "win32";
  if (setting && setting.trim()) {
    let p = setting.trim();
    if (p === "~" || p.startsWith("~/") || p.startsWith("~\\")) p = path.join(home, p.slice(1));
    if (folders.length) p = p.replace(/\$\{workspaceFolder\}/g, folders[0]);
    return {command: p, source: "setting"};
  }
  for (const folder of folders) {
    for (const env of [".venv", "venv"]) {
      const candidate = win ? path.join(folder, env, "Scripts", "python.exe") : path.join(folder, env, "bin", "python");
      if (exists(candidate)) return {command: candidate, source: "workspace"};
    }
  }
  return {command: win ? "python" : "python3", source: "default"};
}

// A message that says what to do when Python or the package is missing.
function explainFailure(res, python) {
  const err = String(res.stderr || "");
  if (res.error && res.error.code === "ENOENT") {
    return `Python was not found at "${python}". Set tetrascribe.pythonPath to a Python that has the tetrascribe package.`;
  }
  if (/No module named '?tetrascribe/.test(err) || /No module named tetrascribe/.test(err)) {
    return `The Python at "${python}" does not have the tetrascribe package. Install it (pip install -e . in a clone of the repository) or set tetrascribe.pythonPath.`;
  }
  if (/No module named/.test(err)) {
    const m = /No module named '?([\w.]+)/.exec(err);
    return `The Python at "${python}" is missing the module ${m ? m[1] : "it needs"}. Install the tetrascribe package with its dependencies.`;
  }
  if (res.timedOut) return "The checker did not finish in time (tetrascribe.timeoutSeconds).";
  const last = err.trim().split(/\r?\n/).filter(Boolean).slice(-1)[0];
  return `The checker failed (exit ${res.code})${last ? ": " + last : "."}`;
}

module.exports = {
  MAY_BE_POLICY, STUDIO_URL, MAX_LINK_CHARS, STATUSES, STATUS_LABEL,
  mayBePolicy, escapeMarkdown, codePointColumnToUtf16, findingSpan, sarifText, findingsFromSarif, diagnosticMessage,
  parseCheckerLog, verdict, statusText, inRange, hoverTarget, hoverParts, studioFragment, studioUrl, base64url,
  resolvePython, explainFailure,
};
