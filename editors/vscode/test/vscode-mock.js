"use strict";
// A small stand-in for the vscode module: enough of the API that extension.js uses, with records of what it did.
// Tests load it in place of "vscode" (see install()) and drive the extension through it.

const Module = require("module");

class Position {
  constructor(line, character) { this.line = line; this.character = character; }
}

class Range {
  constructor(a, b, c, d) {
    if (a instanceof Position) { this.start = a; this.end = b; } else { this.start = new Position(a, b); this.end = new Position(c, d); }
  }
}

class Uri {
  constructor(scheme, p, fragment = "", fsPath = "") { this.scheme = scheme; this.path = p; this.fragment = fragment; this._fs = fsPath; }
  static parse(s) {
    const m = /^([a-z][\w+.-]*):(.*)$/i.exec(s);
    if (!m) throw new Error(`not a URI: ${s}`);
    let rest = m[2];
    let fragment = "";
    const hash = rest.indexOf("#");
    if (hash >= 0) { fragment = rest.slice(hash + 1); rest = rest.slice(0, hash); }
    return new Uri(m[1], decodeURIComponent(rest), fragment);
  }
  static file(p) { return new Uri("file", p.replace(/\\/g, "/"), "", p); }
  get fsPath() { return this._fs || this.path; }
  toString() { return `${this.scheme}:${this.path}${this.fragment ? "#" + this.fragment : ""}`; }
}

class EventEmitter {
  constructor() { this.listeners = []; this.event = l => { this.listeners.push(l); return {dispose() {}}; }; }
  fire(x) { for (const l of this.listeners) l(x); }
  dispose() { this.listeners = []; }
}

class MarkdownString {
  constructor() { this.value = ""; this.isTrusted = false; }
  appendMarkdown(s) { this.value += s; return this; }
  appendText(s) { this.value += String(s).replace(/[\\`*_{}[\]()#+\-.!|<>~]/g, "\\$&"); return this; }
}

class Hover {
  constructor(contents, range) { this.contents = contents; this.range = range; }
}

class Diagnostic {
  constructor(range, message, severity) { this.range = range; this.message = message; this.severity = severity; }
}

const DiagnosticSeverity = {Error: 0, Warning: 1, Information: 2, Hint: 3};

// A text document. text can be changed with setText (version goes up).
class TextDocument {
  constructor(uri, text, languageId = "yaml") { this.uri = uri; this.languageId = languageId; this.version = 1; this.setText(text, false); }
  setText(text, bump = true) { this._text = text; this._lines = text.split(/\r\n|\r|\n/); if (bump) this.version++; }
  getText() { return this._text; }
  lineAt(n) { return {text: this._lines[n] || ""}; }
  get lineCount() { return this._lines.length; }
}

function create() {
  const rec = {
    messages: [], // [kind, text, choices]
    answers: [], // what the next showXMessage calls resolve to, in order
    commands: new Map(),
    executed: [],
    opened: [],
    clipboard: "",
    diagnostics: new Map(),
    config: {},
    events: {},
    hoverProviders: [],
    contentProviders: new Map(),
  };
  const event = name => listener => { (rec.events[name] = rec.events[name] || []).push(listener); return {dispose() {}}; };
  const message = kind => (text, ...choices) => { rec.messages.push([kind, text, choices]); return Promise.resolve(rec.answers.shift()); };
  const status = {text: "", tooltip: "", visible: false, show() { this.visible = true; }, hide() { this.visible = false; }, dispose() {}};
  const vscode = {
    Position, Range, Uri, EventEmitter, MarkdownString, Hover, Diagnostic, DiagnosticSeverity, TextDocument,
    StatusBarAlignment: {Left: 1, Right: 2},
    ProgressLocation: {Window: 10, Notification: 15},
    languages: {
      createDiagnosticCollection: () => ({
        set: (uri, list) => rec.diagnostics.set(uri.toString(), list),
        delete: uri => rec.diagnostics.delete(uri.toString()),
        dispose() {},
      }),
      registerHoverProvider: (selector, provider) => { rec.hoverProviders.push(provider); return {dispose() {}}; },
    },
    window: {
      activeTextEditor: undefined,
      createStatusBarItem: () => status,
      createOutputChannel: () => ({lines: [], appendLine(l) { this.lines.push(l); }, show() {}, dispose() {}}),
      showInformationMessage: message("info"),
      showWarningMessage: message("warning"),
      showErrorMessage: message("error"),
      showTextDocument: async doc => { rec.opened.push(doc.uri.toString()); return {document: doc}; },
      withProgress: (opts, task) => task({report() {}}),
      onDidChangeActiveTextEditor: event("activeEditor"),
    },
    workspace: {
      isTrusted: true,
      workspaceFolders: undefined,
      textDocuments: [],
      getConfiguration: () => ({get: (k, d) => (k in rec.config ? rec.config[k] : d)}),
      registerTextDocumentContentProvider: (scheme, provider) => { rec.contentProviders.set(scheme, provider); return {dispose() {}}; },
      openTextDocument: async uri => new TextDocument(uri, rec.contentProviders.get(uri.scheme).provideTextDocumentContent(uri), "markdown"),
      onDidOpenTextDocument: event("open"),
      onDidSaveTextDocument: event("save"),
      onDidCloseTextDocument: event("close"),
      onDidChangeConfiguration: event("config"),
      onDidGrantWorkspaceTrust: event("trust"),
    },
    commands: {
      registerCommand: (id, fn) => { rec.commands.set(id, fn); return {dispose() {}}; },
      executeCommand: async (id, ...args) => { rec.executed.push([id, ...args]); if (rec.commands.has(id)) return rec.commands.get(id)(...args); return undefined; },
    },
    env: {
      openExternal: async uri => { rec.executed.push(["openExternal", uri.toString()]); return true; },
      clipboard: {writeText: async t => { rec.clipboard = t; }},
    },
    extensions: {getExtension: () => undefined},
  };
  return {vscode, rec, status};
}

// Makes require("vscode") return this mock's vscode object.
function install(vscode) {
  const original = Module._load;
  Module._load = function (request, ...rest) {
    if (request === "vscode") return vscode;
    return original.call(this, request, ...rest);
  };
  return () => { Module._load = original; };
}

module.exports = {create, install, Position, Range, Uri, TextDocument};
