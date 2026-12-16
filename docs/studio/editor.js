// The policy editor: CodeMirror 6 (docs/studio/codemirror.js, a pinned local build) with YAML highlighting and
// line-anchored diagnostics. If the build cannot load, a plain textarea with the same interface takes its place.

const SEVERITY = {error: "error", critical: "error", high: "error", medium: "warning", low: "info"};

export async function createEditor(parent, {doc = "", label = "Policy YAML", describedBy = "", onChange = () => {}, onFix = () => {}, onRun = () => {}} = {}) {
  try {
    const CM = await import("./codemirror.js");
    return codeMirror(CM, parent, {doc, label, describedBy, onChange, onFix, onRun});
  } catch (err) {
    console.warn("CodeMirror did not load; using a plain text area", err);
    return textArea(parent, {doc, label, describedBy, onChange});
  }
}

function codeMirror(CM, parent, {doc, label, describedBy, onChange, onFix, onRun}) {
  const {tags: t} = CM;
  const highlight = CM.HighlightStyle.define([
    {tag: t.definition(t.propertyName), color: "var(--hl-key)"},
    {tag: t.propertyName, color: "var(--hl-key)"},
    {tag: t.string, color: "var(--hl-str)"},
    {tag: [t.bool, t.null], color: "var(--hl-bool)", fontWeight: "600"},
    {tag: [t.integer, t.float, t.number], color: "var(--hl-num)"},
    {tag: [t.lineComment, t.comment], color: "var(--mute)", fontStyle: "italic"},
    {tag: [t.separator, t.meta, t.punctuation, t.brace, t.squareBracket], color: "var(--mute)"},
    {tag: [t.labelName, t.typeName], color: "var(--hl-bool)"},
  ]);
  const theme = CM.EditorView.theme({
    "&": {backgroundColor: "var(--code)", color: "var(--ink)", height: "100%", fontSize: "13.5px"},
    "&.cm-focused": {outline: "3px solid var(--focus)", outlineOffset: "-3px"},
    ".cm-scroller": {fontFamily: "var(--mono)", lineHeight: "1.55"},
    ".cm-content": {caretColor: "var(--ink)", padding: "8px 0"},
    ".cm-cursor, .cm-dropCursor": {borderLeftColor: "var(--ink)"},
    ".cm-gutters": {backgroundColor: "var(--code)", color: "var(--mute)", borderRight: "1px solid var(--rule)"},
    ".cm-activeLine": {backgroundColor: "var(--active-line)"},
    ".cm-activeLineGutter": {backgroundColor: "var(--active-line)", color: "var(--ink)"},
    "&.cm-focused > .cm-scroller > .cm-selectionLayer .cm-selectionBackground, .cm-selectionBackground, ::selection": {backgroundColor: "var(--selection)"},
    ".cm-selectionMatch": {backgroundColor: "var(--match)"},
    ".cm-tooltip": {backgroundColor: "var(--bg)", color: "var(--ink)", border: "1px solid var(--rule)", maxWidth: "min(560px, 90vw)"},
    ".cm-diagnostic": {fontFamily: "var(--sans)", fontSize: "13.5px", whiteSpace: "pre-wrap"},
    ".cm-diagnostic-error": {borderLeftColor: "var(--bad)"},
    ".cm-diagnostic-warning": {borderLeftColor: "var(--warn)"},
    ".cm-diagnostic-info": {borderLeftColor: "var(--slate)"},
    ".cm-diagnosticAction": {backgroundColor: "var(--ink)", color: "var(--bg)", font: "inherit", fontWeight: "600", padding: "2px 8px"},
    ".cm-panels": {backgroundColor: "var(--panel)", color: "var(--ink)"},
    ".cm-panel input, .cm-panel button, .cm-panel label": {fontSize: "14px"},
    ".cm-searchMatch": {backgroundColor: "var(--match)", outline: "1px solid var(--warn)"},
    ".cm-foldPlaceholder": {backgroundColor: "var(--panel)", border: "1px solid var(--rule)", color: "var(--ink)"},
    ".cm-lintRange-error": {backgroundImage: "none", textDecoration: "underline wavy var(--bad)", textUnderlineOffset: "3px"},
    ".cm-lintRange-warning": {backgroundImage: "none", textDecoration: "underline wavy var(--warn)", textUnderlineOffset: "3px"},
    ".cm-lintRange-info": {backgroundImage: "none", textDecoration: "underline dotted var(--slate)", textUnderlineOffset: "3px"},
  });
  const attrs = {"aria-label": label};
  if (describedBy) attrs["aria-describedby"] = describedBy;
  const view = new CM.EditorView({
    parent,
    state: CM.EditorState.create({
      doc,
      extensions: [
        CM.keymap.of([{key: "Mod-Enter", run: () => { onRun(); return true; }}]),
        CM.lineNumbers(), CM.foldGutter(), CM.lintGutter(), CM.highlightSpecialChars(), CM.history(), CM.drawSelection(),
        CM.dropCursor(), CM.indentOnInput(), CM.bracketMatching(), CM.closeBrackets(), CM.highlightActiveLine(),
        CM.highlightActiveLineGutter(), CM.highlightSelectionMatches(), CM.yaml(), CM.syntaxHighlighting(highlight),
        CM.indentUnit.of("  "), CM.EditorState.tabSize.of(2),
        CM.keymap.of([...CM.closeBracketsKeymap, ...CM.defaultKeymap, ...CM.searchKeymap, ...CM.historyKeymap,
          ...CM.foldKeymap, ...CM.lintKeymap, CM.indentWithTab]),
        CM.EditorView.contentAttributes.of(attrs),
        CM.EditorView.updateListener.of(u => { if (u.docChanged) onChange(u.state.doc.toString()); }),
        theme,
      ],
    }),
  });
  return {
    kind: "codemirror",
    view,
    get text() { return view.state.doc.toString(); },
    // Replaces the whole text as one undoable change (Ctrl+Z brings the old text back).
    // isolateHistory keeps it a step of its own: Ctrl+Z after a fix undoes the fix, not also the load before it.
    setText(text) {
      view.dispatch({changes: {from: 0, to: view.state.doc.length, insert: text}, selection: {anchor: 0}, scrollIntoView: true,
        userEvent: "studio.replace", annotations: CM.isolateHistory.of("full")});
    },
    setDiagnostics(list) {
      const docu = view.state.doc;
      const out = [];
      for (const d of list || []) {
        const n = Math.min(Math.max(1, d.line || 1), docu.lines);
        const line = docu.line(n);
        const from = Math.min(line.to, line.from + Math.max(0, (d.col || 1) - 1));
        const to = line.to > from ? line.to : Math.min(docu.length, from + 1);
        out.push({
          from, to, severity: SEVERITY[d.severity] || "info", source: d.layer,
          message: `${d.severity}: ${d.message}${d.why ? "\n" + d.why : ""}`,
          actions: (d.fixActions || []).map(a => ({name: a.title, apply: () => onFix(a.id)})),
        });
      }
      view.dispatch(CM.setDiagnostics(view.state, out));
    },
    goto(line, col = 1) {
      const docu = view.state.doc;
      const l = docu.line(Math.min(Math.max(1, line), docu.lines));
      const pos = Math.min(l.to, l.from + Math.max(0, col - 1));
      view.dispatch({selection: {anchor: pos, head: l.to}, scrollIntoView: true});
      view.focus();
    },
    focus() { view.focus(); },
    contains(el) { return view.dom.contains(el); },
  };
}

function textArea(parent, {doc, label, describedBy, onChange}) {
  const ta = document.createElement("textarea");
  ta.className = "fallback-editor";
  ta.spellcheck = false;
  ta.setAttribute("autocapitalize", "off");
  ta.setAttribute("autocomplete", "off");
  ta.setAttribute("aria-label", label);
  if (describedBy) ta.setAttribute("aria-describedby", describedBy);
  ta.value = doc;
  ta.addEventListener("input", () => onChange(ta.value));
  parent.appendChild(ta);
  return {
    kind: "textarea",
    get text() { return ta.value; },
    // insertText keeps the browser's undo history; it needs the focus, which then goes back where it was.
    setText(text) {
      const was = document.activeElement;
      ta.focus();
      ta.select();
      if (!document.execCommand || !document.execCommand("insertText", false, text)) { ta.value = text; onChange(ta.value); }
      if (was && was !== ta && typeof was.focus === "function") was.focus();
    },
    setDiagnostics() {},
    goto(line) {
      const lines = ta.value.split("\n");
      const start = lines.slice(0, Math.max(0, line - 1)).reduce((n, l) => n + l.length + 1, 0);
      ta.focus();
      ta.setSelectionRange(start, start + (lines[line - 1] || "").length);
    },
    focus() { ta.focus(); },
    contains(el) { return el === ta; },
  };
}
