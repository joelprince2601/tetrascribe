# TetraScribe Studio

[`docs/studio.html`](studio.html) is one static page for writing, checking and explaining a Tetragon `TracingPolicy`. The
project's own Python runs inside the page through [Pyodide](https://pyodide.org): the verifier (`tetrascribe.verify`),
the plain-English read-back, the request guard (`tetrascribe.guard`), the behavioural diff (`tetrascribe.policy_diff`)
and the simulator. Nothing typed into the page is sent anywhere, except the request text when you ask a model server to
write a policy.

## What it does

| View | What you get |
|---|---|
| Editor | CodeMirror 6 with YAML highlighting. Checked 350 ms after you stop typing; findings are underlined on their line, with a gutter marker (<kbd>F8</kbd> jumps to the next one). |
| Check | The five verifier layers (syntax, CRD schema, hook catalog, event replay, blast-radius lint), the read-back, every lint finding and piece of advice with a severity, and the one-click fixes. |
| Request | The request guard: its flags, what the request asks, and what the policy does instead. Re-runs as you edit once you have run it. |
| Replay | Sample events built around the policy's own values, each with the simulator's verdict and the part of the policy that decided it. Add your own events (process, path, address, port, syscall arguments, pod labels, namespace, or a process on the node); they are kept in this browser. |
| Diff | Paste another version and get `tetrascribe.policy_diff`'s classification (widened, narrowed, escalated, de-escalated, action-changed, mixed), the verdict matrix, example events that change and the fields that differ. |
| Generate | Sends the Request box to an OpenAI-compatible server, streams the answer into the editor, then runs the checks and the request guard on it. |
| Cookbook | The 36 recipes from `cookbook/index.json`, searchable by ATT&CK technique id (a parent id such as `T1552` finds its sub-techniques), tactic, title or hook; each variant loads into the editor. |
| Coverage | Load several policies (the editor's, your files, or every cookbook audit policy) and see which of the cookbook's 33 ATT&CK techniques they cover. |

Also: a share link (policy and request deflate-compressed into the part of the URL after `#`), the last 30 versions in
`localStorage`, download as YAML (<kbd>Ctrl</kbd>+<kbd>S</kbd>), a `kubectl apply` command with a quoted heredoc, a
multi-document manifest bundle, keyboard shortcuts (<kbd>?</kbd> lists them), light and dark themes that follow
`prefers-color-scheme` until you pick one.

### One-click fixes

Each fix is computed in Python from the policy's own text, shown as a line diff with the verdict before and after, and
applied as one undo step (<kbd>Ctrl</kbd>+<kbd>Z</kbd> takes it back). Edits keep comments and layout; a policy written
in flow style is rewritten whole, and the preview says so.

- **Switch enforcement to audit**: every `Sigkill` and `Override` becomes `Post`, and `argError` goes.
- **Add `spec.options` disable-kprobe-multi**: for `Override` on a `security_` hook. The project's kernel loop found that
  these do not load under Tetragon v1.8.0's default flags, and that all 24 such policies loaded with this option.
- **Add a namespace or pod label scope**: a `podSelector` label, or a namespace (which makes it a `TracingPolicyNamespaced`).
- **Make it a TracingPolicyNamespaced**: for a cluster-scoped policy that sets `metadata.namespace`, which Kubernetes drops.
- **Quote keys and values YAML would read as booleans or numbers**: `on`, `yes`, `n`, `8080` and the like.

The verifier's catalog check does not know `spec.options`, so the studio sets aside an `options` list whose only
entries are `disable-kprobe-multi` before the catalog, lint, read-back and replay run, and says so on the page. The
CRD schema check sees the policy as written.

### How coverage is decided

A technique counts as covered when one of your policies reacts (alert or block) to every attack event that a cookbook
recipe for that technique is labeled to catch, and as partly covered when it reacts to some of them. A policy's pod
labels and namespace are removed before this replay, because the recipe events come from an example pod (`app=web` in
namespace `prod`). "Same hook only" means a policy watches the recipe's hook but reacts to none of its attack events.
This compares behaviour on a few events per technique: it shows overlap with the cookbook, not protection against the
technique. With all 36 cookbook audit policies loaded, all 33 techniques show as covered.

## Generating a policy

The page uses the first of these that is set:

1. a `?api=` parameter in the page address, for example `studio.html?api=http://127.0.0.1:8080/v1`;
2. the address saved under Generate, Model server settings (kept in `localStorage`; an API key is kept for the tab only);
3. `DEMO_API`, the constant on the first line of code in [`docs/studio/app.js`](studio/app.js). It is empty, so the
   published page has no default server.

It sends `POST <base>/chat/completions` with the bare request as the only message, `temperature: 0`, `top_k: 1`,
`max_tokens: 700`, `chat_template_kwargs: {enable_thinking: false}` and `stream: true`, the settings the evaluation and
the MCP server use. To run the model locally (the commands from the model card):

```
huggingface-cli download bartowski/Qwen_Qwen3.5-4B-GGUF Qwen_Qwen3.5-4B-Q4_0.gguf --local-dir .
huggingface-cli download JoelPrince26/tetrascribe-qwen3.5-4b gguf/tetrascribe-lora-f16.gguf --local-dir .
llama-server -m Qwen_Qwen3.5-4B-Q4_0.gguf --lora gguf/tetrascribe-lora-f16.gguf --port 8080 --reasoning off --temp 0 --top-k 1
```

llama-server answers cross-origin requests (checked: it returns `Access-Control-Allow-Origin` for the page's origin on
both the preflight and the request). A page served over `https://` can only call an `http://` server on `localhost` or
`127.0.0.1`; the page warns when the address would be blocked. In one test with llama.cpp build 13304, the Q4_0 base
model and the iteration-2 adapter on this machine's CPU, the answer to one request took 3 min 13 s.

## Files

| File | What it is |
|---|---|
| `docs/studio.html`, `docs/studio/studio.css` | The page. |
| `docs/studio/app.js` | The controller: views, editor wiring, share links, history, exports, model server calls. |
| `docs/studio/logic.js` | Pure functions with no DOM (diffs, share links, endpoints, stream parsing, history), tested in node. |
| `docs/studio/editor.js` | The editor; falls back to a plain text area if CodeMirror cannot load. |
| `docs/studio/worker.js` | A module worker that loads Pyodide, PyYAML, jsonschema, `docs/py/tetrascribe.zip` and `studio.py`, so typing stays smooth while Python works. |
| `docs/studio/studio.py` | The Python entry point. It decides nothing itself: layers come from `verify_text`, verdicts from the simulator, request checks from `guard`, diffs from `diff_policies`. It adds line numbers, the reason wording, the fixes and the coverage rule. |
| `docs/studio/cookbook.json` | The cookbook's recipes, policies and labeled events, built by `scripts/build_studio.py`. |
| `docs/studio/codemirror.js` | CodeMirror 6, bundled locally with pinned versions (MIT, license in its banner). |

Rebuild the data after changing the code or the cookbook:

```
python scripts/build_playground.py      # docs/py/tetrascribe.zip (now with guard.py and policy_diff.py) and examples.json
python scripts/build_studio.py          # docs/studio/cookbook.json; --check fails if it is out of date
```

`build_studio.py` rebuilds each recipe's events, stops if the simulator gives any of them a verdict other than the one
`cookbook/index.json` records, and stops if any recipe policy fails the verifier. It reads nothing under `eval_sets/` or
`outputs/`.

### Rebuilding CodeMirror

In an empty folder, with Node 22:

```
npm init -y
npm install --save-exact @codemirror/view@6.44.3 @codemirror/state@6.7.6 @codemirror/commands@6.11.2 \
  @codemirror/language@6.13.1 @codemirror/search@6.7.3 @codemirror/lint@6.9.8 @codemirror/autocomplete@6.20.4 \
  @codemirror/lang-yaml@6.1.4 @lezer/highlight@1.2.5 esbuild@0.28.2
```

`entry.js`:

```js
export { EditorView, keymap, lineNumbers, highlightActiveLine, highlightActiveLineGutter, drawSelection, highlightSpecialChars, dropCursor, rectangularSelection, crosshairCursor, placeholder } from "@codemirror/view";
export { EditorState, Compartment, EditorSelection } from "@codemirror/state";
export { defaultKeymap, history, historyKeymap, indentWithTab, isolateHistory } from "@codemirror/commands";
export { syntaxHighlighting, HighlightStyle, indentOnInput, bracketMatching, foldGutter, foldKeymap, indentUnit } from "@codemirror/language";
export { searchKeymap, highlightSelectionMatches } from "@codemirror/search";
export { lintGutter, setDiagnostics, lintKeymap, openLintPanel, closeLintPanel, nextDiagnostic } from "@codemirror/lint";
export { closeBrackets, closeBracketsKeymap } from "@codemirror/autocomplete";
export { yaml } from "@codemirror/lang-yaml";
export { tags } from "@lezer/highlight";
```

`build.mjs`, which keeps the license banner of the file it replaces:

```js
import { build } from "esbuild";
import { readFileSync } from "node:fs";
const out = process.argv[2];
const banner = readFileSync(out, "utf8").match(/^\/\*[\s\S]*?\*\//)[0];
await build({ entryPoints: ["entry.js"], bundle: true, format: "esm", minify: true, target: "es2020", legalComments: "none",
  banner: { js: banner }, outfile: out, logLevel: "warning" });
```

Then `node build.mjs path/to/docs/studio/codemirror.js`. Done this way in a fresh folder, the output was byte for byte
the committed file. The install command pins the direct packages only; the banner lists the versions of the others
(`@lezer/yaml`, `@lezer/lr`, `@lezer/common`, `style-mod`, `crelt`, `w3c-keyname`, `@marijn/find-cluster-break`) that
went into it. Update the banner by hand when they change.

## Tests

```
python -m pytest -q tests/test_studio.py
```

checks the committed cookbook copy, that `studio.py` runs on the zip alone with `src/` off the path, every example's
verdict, that diagnostics land on the right line, every fix, that each explanation gives the simulator's verdict for
every cookbook event, the request guard, the diff wording, that each recipe covers its own techniques, the page wiring
(every element the script uses exists, every form control has a label) and, with node, `logic.js`.

The browser test is opt-in, because it needs Chrome, node and the network for Pyodide:

```
STUDIO_BROWSER=1 python -m pytest -q tests/test_studio.py -k browser
STUDIO_BROWSER=1 STUDIO_MODEL_API=http://127.0.0.1:8080/v1 python -m pytest -q tests/test_studio.py -k browser
```

It serves `docs/` and starts headless Chrome on random ports between 18100 and 18999, drives the page over the
DevTools protocol (Node's built-in WebSocket, no npm packages), and fails on any console error. It types into the
editor, applies and undoes fixes, runs the request check, replay, diff, generation, cookbook search, coverage, a share
link round trip, the keyboard shortcuts, both themes and a 390 px wide viewport. Without `STUDIO_MODEL_API`, generation
goes to a test double inside the test that streams one cookbook policy and records the request, so the test can check
what the page sends. In headless Chrome on the machine this was built on, Python was ready 17 to 21 seconds after the
page loaded.

## Limits

- The replay and the diff use the project's simulator, which models the policy language, not the kernel: no kernel
  versions, timing, rate limits or `CONFIG_BPF_KPROBE_OVERRIDE`.
- The request guard uses word lists and rules. It reads English, Hindi (also in Latin letters), Tamil, Bengali and
  Spanish; in other languages it compares only literal values. Its measured hit and false alarm rates are in the README.
- The diff counts describe its generated test grid, not your traffic.
- Pyodide and the fonts come from CDNs; everything else is served from `docs/`.
