# TetraScribe for VS Code

For people who write Tetragon `TracingPolicy` YAML by hand. The extension runs the TetraScribe checker on the file
you are editing and shows what it finds, says in plain English what a policy or a hook entry does, compares your edit
with git HEAD by behavior, and gives you the Tetragon v1.8.0 CRD schema and snippets for every hook and cookbook
recipe.

Everything runs on your machine, in your Python. There is no telemetry, and the extension sends nothing anywhere. The
one exception is **Open in TetraScribe Studio**, which opens your browser on a link that carries the policy (see
[Studio links](#studio-links)).

## What you get

| Feature | Where it comes from |
|---|---|
| Problems (errors, warnings, notes) on open and on save, with the rule id as the code and a link to the rule's documentation | `python -m tetrascribe.ci` with `--sarif`, run on the editor's text |
| Status bar item with the verdict of the active file: OK, partly checked, needs a decision, broken | the same run |
| Hover on `metadata.name` or on the first line of a hook entry (`- call: ...`): what the policy, or that entry on its own, does | `python/tetrascribe_vscode.py`, which calls `tetrascribe.readback.read_back` and `tetrascribe.ci.describe` |
| **TetraScribe: Verify policy** | checks now, also a file that does not mention TracingPolicy |
| **TetraScribe: Show read-back** | `python -m tetrascribe.explain - --format markdown`: read-back, every verifier layer, the risks, a verdict; opens in the Markdown preview |
| **TetraScribe: Diff with git HEAD** | `git show HEAD:<file>`, then `python -m tetrascribe.policy_diff --markdown`: which replayed events change verdict; offers the text diff too |
| **TetraScribe: Open in TetraScribe Studio** and **Copy TetraScribe Studio link** | the policy in the link's fragment |
| Completion, hover and validation from the CRD schema | `schemas/tracingpolicy.schema.json`, used by the [Red Hat YAML extension](https://marketplace.visualstudio.com/items?itemName=redhat.vscode-yaml) |
| 80 snippets | 7 whole policies and 7 `kprobes` entries, one per hook in the verifier's catalog; 66 cookbook recipe variants |

Findings come from the checker that the TetraScribe GitHub Action runs: it parses the YAML, validates against the
pinned Tetragon v1.8.0 CRD schema, checks the hook catalog and Tetragon's load rules, and runs the blast-radius lint.
Errors mean the policy is broken, warnings that it is accepted but dangerous or not what it seems, notes that part of it
is outside what the verifier models. A warning that a `# tetrascribe: allow <rule> <reason>` comment allows is shown as a
hint with the reason. [docs/github-action.md](https://github.com/joelprince2601/tetrascribe/blob/main/docs/github-action.md) lists every rule.

The checker reads the text in the editor, saved or not, through a copy in a temporary folder that is deleted after the
run. A file is checked when it is YAML and mentions `TracingPolicy` or `cilium.io` (the same test the checker uses), so
other YAML files start no process.

## Requirements

- A Python that can `import tetrascribe`, for example this repository's `.venv` after `pip install -e .` in a clone.
  The extension finds `.venv` or `venv` in the workspace folder by itself; otherwise set `tetrascribe.pythonPath`.
- git on the PATH, for Diff with git HEAD.
- The Red Hat YAML extension (`redhat.vscode-yaml`), for completion, hover and validation from the schema. The other
  features work without it.

## Install

From the `.vsix` in this folder:

```
code --install-extension tetrascribe-vscode-0.1.0.vsix
```

or in VS Code: Extensions view, `...` menu, Install from VSIX.

## Settings

| Setting | Default | |
|---|---|---|
| `tetrascribe.pythonPath` | empty | Python with the `tetrascribe` package. Empty: `.venv` or `venv` in the workspace folder, else `python` (Windows) or `python3`. `~` and `${workspaceFolder}` are expanded. |
| `tetrascribe.checkOnOpen` | `true` | Check a policy file when it is opened. |
| `tetrascribe.checkOnSave` | `true` | Check a policy file when it is saved. |
| `tetrascribe.timeoutSeconds` | `60` | Stop a check, read-back or diff that runs longer. |
| `tetrascribe.showAllowedFindings` | `true` | Show allowed warnings as hints with their reason. |
| `tetrascribe.hover.enabled` | `true` | The read-back hover. |
| `tetrascribe.schema.detectByContent` | `true` | With the Red Hat YAML extension, give the schema to any open file with `kind: TracingPolicy` or `kind: TracingPolicyNamespaced`. |
| `tetrascribe.studio.url` | `https://joelprince2601.github.io/tetrascribe/studio.html` | TetraScribe Studio. |
| `tetrascribe.studio.linkFormat` | `both` | `both`, `lz-string` or `studio-share`; see below. |

In Restricted Mode (an untrusted workspace) no Python is run, not even a `.venv` found in the workspace: the schema and
the snippets work; findings, hovers and the commands that need Python do not. `package.json` also lists
`tetrascribe.pythonPath` as a restricted setting, so VS Code does not take it from an untrusted workspace's settings.

## Schema

The Red Hat YAML extension uses the schema for:

- files named `*.tracingpolicy.yaml` or `*.tracingpolicy.yml`, or in a folder named `tracingpolicy` or `tracingpolicies`
  (the patterns in `package.json`, `yamlValidation`);
- any open YAML file with `kind: TracingPolicy` or `kind: TracingPolicyNamespaced` on a line of its own, through the YAML
  extension's schema contributor API (setting `tetrascribe.schema.detectByContent`).

`scripts/build_vscode.py` converts the two pinned CRDs in `src/tetrascribe/schemas/` with the verifier's own rules
(`src/tetrascribe/verify/schema.py`): unknown fields are errors, as in the verifier, and the CRD descriptions are kept for
hover. A document of another kind in the same file (a Deployment) is not checked. A document without a `kind` is, so
completion works in a new file.

## Snippets

Type `tetragon` in a YAML file:

- `tetragon-hook-<hook>`: a whole policy on one hook of the verifier's catalog (`security_file_permission`,
  `security_bprm_check`, `tcp_connect`, `sys_mount`, `sys_ptrace`, `sys_setuid`, `sys_pivot_root`), in the form
  TetraScribe renders. Tab stops on the name, the operators, the values and the action, which starts as `Post` (report
  only); the other choice is `Sigkill`.
- `tetragon-kprobe-<hook>`: the same hook as one entry to add under `spec.kprobes`.
- `tetragon-<recipe>` and `tetragon-<recipe>-enforce`: the audit and enforce variants of the 36 recipes in
  `cookbook/index.json`, with their header comments. Tab stops on the name, the namespace and the pod labels. The
  description says what the recipe catches and how to tune it.

With the defaults kept, every hook snippet passes all verifier layers with no lint finding, and every recipe snippet is
exactly the cookbook file (`tests/test_vscode.py` checks both).

## Studio links

**Open in TetraScribe Studio** opens `tetrascribe.studio.url` with the policy text in the URL fragment (the part after
`#`, which browsers do not send to the server). Anyone with the link can read the policy. Two encodings exist:

- `p=<lz-string compressToEncodedURIComponent of the policy text>`: the planned Studio format. `lib/lzstring.js` gives
  the same output as lz-string 1.5.0 (`test/lzstring.test.js`). To read it:
  `LZString.decompressFromEncodedURIComponent(value)`, after `decodeURIComponent` if the browser percent-encoded `+` or
  `$`.
- `s=z.<base64url of the raw DEFLATE of the JSON {"t": policy text}>`: what the Studio's own Share button writes and what
  `decodeShare` in `docs/studio/logic.js` reads today.

`linkFormat` `both` (the default) puts both in one fragment, `#p=...&s=z....`, so the link works with the Studio as it is
and with a Studio that reads `p`. Links are refused for a policy over 200,000 characters, the Studio's own limit.

## Develop

```
python scripts/build_vscode.py            # regenerate the schema, the snippets, the icon and LICENSE
python scripts/build_vscode.py --check    # exit 1 if they are out of date
node --test --test-concurrency=1 test/*.test.js      # in editors/vscode: core logic, lz-string, and the extension
                                                     # with a mocked vscode module and the real Python
python -m pytest tests/test_vscode.py     # from the repository root: also runs the node tests
```

The node tests find the Python in `TETRASCRIBE_TEST_PYTHON`, else the repository's `.venv`.

End to end, in a real VS Code with this extension loaded from source (the suite is `test/electron/suite.js`):

```
npm install --no-save @vscode/test-electron
node test/electron/run.js        # VSCODE_EXECUTABLE=<path to Code> to use an installed VS Code instead of a download
```

To include the Red Hat YAML extension (the suite then checks that a `*.tracingpolicy.yaml` file is offered the `kind`
values, that a misspelled field in any file with a TracingPolicy kind is reported, and that a Deployment is left alone):

```
code --extensions-dir <folder> --install-extension redhat.vscode-yaml
TETRASCRIBE_E2E_EXTENSIONS_DIR=<folder> node test/electron/run.js
```

`test/yaml-language-server.check.js` drives `yaml-language-server` (the server inside the Red Hat YAML extension) with
the schema: a cookbook policy validates clean, a misspelled field is reported, a Deployment is not checked, and `spec`
keys, `kind` values and `matchActions` actions are offered. Run it with
`node test/yaml-language-server.check.js <folder with node_modules/yaml-language-server>`, or let pytest run it by
setting `TETRASCRIBE_YLS_DIR` to that folder.

Package (needs network for `npx`; the extension has no dependencies):

```
npx --yes @vscode/vsce package --no-dependencies
```

## Limits

- Findings are refreshed on open, on save and by Verify policy, not while you type. A check takes a few seconds: each
  run is a new Python process that loads the CRD schema.
- SARIF gives a finding's start, not its end, so a finding covers its line from that column, without a trailing comment.
- The strict read-back covers `kprobes` on the hooks in the verifier's catalog. For other hooks and hook types the hover
  shows the checker's general description, one line per selector, and says so.
- Diff with git HEAD works when both versions are one policy that passes the verifier, which `tetrascribe.policy_diff`
  needs; otherwise it shows that tool's reason (for example "expected exactly one YAML document, got 2").
- The schema is Tetragon v1.8.0's. Fields added in later Tetragon releases are reported as unknown.
