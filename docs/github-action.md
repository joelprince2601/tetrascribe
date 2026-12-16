# Checking Tetragon policies in pull requests

`action.yml` at the root of this repository is a GitHub Action that checks every Tetragon `TracingPolicy` in a pull
request. It needs no model, no cluster and no secret. For each policy it reports:

- whether the Tetragon v1.8.0 CRD schema accepts it, and whether Tetragon could load it;
- what it does, in plain English, built from the policy's own fields (the read-back);
- blast-radius problems: enforcement on kube-system, on every node, over a whole system directory, and so on.

The results appear in three places: annotations on the pull request diff, the job summary (with the read-back of every
policy), and a SARIF 2.1.0 file that GitHub code scanning can show.

The same check runs on the command line, without GitHub:

```bash
pip install -e .
python -m tetrascribe.ci                                  # every .yaml and .yml file under the current directory
python -m tetrascribe.ci policies '!policies/templates' --fail-on error --sarif out.sarif --summary summary.md
```

## Use it

Copy [examples/ci/tetragon-policies.yml](../examples/ci/tetragon-policies.yml) to `.github/workflows/` in the repository
that holds your policies:

```yaml
name: tetragon policies

on:
  pull_request:
    paths: ["**/*.yaml", "**/*.yml"]

permissions:
  contents: read

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: joelprince2601/tetrascribe@main # pin this to a commit hash
        with:
          paths: |
            policies
            !policies/templates
          fail-on: warning
```

Pin the action to a full commit hash, not `@main`: the action runs code from this repository with your job's
permissions. If you make this check a required status check, drop the `paths:` filter under `pull_request`, because a
required check that never starts (the pull request changed no YAML file) keeps the pull request waiting.

To also see the findings in the Security tab, use
[examples/ci/tetragon-policies-code-scanning.yml](../examples/ci/tetragon-policies-code-scanning.yml). It uploads the
SARIF file with `github/codeql-action/upload-sarif`, which needs `security-events: write` (and `actions: read` in a
private repository). Pull requests from forks get a read-only token, so that workflow skips the upload for them; the
annotations and the job summary still work.

Use the `pull_request` event, never `pull_request_target`: the check reads files from the pull request, and
`pull_request_target` would run it with the base repository's secrets and write token.

### Inputs

| input | default | meaning |
|---|---|---|
| `paths` | `**/*.yaml` and `**/*.yml` | Globs relative to the repository root, one per line. `**` crosses folders, `*` and `?` do not. A folder name means every `.yaml` and `.yml` file below it. A line that starts with `!` excludes. Paths that leave the repository (`..`, absolute paths) are refused. |
| `fail-on` | `warning` | The lowest level that fails the step: `error`, `warning`, `notice` or `never`. |
| `annotations` | `true` | `true` or `false`: annotations on the diff. |
| `summary` | `true` | `true` or `false`: the job summary. |

Anything other than `true` or `false` for the last two, or an unknown `fail-on`, stops the step with exit status 2.

### Outputs

| output | meaning |
|---|---|
| `sarif-file` | Path of the SARIF file. Empty if the check stopped before writing it (bad input, or a crash). |
| `policies` | Number of policies found. |
| `errors`, `warnings`, `notices` | Number of findings at each level. Accepted warnings (see below) are not counted; path patterns that matched no file count as warnings. |

## What it reports

Policies that people already run use hooks and fields this verifier has no model of, so the check keeps three
outcomes apart and never calls a policy broken because it is unfamiliar:

| level | meaning | example |
|---|---|---|
| error | The policy is broken: it is not readable YAML, the Tetragon v1.8.0 CRD schema rejects it, or Tetragon cannot load it. | `selector:` instead of `selectors:`; `Override` on `tcp_connect` |
| warning | The policy is accepted, but it is dangerous or does not do what it seems to say. | `Sigkill` on writes under `/etc` on every node; `metadata.namespace` on a cluster-wide `TracingPolicy`, which Kubernetes drops |
| notice | The policy is accepted, but part of it is outside what this verifier can judge. Nothing is claimed about that part. | a hook other than the seven the verifier models; `${PODCIDR}` left unfilled |

Each policy gets one status: **Broken** (an error), **Needs a decision** (a warning), **Accepted, partly checked** (a
notice about something not modeled or a placeholder) or **OK**. The job summary lists the broken and risky policies
first and folds the rest.

Kinds other than `TracingPolicy` and `TracingPolicyNamespaced` are skipped, so a policy can share a file with a
`ConfigMap` or a `Service`. The kind is read as YAML reads it, so a kind spelled with escape sequences
(`"Tracing\x50olicy"`) is still found. Every YAML document is checked on its own, so one broken document does not hide
the others, and `kind: List` objects are opened.

### Rules

| rule | level | what it means and what to do |
|---|---|---|
| `yaml-parse` | error | The document is not readable YAML. Fix the syntax. Nothing else about this policy could be checked. |
| `policy-metadata` | error | `apiVersion`, `kind` or `metadata` is wrong. Fix the field named in the message. |
| `crd-schema` | error | The Tetragon v1.8.0 CRD schema rejects the policy. Unknown fields are named with the closest real field (`Did you mean 'selectors'?`), including keys that YAML reads as something other than text: an unquoted `on`, `off`, `yes` or `no` is a boolean. If you run a newer Tetragon that added the field, the rule is out of date for you. |
| `load-error` | error | The API server accepts the policy, but Tetragon cannot load it: one of the seven modeled hooks with the wrong `syscall` value (it defaults to `true`), a filter on an argument the hook does not declare, more than 5 selectors on a hook, `Override` on a kernel function that is neither a syscall nor a `security_` hook, `hostSelector` in a namespaced policy. |
| `duplicate-key` | warning | A mapping has the same key twice. No YAML reader keeps both values: PyYAML keeps the last one without a warning, and stricter readers, the TetraScribe verifier among them, refuse the file. Merge the two entries. |
| `dropped-namespace` | warning | A cluster-wide `TracingPolicy` sets `metadata.namespace`. Kubernetes drops it and the policy applies in every namespace. Use `TracingPolicyNamespaced` to keep the scope. |
| `null-field` | warning | A field under `spec` is empty. Kubernetes treats it as absent; check the indentation of the lines below it. |
| `no-hooks` | warning | The policy has no hooks. It loads and does nothing. |
| `file-skipped` | warning | A matched file was not read: a link that leaves the repository, or something that is not a regular file. |
| `verifier-reject` | warning | The CRD schema accepts this, but the verifier's hook catalog rejects it, in one of the seven hooks it models: for example an address or port Tetragon cannot parse, one of Tetragon's per-selector limits, or an `argError` that lets the call through. |
| `U_PROTECTED` | warning | Enforcement on kube-system, PID 1, the kubelet or the container runtime. |
| `U_UNSCOPED` | warning | Enforcement without any filter or scope: every process that reaches the hook is hit. |
| `U_BROAD_PATH` | warning | A negated path match enforced on every node: everything except the listed paths is hit. |
| `U_BROAD_PREFIX` | warning | Enforcement over a whole system directory (`/etc`, `/usr/bin`, `/var/lib`, ...) without a pod or namespace scope. |
| `U_EXEC_ALL` | warning | Exec enforcement without a program filter. |
| `U_EXEC_ALLOWLIST_UNSCOPED` | warning | An exec allowlist enforced on every node: host processes and system pods are hit too. |
| `U_EGRESS_WILDCARD` | warning | Egress enforcement on every address (`0.0.0.0/0`). |
| `U_EGRESS_ALL` | warning | Egress enforcement without a destination or scope. |
| `U_EGRESS_ALLOWLIST_UNSCOPED` | warning | An egress allowlist enforced on every node. |
| `U_SYSCALL_UNSCOPED` | warning | Syscall enforcement without a pod scope, a namespace or an `In` list of binaries. |
| `E_OVERRIDE_NO_ARGERROR` | warning | `Override` without `argError`. |
| `not-modeled` | notice | Valid for the CRD schema, but outside what this verifier models (another hook, `lsmhooks`, `tracepoints`, `matchNamespaces`, ...). Also used for a blast-radius finding when a filter the lint cannot read may narrow the policy, or when the policy is in monitor mode. Review it by hand. A filter counts only if it can leave something out: a `nodeSelector` or `containerSelector` with a label to match or an `In` or `Exists` expression, or a `matchNamespaces`, `matchCapabilities` or other selector filter with an entry whose `values` list is not empty. An empty selector, `NotIn` or `DoesNotExist` expressions alone, an empty filter, or entries with empty `values` lists do not turn a warning into a notice. |
| `namespace-unset` | notice | A `TracingPolicyNamespaced` without `metadata.namespace` applies in whichever namespace it is created in. |
| `placeholder` | notice | The policy contains `${...}` or `{{ }}` placeholders. Their values were not checked. |
| `templated` | notice | The file is a template (it contains `{{ }}` and is not YAML until rendered). Render it, for example with `helm template`, and check the result. |

The `U_` rules are the verifier's blast-radius lint (`src/tetrascribe/verify/lint.py`), run one selector at a time so
each finding points at its own `matchActions` line. The lint reads `kprobes`; a selector in `lsmhooks`, `tracepoints`,
`uprobes`, `usdts` or `fentries` gets its general checks (any filter or scope at all, protected targets), so an
`lsmhooks` policy that kills every exec on every node is a `U_UNSCOPED` warning. `Signal` (which can carry `SIGKILL`),
`NotifyEnforcer` and enforcement in `matchReturnActions` count as enforcement too. The schema is the pinned Tetragon v1.8.0 CRD
([third_party/PINNED.md](../third_party/PINNED.md)). The load checks follow Tetragon v1.8.0's
`pkg/sensors/tracing/generickprobe.go` and `pkg/selectors`.

### The read-back

For every policy the job summary and the log say what it does, built only from its fields, for example:

> Applies to every process on every node, host processes included.
> When a TCP connection is opened and the destination address is not in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8: kill the process.

That is the upstream example `tracingpolicy/tcp-connect-only-private-addrs.yaml`, whose comment says it applies to
`/usr/bin/curl`; the policy has no binary filter, and the check reports `U_EGRESS_ALLOWLIST_UNSCOPED`. Every filter is
named, negations are kept (`is not`, `none of`), and a filter without its own wording is still listed (`its matchStates
filter matches`) rather than left out.

## Accepting a warning

A warning can be accepted on purpose with a comment in the same YAML document. The rule name and a reason are both
required:

```yaml
# tetrascribe: allow U_EGRESS_ALLOWLIST_UNSCOPED: build nodes run no other workloads, agreed with the platform team
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
```

An accepted warning no longer counts toward `fail-on`. It still appears in the job summary with its reason, and in the
SARIF file as a result with an `inSource` suppression that carries the reason. A comment without a reason is ignored,
and the warning says so. Errors and notices cannot be accepted: a broken policy has to be fixed.

## When the step fails

| exit status | meaning |
|---|---|
| 0 | Nothing at or above `fail-on` was found. |
| 1 | A finding at or above `fail-on` was found. |
| 2 | Bad input: an unknown `fail-on`, `annotations` or `summary` that is not `true` or `false`, or a path that leaves the repository. Nothing was checked. |
| 3 | The checker itself failed. This is a bug; the log has the trace. No verdict was given, so the step fails even with `fail-on: never`. |

A path pattern that matches no file counts as a warning, because a moved folder or a typo would otherwise turn the check
into a silent pass. The two default patterns are exempt: a repository without `.yml` files is normal. If no policy is
found at all, a notice says so and the step passes.

## Limits

| limit | value | what happens |
|---|---|---|
| file size | 1,000,000 bytes | A larger file that mentions `TracingPolicy` (in UTF-8 or UTF-16), or that has escape sequences (`\x50`, `\u0050`, `\U00000050`, or a backslash at the end of a line), which in a double-quoted value can spell it, is an error (`yaml-parse`). Exclude such a file with a `!` pattern if it holds no policy. Other large files are skipped. |
| values in one document, after YAML aliases are expanded | 50,000 | An error (`yaml-parse`), so an alias bomb cannot exhaust the runner. Aliases that refer to themselves are errors too. |
| encodings | UTF-8 (with or without a byte order mark), UTF-16 with a byte order mark | A file that mentions `TracingPolicy` and does not decode is an error. |
| annotations | 10 per level per step (GitHub's limit) | The rest are in the log, the job summary and the SARIF file. A line after the annotations says how many there are. |
| job summary | 900,000 bytes (GitHub refuses more than 1 MiB) | The summary says how many entries were left out; every policy is in the log. |

Folders named `.git` and `node_modules` are skipped. Links that point outside the repository are not followed.

## What it does not do

- It runs no kernel and no cluster. The schema check uses the pinned CRD converted to a strict JSON Schema; the
  Kubernetes CEL rules in that CRD are not run (see the README's comparison with a real API server).
- Seven hooks are modeled argument by argument: `security_file_permission`, `security_bprm_check`, `tcp_connect`,
  `sys_mount`, `sys_ptrace`, `sys_setuid` and `sys_pivot_root`. A policy with other hooks is still checked against the
  schema and the load rules above, and gets a `not-modeled` notice for the rest.
- Templates are not rendered. Render Helm charts or Kustomize overlays in an earlier step and point `paths` at the
  output.

## Security

File names and policy text come from the pull request, so the action treats them as hostile:

- **No code from the pull request runs.** The verifier is installed into its own temporary folder, and Python runs with
  `-P`, so a `yaml.py` or `jsonschema.py` in the checked-out repository is never imported. A test plants such files and
  runs the step.
- **Inputs never reach a script as `${{ }}`.** They are passed as environment variables, so an input cannot inject
  shell.
- **Pinned dependencies.** `actions/setup-python` is pinned to a commit. PyYAML, jsonschema and their dependencies are
  pinned to exact versions, installed with `--no-deps` from wheels only, so no build script runs. They are not pinned by
  hash.
- **No workflow commands from the input.** The runner acts on a log line that starts with `::` and on `##[` anywhere in a
  line. Policy text and file names are printed with control, bidirectional and other invisible characters made visible,
  `##[` broken up and a leading `::` broken up. In annotations, `%`, line breaks, `:` and `,` are escaped as the Actions
  toolkit does, so the annotation still lands on the real file. A test parses the output the way the runner does and
  checks that each finding produces exactly one command and nothing else does.
- **No Markdown or HTML from the input.** In the job summary, everything from the policy except letters, digits,
  spaces, `/` and `=` is written as an HTML character reference, so it shows as text. Links to files are built only from
  `GITHUB_SERVER_URL`, `GITHUB_REPOSITORY` and `GITHUB_SHA` when they have the expected form.
- **No links or placeholders in SARIF messages.** SARIF 2.1.0 reads `[text](target)` in a message as a link and `{0}` as
  a placeholder, so `](` is broken up and braces are doubled.
- Besides `actions/setup-python` and `pip install`, the action makes no network request. It uses no token, and it writes
  files only to the runner's temporary folder, the job summary and the step outputs.

## How it is tested

`tests/test_ci.py` runs the checker on the 11 upstream examples in `third_party/upstream_examples` and on
[examples/ci/policies](../examples/ci/policies) (one finding per broken or risky policy, each on the line it is about).
If the full Tetragon v1.8.0 clone is present (`third_party/tetragon`), it also checks that none of the policies in its
`examples/` tree is called broken. It also:

- runs the action's check step as the runner does (`bash --noprofile --norc -eo pipefail`, inputs from the
  environment) with Python files planted in the repository, and checks the exit status and the outputs for bad inputs;
- feeds policy text, file names and path patterns full of `::error::`, `##[`, line breaks, `%0A`, Markdown links, HTML,
  mentions, SARIF placeholders and bidirectional characters through every output;
- validates the SARIF output against the part of the OASIS SARIF 2.1.0 schema it uses (written into the test, with
  unknown fields refused), and, if `SARIF_SCHEMA` points to a copy of the OASIS `sarif-schema-2.1.0.json`, against the
  full schema;
- checks YAML alias bombs, self-referencing aliases, deep nesting, impossible dates and a file of 200,000 document
  markers, which once took minutes because of a quadratic line count. A fixed time limit fails on a busy machine, so
  the test instead checks that four times as many markers take less than eight times as long (about 4 now, about 18
  with the quadratic count);
- checks that what the verifier rejects is never passed: keys YAML reads as booleans or numbers, filters that are
  present but empty, enforcement in every hook section, kinds spelled with escapes, and large or UTF-16 files.
