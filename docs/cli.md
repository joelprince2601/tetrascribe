# Command-line and automation toolkit

TetraScribe's verifier, read-back, request guard and policy diff are also a set of commands for platform and
security engineers. None of them needs the model except where noted, and none of them sends anything over the
network unless you pass `--server`.

| Command | What it does | Exit codes |
|---|---|---|
| `tetrascribe-explain` | Read-back, the five verifier layers, a risk summary and (with `--request`) the request guard for one or more policies | 0 ok, refusal or not modeled; 1 review or do not apply; 2 unreadable input |
| `tetrascribe-coverage` | Maps policies to MITRE ATT&CK through the cookbook's labeled attack events: text, Markdown, JSON or an HTML heatmap | 0 written; 1 below `--min-covered`; 2 no cookbook, or `--out` cannot be written |
| `tetrascribe-pack` | Builds a folder of cookbook policies with your scope and a `kustomization.yaml`, checking each policy first | 0 built; 1 a policy failed its checks (nothing written); 2 bad selection, or `--out` cannot be written |
| `tetrascribe-from-logs` | Turns Tetragon JSON events into the compact event log the model was trained on; with `--server`, asks the model and explains its answer | 0 done; 1 no event chosen or the answer needs review; 2 unreadable input or model server error |
| `tetrascribe-watch` | Re-checks a folder of policies on every change, in a live table | 0 stopped; 1 with `--once`, a finding at or above `--fail-on`; 2 bad arguments |
| `tetrascribe-serve` | REST API over all of the above, with OpenAPI docs at `/docs` | |
| `tetrascribe-toolbox` | One entry point that lists and runs every command, plus `kube-export` and `kube-diff` | that of the command |
| `plugins/kubectl-tetrascribe` | `kubectl tetrascribe explain / verify / diff` for policies already in a cluster | that of the command |

Install from the repository (Python 3.11 or later):

```bash
pip install -e .            # every command except serve
pip install -e ".[api]"     # adds FastAPI and uvicorn for tetrascribe-serve
```

Each command also runs as a module, for example `python -m tetrascribe.explain`. The outputs below come from running
the commands shown on 2026-12-16, on cookbook files from this repository and on the sample files described next to
each example. Where an output was long, it is cut at the line `[...]`.

## tetrascribe-toolbox

```console
$ tetrascribe-toolbox
TetraScribe toolbox. No model is needed except by verify given a request instead of --file, and by from-logs, fix and serve when started with --server.
Run: tetrascribe-toolbox COMMAND [ARGS] (or the script in brackets). Help: tetrascribe-toolbox help COMMAND.

  verify       Verify a policy (--file) or generate one from a request with the model, then verify it. [tetrascribe]
  explain      Read-back, every verifier layer, risk summary and request guard for a policy, as text, Markdown or JSON. [tetrascribe-explain]
  guard        Check that a policy does what the request asked for: enforcement, values, scope. [tetrascribe-guard]
  diff         What changes in behavior between two policies, by replayed events. [tetrascribe-diff]
  ci           Check every policy in a repository: annotations, step summary and SARIF. [tetrascribe-ci]
  coverage     Map policies to MITRE ATT&CK through the cookbook's attack events: text, Markdown, JSON or an HTML heatmap. [tetrascribe-coverage]
  pack         Build a verified policy pack (folder plus kustomization.yaml) from cookbook recipes, with your scope. [tetrascribe-pack]
  from-logs    Turn Tetragon JSON events into the compact event log the model takes; optionally ask it. [tetrascribe-from-logs]
  watch        Watch a folder and re-check its policies on every change, in a live table. [tetrascribe-watch]
  serve        REST API (FastAPI) for all of the above, with OpenAPI docs at /docs. [tetrascribe-serve]
  mcp          MCP server so an AI agent can check the policies it writes. [tetrascribe-mcp]
  fix          Check a policy with the verifier and the request guard, and let the model repair it. [tetrascribe-fix]
  kube-export  Split kubectl get -o yaml output into one clean policy file each (server fields removed).
  kube-diff    Diff a policy from kubectl get -o yaml (old) against a local file (new), with disable-kprobe-multi set aside.
```

`tetrascribe-toolbox explain policy.yaml` runs the same code as `tetrascribe-explain policy.yaml`.
`tetrascribe-toolbox --json` prints the list for scripts, and `tetrascribe-toolbox help pack` prints that command's
help.

## tetrascribe-explain

One report per policy: what it does in plain English, each verifier layer, and the points that need a decision
before the policy goes into a cluster.

```console
$ tetrascribe-explain cookbook/shadow-file-read.enforce.yaml
policy shadow-file-read-enforce (TracingPolicyNamespaced, namespace prod)   [cookbook/shadow-file-read.enforce.yaml]
Verdict: REVIEW: the policy is valid, but something below needs a decision before you apply it.

What it does:
  Block the call (it fails with error -1, EPERM) when a process running any binary other than /usr/sbin/sshd, /usr/lib/openssh/sshd-session, /usr/libexec/openssh/sshd-session, /bin/su, /usr/bin/su, /bin/login, /usr/bin/login, /bin/passwd, /usr/bin/passwd, /usr/bin/sudo, /usr/bin/chage, /sbin/unix_chkpwd and /usr/sbin/unix_chkpwd reads a file whose path is /etc/shadow, /etc/shadow-, /etc/gshadow or /etc/gshadow-, in every pod in namespace prod. security_file_permission sees read and write calls: it does not see file access through mmap, or truncation (Tetragon's file-monitoring example adds security_mmap_file and security_path_truncate for those).

Verifier:
  1 syntax                         pass
  2 CRD schema (Tetragon v1.8.0)   pass
  3 hook catalog                   pass
  4 behavior replay (simulated)    11 events: 2 block, 0 alert, 9 none
  5 blast-radius lint              pass

Risk:
  Enforces: yes, it makes security_file_permission fail with -1 (EPERM)
  Applies: in every pod in namespace prod
  Host processes: not included
  Load (blocker): Override on security_file_permission does not load under Tetragon's default kprobe_multi attachment (measured in the kernel loop). Add spec.options: [{name: disable-kprobe-multi, value: "1"}] before applying.
  Load (note): Override needs a kernel built with CONFIG_BPF_KPROBE_OVERRIDE; on security_ hooks, kernel 5.7 or later.
  Not seen: security_file_permission sees read and write calls: it does not see file access through mmap, or truncation (Tetragon's file-monitoring example adds security_mmap_file and security_path_truncate for those).
$ echo $?
1
```

The load blocker comes from the kernel loop (`release/kernel_loop.json`): `Override` on `security_` hooks did not load
until the policy set `spec.options` `disable-kprobe-multi`. The hook catalog does not model `spec.options`, so explain
sets the options aside, checks the rest, and says so in the report.

The verdicts:

| Verdict | Meaning | Exit |
|---|---|---|
| `ok` | every layer passes and nothing needs a decision | 0 |
| `review` | valid, but a lint finding, a load blocker, a request guard flag or a dropped namespace needs a decision | 1 |
| `do-not-apply` | the YAML does not parse, or the CRD schema rejects it, or `tetrascribe-ci` says Tetragon would reject it | 1 |
| `not-modeled` | valid for the CRD schema but outside the hook catalog (for example an LSM hook); `--strict` makes this exit 1 | 0 |
| `refusal` | the text is a `# CANNOT_GENERATE:` line, not a policy | 0 |

With `--request`, the request guard checks the policy against the request it was written for (the text or `@file`):

```console
$ tetrascribe-explain cookbook/web-server-spawns-shell.audit.yaml --request "Kill any shell that nginx starts"
policy web-server-spawns-shell-audit (TracingPolicy)   [cookbook/web-server-spawns-shell.audit.yaml]
Verdict: REVIEW: the policy is valid, but something below needs a decision before you apply it.
[...]
Risk:
  Enforces: no, it only reports
  Applies: on every node, including processes on the host
  Host processes: included
  Not seen: On exec, the binary filter tests the process that calls exec (the parent), not the binary being started.
  Not seen: Tetragon reports resolved paths. On images where /bin links to /usr/bin (most current distributions), /bin/busybox is seen as /usr/bin/busybox, so the policy misses it. List both forms (the kernel loop measured this).

Request guard: REVIEW: the policy and the request disagree
  [flag] ENFORCE_LOST: The request asks for enforcement ("Kill") but the policy only reports events.
  [flag] ROLE_MISMATCH: On security_bprm_check, matchBinaries selects the program that calls exec, that is the parent (/usr/sbin/nginx, /usr/sbin/apache2, /usr/sbin/httpd and more). The guard found no wording in the request that names a parent, such as "launched by", "from a shell" or "bash starts curl", so check that these are meant as the parent and not as the program to watch.
  [cannot tell] program /usr/sbin/apache2: The request gives no literal program, so the policy's /usr/sbin/apache2 is an interpretation. Confirm it.
[...]
```

### Policies already in a cluster

`--live` takes `kubectl get -o yaml` output, one object or a `List`, and drops what the cluster adds (`status`,
`uid`, `resourceVersion`, `generation`, `creationTimestamp`, `managedFields`, the last-applied annotation, and the
`finalizers` and `ownerReferences` that controllers set) before checking. Files saved by Windows PowerShell 5.1
(`kubectl get ... -o yaml > live.yaml` writes UTF-16 with a byte order mark) are read as well as UTF-8 ones. With
`--live` the input may be up to 32 MB, since `managedFields` make a whole cluster's listing large; a policy file is
limited to 2 MB. The intended use is
`kubectl get tracingpolicies,tracingpoliciesnamespaced -A -o yaml | tetrascribe-explain - --live`.
Here it ran on saved output of that form (a `List` with one namespaced policy that sets `disable-kprobe-multi`, and one
cluster-wide policy):

```console
$ tetrascribe-explain - --live < live.yaml
policy shadow-file-read-enforce (TracingPolicyNamespaced, namespace prod)   [standard input: shadow-file-read-enforce]
Verdict: OK: every layer passes and nothing needs a decision. Check that the read-back is what you asked for.
Removed fields the cluster adds: status, metadata.uid, metadata.resourceVersion, metadata.generation, metadata.creationTimestamp, metadata.managedFields, metadata.annotations[kubectl.kubernetes.io/last-applied-configuration]
[...]
Risk:
  Enforces: yes, it makes security_file_permission fail with -1 (EPERM)
  Applies: in every pod in namespace prod
  Host processes: not included
  Load (ok): Override on security_file_permission with spec.options disable-kprobe-multi set: this is the setting that let such policies load in the kernel loop.
  Load (note): Override needs a kernel built with CONFIG_BPF_KPROBE_OVERRIDE; on security_ hooks, kernel 5.7 or later.
  Load (note): spec.options is outside what the verifier models. It was set aside and the rest was checked: disable-kprobe-multi=1
[...]
policy cloud-metadata-access-audit (TracingPolicy)   [standard input: cloud-metadata-access-audit]
Verdict: OK: every layer passes and nothing needs a decision. Check that the read-back is what you asked for.
[...]
```

`-o markdown` gives the same report for a pull request comment, and `-o json` gives it as data: the top level has
`schema_version`, `source`, `policies`, `skipped` and `exit_code`; each policy has `verdict`, `layers`, `readback`,
`risk` (`enforces`, `monitor_mode`, `actions`, `scope`, `blast_radius`, `load`, `blind_spots`) and, with a request,
`guard`. A file with several YAML documents is split. Documents of other kinds (a `ConfigMap` or a `Kustomization`,
say) are listed under `skipped`, also when the file holds only that document; a kind that misspells `TracingPolicy` is
checked as a policy and fails.

## tetrascribe-coverage

Which MITRE ATT&CK techniques a set of policies covers, measured, not declared. The matching rule, as printed in
every report:

> A policy that passes syntax, CRD schema and hook catalog is replayed, with its podSelector and namespace removed,
> against each cookbook recipe's labeled attack events (simulator, not the kernel). It covers a recipe when it fires
> on all of them (blocked if it blocks all), partially when on some. A technique takes the best status over the
> recipes mapped to it. Annotation claims (tetrascribe.io/attack) are shown as declared and never count as covered.

The attack events are the replay rows in `cookbook/index.json`. The tests rebuild every one of them and check that
the cookbook policy gives the recorded verdict for it.

```console
$ tetrascribe-coverage cookbook/web-server-spawns-shell.enforce.yaml cookbook/shadow-file-read.audit.yaml cookbook/cloud-metadata-access.audit.yaml
ATT&CK coverage: 3 of 3 policies counted, against the 33 techniques of the TetraScribe cookbook (ATT&CK v20.1).
Matching rule: [...]

Execution: 1 of 5 techniques detected or blocked
  blocked   T1059.004  Command and Scripting Interpreter: Unix Shell   <- web-server-spawns-shell-enforce via recipe web-server-spawns-shell, 2 of 2 attack events
  -         T1053.003  Scheduled Task/Job: Cron
  -         T1574.006  Hijack Execution Flow: Dynamic Linker Hijacking
  -         T1609      Container Administration Command
  -         T1610      Deploy Container
[...]
Credential Access: 2 of 8 techniques detected or blocked
  detected  T1003.008  OS Credential Dumping: /etc/passwd and /etc/shadow   <- shadow-file-read-audit via recipe shadow-file-read, 2 of 2 attack events
  detected  T1552.005  Unsecured Credentials: Cloud Instance Metadata API   <- cloud-metadata-access-audit via recipe cloud-metadata-access, 4 of 4 attack events
  -         T1003.007  OS Credential Dumping: Proc Filesystem
[...]
Totals: 33 techniques: 2 blocked, 2 detected, 0 partial, 0 declared, 29 uncovered.

Policies:
  cookbook/web-server-spawns-shell.enforce.yaml: counted, in every pod in namespace prod; matches web-server-spawns-shell (blocked 2/2)
  cookbook/shadow-file-read.audit.yaml: counted, on every node, including processes on the host; matches shadow-file-read (detected 2/2)
  cookbook/cloud-metadata-access.audit.yaml: counted, on every node, including processes on the host; matches cloud-metadata-access (detected 4/4)
```

Statuses, best first: `blocked`, `detected`, `partial` (fires on some attack events of a recipe, not all), `declared`
(only the annotation claims it), `uncovered`. To record a claim the cookbook cannot test, annotate the policy:

```yaml
metadata:
  annotations:
    tetrascribe.io/attack: "T1611"
```

Here `policies` holds a copy of `cookbook/netcat-exec.enforce.yaml` and a copy of `cookbook/cron-write.audit.yaml`
with that annotation added:

```console
$ tetrascribe-coverage policies -o markdown
## ATT&CK coverage

2 of 33 cookbook techniques detected or blocked (1 blocked, 1 detected, 0 partial, 1 declared, 30 uncovered), from 2 counted of 2 policies. ATT&CK v20.1.
[...]
```

The HTML report is one self-contained file (no scripts, no external styles) with a heatmap per tactic, a legend,
a table view of the same data, and light and dark themes that follow the system setting. Status text on every heatmap
color has at least 4.5:1 contrast in both themes. On a screen 390 px wide the heatmap and the two tables scroll
sideways inside their own boxes and the page itself does not:

```console
$ tetrascribe-coverage cookbook --format html --out coverage.html
wrote coverage.html: 33 of 33 techniques detected or blocked
```

In CI, `--min-covered N` exits 1 when fewer than N techniques are detected or blocked:

```console
$ tetrascribe-coverage cookbook/web-server-spawns-shell.enforce.yaml --min-covered 5 -o json > cov.json
tetrascribe-coverage: 2 techniques covered, fewer than --min-covered 5
$ echo $?
1
```

The cookbook is found with `--cookbook DIR`, else `$TETRASCRIBE_COOKBOOK`, else the repository's `cookbook/`, else
`./cookbook`. A folder named with `--cookbook` or the variable that has no `index.json` is an error, not a fallback.

## tetrascribe-pack

Builds a folder of cookbook policies for your workloads. Select recipes by `--recipe`, `--technique` (a parent ID such
as `T1552` also selects its sub-techniques), `--tactic` (`"Credential Access"` or `credential-access`) or `--tag`
(`file`, `exec`, `network`, `syscall`, a hook name, a tactic slug, `enforceable`, `audit-only`, `per-workload`).
Values of one filter are ORed; different filters are ANDed. `--list` shows every recipe with its tags.

Every policy is checked before anything is written: the verifier and blast-radius lint, the recipe's labeled events
replayed inside the new scope (each must get its labeled verdict), and the first attack event replayed outside the
scope (it must get none). `Override` policies on `security_` hooks get `spec.options` `disable-kprobe-multi`, the
setting that let them load in the kernel loop (`--no-kprobe-multi-option` leaves it out). An enforce pack needs a
scope (`--namespace`, `--label` or both), and enforcement in `kube-system` is refused.

```console
$ tetrascribe-pack --tactic "Credential Access" --variant enforce --namespace payments --out packs/credentials
skipped pam-config-write: no enforce variant: It matters on nodes, where a denied write during a package upgrade can leave login broken.
skipped ssh-private-key-read: no enforce variant: Too many Git clients read keys with their own code. Learn the list from audit events first.
skipped node-pki-read: no enforce variant: It runs on control-plane nodes. A missing entry in the allowed list would stop the API server or the kubelet.
service-account-token-read.enforce.yaml: TracingPolicyNamespaced in payments, 4 checks passed
cloud-metadata-access.enforce.yaml: TracingPolicyNamespaced in payments, 3 checks passed
shadow-file-read.enforce.yaml: TracingPolicyNamespaced in payments, 4 checks passed
process-environment-read.enforce.yaml: TracingPolicyNamespaced in payments, 4 checks passed
process-memory-read.enforce.yaml: TracingPolicyNamespaced in payments, 4 checks passed
wrote 5 policies, kustomization.yaml, pack.json and README.md to packs/credentials
$ cat packs/credentials/kustomization.yaml
# Built by tetrascribe-pack from the TetraScribe cookbook (Tetragon v1.8.0). Selection: tactic Credential Access.
# No namespace field on purpose: kustomize would also write it into cluster-scoped TracingPolicy objects,
# where the API server drops it. Each TracingPolicyNamespaced file carries its own namespace.
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
- service-account-token-read.enforce.yaml
- cloud-metadata-access.enforce.yaml
- shadow-file-read.enforce.yaml
- process-environment-read.enforce.yaml
- process-memory-read.enforce.yaml
```

`README.md` in the folder lists, for each policy, the checks that passed, what it misses, what may trip it by
accident and a command to test it. `tetrascribe-ci` accepts the folder (the policies with `spec.options` are reported
as "partly checked", since the verifier does not model options):

```console
$ cd packs/credentials && tetrascribe-ci
[...]
5 policies in 6 files scanned: 1 ok, 4 accepted but partly checked, 0 risky, 0 broken.
Result: passed (fails on: warning).
```

`--stdout` prints the policies as one YAML stream for `kubectl apply -f -`, and a pod label scope gives
`TracingPolicy` objects with a `podSelector`:

```console
$ tetrascribe-pack --technique T1611 --label app=web --stdout
# TetraScribe cookbook: Filesystem mounted from inside a container (escape)
# MITRE ATT&CK: T1611 (Escape to Host)
# Audit only: it reports and blocks nothing.
# Scope set by tetrascribe-pack: pod labels app=web.
# What it misses and what trips it by accident: cookbook/index.json, recipe mount-in-container
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: mount-in-container-audit
spec:
  podSelector:
    matchLabels:
      app: web
[...]
```

Recipes whose allowlist fits one workload (`single-binary-allowlist`, `egress-private-only`) are skipped when the
scope is a namespace alone: name the workload with `--label`.

## tetrascribe-from-logs

Turns `tetra getevents -o json` output into the compact event log the model was trained on (the format of
`src/tetrascribe/data/events.py`): one suspicious event, by default up to three other events from the same pod
(`--context`, 0 to 7; the model saw at most three in training), with pod labels and namespace. It reads
`process_exec`, file reads and writes from `security_file_permission`, exec checks from
`security_bprm_check`, `tcp_connect`, and the `mount`, `ptrace`, `setuid` and `pivot_root` syscalls; other events are
counted and skipped, and so are events whose fields have the wrong type (a port that is not a number from 0 to 65535,
a path that is not a string). Identical events are merged, events are put in time order, and rollout labels such as
`pod-template-hash` are left out (`--keep-labels` keeps the ones you name). The file may be up to 64 MB.

The input below is a trimmed sample in the shape Tetragon prints (real events carry more fields, which are ignored):

```json
{"process_exec": {"process": {"binary": "/bin/sh", "arguments": "-c \"cat /etc/shadow | base64\"", "pod": {"namespace": "shop", "name": "checkout-7d9f8b6c5-x2x9q", "pod_labels": {"app": "checkout", "pod-template-hash": "7d9f8b6c5"}}}, "parent": {"binary": "/usr/local/bin/app"}}, "time": "2026-12-16T09:30:01.100Z"}
{"process_exec": {"process": {"binary": "/usr/bin/cat", "arguments": "/etc/shadow", "pod": {"namespace": "shop", "name": "checkout-7d9f8b6c5-x2x9q", "pod_labels": {"app": "checkout", "pod-template-hash": "7d9f8b6c5"}}}, "parent": {"binary": "/bin/sh"}}, "time": "2026-12-16T09:30:01.200Z"}
{"process_kprobe": {"process": {"binary": "/usr/bin/cat", "pod": {"namespace": "shop", "name": "checkout-7d9f8b6c5-x2x9q", "pod_labels": {"app": "checkout", "pod-template-hash": "7d9f8b6c5"}}}, "function_name": "security_file_permission", "args": [{"file_arg": {"path": "/etc/shadow"}}, {"int_arg": 4}], "policy_name": "file-watch"}, "time": "2026-12-16T09:30:01.210Z"}
{"process_kprobe": {"process": {"binary": "/usr/bin/cat", "pod": {"namespace": "shop", "name": "checkout-7d9f8b6c5-x2x9q", "pod_labels": {"app": "checkout", "pod-template-hash": "7d9f8b6c5"}}}, "function_name": "security_file_permission", "args": [{"file_arg": {"path": "/etc/shadow"}}, {"int_arg": 4}], "policy_name": "file-watch"}, "time": "2026-12-16T09:30:01.211Z"}
{"process_kprobe": {"process": {"binary": "/usr/bin/curl", "pod": {"namespace": "shop", "name": "checkout-7d9f8b6c5-x2x9q", "pod_labels": {"app": "checkout", "pod-template-hash": "7d9f8b6c5"}}}, "function_name": "tcp_connect", "args": [{"sock_arg": {"family": "AF_INET", "daddr": "203.0.113.7", "dport": 4444}}], "policy_name": "connect-watch"}, "time": "2026-12-16T09:30:01.300Z"}
{"process_exit": {"process": {"binary": "/usr/bin/cat"}, "status": 0}, "time": "2026-12-16T09:30:01.400Z"}
```

The summary goes to standard error and the request to standard output, so the output can be piped:

```console
$ tetrascribe-from-logs events.jsonl
6 events read, 5 used, 4 distinct.
Skipped: process_exit x1
+   1     1x  exec /bin/sh -c cat /etc/shadow | base64 (parent /usr/local/bin/app)  [shop/app=checkout]
+   2     1x  exec /usr/bin/cat /etc/shadow (parent /bin/sh)  [shop/app=checkout]
*   3     2x  file_read /etc/shadow by /usr/bin/cat  [shop/app=checkout]
+   4     1x  connect 203.0.113.7:4444 by /usr/bin/curl  [shop/app=checkout]
Suspicious: event 3: the first event the cookbook recipe shadow-file-read (Password hashes read from /etc/shadow) fires on; context: 1, 2, 4
Note: pod labels left out: pod-template-hash
{"events": [{"t": "exec", "binary": "/bin/sh", "args": ["-c", "cat /etc/shadow | base64"], "parent": "/usr/local/bin/app", "pod_labels": {"app": "checkout"}, "namespace": "shop"}, {"t": "exec", "binary": "/usr/bin/cat", "args": ["/etc/shadow"], "parent": "/bin/sh", "pod_labels": {"app": "checkout"}, "namespace": "shop"}, {"t": "file_read", "binary": "/usr/bin/cat", "path": "/etc/shadow", "suspicious": true, "pod_labels": {"app": "checkout"}, "namespace": "shop"}, {"t": "connect", "binary": "/usr/bin/curl", "daddr": "203.0.113.7", "dport": 4444, "pod_labels": {"app": "checkout"}, "namespace": "shop"}]}
```

Without `--pick N` or `--match TEXT`, the suspicious event is the first pod event that a cookbook audit policy fires
on. `--goal kill` or `--goal block` asks for enforcement, and `--context` sets how many other events to include:

```console
$ tetrascribe-from-logs events.jsonl --match 203.0.113.7 --goal kill --context 1 2>/dev/null
{"events": [{"t": "file_read", "binary": "/usr/bin/cat", "path": "/etc/shadow", "pod_labels": {"app": "checkout"}, "namespace": "shop"}, {"t": "connect", "binary": "/usr/bin/curl", "daddr": "203.0.113.7", "dport": 4444, "suspicious": true, "pod_labels": {"app": "checkout"}, "namespace": "shop"}], "goal": "kill"}
```

With `--server http://127.0.0.1:8080/v1` (an OpenAI-compatible server such as llama-server with the TetraScribe
adapter), the request is sent the way the evaluation sent it (temperature 0, thinking off, 700 new tokens at most)
and the answer is explained with the log as the request, so the request guard checks the policy against the events.
No model server was running when this page was written; `tests/test_toolbox.py` covers this path with a stand-in
server.

## tetrascribe-watch

Re-checks every `.yaml` and `.yml` file under a folder when it changes, with the same checks as `tetrascribe-ci`,
and shows one row per policy. It polls file times and sizes (default every second), so it needs no extra package.
`--once` prints the table and exits, which suits CI:

```console
$ tetrascribe-watch policies --once
tetrascribe-watch policies  4 policies in 4 files: 2 ok  1 partly checked  1 broken
file                       policy                    status          enforces  findings  worst finding, or what it does                      checked
cron-write.audit.yaml:6    cron-write-audit          ok              no               0  Applies to every process on every node, host proc…  15:33:10
half-done.yaml:2           half-done                 broken          no               1  crd-schema: The Tetragon v1.8.0 CRD schema reject…  15:33:15
killer.yaml:2              kill-syscalls             partly checked  yes              1  not-modeled: Valid for the CRD schema, but outsid…  15:33:15
netcat-exec.enforce.yaml…  netcat-exec-enforce       ok              yes              0  Applies to every pod, in namespace prod.            15:33:15
fails on warning: FAIL
$ echo $?
1
```

Here `policies` held copies of `cookbook/cron-write.audit.yaml` and `cookbook/netcat-exec.enforce.yaml`, Tetragon's
upstream example `killer.yaml`, and `half-done.yaml`, whose `spec` is `kprobes: 7`. Without `--once` the table stays on
screen and updates, with a list of recent changes under it, until Ctrl+C.

## tetrascribe-serve

A REST API for the same functions. It binds to 127.0.0.1 by default and has no authentication.

| Endpoint | Body | Returns |
|---|---|---|
| `GET /healthz` | | status, version, whether `/v1/generate` is on |
| `GET /v1/hooks` | | the hook catalog |
| `POST /v1/verify` | `policy` | every verifier layer and `safe_to_review` |
| `POST /v1/readback` | `policy` | the plain-English read-back, its sentences, notes and scope |
| `POST /v1/guard` | `request`, `policy` | the request guard report |
| `POST /v1/diff` | `old`, `new`, `fail_on`, `examples`, `max_events` | the behavior diff and its gate (`disable-kprobe-multi` set aside on both sides) |
| `POST /v1/explain` | `policy`, `request`, `live` | the `tetrascribe-explain` report as JSON |
| `POST /v1/coverage` | `policies` (file name to YAML), `format` | the coverage report as JSON, Markdown, text or HTML |
| `POST /v1/pack` | `recipes`, `techniques`, `tactics`, `tags`, `all`, `variant`, `namespace`, `labels`, `archive` | the pack files as JSON, or a zip with `archive: true` |
| `POST /v1/logs` | `events`, `pick`, `match`, `goal`, `context`, `keep_labels`, `generate` | the `tetrascribe-from-logs` report |
| `POST /v1/generate` | `request` | the model's answer and its explain report (needs `--server`) |

Interactive docs are at `/docs` and the OpenAPI document at `/openapi.json`. A session against a server started with
`tetrascribe-serve --port 18179`:

```console
$ curl -s http://127.0.0.1:18179/healthz
{"status":"ok","version":"0.1.0","generate":false}
$ curl -s -X POST http://127.0.0.1:18179/v1/pack -H "Content-Type: application/json" -d '{"recipes": ["netcat-exec"], "variant": "enforce"}'
{"detail":"enforcement needs a scope: a namespace (--namespace), a pod label (--label), or both"}
$ curl -s -o /dev/null -w "%{http_code}\n" -X POST http://127.0.0.1:18179/v1/generate -H "Content-Type: application/json" -d '{"request": "Alert on reads of /etc/shadow"}'
503
$ curl -s -X POST http://127.0.0.1:18179/v1/pack -H "Content-Type: application/json" -d '{"recipes": ["netcat-exec"], "variant": "enforce", "namespace": "shop", "archive": true}' -o pack.zip -w "%{http_code} %{content_type}\n"
200 application/zip
$ unzip -l pack.zip
Archive:  pack.zip
  Length      Date    Time    Name
---------  ---------- -----   ----
     1195  2026-12-16 15:33   pack/netcat-exec.enforce.yaml
      410  2026-12-16 15:33   pack/kustomization.yaml
     1001  2026-12-16 15:33   pack/README.md
---------                     -------
     2606                     3 files
```

`/v1/explain` on `cookbook/shadow-file-read.enforce.yaml` answered with `exit_code` 1, verdict `review` and load
levels `blocker` and `note`, the same as the command line. Start it with `--server URL` (or set
`$TETRASCRIBE_LLAMA_URL`) to turn on `/v1/generate` and `generate: true` on `/v1/logs`. Request bodies over 8 MiB are
refused with 413, whether they declare a `Content-Length` or arrive in chunks without one (the server counts the bytes
as they arrive).

## kubectl plugin

`plugins/kubectl-tetrascribe` is a bash script. Put it on your `PATH`, make it executable, and kubectl runs it as
`kubectl tetrascribe`. It only runs `kubectl get`; it never applies, edits or deletes anything. Set
`TETRASCRIBE_PYTHON` if the Python with TetraScribe installed is not `python3` on your `PATH`.

```text
kubectl tetrascribe explain NAME [-n NAMESPACE] [--request TEXT] [--format text|markdown|json]
kubectl tetrascribe verify [NAME...] [-n NAMESPACE | -A]
kubectl tetrascribe diff NAME FILE [-n NAMESPACE] [--format text|markdown|json]
```

Without `-n`, a name means a cluster-wide `TracingPolicy`; with `-n`, a `TracingPolicyNamespaced` in that namespace.
`verify` runs `tetrascribe-ci` over the policies, `explain` runs `tetrascribe-explain --live`, and `diff` compares the
cluster's policy (old) with a local file (new) through `tetrascribe-toolbox kube-diff`. `verify` prints "No
TracingPolicy found." and exits 0 only when the cluster has none; output it cannot read exits 2. A listing of 400
policies with their `managedFields` (2.9 MB) took 49 seconds to verify on the machine this page was written on.

No cluster was available when this page was written. The runs below used a stand-in `kubectl` that answers
`kubectl get ... -o yaml` with saved output (one namespaced policy in `prod`, two cluster-wide ones), and ran the
script directly as `kubectl-tetrascribe`, which is what `kubectl tetrascribe` does:

```console
$ kubectl-tetrascribe verify -A
policy cloud-metadata-access-audit (cloud-metadata-access-audit.yaml:2): OK
    Applies to every process on every node, host processes included.
    When a TCP connection is opened and the destination address is in 169.254.169.254, ::ffff:169.254.169.254, fd00:ec2::254: report an event.
policy shadow-file-read-enforce (prod__shadow-file-read-enforce.yaml:2): OK
    Applies to every pod, in namespace prod.
    When a file is read and the file path is one of /etc/shadow, /etc/shadow-, /etc/gshadow, /etc/gshadow- and the calling program is none of /usr/sbin/sshd, /usr/lib/openssh/sshd-session, /usr/libexec/openssh/sshd-session, /bin/su, /usr/bin/su, /bin/login, /usr/bin/login, /bin/passwd, /usr/bin/passwd, /usr/bin/sudo, /usr/bin/chage, /sbin/unix_chkpwd and 1 more: make the call fail with -1.
policy web-server-spawns-shell-audit (web-server-spawns-shell-audit.yaml:2): OK
    Applies to every process on every node, host processes included.
    When a program is executed and the program path is one of /bin/sh, /usr/bin/sh, /bin/bash, /usr/bin/bash, /bin/dash, /usr/bin/dash, /bin/busybox, /usr/bin/zsh and the calling program is one of /usr/sbin/nginx, /usr/sbin/apache2, /usr/sbin/httpd, /usr/local/apache2/bin/httpd, /usr/sbin/php-fpm, /usr/local/sbin/php-fpm, /usr/local/bin/php: report an event.
3 policies in 3 files scanned: 3 ok, 0 accepted but partly checked, 0 risky, 0 broken.
Result: passed (fails on: warning).
```

The stand-in recorded the calls the plugin made:

```text
get tracingpolicies.cilium.io -o yaml
get tracingpoliciesnamespaced.cilium.io -A -o yaml
```

```console
$ kubectl-tetrascribe explain shadow-file-read-enforce -n prod
policy shadow-file-read-enforce (TracingPolicyNamespaced, namespace prod)   [cluster: shadow-file-read-enforce]
Verdict: REVIEW: the policy is valid, but something below needs a decision before you apply it.
Removed fields the cluster adds: status, metadata.uid, metadata.resourceVersion, metadata.generation, metadata.creationTimestamp, metadata.managedFields, metadata.annotations[kubectl.kubernetes.io/last-applied-configuration]
[...]
$ kubectl-tetrascribe explain nope
Error from server (NotFound): tracingpolicies.cilium.io "nope" not found
kubectl-tetrascribe: kubectl get tracingpolicies.cilium.io nope failed
$ echo $?
2
```

`diff` with a local file that adds `disable-kprobe-multi` and drops `/etc/gshadow-` from the list:

```console
$ kubectl-tetrascribe diff shadow-file-read-enforce shadow-file-read.enforce.yaml -n prod --format markdown
kube-diff: spec.options set aside before the replay (cluster: none; shadow-file-read.enforce.yaml: disable-kprobe-multi=1). They differ: that changes how Tetragon attaches the hook.
### Policy diff: narrowed

- The new policy ignores events the old one reacted to. (narrowed, 33 tested events)
- Blocked before and not now: 33 tested events.
[...]
| field | where | old | new |
|---|---|---|---|
| values | security\_file\_permission, path | /etc/gshadow, /etc/gshadow-, /etc/shadow, /etc/shadow- | /etc/gshadow, /etc/shadow, /etc/shadow- |
[...]
$ echo $?
1
```

`disable-kprobe-multi` changes how Tetragon attaches the hook, not which events match, so the diff sets it aside on
both sides. Any other option (such as `policy-mode`, which can turn blocks into reports) stops the diff with exit 2.

## tetrascribe-toolbox kube-export and kube-diff

The plugin's building blocks, usable on their own with saved `kubectl get -o yaml` output:

```console
$ tetrascribe-toolbox kube-export live.yaml --out exported
prod__shadow-file-read-enforce.yaml
cloud-metadata-access-audit.yaml
```

Each file holds one policy without the fields the API server adds; namespaced policies are named
`NAMESPACE__NAME.yaml`. `tetrascribe-toolbox kube-diff LIVE.yaml FILE` takes `--json`, `--markdown`, `--fail-on` and
`--examples`, as `tetrascribe-diff` does.

## pre-commit

`.pre-commit-hooks.yaml` at the root of this repository defines two hooks for [pre-commit](https://pre-commit.com):
`tetrascribe-ci` (fails on warnings: a broken or risky policy) and `tetrascribe-ci-errors-only` (fails only on broken
policies). Both run on the `.yaml` and `.yml` files in the commit; files without a TracingPolicy are skipped. In your
repository's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/joelprince2601/tetrascribe
    rev: <a tag or commit of this repository>
    hooks:
      - id: tetrascribe-ci
```

pre-commit was not installed when this page was written. The tests run `tetrascribe-ci` the way the hook does (with
the changed files as arguments) and check that each hook's entry is a script this package installs.

## Docker

The `Dockerfile` builds a slim image with the toolbox, the cookbook and only the packages the toolbox imports
(pyyaml, jsonschema, rich, typer, fastapi, uvicorn). It runs as a non-root user, has a health check on `/healthz`,
and starts `tetrascribe-serve` by default:

```bash
docker build -t tetrascribe-toolbox .
docker run --rm -p 127.0.0.1:8000:8000 tetrascribe-toolbox
docker run --rm -v "$PWD:/work" tetrascribe-toolbox explain policy.yaml
```

Docker was not available when this page was written, so the image has not been built and these commands have not
been run. What was tested: every toolbox command runs with only those packages importable (the test blocks pandas,
pyarrow, python-dotenv, torch, transformers, the MCP SDK and others).
