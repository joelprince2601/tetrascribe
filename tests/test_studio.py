"""TetraScribe Studio (docs/studio.html): the Python it runs in Pyodide (docs/studio/studio.py), the pure JS logic
(docs/studio/logic.js, run with node), the committed cookbook copy, the bundle the page loads, and the page wiring.

The headless Chrome test is opt-in because it needs Chrome, node and the network (Pyodide comes from a CDN):

  STUDIO_BROWSER=1 python -m pytest -q tests/test_studio.py -k browser
  STUDIO_BROWSER=1 STUDIO_MODEL_API=http://127.0.0.1:8080/v1 ...   # a real llama-server instead of the test double
  STUDIO_SHOTS=<dir> ...                                            # also write screenshots there

It serves docs/ and starts Chrome on random ports in 18100-18999 and stops both when done.
"""
from __future__ import annotations

import functools
import http.server
import importlib
import importlib.util
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
STUDIO = DOCS / "studio"
sys.path.insert(0, str(ROOT / "scripts"))

import build_studio  # noqa: E402

from tetrascribe import policy_diff  # noqa: E402

SIM = importlib.import_module("tetrascribe.verify.simulate")
PAGE = (DOCS / "studio.html").read_text(encoding="utf-8")
APP = (STUDIO / "app.js").read_text(encoding="utf-8")
EXAMPLES = json.loads((DOCS / "py" / "examples.json").read_text(encoding="utf-8"))
COOKBOOK = json.loads(build_studio.OUT.read_text(encoding="utf-8"))
NODE = shutil.which("node")

# The README's example: a real model output for test item t3-0052 (also the studio's starting policy).
README_REQUEST = ("web tier is supposed to go through pgbouncer on 6432, kill anything in app=web that connects straight to "
                  "10.20.0.0/16 on port 5432")
README_POLICY = """apiVersion: cilium.io/v1alpha1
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
"""


def load_studio():
    """docs/studio/studio.py as a module, without leaving a __pycache__ in docs/."""
    old = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("tetrascribe_studio_under_test", STUDIO / "studio.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = old
    mod.set_cookbook(COOKBOOK)
    return mod


T = load_studio()


def example(label: str) -> str:
    return next(e["yaml"] for e in EXAMPLES if e["label"] == label)


def call(name: str, **args):
    return json.loads(T.dispatch(name, json.dumps(args)))


# ---------------------------------------------------------------- the committed data and the bundle


def test_cookbook_copy_is_a_fresh_build():
    data, problems = build_studio.build()
    assert problems == []
    assert build_studio.render(data) == build_studio.OUT.read_text(encoding="utf-8"), "run python scripts/build_studio.py"
    assert len(data["recipes"]) == 36 and all("audit" in r["variants"] for r in data["recipes"])


def test_bundle_has_what_the_studio_imports_and_runs_alone():
    """The page imports studio.py on top of docs/py/tetrascribe.zip only: run it that way, with src/ off the path."""
    with zipfile.ZipFile(DOCS / "py" / "tetrascribe.zip") as z:
        names = set(z.namelist())
    assert {"tetrascribe/guard.py", "tetrascribe/policy_diff.py", "tetrascribe/readback.py"} <= names
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(DOCS / "py" / "tetrascribe.zip") as z:
            z.extractall(tmp)
        shutil.copy(STUDIO / "studio.py", Path(tmp) / "tetrascribe_studio.py")
        script = (
            "import sys, json\n"
            "sys.dont_write_bytecode = True\n"
            "sys.path[:] = [p for p in sys.path if 'src' not in p.replace('\\\\', '/').split('/')]\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import tetrascribe_studio as T, tetrascribe\n"
            "assert list(tetrascribe.__path__) == [sys.argv[1] + '/tetrascribe'] or len(list(tetrascribe.__path__)) == 1\n"
            "T.set_cookbook(json.load(open(sys.argv[2], encoding='utf-8')))\n"
            "a = T.analyze(sys.argv[3])\n"
            "g = T.check_request(sys.argv[4], sys.argv[3])\n"
            "d = T.diff(sys.argv[3].replace('Sigkill', 'Post'), sys.argv[3])\n"
            "c = T.coverage([{'name': 'p', 'text': sys.argv[3]}])\n"
            "print(json.dumps([a['valid'], a['lint_ok'], g['status'], d['classification'], sorted({t['status'] for t in c['techniques'].values()})]))\n"
        )
        r = subprocess.run([sys.executable, "-c", script, tmp, str(build_studio.OUT), README_POLICY, README_REQUEST],
                           capture_output=True, text=True, encoding="utf-8", env={**os.environ, "PYTHONPATH": ""}, timeout=300)
        assert r.returncode == 0, r.stderr[-2000:]
        valid, lint_ok, status, cls, statuses = json.loads(r.stdout.strip().splitlines()[-1])
    assert valid and lint_ok and status == "clear" and cls == "escalated" and "hook" in statuses


# ---------------------------------------------------------------- analyze: layers, diagnostics, read-back, replay


def test_readme_example_passes_and_reads_back():
    a = T.analyze(README_POLICY)
    assert a["valid"] and a["lint_ok"] and not a["diagnostics"]
    assert [x["id"] for x in a["layers"]] == ["syntax", "schema", "catalog", "replay", "lint"]
    assert a["readback"].startswith("Kill the process (SIGKILL) when any process opens a TCP connection to an address in 10.20.0.0/16 on port 5432")
    assert a["facts"]["enforces"] == ["Sigkill"] and a["facts"]["scope"] == "pods labeled app=web"
    assert a["replay"] and {r["verdict"] for r in a["replay"]} >= {"block", "none"}
    assert {f["id"] for f in a["fixes"]} == {"audit", "scope"}


@pytest.mark.parametrize("ex", EXAMPLES, ids=[e["label"] for e in EXAMPLES])
def test_examples_get_the_verdict_they_are_labeled_with(ex):
    a = T.analyze(ex["yaml"])
    if ex["expect"] == "refusal":
        assert a["refusal"] and a["reason"]
    elif ex["expect"] == "pass":
        assert a["valid"] and a["lint_ok"], a["diagnostics"]
    else:
        assert not (a["valid"] and a["lint_ok"]) and a["diagnostics"]


def test_diagnostics_point_at_the_line_that_is_wrong():
    text = example("made-up hook")
    line = next(i for i, s in enumerate(text.splitlines(), 1) if "tcp_connect_v9" in s)
    d = [x for x in T.analyze(text)["diagnostics"] if x["layer"] == "catalog"]
    assert d and d[0]["line"] == line and d[0]["severity"] == "error"
    text = example("block writes to all of /etc, node-wide")
    a = T.analyze(text)
    lines = text.splitlines()
    sev = {x["code"]: x for x in a["diagnostics"]}
    assert sev["OVERRIDE_KPROBE_MULTI"]["severity"] == "medium"
    assert "Override" in lines[sev["OVERRIDE_KPROBE_MULTI"]["line"] - 1]
    lint = [x for x in a["diagnostics"] if x["layer"] == "lint"]
    assert lint and all(x["severity"] in ("critical", "high") and x["why"] for x in lint)
    a = T.analyze(example("kill execs in kube-system"))
    protected = [x for x in a["diagnostics"] if x["code"] == "U_PROTECTED"]
    assert protected and protected[0]["severity"] == "critical"
    assert "kube-system" in example("kill execs in kube-system").splitlines()[protected[0]["line"] - 1]


def test_values_yaml_reads_as_booleans_are_reported():
    text = README_POLICY.replace('      app: "web"', '      app: web\n      on: yes')
    codes = [d["code"] for d in T.analyze(text)["diagnostics"]]
    assert any(c.startswith("UNQUOTED_") for c in codes), codes


def test_dispatch_never_raises():
    assert "error" in json.loads(T.dispatch("analyze", "not json"))
    assert "error" in json.loads(T.dispatch("nope", "{}"))
    assert "error" in call("analyze", text=None)
    assert "error" in call("fix", text=README_POLICY, fix="nope") or not call("fix", text=README_POLICY, fix="nope")["ok"]


# ---------------------------------------------------------------- fixes


def test_audit_fix_removes_every_enforcing_action():
    r = T.apply_fix(README_POLICY, "audit")
    assert r["ok"] and "Sigkill" not in r["text"] and "action: Post" in r["text"]
    assert r["before"].startswith("passes") and r["after"].startswith("passes")
    a = T.analyze(r["text"])
    assert a["valid"] and a["facts"]["enforces"] == []
    assert not T.apply_fix(r["text"], "audit")["ok"]


def test_kprobe_multi_fix_adds_the_option_once():
    text = example("block writes to all of /etc, node-wide")
    r = T.apply_fix(text, "kprobe_multi")
    assert r["ok"]
    doc = yaml.safe_load(r["text"])
    assert doc["spec"]["options"] == [{"name": "disable-kprobe-multi", "value": "1"}]
    a = T.analyze(r["text"])
    assert a["valid"] and a["notes"] and not any(d["code"] == "OVERRIDE_KPROBE_MULTI" for d in a["diagnostics"])
    assert not T.apply_fix(r["text"], "kprobe_multi")["ok"]
    assert not T.apply_fix(README_POLICY, "kprobe_multi")["ok"], "no Override on a security_ hook: nothing to fix"


def test_scope_fix_by_label_and_by_namespace():
    node_wide = example("block writes to all of /etc, node-wide")
    r = T.apply_fix(node_wide, "scope", {"key": "app", "value": "web"})
    assert r["ok"] and yaml.safe_load(r["text"])["spec"]["podSelector"] == {"matchLabels": {"app": "web"}}
    r = T.apply_fix(node_wide, "scope", {"namespace": "prod"})
    doc = yaml.safe_load(r["text"])
    assert r["ok"] and doc["kind"] == "TracingPolicyNamespaced" and doc["metadata"]["namespace"] == "prod"
    assert T.analyze(r["text"])["lint_ok"]
    assert not T.apply_fix(node_wide, "scope", {"namespace": "Not_A_Namespace"})["ok"]
    assert not T.apply_fix(node_wide, "scope", {"key": "app", "value": "has space"})["ok"]


def test_namespaced_fix_keeps_the_namespace_kubernetes_would_drop():
    text = README_POLICY.replace('  name: "kill-egress-10-20-0-0-port-5432-web"\n', '  name: "kill-egress-10-20-0-0-port-5432-web"\n  namespace: prod\n')
    a = T.analyze(text)
    assert not a["layers"][0]["ok"] and "namespaced" in [f["id"] for f in a["fixes"]]
    assert any("namespaced" in d["fixes"] for d in a["diagnostics"])
    r = T.apply_fix(text, "namespaced")
    doc = yaml.safe_load(r["text"])
    assert r["ok"] and doc["kind"] == "TracingPolicyNamespaced" and doc["metadata"]["namespace"] == "prod"
    assert T.analyze(r["text"])["valid"]


def test_quote_fix_keeps_text_as_text():
    text = README_POLICY.replace('      app: "web"', '      app: web\n      on: yes')
    r = T.apply_fix(text, "quote")
    assert r["ok"] and yaml.safe_load(r["text"])["spec"]["podSelector"]["matchLabels"] == {"app": "web", "on": "yes"}
    assert not any(d["code"].startswith("UNQUOTED_") for d in T.analyze(r["text"])["diagnostics"])


def test_fix_on_flow_style_rewrites_and_says_so():
    flow = yaml.safe_dump(yaml.safe_load(README_POLICY), default_flow_style=True)
    r = T.apply_fix(flow, "scope", {"namespace": "prod"})
    assert r["ok"] and r["rewritten"] and yaml.safe_load(r["text"])["kind"] == "TracingPolicyNamespaced"


def test_fixes_keep_comments_and_the_rest_of_the_text():
    text = "# keep me\n" + README_POLICY.replace("  kprobes:\n", "  kprobes: # and me\n")
    r = T.apply_fix(text, "audit")
    assert "# keep me" in r["text"] and "# and me" in r["text"]
    changed = [(a, b) for a, b in zip(text.splitlines(), r["text"].splitlines()) if a != b]
    assert changed == [("      - action: Sigkill", "      - action: Post")]


# ---------------------------------------------------------------- explanations agree with the simulator


def test_explanations_agree_with_the_simulator_on_every_cookbook_event():
    n = 0
    for r in COOKBOOK["recipes"]:
        for mode, v in r["variants"].items():
            doc = yaml.safe_load(v["yaml"])
            for e in r["events"]:
                ev = dict(e["event"])
                verdict, _, why = T.explain(doc, ev)
                assert verdict == SIM.verdict(doc, ev), (v["file"], ev)
                assert why and all(isinstance(w, str) and w for w in why)
                n += 1
    assert n > 300


def test_explanations_agree_with_the_simulator_on_sampled_events():
    for ex in [e for e in EXAMPLES if e["expect"] == "pass"] + [{"yaml": README_POLICY}]:
        a = T.analyze(ex["yaml"])
        doc = yaml.safe_load(ex["yaml"])
        for row in a["replay"]:
            assert row["verdict"] == SIM.verdict(doc, row["event"])
            assert not row["why"][0].startswith("The simulator's verdict is shown")


def test_reasons_name_what_decided():
    rows = T.replay_events(README_POLICY, [
        {"t": "connect", "process": "/usr/bin/psql", "daddr": "10.20.3.4", "dport": 5432, "pod_labels": {"app": "web"}, "namespace": "prod"},
        {"t": "connect", "process": "/usr/bin/psql", "daddr": "10.20.3.4", "dport": 6432, "pod_labels": {"app": "web"}, "namespace": "prod"},
        {"t": "connect", "process": "/usr/bin/psql", "daddr": "10.20.3.4", "dport": 5432, "pod_labels": {"app": "api"}, "namespace": "prod"},
        {"t": "connect", "process": "/usr/bin/psql", "daddr": "10.20.3.4", "dport": 5432, "pod_labels": None},
        {"t": "file_read", "process": "/bin/cat", "path": "/etc/shadow", "pod_labels": {"app": "web"}, "namespace": "prod"},
        {"t": "connect", "process": "/usr/bin/psql", "daddr": "db.internal", "dport": 5432, "pod_labels": {"app": "web"}},
    ])["rows"]
    assert [r.get("verdict") for r in rows[:5]] == ["block", "none", "none", "none", "none"]
    assert rows[0]["why"][0] == ("The rule matches: the destination address is in 10.20.0.0/16 (here 10.20.3.4); "
                                 "the destination port is 5432. Action: kill the process (Sigkill).")
    assert "here it is 6432" in rows[1]["why"][0]
    assert rows[2]["why"][0].startswith("Out of scope: the policy applies only to pods labeled app=web")
    assert rows[3]["why"][0].startswith("Out of scope") and rows[3]["namespace"] == ""
    assert rows[4]["why"][0].startswith("Not watched")
    assert "not an IP address" in rows[5]["error"]
    assert "error" in T.replay_events("# CANNOT_GENERATE: no", [])


# ---------------------------------------------------------------- request check, diff, coverage


def test_request_check_flags_enforcement_nobody_asked_for():
    g = T.check_request("alert me when anything in app=web connects to 10.20.0.0/16 on port 5432, do not block it", README_POLICY)
    assert g["status"] == "flag" and "ENFORCE_NOT_ASKED" in g["codes"]
    assert g["does"] == "outgoing TCP connections to 10.20.0.0/16 on port 5432 (tcp_connect)"
    assert g["readback"].startswith("Kill the process")
    assert T.check_request(README_REQUEST, README_POLICY)["status"] == "clear"


def test_diff_classifies_and_uses_the_modules_wording():
    d = T.diff(README_POLICY.replace("Sigkill", "Post"), README_POLICY)
    assert d["classification"] == "escalated" and d["examples"] and d["events"]["new_blocks"] > 0
    assert T.diff(README_POLICY, README_POLICY)["classification"] == "equivalent-on-tested-events"
    assert "error" in T.diff("# CANNOT_GENERATE: x", README_POLICY)
    for key, text in policy_diff.MEANING.items():  # the page says the same thing the module does
        assert f'{json.dumps(key) if "-" in key else key}: {json.dumps(text)}' in APP


def test_each_recipe_covers_its_own_techniques():
    for r in COOKBOOK["recipes"]:
        c = T.coverage([{"name": r["id"], "text": r["variants"]["audit"]["yaml"]}])
        for t in r["techniques"]:
            assert c["techniques"][t]["status"] == "covered", (r["id"], t, c["techniques"][t])
    c = T.coverage([{"name": "readme", "text": README_POLICY}, {"name": "refusal", "text": "# CANNOT_GENERATE: no"}])
    assert c["policies"][1] == {"name": "refusal", "ok": False, "why": "refusal"}
    assert "covered" not in {t["status"] for t in c["techniques"].values()}, "one port on one range covers no recipe"
    assert "not protection against the technique" in c["rule"]


# ---------------------------------------------------------------- the page


def test_page_wiring():
    assert '<script type="module" src="studio/app.js"></script>' in PAGE
    assert re.findall(r"<script[^>]*\bsrc=", PAGE) == ['<script type="module" src='], "no third-party scripts"
    worker = (STUDIO / "worker.js").read_text(encoding="utf-8")
    verify_page = (DOCS / "verify.html").read_text(encoding="utf-8")
    pyodide = re.findall(r"pyodide/v[\d.]+/full/pyodide\.mjs", worker)
    assert pyodide and pyodide == re.findall(r"pyodide/v[\d.]+/full/pyodide\.mjs", verify_page)[:1]
    assert '"../py/tetrascribe.zip"' in worker and '"studio.py"' in worker and '"cookbook.json"' in worker
    first = next(line for line in APP.splitlines() if line.strip() and not line.startswith("//"))
    assert first == 'export const DEMO_API = "";', "the live demo server address goes in one constant at the top"
    banner = (STUDIO / "codemirror.js").read_text(encoding="utf-8")[:1200]
    assert "MIT License" in banner and "@codemirror/view@" in banner


def test_every_element_the_script_uses_exists():
    ids = set(re.findall(r'\bid="([^"$]+)"', PAGE)) | set(re.findall(r'\bid="([^"$]+)"', APP))
    used = set(re.findall(r'\$\("([^"]+)"\)', APP))
    assert used and not used - ids, sorted(used - ids)
    for tab in ("check", "request", "replay", "diff", "generate", "cookbook", "coverage"):
        assert f'id="t-{tab}"' in PAGE and f'id="p-{tab}"' in PAGE and f'aria-controls="p-{tab}"' in PAGE


def test_labels_for_every_form_control():
    controls = re.findall(r'<(input|select|textarea)\b([^>]*)>', PAGE)
    labelled = set(re.findall(r'<label[^>]*\bfor="([^"]+)"', PAGE))
    for tag, attrs in controls:
        m = re.search(r'\bid="([^"]+)"', attrs)
        wrapped = 'type="file"' in attrs or 'type="radio"' in attrs  # inside their <label>
        assert wrapped or (m and m.group(1) in labelled) or "aria-label" in attrs, (tag, attrs)


def test_no_long_dashes_in_what_we_wrote():
    files = [DOCS / "studio.html", DOCS / "studio.md", ROOT / "scripts" / "build_studio.py", ROOT / "scripts" / "build_playground.py",
             Path(__file__)] + [p for p in STUDIO.iterdir() if p.is_file()]
    for p in files:
        t = p.read_text(encoding="utf-8")
        assert chr(0x2014) not in t and chr(0x2013) not in t, p  # em and en dash


# ---------------------------------------------------------------- logic.js, in node

LOGIC_TESTS = r"""
import assert from "node:assert/strict";
const L = await import(process.argv[2]);

assert.equal(L.esc(`<a href="x">'&'</a>`), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;");

const ops = L.lineDiff("a\nb\nc\nd\n", "a\nB\nc\nd\ne\n");
assert.deepEqual(ops.map(o => o.op + o.text), [" a", "-b", "+B", " c", " d", "+e"]);
assert.deepEqual(ops.find(o => o.text === "B"), {op: "+", text: "B", a: null, b: 2});
assert.deepEqual(L.diffStats(ops), {added: 2, removed: 1});
const long = Array.from({length: 30}, (_, i) => `l${i}`);
const hunks = L.diffHunks(L.lineDiff(long.join("\n"), long.map((x, i) => i === 15 ? "X" : x).join("\n")), 3);
assert.deepEqual(hunks.filter(h => h.op === "gap").map(h => h.count), [12, 11]);

for (const s of [{text: "a: 1\n", request: "alert on x"}, {text: "k: éन\n".repeat(500)}]) {
  const h = await L.encodeShare(s);
  assert.match(h, /^s=z\.[A-Za-z0-9_-]+$/);
  assert.deepEqual(await L.decodeShare("#" + h), {text: s.text, request: s.request || ""});
}
assert.equal(await L.decodeShare("#other"), null);
await assert.rejects(L.decodeShare("#s=u." + L.b64urlEncode(new TextEncoder().encode('{"x":1}'))));
await assert.rejects(L.decodeShare("#s=z.AAAA"));

assert.equal(L.kubectlApply("a: $HOME\n"), "kubectl apply -f - <<'TETRASCRIBE_EOF'\na: $HOME\nTETRASCRIBE_EOF\n");
assert.match(L.kubectlApply("x\nTETRASCRIBE_EOF\n"), /<<'TETRASCRIBE_EOF_2'\n/);
const bundle = L.bundleYaml([{name: "a", text: "---\nkind: A\n", status: "passes"}, {name: "b", text: "kind: B\n..."}], {generated: "2026-01-01"});
assert.match(bundle, /#   a: passes\n#   b: not checked\n---\nkind: A\n---\nkind: B\n$/);
assert.deepEqual(L.splitDocuments(bundle), ["kind: A\n", "kind: B\n"]);

assert.equal(L.policyName('apiVersion: x\nmetadata:\n  # c\n  name: "web-x"\nspec: {}\n'), "web-x");
assert.equal(L.policyName("metadata: {name: flow-y, namespace: a}\n"), "flow-y");
assert.equal(L.safeFilename("../Etc Passwd!"), "etc-passwd");
assert.equal(L.safeFilename(""), "policy");

assert.deepEqual(L.chatEndpoint("http://127.0.0.1:8080/v1/"), {base: "http://127.0.0.1:8080/v1", chat: "http://127.0.0.1:8080/v1/chat/completions", models: "http://127.0.0.1:8080/v1/models"});
assert.equal(L.chatEndpoint("http://localhost:8080").base, "http://localhost:8080/v1");
assert.throws(() => L.chatEndpoint("ftp://x/v1"));
assert.throws(() => L.chatEndpoint("http://u:p@x/v1"));
assert.throws(() => L.chatEndpoint("not a url"));
assert.match(L.mixedContentProblem("https:", "http://10.0.0.2:8080/v1"), /HTTPS/);
assert.equal(L.mixedContentProblem("https:", "http://127.0.0.1:8080/v1"), "");
assert.equal(L.mixedContentProblem("http:", "http://10.0.0.2:8080/v1"), "");
assert.equal(L.pickEndpoint({query: "http://q/v1", saved: "http://s/v1", builtin: "http://b/v1"}).base, "http://q/v1");
assert.equal(L.pickEndpoint({saved: "http://s/v1", builtin: "http://b/v1"}).source, "your settings");
assert.equal(L.pickEndpoint({builtin: "http://b/v1"}).source, "the studio's default");
assert.equal(L.pickEndpoint({}).base, "");
assert.match(L.pickEndpoint({query: "nope"}).error, /must look like/);

assert.deepEqual(L.chatBody("x"), {model: "tetrascribe", messages: [{role: "user", content: "x"}], temperature: 0, top_k: 1,
  max_tokens: 700, chat_template_kwargs: {enable_thinking: false}, stream: true});
const sse = L.parseSSE('data: {"a":1}\r\n\r\ndata: [DONE]\n\ndata: {"b"');
assert.deepEqual(sse, {events: ['{"a":1}', "[DONE]"], rest: 'data: {"b"'});
assert.equal(L.chunkText({choices: [{delta: {content: "ab"}}]}), "ab");
assert.equal(L.chunkText({choices: [{message: {content: "cd"}}]}), "cd");
assert.equal(L.chunkText({choices: [{delta: {}}]}), "");
assert.equal(L.chunkText({}), "");
assert.equal(L.stripAnswer("<think>\nhm\n</think>\n```yaml\nkind: A\n```\n"), "kind: A\n");
assert.equal(L.stripAnswer("# CANNOT_GENERATE: x"), "# CANNOT_GENERATE: x\n");

let h = [];
h = L.historyPush(h, {t: 0, kind: "edit", text: "a"}, {coalesceMs: 100});
h = L.historyPush(h, {t: 50, kind: "edit", text: "ab"}, {coalesceMs: 100});
assert.deepEqual(h.map(e => e.text), ["ab"]);
h = L.historyPush(h, {t: 500, kind: "edit", text: "abc"}, {coalesceMs: 100});
h = L.historyPush(h, {t: 600, kind: "load", text: "ab"}, {coalesceMs: 100});
assert.deepEqual(h.map(e => e.text), ["ab", "abc"]);
assert.equal(L.historyPush(Array.from({length: 40}, (_, i) => ({t: i, kind: "load", text: String(i)})), {t: 99, kind: "load", text: "n"}).length, 30);

assert.deepEqual(L.parseLabels("app=web, tier: db"), {labels: {app: "web", tier: "db"}, errors: []});
assert.equal(L.parseLabels("app web, k=has space").errors.length, 2);
assert.deepEqual(L.parseArgs("0=/dev/sda1, 1 = /mnt, junk"), {"0": "/dev/sda1", "1": "/mnt"});

const T = {"T1552.001": {name: "Credentials In Files", tactics: ["Credential Access"]}, "T1041": {name: "Exfiltration Over C2 Channel", tactics: ["Exfiltration"]}};
const r = {id: "shadow-file-read", title: "Shadow read", tactic: "Credential Access", hook: "security_file_permission", why: "", techniques: ["T1552.001"]};
assert.ok(L.recipeMatches(r, T, "t1552"));
assert.ok(L.recipeMatches(r, T, "credentials shadow"));
assert.ok(!L.recipeMatches(r, T, "t1041"));
assert.ok(!L.recipeMatches(r, T, "", "Exfiltration"));
assert.deepEqual(L.techniquesByTactic(T, ["Exfiltration", "Credential Access"]).map(([t]) => t), ["Exfiltration", "Credential Access"]);
assert.equal(L.attackUrl("T1552.001"), "https://attack.mitre.org/techniques/T1552/001/");

const layers = ok => ["syntax", "schema", "catalog", "replay", "lint"].map(id => ({id, name: id, ok: ok[id] ?? true}));
assert.equal(L.verdictOf(null).tone, "wait");
assert.equal(L.verdictOf({refusal: true}).short, "Refusal");
assert.equal(L.verdictOf({layers: layers({catalog: false}), diagnostics: []}).text, "Fails: catalog");
assert.equal(L.verdictOf({layers: layers({lint: false}), diagnostics: [{layer: "lint"}]}).tone, "bad");
assert.equal(L.verdictOf({layers: layers({}), diagnostics: [{layer: "advice", severity: "medium"}]}).tone, "warn");
assert.equal(L.verdictOf({layers: layers({}), diagnostics: [{layer: "advice", severity: "low"}]}).short, "Passes");
assert.equal(L.formatSeconds(193_400), "3 min 13 s");
console.log("logic.js: ok");
"""


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_logic_js_in_node(tmp_path):
    script = tmp_path / "logic_test.mjs"
    script.write_text(LOGIC_TESTS, encoding="utf-8")
    r = subprocess.run([NODE, str(script), (STUDIO / "logic.js").as_uri()], capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert r.returncode == 0 and "logic.js: ok" in r.stdout, r.stderr[-3000:]


# ---------------------------------------------------------------- headless Chrome (opt-in)


class _Static(http.server.SimpleHTTPRequestHandler):
    """docs/ with explicit types: on Windows the registry can map .js to text/plain, which module scripts refuse."""
    extensions_map = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
                      ".json": "application/json", ".py": "text/plain; charset=utf-8", ".zip": "application/zip",
                      ".yaml": "text/yaml; charset=utf-8", ".md": "text/markdown; charset=utf-8", ".svg": "image/svg+xml",
                      ".png": "image/png", "": "application/octet-stream"}

    def log_message(self, *a):
        pass


def _model_double(policy: str, seen: list):
    """A stand-in for llama-server's OpenAI-compatible API, for the test only: it streams one fixed policy (a cookbook
    recipe, wrapped in a code fence) and records the request body, so the test can check what the page sends."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def cors(self):
            self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", "*"))
            self.send_header("Access-Control-Allow-Headers", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")

        def do_OPTIONS(self):
            self.send_response(204)
            self.cors()
            self.end_headers()

        def do_GET(self):
            body = json.dumps({"object": "list", "data": [{"id": "tetrascribe"}]}).encode()
            self.send_response(200 if self.path == "/v1/models" else 404)
            self.cors()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            seen.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.cors()
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            answer = "```yaml\n" + policy + "```"
            for i in range(0, len(answer), 40):
                chunk = {"choices": [{"delta": {"content": answer[i:i + 40]}}]}
                self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
                self.wfile.flush()
            self.wfile.write(b"data: [DONE]\n\n")

        def log_message(self, *a):
            pass

    return Handler


def _free_port(taken=()):
    for _ in range(300):
        p = random.randint(18100, 18999)
        if p in taken:
            continue
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", p))
            except OSError:
                continue
            return p
    raise RuntimeError("no free port in 18100-18999")


def _chrome() -> str | None:
    for c in (os.environ.get("STUDIO_CHROME"), "C:/Program Files/Google/Chrome/Application/chrome.exe",
              shutil.which("google-chrome"), shutil.which("chromium"), shutil.which("chrome")):
        if c and Path(c).exists():
            return c
    return None


@pytest.mark.skipif(os.environ.get("STUDIO_BROWSER") != "1" or NODE is None or _chrome() is None,
                    reason="opt-in: STUDIO_BROWSER=1, with node and Chrome installed and network access for Pyodide")
def test_browser(tmp_path):
    servers = []
    web = _free_port()
    servers.append(http.server.ThreadingHTTPServer(("127.0.0.1", web), functools.partial(_Static, directory=str(DOCS))))
    api, seen = os.environ.get("STUDIO_MODEL_API", ""), []
    if not api:
        shadow = next(r for r in COOKBOOK["recipes"] if r["id"] == "shadow-file-read")["variants"]["audit"]["yaml"]
        port = _free_port({web})
        servers.append(http.server.ThreadingHTTPServer(("127.0.0.1", port), _model_double(shadow, seen)))
        api = f"http://127.0.0.1:{port}/v1"
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    dbg = _free_port({web} | {s.server_address[1] for s in servers})
    profile = tmp_path / "chrome"
    chrome = subprocess.Popen([_chrome(), "--headless=new", f"--remote-debugging-port={dbg}", f"--user-data-dir={profile}",
                               "--no-first-run", "--no-default-browser-check", "--disable-gpu", "about:blank"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(150):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{dbg}/json/version", timeout=1).read()
                break
            except OSError:
                time.sleep(0.2)
        driver = tmp_path / "driver.mjs"
        driver.write_text(DRIVER, encoding="utf-8")
        r = subprocess.run([NODE, str(driver), str(dbg), f"http://127.0.0.1:{web}/studio.html", api, os.environ.get("STUDIO_SHOTS", "")],
                           capture_output=True, text=True, encoding="utf-8", timeout=900)
    finally:
        chrome.terminate()
        try:
            chrome.wait(15)
        except subprocess.TimeoutExpired:
            chrome.kill()
        for s in servers:
            s.shutdown()
            s.server_close()
    assert r.stdout.strip(), r.stderr[-3000:]
    out = json.loads(r.stdout[r.stdout.index("{"):])
    failed = [f"{x['name']}: {x['info']}" for x in out["results"] if not x["ok"]]
    assert not failed, "\n".join(failed)
    assert out["problems"] == [], out["problems"]
    assert len(out["results"]) == 16
    if seen:  # what the page sent the model server: the bare request, greedy, thinking off, as the evaluation does
        body = seen[-1]
        assert body["messages"] == [{"role": "user", "content": "alert when anything in app=web reads /etc/shadow"}]
        assert (body["temperature"], body["top_k"], body["max_tokens"], body["chat_template_kwargs"]) == (0, 1, 700, {"enable_thinking": False})


# The browser driver: Chrome DevTools protocol over Node 22's built-in WebSocket, no npm packages.
DRIVER = r'''
// Drives TetraScribe Studio in headless Chrome over the DevTools protocol (Node 22: global fetch and WebSocket).
// node driver.mjs <debug port> <page url> <model server base or ""> <screenshot dir or "">
// Prints {results: [{name, ok, ms, info}], problems: [console errors and exceptions]} as JSON; exit code 1 if a step failed.
import {writeFileSync} from "node:fs";

const [port, url, modelApi, shots] = process.argv.slice(2);
const ver = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
const ws = new WebSocket(ver.webSocketDebuggerUrl);
await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
let seq = 0;
const pending = new Map(), listeners = [];
ws.onmessage = e => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) { const p = pending.get(m.id); pending.delete(m.id); m.error ? p.reject(new Error(m.error.message)) : p.resolve(m.result); }
  else for (const f of listeners) f(m);
};
const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  const id = ++seq; pending.set(id, {resolve, reject}); ws.send(JSON.stringify({id, method, params, sessionId}));
});
const {targetId} = await send("Target.createTarget", {url: "about:blank"});
const {sessionId} = await send("Target.attachToTarget", {targetId, flatten: true});
const S = (m, p) => send(m, p, sessionId);
const problems = [];
listeners.push(m => {
  if (m.sessionId !== sessionId) return;
  if (m.method === "Runtime.exceptionThrown") problems.push("exception: " + (m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text));
  if (m.method === "Runtime.consoleAPICalled" && (m.params.type === "error" || m.params.type === "warning"))
    problems.push(`console.${m.params.type}: ` + m.params.args.map(a => a.value ?? a.description).join(" "));
  if (m.method === "Log.entryAdded" && m.params.entry.level === "error" && !/favicon\.ico/.test(m.params.entry.url || "")) problems.push("log: " + m.params.entry.text + " " + (m.params.entry.url || ""));
});
await S("Runtime.enable"); await S("Page.enable"); await S("Log.enable");
const origin = new URL(url).origin;
for (const name of ["clipboardReadWrite", "clipboardSanitizedWrite"])
  await send("Browser.grantPermissions", {origin, permissions: [name]}).catch(() => {});

const sleep = ms => new Promise(r => setTimeout(r, ms));
async function ev(body) {
  const r = await S("Runtime.evaluate", {expression: `(async () => { ${body} })()`, awaitPromise: true, returnByValue: true, userGesture: true});
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  return r.result.value;
}
async function waitFor(cond, ms = 60000, what = cond) {
  const t0 = Date.now();
  for (;;) {
    if (await ev(`return !!(${cond});`)) return Date.now() - t0;
    if (Date.now() - t0 > ms) throw new Error("timed out waiting for " + what);
    await sleep(120);
  }
}
const KEYCODES = {Enter: 13, Escape: 27, ArrowRight: 39, ArrowLeft: 37, Home: 36, End: 35, Tab: 9, F8: 119};
async function key(k, mods = 0) {
  const text = k.length === 1 ? k : k === "Enter" ? "\r" : undefined;
  const keyCode = KEYCODES[k] ?? (k.length === 1 ? k.toUpperCase().charCodeAt(0) : 0);
  await S("Input.dispatchKeyEvent", {type: text ? "keyDown" : "rawKeyDown", key: k, text, modifiers: mods, windowsVirtualKeyCode: keyCode});
  await S("Input.dispatchKeyEvent", {type: "keyUp", key: k, modifiers: mods, windowsVirtualKeyCode: keyCode});
}
async function shot(name) {
  if (!shots) return;
  const {data} = await S("Page.captureScreenshot", {format: "png"});
  writeFileSync(`${shots}/${name}.png`, Buffer.from(data, "base64"));
}
async function viewport(width, height, scheme = "light") {
  await S("Emulation.setDeviceMetricsOverride", {width, height, deviceScaleFactor: 1, mobile: width < 600});
  await S("Emulation.setEmulatedMedia", {features: [{name: "prefers-color-scheme", value: scheme}]});
}
async function open(u) {
  await S("Page.navigate", {url: u});
  await sleep(300);
  await waitFor(`document.readyState === "complete" && window.__studio && window.__studio.text !== undefined`, 30000, "the page");
  return waitFor(`window.__studio.py === "ready" || window.__studio.py === "failed"`, 240000, "Python");
}
const settle = () => ev(`await window.__studio.settle(); return 1;`);
const results = [];
async function step(name, fn) {
  const t0 = Date.now();
  try { const info = await fn(); results.push({name, ok: true, ms: Date.now() - t0, info: info ?? ""}); }
  catch (e) { results.push({name, ok: false, ms: Date.now() - t0, info: String(e.message || e).slice(0, 800)}); }
}
const assert = (c, msg) => { if (!c) throw new Error(msg); };
const click = sel => ev(`const el = document.querySelector(${JSON.stringify(sel)}); if (!el) throw new Error("no element " + ${JSON.stringify(sel)}); el.click(); return 1;`);
const text = sel => ev(`const el = document.querySelector(${JSON.stringify(sel)}); return el ? el.textContent : null;`);
const setValue = (sel, v) => ev(`const el = document.querySelector(${JSON.stringify(sel)}); el.value = ${JSON.stringify(v)}; el.dispatchEvent(new Event("input", {bubbles: true})); el.dispatchEvent(new Event("change", {bubbles: true})); return 1;`);
const example = label => ev(`const xs = await (await fetch("py/examples.json")).json(); const x = xs.find(e => e.label === ${JSON.stringify(label)}); if (!x) throw new Error("no example " + ${JSON.stringify(label)}); return x.yaml;`);
async function load(yaml) { await ev(`window.__studio.setText(${JSON.stringify(yaml)}); return 1;`); await settle(); }
const analysis = () => ev(`return window.__studio.analysis;`);
async function fix(id, wantInPatch) {
  await click("#t-check");
  await click(`[data-act="fix"][data-fix="${id}"]`);
  await waitFor(`document.getElementById("dlg-fix").open`, 20000, "the fix dialog");
  const patch = await text("#fix-body .patch");
  if (wantInPatch) assert(patch.includes(wantInPatch), `patch for ${id} lacks ${wantInPatch}: ${patch.slice(0, 400)}`);
  await click("#fix-apply");
  await waitFor(`!document.getElementById("dlg-fix").open`, 5000, "the dialog to close");
  await settle();
  return patch;
}

await viewport(1280, 900);

await step("loads Python and checks the starting policy", async () => {
  await S("Page.navigate", {url: origin + "/py/examples.json"});
  await sleep(300);
  await ev(`localStorage.clear(); sessionStorage.clear(); return 1;`);
  const ms = await open(url);
  const st = await ev(`return window.__studio.py;`);
  assert(st === "ready", "Python " + st + ": " + await text("#pytext"));
  await settle();
  const a = await ev(`const a = window.__studio.analysis; return {valid: a.valid, lint: a.lint_ok, rb: a.readback, kind: window.__studio.editorKind, replay: a.replay.length};`);
  const chip = await text("#verdict-chip");
  assert(a.valid && a.lint && /Kill the process/.test(a.rb), JSON.stringify(a));
  assert(a.kind === "codemirror", "editor is " + a.kind);
  assert(chip === "Passes", "chip " + chip);
  assert(a.replay > 0, "no replay rows");
  const spans = await ev(`return document.querySelectorAll(".cm-content span[class]").length;`);
  assert(spans > 10, "no YAML highlighting: " + spans);
  const layers = await ev(`return document.querySelectorAll("#check-out .layers li").length;`);
  assert(layers === 5, "layers shown: " + layers);
  await shot("01-start-1280-light");
  return `Python ready ${(ms / 1000).toFixed(1)} s after load; ${a.replay} replay rows; ${spans} highlighted spans`;
});

await step("typing re-checks and anchors a catalog error to its line", async () => {
  const [line, col] = await ev(`const l = window.__studio.text.split("\\n"); const i = l.findIndex(s => s.includes("tcp_connect")); return [i + 1, l[i].indexOf("tcp_connect") + 12];`);
  await ev(`window.__studio.goto(${line}, ${col}); return 1;`);
  await S("Input.insertText", {text: "_v9\""});
  await waitFor(`document.getElementById("verdict-chip").textContent.startsWith("Fails")`, 30000, "the chip to say Fails");
  await settle();
  const a = await analysis();
  const d = a.diagnostics.find(x => x.layer === "catalog");
  assert(d && d.line === line, "catalog diagnostic " + JSON.stringify(d));
  assert(/tcp_connect_v9/.test(await ev(`return window.__studio.text;`)), "the typing did not land");
  await waitFor(`document.querySelector(".cm-lintRange-error") && document.querySelector(".cm-lint-marker-error")`, 5000, "the underline and gutter marker");
  const btn = await ev(`const b = [...document.querySelectorAll('#check-out [data-act="goto"]')].map(b => b.textContent); return b;`);
  assert(btn.includes(`line ${line}`), "no line link: " + btn);
  await shot("02-catalog-error");
  return `${d.message} at line ${d.line}`;
});

await step("F8 goes to the finding, Ctrl+Shift+M lists them", async () => {
  await ev(`window.__studio.goto(1, 1); return 1;`);
  await key("F8");
  await waitFor(`(document.querySelector(".cm-activeLine") || {}).textContent?.includes("tcp_connect_v9")`, 3000, "F8 to reach the catalog error");
  await key("M", 2 | 8);
  await waitFor(`document.querySelector(".cm-panel-lint")`, 3000, "the list of findings");
  const items = await ev(`return document.querySelectorAll(".cm-panel-lint li").length;`);
  await key("Escape");
  await waitFor(`!document.querySelector(".cm-panel-lint")`, 3000, "the list to close");
  return items + " finding(s) listed";
});

await step("Ctrl+Enter in the editor checks without inserting a line", async () => {
  const before = await ev(`return window.__studio.text;`);
  await ev(`document.querySelector(".cm-content").focus(); return 1;`);
  await key("Enter", 2);
  await sleep(400);
  const after = await ev(`return window.__studio.text;`);
  assert(before === after, "Ctrl+Enter changed the text");
  await waitFor(`document.getElementById("toast").textContent.startsWith("Checked")`, 5000, "the Checked toast");
});

await step("blast radius, severity and the kprobe_multi, audit and scope fixes", async () => {
  await load(await example("block writes to all of /etc, node-wide"));
  let a = await analysis();
  const sev = a.diagnostics.filter(d => d.layer === "lint" || d.layer === "advice").map(d => `${d.severity}:${d.code}`);
  assert(sev.some(s => s.startsWith("high:U_BROAD")), "no high blast-radius finding: " + sev);
  assert(sev.includes("medium:OVERRIDE_KPROBE_MULTI"), "no kprobe_multi advice: " + sev);
  const finds = await ev(`return document.querySelectorAll("#check-out .finds li").length;`);
  assert(finds >= 2, "findings shown: " + finds);
  await fix("kprobe_multi", "disable-kprobe-multi");
  a = await analysis();
  assert(!a.diagnostics.some(d => d.code === "OVERRIDE_KPROBE_MULTI"), "advice still there");
  assert(a.notes.length && a.valid, "kprobe_multi note or validity missing");
  await fix("audit", "Post");
  a = await analysis();
  assert(a.facts.enforces.length === 0, "still enforces: " + a.facts.enforces);
  await setValue("#scope-ns", "prod");
  await click('input[name="scope-mode"][value="namespace"]');
  await ev(`document.querySelector('[data-form="scope"]').requestSubmit(); return 1;`);
  await waitFor(`document.getElementById("dlg-fix").open`, 20000, "the scope dialog");
  await click("#fix-apply");
  await settle();
  a = await analysis();
  assert(a.facts.kind === "TracingPolicyNamespaced" && a.facts.namespace === "prod", JSON.stringify(a.facts));
  assert(a.lint_ok, "lint still fails after scoping: " + a.diagnostics.map(d => d.code));
  return "now: " + (await text("#verdict-chip"));
});

await step("a fix is one undo step (Ctrl+Z)", async () => {
  await load(await example("kill execs in kube-system"));
  const loaded = await ev(`return window.__studio.text;`);
  await fix("audit", "Post");
  const fixed = await ev(`return window.__studio.text;`);
  assert(fixed !== loaded, "fix did not change the text");
  await ev(`document.querySelector(".cm-content").focus(); return 1;`);
  await key("z", 2);
  await sleep(200);
  const back = await ev(`return window.__studio.text;`);
  assert(back === loaded, "Ctrl+Z gave: " + JSON.stringify(back.slice(0, 300)));
  return "";
});

await step("namespaced and quote fixes", async () => {
  const start = await ev(`const xs = await (await fetch("py/examples.json")).json(); return 1;`);
  await ev(`const s = document.getElementById("example-pick"); s.value = "start"; document.getElementById("example-load").click(); return 1;`);
  await settle();
  const dropped = (await ev(`return window.__studio.text;`)).replace(/^(  name: .*)$/m, "$1\n  namespace: prod");
  await load(dropped);
  let a = await analysis();
  const has = a.fixes.map(f => f.id);
  assert(has.includes("namespaced"), "no namespaced fix offered: " + has + " / " + a.diagnostics.map(d => d.message).join(" | "));
  await fix("namespaced", "TracingPolicyNamespaced");
  a = await analysis();
  assert(a.facts.kind === "TracingPolicyNamespaced" && a.layers[0].ok && a.facts.namespace === "prod", JSON.stringify(a.facts));
  const yes = (await ev(`return window.__studio.text;`)).replace('app: "web"', "app: web\n      on: yes");
  await load(yes);
  a = await analysis();
  assert(a.diagnostics.some(d => d.code.startsWith("UNQUOTED_")), "no unquoted advice: " + a.diagnostics.map(d => d.code));
  await fix("quote", '"on": "yes"');
  a = await analysis();
  assert(!a.diagnostics.some(d => d.code.startsWith("UNQUOTED_")), "still unquoted");
  return a.facts.scope;
});

await step("request check flags enforcement nobody asked for", async () => {
  await click("#example-pick");
  await ev(`const s = document.getElementById("example-pick"); s.value = "start"; return 1;`);
  await click("#example-load");
  await settle();
  await setValue("#request", "alert me when anything in app=web connects to 10.20.0.0/16 on port 5432, do not block it");
  await click("#guard-btn");
  await waitFor(`window.__studio.guard && window.__studio.guard.status`, 30000, "the guard");
  const g = await ev(`return window.__studio.guard;`);
  assert(g.status === "flag", "status " + g.status);
  const shown = await text("#guard-out");
  assert(/What the policy does instead/.test(shown) && /10\.20\.0\.0\/16/.test(shown), shown.slice(0, 300));
  const sel = await ev(`return document.getElementById("t-request").getAttribute("aria-selected");`);
  assert(sel === "true", "Request tab not shown");
  await shot("03-guard-flag");
  return g.codes.join(", ");
});

await step("replay: sample events and custom events with verdicts and reasons", async () => {
  await click("#t-replay");
  const rows = await ev(`return document.querySelectorAll("#replay-out tbody tr").length;`);
  assert(rows > 0, "no sample rows");
  await ev(`const t = document.getElementById("ev-t"); t.value = "connect"; t.dispatchEvent(new Event("change", {bubbles: true})); return 1;`);
  await setValue("#ev-process", "/usr/bin/psql");
  await setValue("#ev-addr", "10.20.3.4");
  await setValue("#ev-port", "5432");
  await setValue("#ev-labels", "app=web");
  await setValue("#ev-ns", "prod");
  await click("#ev-add");
  await waitFor(`document.querySelector("#custom-out tbody tr")`, 20000, "the custom row");
  await setValue("#ev-labels", "app=api");
  await click("#ev-add");
  await setValue("#ev-addr", "db.internal");
  await click("#ev-add");
  await waitFor(`document.querySelectorAll("#custom-out tbody tr").length === 3`, 20000, "three custom rows");
  const cells = await ev(`return [...document.querySelectorAll("#custom-out tbody tr")].map(r => r.textContent);`);
  assert(/block/.test(cells[0]) && /matches/.test(cells[0]), cells[0]);
  assert(/ignored/.test(cells[1]) && /Out of scope|pod/.test(cells[1]), cells[1]);
  assert(/not an IP address/.test(cells[2]), cells[2]);
  const saved = await ev(`return JSON.parse(localStorage.getItem("tetrascribe.studio.events.v1")).length;`);
  assert(saved === 3, "custom events not saved: " + saved);
  await shot("04-replay");
  return cells.map(c => c.slice(0, 90)).join(" || ");
});

await step("behavioural diff: audit to kill is escalated", async () => {
  const kill = await ev(`return window.__studio.text;`);
  const audit = kill.replace("action: Sigkill", "action: Post");
  await click("#t-diff");
  await setValue("#diff-other", audit);
  await click("#diff-run");
  await waitFor(`document.querySelector("#diff-out .class")`, 60000, "the diff");
  const k = await ev(`return document.querySelector("#diff-out .class").dataset.k;`);
  assert(k === "escalated", "classification " + k);
  const ex = await ev(`return document.querySelectorAll("#diff-out tbody tr").length;`);
  assert(ex > 3, "few rows: " + ex);
  await shot("05-diff");
  return k;
});

await step("generate: no server explains llama-server; with a server it streams, then checks", async () => {
  await click("#t-generate");
  const how = await text("#gen-endpoint");
  assert(/No model server is set/.test(how) && /llama-server -m/.test(how), how.slice(0, 200));
  assert(await ev(`return document.getElementById("gen-run").disabled;`), "Generate enabled with no server");
  if (!modelApi) return "no model server given: skipped the generation";
  await ev(`document.getElementById("gen-settings").open = true; return 1;`);
  await setValue("#set-api", modelApi);
  await click("#set-save");
  await click("#set-test");
  await waitFor(`/The server answers/.test(document.getElementById("set-out").textContent)`, 15000, "the connection test");
  await setValue("#request", "alert when anything in app=web reads /etc/shadow");
  await click("#gen-run");
  await waitFor(`/Request check/.test(document.getElementById("gen-out").textContent)`, 240000, "the generated policy to be checked");
  const out = await text("#gen-out");
  const t = await ev(`return window.__studio.text;`);
  assert(/\/etc\/shadow/.test(t), "editor text: " + t.slice(0, 200));
  assert(await ev(`return getComputedStyle(document.getElementById("gen-stop")).display === "none";`), "Stop still shown after the answer");
  const a = await analysis();
  assert(a.valid && a.readback, "the answer was not checked");
  await shot("06-generated");
  return out.slice(0, 160);
});

await step("cookbook search by technique, load a recipe", async () => {
  await click("#t-cookbook");
  await setValue("#cb-search", "T1552");
  await sleep(300);
  const n = await ev(`return document.querySelectorAll("#cb-out .recipe").length;`);
  const all = await ev(`return [...document.querySelectorAll("#cb-out .recipe")].every(r => r.textContent.includes("T1552"));`);
  assert(n > 0 && all, `${n} recipes, all T1552: ${all}`);
  await ev(`const s = document.getElementById("cb-tactic"); s.value = "Exfiltration"; s.dispatchEvent(new Event("change")); return 1;`);
  await setValue("#cb-search", "");
  await sleep(300);
  const ex = await text("#cb-count");
  await click('#cb-out [data-act="cb-load"]');
  await settle();
  const a = await analysis();
  assert(a.valid && a.lint_ok, "recipe does not pass");
  await shot("07-cookbook");
  return `${n} recipes for T1552; Exfiltration: ${ex}`;
});

await step("coverage of all 36 audit recipes", async () => {
  await click("#t-coverage");
  await click("#cov-clear");
  await click("#cov-add-cookbook");
  await waitFor(`window.__studio.coverage && window.__studio.coverage.policies.length === 36`, 90000, "coverage");
  const c = await ev(`return window.__studio.coverage;`);
  const st = Object.values(c.techniques).map(t => t.status);
  const covered = st.filter(s => s === "covered").length;
  assert(covered === st.length, `${covered} of ${st.length} covered`);
  assert((await text("#cov-rule")).includes("reacts"), "rule text missing");
  await shot("08-coverage");
  return `${covered} of ${st.length} techniques covered`;
});

await step("share link round trip, history and bundle", async () => {
  await click("#example-load").catch(() => null);
  const want = await ev(`return window.__studio.text;`);
  await setValue("#request", "share me");
  await click("#share-btn");
  await waitFor(`document.getElementById("dlg-share").open && document.getElementById("share-url").value.includes("#s=")`, 10000, "the share link");
  const link = await ev(`return document.getElementById("share-url").value;`);
  await click('#dlg-share button[value="close"]');
  const hist = await ev(`return JSON.parse(localStorage.getItem("tetrascribe.studio.history.v1") || "[]").length;`);
  assert(hist >= 2, "history entries: " + hist);
  await click("#bundle-btn");
  await waitFor(`/checked/.test(document.getElementById("bundle-out").textContent)`, 60000, "the bundle checks");
  const items = await ev(`return document.querySelectorAll("#bundle-items input").length;`);
  await click('#dlg-bundle button[value="close"]');
  await ev(`location.href = ${JSON.stringify("about:blank")}; return 1;`).catch(() => null);
  await open(link);
  await settle();
  const got = await ev(`return [window.__studio.text, document.getElementById("request").value, document.getElementById("example-note").textContent];`);
  assert(got[0] === want && got[1] === "share me", "shared text differs");
  return `${link.length} characters; ${hist} history entries; ${items} bundle items; note: ${got[2]}`;
});

await step("keyboard: shortcuts, tabs, help dialog", async () => {
  await ev(`document.activeElement && document.activeElement.blur(); return 1;`);
  await key("3");
  assert((await ev(`return document.activeElement.id;`)) === "t-replay", "3 did not open Replay");
  await key("ArrowRight");
  assert((await ev(`return document.activeElement.id + document.getElementById("p-diff").hidden;`)) === "t-difffalse", "ArrowRight");
  await key("End");
  assert((await ev(`return document.activeElement.id;`)) === "t-coverage", "End");
  await key("?");
  await waitFor(`document.getElementById("dlg-help").open`, 3000, "help");
  await shot("09-help");
  await key("Escape");
  await waitFor(`!document.getElementById("dlg-help").open`, 3000, "help to close");
  assert((await ev(`return document.activeElement.id;`)) === "t-coverage", "focus not restored after the dialog: " + await ev(`return document.activeElement.id;`));
  await key("e");
  assert(await ev(`return document.activeElement.classList.contains("cm-content");`), "e did not focus the editor");
  await key("Escape");
  await key("Tab");
  const left = await ev(`return !document.activeElement.classList.contains("cm-content");`);
  assert(left, "Esc then Tab did not leave the editor");
  return "";
});

await step("themes and 390 px width", async () => {
  await click("#theme-btn");
  assert((await ev(`return document.documentElement.dataset.theme;`)) === "light", "light");
  await click("#theme-btn");
  assert((await ev(`return document.documentElement.dataset.theme;`)) === "dark", "dark");
  await click("#t-check");
  await shot("10-dark-1280");
  await click("#theme-btn");
  assert((await ev(`return document.documentElement.dataset.theme || "system";`)) === "system", "system");
  await viewport(390, 844, "dark");
  await sleep(400);
  const widths = await ev(`return [document.documentElement.scrollWidth, document.documentElement.clientWidth, [...document.querySelectorAll("body *")].filter(e => { const r = e.getBoundingClientRect(); return r.right > document.documentElement.clientWidth + 1 && getComputedStyle(e).position !== "fixed" && !e.closest(".scroll, .cm-editor, pre, .patch, dialog, .sr"); }).slice(0, 5).map(e => e.tagName + "." + e.className + "#" + e.id)];`);
  await shot("11-390-dark");
  for (const t of ["replay", "diff", "cookbook", "coverage"]) { await click("#t-" + t); await sleep(150); await shot("12-390-" + t); }
  await viewport(390, 844, "light");
  await click("#t-check");
  await shot("13-390-light");
  const w2 = await ev(`return document.documentElement.scrollWidth;`);
  assert(widths[0] <= widths[1] && w2 <= 390, `scrollWidth ${widths[0]} > ${widths[1]}: ${widths[2]}`);
  await viewport(1280, 900);
  return `scrollWidth ${widths[0]} at 390`;
});

console.log(JSON.stringify({results, problems}, null, 1));
await send("Target.closeTarget", {targetId}).catch(() => {});
ws.close();
process.exit(results.every(r => r.ok) ? 0 : 1);
'''
