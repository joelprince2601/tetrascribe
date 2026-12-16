"""The command-line and automation toolkit: explain, coverage, pack, from-logs, watch, toolbox, the REST API, the
pre-commit hooks, the Docker image's dependency list and the kubectl plugin."""
from __future__ import annotations

import copy
import importlib.util
import io
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from tetrascribe import ci, coverage, explain, logs, pack, toolbox, watch
from tetrascribe.verify import verify_text
from tetrascribe.verify.simulate import verdict

ROOT = Path(__file__).resolve().parents[1]
COOKBOOK = ROOT / "cookbook"
UPSTREAM = ROOT / "third_party" / "tetragon" / "examples" / "tracingpolicy"
PLUGIN = ROOT / "plugins" / "kubectl-tetrascribe"
DASHES = ("\u2014", "\u2013")
# The REST API needs the "api" extra (FastAPI) and httpx for its test client. Only the tests that use it skip without
# them: a module-level importorskip would skip every test in this file, explain, coverage and pack included.
def _installed(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


needs_api = pytest.mark.skipif(not (_installed("fastapi") and _installed("httpx")),
                               reason="the api extra (FastAPI) or httpx is not installed")
# A few tests read upstream examples that are not vendored: they need the pinned clone (third_party/PINNED.md)
needs_clone = pytest.mark.skipif(not UPSTREAM.is_dir(), reason="full Tetragon clone not present (third_party/PINNED.md)")

SERVER_FIELDS = {"uid": "0b6c", "resourceVersion": "4711", "generation": 2, "creationTimestamp": "2026-12-01T00:00:00Z",
                 "managedFields": [{"manager": "kubectl-client-side-apply", "operation": "Update"}]}


def cb(name: str) -> str:
    return (COOKBOOK / name).read_text(encoding="utf-8")


def with_options(text: str, **opts: str) -> str:
    doc = yaml.safe_load(text)
    doc["spec"]["options"] = [{"name": k.replace("_", "-"), "value": v} for k, v in opts.items()]
    return yaml.safe_dump(doc, sort_keys=False)


def as_live(text: str, namespace: str | None = None) -> dict:
    """A cookbook policy as kubectl get -o yaml shows it: server fields, the last-applied annotation and status."""
    doc = yaml.safe_load(text)
    doc["metadata"].update(copy.deepcopy(SERVER_FIELDS))
    doc["metadata"]["annotations"] = {"kubectl.kubernetes.io/last-applied-configuration": "{}"}
    if namespace:
        doc["kind"] = "TracingPolicyNamespaced"
        doc["metadata"]["namespace"] = namespace
    doc["status"] = {"state": "enabled"}
    return doc


def live_list(*docs: dict) -> str:
    return yaml.safe_dump({"apiVersion": "v1", "kind": "List", "items": list(docs), "metadata": {"resourceVersion": ""}},
                          sort_keys=False)


@pytest.fixture(scope="module")
def index():
    return coverage.load_index(COOKBOOK)


# ---------------------------------------------------------------- explain

def test_explain_override_on_security_hook_without_option_needs_review():
    rep = explain.explain_text(cb("shadow-file-read.enforce.yaml"), label="shadow")
    (p,) = rep["policies"]
    assert p["verdict"] == "review" and rep["exit_code"] == 1
    assert p["risk"]["enforces"] is True
    blockers = [x["text"] for x in p["risk"]["load"] if x["level"] == "blocker"]
    assert blockers and "disable-kprobe-multi" in blockers[0]
    assert all(p["layers"][k]["ok"] for k in ("syntax", "schema", "catalog", "lint"))


def test_explain_sets_options_aside_and_accepts_the_kprobe_multi_option():
    text = with_options(cb("shadow-file-read.enforce.yaml"), disable_kprobe_multi="1")
    assert not verify_text(text).catalog_ok  # the verifier alone rejects spec.options
    (p,) = explain.explain_text(text)["policies"]
    assert p["verdict"] == "ok"
    assert p["options_set_aside"] == [{"name": "disable-kprobe-multi", "value": "1"}]
    assert [x["level"] for x in p["risk"]["load"]][0] == "ok"
    assert any("set aside" in x["text"] for x in p["risk"]["load"])


@pytest.mark.parametrize("value, disabled", [("1", True), ("true", True), ("TRUE", True), ("0", False), ("yes", False)])
def test_kprobe_multi_option_reads_values_like_go_parsebool(value, disabled):
    doc = {"spec": {"options": [{"name": "disable-kprobe-multi", "value": value}]}}
    assert explain.kprobe_multi_disabled(doc) is disabled


def test_explain_monitor_mode_does_not_enforce():
    text = with_options(cb("shadow-file-read.enforce.yaml"), disable_kprobe_multi="1", policy_mode="monitor")
    (p,) = explain.explain_text(text)["policies"]
    assert p["risk"]["enforcing_actions_written"] is True
    assert p["risk"]["monitor_mode"] is True and p["risk"]["enforces"] is False
    assert any("monitor" in x for x in p["risk"]["blast_radius"])


def test_explain_live_list_drops_server_fields_and_explains_each_policy():
    enforce = yaml.safe_load(with_options(cb("shadow-file-read.enforce.yaml"), disable_kprobe_multi="1"))
    text = live_list(as_live(yaml.safe_dump(enforce), "prod"), as_live(cb("cloud-metadata-access.audit.yaml")))
    rep = explain.explain_text(text, live=True, label="cluster")
    assert [p["verdict"] for p in rep["policies"]] == ["ok", "ok"]
    assert [p["kind"] for p in rep["policies"]] == ["TracingPolicyNamespaced", "TracingPolicy"]
    removed = rep["policies"][0]["server_fields_removed"]
    for field in ("status", "metadata.uid", "metadata.managedFields", "metadata.resourceVersion"):
        assert any(field in r for r in removed), (field, removed)
    assert rep["exit_code"] == 0


def test_explain_live_single_object_without_live_flag_fails_syntax():
    doc = as_live(cb("cloud-metadata-access.audit.yaml"))
    (p,) = explain.explain_text(yaml.safe_dump(doc))["policies"]
    assert p["verdict"] == "do-not-apply"
    (q,) = explain.explain_text(yaml.safe_dump(doc), live=True)["policies"]
    assert q["verdict"] == "ok"


def test_explain_refusal_is_not_an_error():
    rep = explain.explain_text("# CANNOT_GENERATE: the request names no event Tetragon can see")
    (p,) = rep["policies"]
    assert p["verdict"] == "refusal" and rep["exit_code"] == 0
    assert p["reason"] == "the request names no event Tetragon can see"


def test_explain_multi_document_skips_other_kinds():
    text = cb("cron-write.audit.yaml") + "\n---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\n---\n" + \
        cb("netcat-exec.enforce.yaml")
    rep = explain.explain_text(text, label="multi.yaml")
    assert [p["name"] for p in rep["policies"]] == ["cron-write-audit", "netcat-exec-enforce"]
    assert any("ConfigMap" in s for s in rep["skipped"])
    assert rep["policies"][0]["verdict"] == "ok"


@needs_clone
def test_explain_upstream_lsm_policy_is_not_modeled_and_strict_fails_it(capsys):
    path = UPSTREAM / "lsm_file_open.yaml"
    (p,) = explain.explain_text(path.read_text(encoding="utf-8"))["policies"]
    assert p["verdict"] == "not-modeled"
    assert p["layers"]["lint"]["ok"] is None  # not run, not passed
    assert explain.main([str(path)]) == 0
    assert explain.main([str(path), "--strict"]) == 1
    assert "NOT MODELED" in capsys.readouterr().out


def test_explain_request_guard_catches_lost_enforcement():
    (p,) = explain.explain_text(cb("web-server-spawns-shell.audit.yaml"), request="Kill any shell that nginx starts")["policies"]
    assert p["guard"]["status"] == "flag"
    assert "ENFORCE_LOST" in p["guard"]["codes"]
    assert p["verdict"] == "review"


def test_explain_broken_yaml_is_do_not_apply():
    (p,) = explain.explain_text("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: x}\nspec: [")["policies"]
    assert p["verdict"] == "do-not-apply"


def test_explain_main_formats_and_exit_codes(tmp_path, capsys):
    f = COOKBOOK / "web-server-spawns-shell.audit.yaml"
    assert explain.main([str(f), "--format", "json"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["schema_version"] == explain.SCHEMA_VERSION and rep["policies"][0]["verdict"] == "ok"
    assert rep["policies"][0]["readback"]

    assert explain.main([str(f), "-o", "markdown", "--request", "Alert when nginx starts a shell"]) == 0
    md = capsys.readouterr().out
    assert md.startswith("#") and "| " in md

    req = tmp_path / "req.txt"
    req.write_text("Kill any shell that nginx starts", encoding="utf-8")
    assert explain.main([str(f), "--request", f"@{req}"]) == 1
    text = capsys.readouterr().out
    for s in (md, text):
        assert not any(d in s for d in DASHES)

    assert explain.main([str(tmp_path / "missing.yaml")]) == 2
    assert "tetrascribe-explain:" in capsys.readouterr().err


def test_only_match_neutral_options_are_set_aside():
    plain = cb("shadow-file-read.enforce.yaml")
    assert explain.without_match_neutral_options(plain) == (plain, [])
    text, opts = explain.without_match_neutral_options(with_options(plain, disable_kprobe_multi="1"))
    assert opts == [{"name": "disable-kprobe-multi", "value": "1"}]
    assert "options" not in yaml.safe_load(text)["spec"] and verify_text(text).valid
    with pytest.raises(ValueError, match="policy-mode"):
        explain.without_match_neutral_options(with_options(plain, disable_kprobe_multi="1", policy_mode="monitor"))
    assert explain.without_match_neutral_options("spec: [")[0] == "spec: ["


def test_explain_read_text_refuses_large_input(tmp_path):
    big = tmp_path / "big.yaml"
    big.write_bytes(b"#" * (explain.MAX_INPUT_BYTES + 1))
    with pytest.raises(explain.InputError):
        explain.read_text(str(big))


# ---------------------------------------------------------------- coverage

def test_row_event_rebuilds_every_cookbook_replay_row(index):
    """The matching rule rests on rebuilding the cookbook's events from index.json: each must get its recorded verdict."""
    checked = outside = 0
    for r in index["recipes"]:
        for name, v in r["variants"].items():
            doc = yaml.safe_load((COOKBOOK / v["file"]).read_text(encoding="utf-8"))
            for row in v["replay"]:
                ev = coverage.row_event(row)
                if row.get("note", "").endswith("in a workload outside the policy's scope"):
                    ev.update(namespace="staging", pod_labels={"app": "api"})  # where scripts/build_cookbook.py moves it
                    outside += 1
                assert verdict(doc, ev) == row["verdict"], (r["id"], name, row)
                checked += 1
    assert checked == sum(len(v["replay"]) for r in index["recipes"] for v in r["variants"].values())
    assert outside == sum("enforce" in r["variants"] for r in index["recipes"])


def test_cookbook_covers_every_technique_it_lists(index):
    rep = coverage.coverage([str(COOKBOOK)])
    s = rep["summary"]
    assert s["techniques"] == len(index["attack"]["techniques"])
    assert s["covered"] == s["techniques"] and s["uncovered"] == 0
    assert s["policies_counted"] == s["policies"] == sum(len(r["variants"]) for r in index["recipes"])
    assert {t["tactic"] for t in rep["tactics"]} >= {r["tactic"] for r in index["recipes"]}


def test_audit_detects_and_enforce_blocks(index):
    def statuses(name):
        rep = coverage.coverage_from_texts([(name, cb(name))], index)
        return {row["id"]: row["status"] for t in rep["tactics"] for row in t["techniques"]}

    audit = statuses("web-server-spawns-shell.audit.yaml")
    enforce = statuses("web-server-spawns-shell.enforce.yaml")
    assert audit["T1059.004"] == audit["T1505.003"] == "detected"
    assert enforce["T1059.004"] == enforce["T1505.003"] == "blocked"
    assert {k for k, v in audit.items() if v != "uncovered"} == {"T1059.004", "T1505.003"}


def test_policy_that_misses_some_attack_events_is_partial(index):
    doc = yaml.safe_load(cb("shadow-file-read.audit.yaml"))
    sel = doc["spec"]["kprobes"][0]["selectors"][0]
    sel["matchArgs"][0]["values"] = ["/etc/shadow"]  # the cookbook's second attack reads /etc/shadow-
    rep = coverage.coverage_from_texts([("narrow.yaml", yaml.safe_dump(doc))], index)
    (pol,) = rep["policies"]
    m = next(m for m in pol["matches"] if m["recipe"] == "shadow-file-read")
    assert m["status"] == "partial" and m["fired"] == 1 and m["of"] == 2
    statuses = {row["id"]: row["status"] for t in rep["tactics"] for row in t["techniques"]}
    assert statuses["T1003.008"] == "partial"


def test_declared_annotation_counts_below_tested_and_unknown_ids_are_listed(index):
    doc = yaml.safe_load(cb("cron-write.audit.yaml"))
    doc["metadata"]["annotations"] = {coverage.ANNOTATION: "T1611, T9999.001"}
    rep = coverage.coverage_from_texts([("declared.yaml", yaml.safe_dump(doc))], index)
    (pol,) = rep["policies"]
    assert pol["declared"] == ["T1611"] and pol["declared_unknown"] == ["T9999.001"]
    statuses = {row["id"]: row["status"] for t in rep["tactics"] for row in t["techniques"]}
    assert statuses["T1611"] == "declared"
    assert statuses["T1053.003"] == "detected"  # the tested match is still there


@needs_clone
def test_policies_that_fail_the_verifier_are_not_counted(index):
    rep = coverage.coverage_from_texts([("killer.yaml", (UPSTREAM / "killer.yaml").read_text(encoding="utf-8")),
                                        ("notes.yaml", "a: 1\n")], index)
    (pol,) = rep["policies"]
    assert pol["counted"] is False and "hook catalog" in pol["why_not"]
    assert rep["summary"]["covered"] == 0
    assert any("notes.yaml" in s for s in rep["skipped"])


def test_coverage_html_is_self_contained_and_escaped(index):
    rep = coverage.coverage_from_texts([("<b>x</b>.yaml", cb("web-server-spawns-shell.enforce.yaml"))], index)
    page = coverage.to_html(rep)
    assert page.startswith("<!DOCTYPE html>")
    assert "<script" not in page and "<link" not in page and "@import" not in page
    assert "<b>x</b>" not in page and "&lt;b&gt;x&lt;/b&gt;" in page
    assert "prefers-color-scheme:dark" in page and 'data-theme="dark"' in page
    for status in coverage.STATUSES:
        assert status in page
    assert "<table" in page and "<thead" in page  # the table view of the same data
    assert not any(d in page for d in DASHES)


def test_coverage_main_writes_files_and_gates_on_min_covered(tmp_path, capsys):
    out = tmp_path / "cov" / "report.html"
    f = str(COOKBOOK / "web-server-spawns-shell.audit.yaml")
    assert coverage.main([f, "--format", "html", "--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert "2 of" in capsys.readouterr().err
    assert coverage.main([f, "--min-covered", "2", "-o", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["covered"] == 2
    assert coverage.main([f, "--min-covered", "3"]) == 1
    assert coverage.main([f, "--cookbook", str(tmp_path / "nope")]) == 2
    assert "has no index.json" in capsys.readouterr().err
    md = tmp_path / "c.md"
    assert coverage.main([f, "-o", "markdown", "--out", str(md)]) == 0
    assert "T1059.004" in md.read_text(encoding="utf-8")


def test_cookbook_dir_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv(coverage.COOKBOOK_ENV, str(COOKBOOK))
    assert coverage.cookbook_dir() == COOKBOOK
    monkeypatch.setenv(coverage.COOKBOOK_ENV, str(tmp_path))
    with pytest.raises(coverage.CookbookError, match="TETRASCRIBE_COOKBOOK"):
        coverage.load_index()  # a named folder is never swapped for another cookbook
    monkeypatch.delenv(coverage.COOKBOOK_ENV)
    assert coverage.cookbook_dir() == COOKBOOK


# ---------------------------------------------------------------- pack

def test_pack_selection_rules(index):
    ids = lambda rs: [r["id"] for r in rs]  # noqa: E731
    sub = ids(pack.select(index, techniques=["T1552"]))
    assert sub and all(any(t == "T1552" or t.startswith("T1552.") for t in r["techniques"])
                       for r in index["recipes"] if r["id"] in sub)
    assert ids(pack.select(index, tactics=["Credential Access"])) == ids(pack.select(index, tactics=["credential-access"]))
    both = ids(pack.select(index, tactics=["credential-access"], tag=["network"]))
    assert set(both) <= set(ids(pack.select(index, tag=["network"])))
    assert set(both) <= set(ids(pack.select(index, tactics=["credential-access"])))
    assert ids(pack.select(index, recipes=["netcat-exec", "cron-write"])) == \
        [r["id"] for r in index["recipes"] if r["id"] in ("netcat-exec", "cron-write")]
    with pytest.raises(pack.PackError):
        pack.select(index, recipes=["no-such-recipe"])
    with pytest.raises(pack.PackError):
        pack.select(index)


def test_pack_enforce_needs_a_scope_and_stays_out_of_kube_system(index):
    chosen = pack.select(index, recipes=["netcat-exec"])
    with pytest.raises(pack.PackError, match="needs a scope"):
        pack.build_pack(index, chosen, "enforce", None, {})
    with pytest.raises(pack.PackError, match="kube-system"):
        pack.build_pack(index, chosen, "enforce", "kube-system", {})
    with pytest.raises(pack.PackError):
        pack.build_pack(index, chosen, "audit", "Not_A_Namespace", {})
    with pytest.raises(pack.PackError):
        pack.parse_labels(["app"])


def test_pack_puts_policies_in_the_given_scope_and_checks_them(index):
    chosen = pack.select(index, tactics=["credential-access"])
    p = pack.build_pack(index, chosen, "enforce", "payments", {})
    assert p["ok"] and p["policies"]
    assert {s["recipe"] for s in p["skipped"]} == {r["id"] for r in chosen if "enforce" not in r["variants"]}
    for e in p["policies"]:
        doc = yaml.safe_load(e["text"])
        assert doc["kind"] == "TracingPolicyNamespaced" and doc["metadata"]["namespace"] == "payments"
        assert "podSelector" not in doc["spec"]
        assert any(c.startswith("replay: the first attack event outside the scope") for c in e["checks"])
        r, _, _ = explain.verify_set_aside(e["text"])
        assert r.valid and r.lint_ok
        recipe = next(x for x in index["recipes"] if x["id"] == e["recipe"])
        override_security = recipe["hook"].startswith("security_") and e["action"] == "Override"
        assert e["kprobe_multi_option"] is override_security
        assert (doc["spec"].get("options") == [{"name": "disable-kprobe-multi", "value": "1"}]) is override_security
        (rep,) = explain.explain_text(e["text"])["policies"]
        assert rep["verdict"] == "ok", (e["file"], rep["risk"]["load"])


def test_pack_label_scope_and_per_workload_recipes(index):
    chosen = pack.select(index, recipes=["single-binary-allowlist", "netcat-exec"])
    only_ns = pack.build_pack(index, chosen, "audit", "shop", {})
    assert [s["recipe"] for s in only_ns["skipped"]] == ["single-binary-allowlist"]
    labeled = pack.build_pack(index, chosen, "enforce", None, {"app": "checkout"})
    assert labeled["ok"] and len(labeled["policies"]) == 2
    for e in labeled["policies"]:
        doc = yaml.safe_load(e["text"])
        assert doc["kind"] == "TracingPolicy"
        assert doc["spec"]["podSelector"] == {"matchLabels": {"app": "checkout"}}


def test_pack_without_kprobe_option_and_with_a_bad_prefix(index):
    chosen = pack.select(index, recipes=["shadow-file-read"])
    p = pack.build_pack(index, chosen, "enforce", "prod", {}, kprobe_multi_option=False)
    assert "options" not in yaml.safe_load(p["policies"][0]["text"])["spec"]
    bad = pack.build_pack(index, chosen, "audit", None, {}, name_prefix="x" * 60)
    assert not bad["ok"] and "DNS-1123" in bad["policies"][0]["problems"][0]


def test_pack_writes_a_folder_that_tetrascribe_ci_accepts(index, tmp_path):
    chosen = pack.select(index, recipes=["netcat-exec", "cloud-metadata-access", "cron-write"])
    p = pack.build_pack(index, chosen, "enforce", "shop", {"app": "checkout"})
    out = tmp_path / "pack"
    written = pack.write_pack(p, out, "Selection: test.")
    names = sorted(w.name for w in written)
    assert names == sorted([e["file"] for e in p["policies"]] + ["kustomization.yaml", "README.md", "pack.json"])
    kust = yaml.safe_load((out / "kustomization.yaml").read_text(encoding="utf-8"))
    assert kust["kind"] == "Kustomization" and "namespace" not in kust
    assert kust["resources"] == [e["file"] for e in p["policies"]]
    assert "text" not in json.loads((out / "pack.json").read_text(encoding="utf-8"))["policies"][0]
    with pytest.raises(pack.PackError, match="not empty"):
        pack.write_pack(p, out, "again")
    pack.write_pack(p, out, "again", force=True)
    assert ci.main(["--root", str(out), "--fail-on", "warning"]) == 0


def test_pack_main(tmp_path, capsys):
    assert pack.main(["--list"]) == 0
    assert "netcat-exec" in capsys.readouterr().out
    assert pack.main(["--recipe", "netcat-exec", "--variant", "enforce"]) == 2
    assert "needs a scope" in capsys.readouterr().err
    assert pack.main(["--tag", "no-such-tag"]) == 2
    capsys.readouterr()
    assert pack.main(["--technique", "T1059", "--stdout", "-n", "web"]) == 0
    docs = [d for d in yaml.safe_load_all(capsys.readouterr().out) if d]
    assert docs and all(d["metadata"]["namespace"] == "web" for d in docs)
    assert pack.main(["--recipe", "netcat-exec", "--name-prefix", "y" * 60, "--out", str(tmp_path / "p")]) == 1
    assert not (tmp_path / "p").exists()
    capsys.readouterr()
    assert pack.main(["--recipe", "netcat-exec", "--json", "--out", str(tmp_path / "q")]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert len(rep["written"]) == 4 and (tmp_path / "q" / "kustomization.yaml").is_file()


# ---------------------------------------------------------------- from-logs

def _proc(binary: str, args: str = "", ns: str | None = "shop", labels: dict | None = None) -> dict:
    p = {"exec_id": "a2luZDoxMjM0", "pid": 4242, "uid": 0, "cwd": "/", "binary": binary, "arguments": args,
         "flags": "execve rootcwd", "start_time": "2026-12-16T09:30:00Z"}
    if ns:
        p["pod"] = {"namespace": ns, "name": "checkout-7d9f8b6c5-x2x9q", "container": {"name": "web"},
                    "pod_labels": labels or {"app": "checkout", "pod-template-hash": "7d9f8b6c5"}, "workload": "checkout"}
    return p


def _kprobe(binary: str, fn: str, args: list, t: str, ns: str | None = "shop") -> dict:
    return {"process_kprobe": {"process": _proc(binary, ns=ns), "parent": _proc("/bin/sh", ns=ns), "function_name": fn,
                               "args": args, "action": "KPROBE_ACTION_POST", "policy_name": "watch"},
            "node_name": "kind-worker", "time": t}


def _exec(binary: str, args: str, parent: str, t: str) -> dict:
    return {"process_exec": {"process": _proc(binary, args), "parent": _proc(parent)}, "node_name": "kind-worker", "time": t}


def tetragon_events() -> list[dict]:
    """Events in the shapes tetra getevents -o json prints (field names as in Tetragon's events.md and the kernel loop)."""
    shadow = [{"file_arg": {"path": "/etc/shadow", "permission": "-rw-r-----"}}, {"int_arg": 4}]
    return [
        _exec("/bin/sh", '-c "cat /etc/shadow | base64"', "/usr/local/bin/app", "2026-12-16T09:30:01.100Z"),
        _exec("/usr/bin/cat", "/etc/shadow", "/bin/sh", "2026-12-16T09:30:01.200Z"),
        _kprobe("/usr/bin/cat", "security_file_permission", shadow, "2026-12-16T09:30:01.210Z"),
        _kprobe("/usr/bin/cat", "security_file_permission", shadow, "2026-12-16T09:30:01.211123456Z"),
        # printed after the others but earlier in time
        _kprobe("/usr/local/bin/app", "tcp_connect", [{"sock_arg": {"family": "AF_INET", "type": "SOCK_STREAM",
                "protocol": "IPPROTO_TCP", "saddr": "10.244.1.7", "daddr": "10.96.0.10", "sport": 41234, "dport": 53}}],
                "2026-12-16T09:30:00.900Z"),
        _kprobe("/usr/bin/curl", "tcp_connect", [{"sock_arg": {"daddr": "203.0.113.7", "dport": 4444}}], "2026-12-16T09:30:01.300Z"),
        {"process_exit": {"process": _proc("/usr/bin/cat"), "status": 0}, "time": "2026-12-16T09:30:01.400Z"},
        _kprobe("/usr/bin/tee", "security_file_permission", [{"file_arg": {"path": "/etc/crontab"}}, {"int_arg": 2}],
                "2026-12-16T09:30:01.500Z"),
        _kprobe("/usr/bin/python3", "__x64_sys_setuid", [{"int_arg": 0}], "2026-12-16T09:30:01.600Z"),
        _kprobe("/usr/bin/bash", "security_bprm_check", [{"linux_binprm_arg": {"path": "/usr/bin/nc.openbsd"}}],
                "2026-12-16T09:30:01.700Z"),
        _kprobe("/usr/bin/cat", "security_file_permission", shadow, "2026-12-16T09:30:01.800Z", ns=None),
    ]


def test_normalize_reads_each_event_kind():
    got = [logs.normalize(e) for e in tetragon_events()]
    evs = [r["event"] if r else src for r, src in got]
    assert evs[0] == {"t": "exec", "binary": "/bin/sh", "args": ["-c", "cat /etc/shadow | base64"], "parent": "/usr/local/bin/app"}
    assert evs[2] == {"t": "file_read", "binary": "/usr/bin/cat", "path": "/etc/shadow"}
    assert evs[4] == {"t": "connect", "binary": "/usr/local/bin/app", "daddr": "10.96.0.10", "dport": 53}
    assert evs[6] == "process_exit"
    assert evs[7] == {"t": "file_write", "binary": "/usr/bin/tee", "path": "/etc/crontab"}
    assert evs[8] == {"t": "syscall", "binary": "/usr/bin/python3", "syscall": "setuid"}
    assert evs[9] == {"t": "exec", "binary": "/usr/bin/nc.openbsd", "parent": "/usr/bin/bash"}
    assert got[10][0]["pod_labels"] is None  # a host process
    assert logs.normalize({"process_kprobe": {"process": _proc("/x"), "function_name": "security_file_permission",
                                              "args": [{"file_arg": {"path": "/a"}}, {"int_arg": 0}]}})[0] is None


def test_from_logs_dedups_orders_picks_and_writes_the_training_format():
    text = "\n".join(json.dumps(e) for e in tetragon_events()) + "\nnot json\n"
    rep = logs.summarize_text(text)
    assert rep["events_read"] == 11 and rep["events_used"] == 10
    assert rep["skipped"] == {"process_exit": 1}
    first = rep["distinct"][0]
    assert first["event"]["daddr"] == "10.96.0.10"  # sorted by time
    shadow = [d for d in rep["distinct"] if d["event"].get("path") == "/etc/shadow" and d["pod_labels"]]
    assert len(shadow) == 1 and shadow[0]["count"] == 2
    assert rep["chosen"] == shadow[0]["n"] and "shadow-file-read" in rep["why"]
    assert any("pod-template-hash" in n for n in rep["notes"])
    assert "line 12 is not JSON" in rep["notes"]

    req = json.loads(rep["request"])
    assert list(req) == ["events"]
    sus = [e for e in req["events"] if e.get("suspicious")]
    assert len(sus) == 1 and sus[0]["path"] == "/etc/shadow"
    assert 1 <= len(req["events"]) - 1 <= logs.TRAINED_CONTEXT
    for e in req["events"]:
        assert e["pod_labels"] == {"app": "checkout"} and e["namespace"] == "shop"
        assert list(e)[-2:] == ["pod_labels", "namespace"]

    # the same separators and key order as the generator of the training rows
    from tetrascribe.data.events import sample_event_row

    row, _ = next(r for r in (sample_event_row(random.Random(s)) for s in range(50)) if r)
    sample = json.loads(row)["events"][-1]
    assert ", " in row and ": " in row and rep["request"].count('", "') > 0
    assert list(sample)[-2:] == ["pod_labels", "namespace"]

    from tetrascribe.guard import guard

    g = guard(rep["request"], cb("shadow-file-read.audit.yaml")).to_dict()
    assert g["ask"]["form"] == "event log" and g["ask"]["suspicious"][0]["path"] == "/etc/shadow"


def test_from_logs_pick_match_goal_and_errors():
    text = json.dumps(tetragon_events())  # a JSON array works too
    rep = logs.summarize_text(text, match="nc.openbsd", goal="kill", context=1)
    req = json.loads(rep["request"])
    assert req["goal"] == "kill" and len(req["events"]) == 2
    assert [e for e in req["events"] if e.get("suspicious")][0]["binary"] == "/usr/bin/nc.openbsd"
    rep = logs.summarize_text(text, pick=1, context=0)
    assert json.loads(rep["request"])["events"][0]["dport"] == 53
    host = next(d["n"] for d in rep["distinct"] if d["pod_labels"] is None)
    assert any("host process" in n for n in logs.summarize_text(text, pick=host)["notes"])
    assert logs.summarize_text(text, match="nothing-like-this")["request"] is None
    with pytest.raises(logs.LogError):
        logs.summarize_text(text, pick=99)
    with pytest.raises(logs.LogError):
        logs.summarize_text(text, context=8)
    with pytest.raises(logs.LogError):
        logs.summarize_text('{"process_exit": {}}')
    with pytest.raises(logs.LogError):
        logs.summarize_text("nothing here")


def test_from_logs_keep_labels_and_long_arguments():
    evs = tetragon_events()
    evs[0]["process_exec"]["process"]["arguments"] = " ".join(f"arg{i}" for i in range(20))
    rep = logs.summarize_text("\n".join(map(json.dumps, evs)), pick=2, keep_labels=["app", "pod-template-hash"])
    req = json.loads(rep["request"])
    assert req["events"][0]["pod_labels"] == {"app": "checkout", "pod-template-hash": "7d9f8b6c5"}
    long = next(e for e in req["events"] if e["t"] == "exec" and e["binary"] == "/bin/sh")
    assert len(long["args"]) == logs.MAX_ARGS
    assert any("cut" in n for n in rep["notes"])


def test_from_logs_main(tmp_path, capsys):
    f = tmp_path / "events.json"
    f.write_text("\n".join(json.dumps(e) for e in tetragon_events()), encoding="utf-8")
    assert logs.main([str(f)]) == 0
    out, err = capsys.readouterr()
    assert json.loads(out)["events"] and "Suspicious: event" in err
    assert logs.main([str(f), "--json", "--goal", "block"]) == 0
    assert json.loads(json.loads(capsys.readouterr().out)["request"])["goal"] == "block"
    assert logs.main([str(f), "--match", "zzz"]) == 1
    assert logs.main([str(tmp_path / "missing.json")]) == 2
    assert logs.main([str(f), "--server", "http://127.0.0.1:1/v1", "--timeout", "2"]) == 2


# ---------------------------------------------------------------- watch

def _console():
    from rich.console import Console

    return Console(file=io.StringIO(), width=140, color_system=None)


def test_watcher_follows_new_changed_and_deleted_files(tmp_path):
    (tmp_path / "ok.yaml").write_text(cb("cron-write.audit.yaml"), encoding="utf-8")
    (tmp_path / "notes.txt").write_text("not yaml", encoding="utf-8")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "x.yaml").write_text(cb("cron-write.audit.yaml"), encoding="utf-8")
    w = watch.Watcher(tmp_path)
    assert w.scan() == ["ok.yaml"]
    assert [r["status"] for r in w.rows()] == ["ok"] and not w.failed("warning")
    assert w.scan() == []

    broken = tmp_path / "sub" / "broken.yaml"
    broken.parent.mkdir()
    broken.write_text("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: b}\nspec:\n  kprobes: 7\n",
                      encoding="utf-8")
    assert w.scan() == ["sub/broken.yaml"]
    assert "broken" in {r["status"] for r in w.rows()} and w.failed("error")
    assert any("sub/broken.yaml: new" in x for x in w.log)

    ok = tmp_path / "ok.yaml"
    ok.write_text(cb("cron-write.audit.yaml") + "\n# edited\n", encoding="utf-8")
    os.utime(ok, ns=(ok.stat().st_atime_ns, ok.stat().st_mtime_ns + 1_000_000_000))
    assert w.scan() == ["ok.yaml"]
    broken.unlink()
    assert w.scan() == ["sub/broken.yaml"]
    assert any("deleted" in x for x in w.log) and not w.failed("warning")


def test_watch_read_file_reads_utf16_with_bom_and_refuses_other_bytes(tmp_path):
    (tmp_path / "a.yaml").write_bytes(cb("cron-write.audit.yaml").encode("utf-16"))
    text, problem = watch.read_file(tmp_path, "a.yaml")
    assert problem is None and "cron-write-audit" in text
    (tmp_path / "b.yaml").write_bytes(b"\xff\x00\xfe")
    assert watch.read_file(tmp_path, "b.yaml")[1]


def test_watch_read_file_skips_links_out_of_the_folder(tmp_path):
    outside = tmp_path / "outside.yaml"
    outside.write_text(cb("cron-write.audit.yaml"), encoding="utf-8")
    inner = tmp_path / "watched"
    inner.mkdir()
    try:
        (inner / "link.yaml").symlink_to(outside)
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    text, problem = watch.read_file(inner, "link.yaml")
    assert text == "" and "outside" in problem


@needs_clone
def test_watch_once_prints_the_table_and_sets_the_exit_code(tmp_path):
    (tmp_path / "a.yaml").write_text(cb("netcat-exec.audit.yaml"), encoding="utf-8")
    con = _console()
    assert watch.run(tmp_path, once=True, console=con) == 0
    out = con.file.getvalue()
    assert "netcat-exec-audit" in out and "fails on warning: pass" in out
    (tmp_path / "b.yaml").write_text((UPSTREAM / "killer.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    con = _console()
    code = watch.run(tmp_path, once=True, fail_on="notice", console=con)
    assert code == 1 and "FAIL" in con.file.getvalue()
    assert watch.run(tmp_path, interval=0.1, console=_console(), max_scans=2) == 0
    assert watch.main([str(tmp_path / "nope")]) == 2
    assert watch.main([str(tmp_path), "--interval", "0"]) == 2


# ---------------------------------------------------------------- toolbox

def _pyproject_scripts() -> dict[str, str]:
    import tomllib

    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]


def test_toolbox_registry_matches_installed_scripts():
    scripts = _pyproject_scripts()
    for name, (target, script, line) in toolbox.COMMANDS.items():
        if script:
            assert scripts.get(script) == target, name
        assert line and not any(d in line for d in DASHES)
    assert set(scripts) - {s for _, s, _ in toolbox.COMMANDS.values()} == {"tetrascribe-toolbox"}
    assert scripts["tetrascribe-toolbox"] == "tetrascribe.toolbox:main"


def test_toolbox_listing_help_and_dispatch(capsys):
    assert toolbox.main([]) == 0
    listing = capsys.readouterr().out
    for name in toolbox.COMMANDS:
        assert name in listing
    assert toolbox.main(["--json"]) == 0
    assert {c["command"] for c in json.loads(capsys.readouterr().out)} == set(toolbox.COMMANDS)
    assert toolbox.main(["help", "pack"]) == 0
    assert "tetrascribe-pack" in capsys.readouterr().out
    assert toolbox.main(["help", "nope"]) == 2
    assert toolbox.main(["nope"]) == 2
    capsys.readouterr()
    assert toolbox.main(["explain", str(COOKBOOK / "shadow-file-read.enforce.yaml")]) == 1
    assert "REVIEW" in capsys.readouterr().out
    assert toolbox.main(["verify", "--file", str(COOKBOOK / "cron-write.audit.yaml")]) == 0


def test_kube_export_writes_one_clean_file_per_policy(tmp_path, capsys):
    text = live_list(as_live(cb("netcat-exec.enforce.yaml"), "shop"), as_live(cb("cron-write.audit.yaml")),
                     as_live(cb("cron-write.audit.yaml")))
    files = toolbox.kube_export(text)
    assert [n for n, _, _ in files] == ["shop__netcat-exec-enforce.yaml", "cron-write-audit.yaml", "cron-write-audit-2.yaml"]
    for _, body, removed in files:
        doc = yaml.safe_load(body)
        assert "status" not in doc and "uid" not in doc["metadata"] and removed
        assert verify_text(body).valid
    src = tmp_path / "live.yaml"
    src.write_text(text, encoding="utf-8")
    assert toolbox.main(["kube-export", str(src), "--out", str(tmp_path / "out")]) == 0
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == sorted(n for n, _, _ in files)
    empty = tmp_path / "empty.yaml"
    empty.write_text("apiVersion: v1\nkind: List\nitems: []\n", encoding="utf-8")
    assert toolbox.kube_export_main([str(empty), "--out", str(tmp_path / "o2")]) == 1


def test_kube_diff_compares_the_cluster_policy_with_a_local_file(tmp_path, capsys):
    live = tmp_path / "live.yaml"
    live.write_text(yaml.safe_dump(as_live(cb("shadow-file-read.enforce.yaml"), "prod")), encoding="utf-8")
    local = tmp_path / "local.yaml"
    local.write_text(with_options(cb("shadow-file-read.enforce.yaml"), disable_kprobe_multi="1"), encoding="utf-8")
    assert toolbox.main(["kube-diff", str(live), str(local), "--json"]) == 0
    out, err = capsys.readouterr()
    d = json.loads(out)
    assert d["gate"]["exit_code"] == 0 and d["options_set_aside"]["old"] == []
    assert "set aside" in err
    doc = yaml.safe_load(local.read_text(encoding="utf-8"))
    doc["spec"]["kprobes"][0]["selectors"][0]["matchActions"][0] = {"action": "Post"}
    local.write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert toolbox.kube_diff_main([str(live), str(local), "--fail-on", "de-escalated", "--markdown"]) == 1
    assert "de-escalated" in capsys.readouterr().out
    assert toolbox.kube_diff_main([str(live), str(local), "--json"]) == 1
    d = json.loads(capsys.readouterr().out)
    assert [d[k]["label"] for k in ("old", "new")] == ["cluster: prod__shadow-file-read-enforce", str(local)]
    both = tmp_path / "both.yaml"
    both.write_text(live_list(as_live(cb("cron-write.audit.yaml")), as_live(cb("netcat-exec.audit.yaml"))), encoding="utf-8")
    assert toolbox.kube_diff_main([str(both), str(local)]) == 2
    assert "expected one" in capsys.readouterr().err


# ---------------------------------------------------------------- REST API

@pytest.fixture(scope="module")
def client():
    from fastapi.testclient import TestClient

    from tetrascribe.api import create_app

    return TestClient(create_app(cookbook=str(COOKBOOK)))


@needs_api
def test_api_meta_and_openapi(client):
    h = client.get("/healthz").json()
    assert h["status"] == "ok" and h["generate"] is False
    paths = set(client.get("/openapi.json").json()["paths"])
    for p in ("/v1/verify", "/v1/readback", "/v1/guard", "/v1/diff", "/v1/explain", "/v1/coverage", "/v1/pack",
              "/v1/logs", "/v1/generate", "/v1/hooks", "/healthz"):
        assert p in paths
    assert client.get("/docs").status_code == 200
    assert len(client.get("/v1/hooks").json()) == 7


@needs_api
def test_api_policy_endpoints(client):
    shadow = cb("shadow-file-read.audit.yaml")
    v = client.post("/v1/verify", json={"policy": shadow}).json()
    assert v["safe_to_review"] is True
    rb = client.post("/v1/readback", json={"policy": shadow}).json()
    assert rb["readback"] and rb["sentences"]
    assert client.post("/v1/readback", json={"policy": "kind: Nope"}).json()["readback"] is None
    g = client.post("/v1/guard", json={"request": "Kill any shell that nginx starts",
                                       "policy": cb("web-server-spawns-shell.audit.yaml")}).json()
    assert g["status"] == "flag"
    d = client.post("/v1/diff", json={"old": shadow, "new": cb("shadow-file-read.enforce.yaml"), "fail_on": ["any"]}).json()
    assert d["gate"]["tripped"] and d["gate"]["exit_code"] == 1
    assert client.post("/v1/diff", json={"old": shadow, "new": shadow, "fail_on": ["bogus"]}).status_code == 422
    enforce = cb("shadow-file-read.enforce.yaml")
    d = client.post("/v1/diff", json={"old": enforce, "new": with_options(enforce, disable_kprobe_multi="1")}).json()
    assert d["gate"]["exit_code"] == 0 and d["options_set_aside"]["new"][0]["name"] == "disable-kprobe-multi"
    monitor = with_options(enforce, policy_mode="monitor")
    assert client.post("/v1/diff", json={"old": enforce, "new": monitor}).status_code == 400
    e = client.post("/v1/explain", json={"policy": cb("shadow-file-read.enforce.yaml")}).json()
    assert e["policies"][0]["verdict"] == "review" and e["exit_code"] == 1
    assert client.post("/v1/verify", json={}).status_code == 422


@needs_api
def test_api_coverage_and_pack(client):
    body = {"policies": {"a.yaml": cb("web-server-spawns-shell.enforce.yaml")}}
    rep = client.post("/v1/coverage", json=body).json()
    assert rep["summary"]["blocked"] == 2
    html = client.post("/v1/coverage", json={**body, "format": "html"})
    assert html.headers["content-type"].startswith("text/html") and "<!DOCTYPE html>" in html.text
    assert client.post("/v1/coverage", json={**body, "format": "pdf"}).status_code == 422

    p = client.post("/v1/pack", json={"recipes": ["netcat-exec"], "variant": "enforce", "namespace": "shop"}).json()
    assert set(p["files"]) == {"netcat-exec.enforce.yaml", "kustomization.yaml", "README.md"}
    z = client.post("/v1/pack", json={"tactics": ["execution"], "labels": {"app": "web"}, "archive": True})
    assert z.headers["content-type"] == "application/zip"
    names = zipfile.ZipFile(io.BytesIO(z.content)).namelist()
    assert "pack/kustomization.yaml" in names and len(names) > 3
    assert client.post("/v1/pack", json={"recipes": ["netcat-exec"], "variant": "enforce"}).status_code == 400
    assert client.post("/v1/pack", json={"recipes": ["nope"]}).status_code == 400


@needs_api
def test_api_logs_and_generate_without_a_server(client):
    events = "\n".join(json.dumps(e) for e in tetragon_events())
    rep = client.post("/v1/logs", json={"events": events}).json()
    assert json.loads(rep["request"])["events"]
    assert client.post("/v1/logs", json={"events": "nothing"}).status_code == 400
    assert client.post("/v1/logs", json={"events": events, "generate": True}).status_code == 503
    assert client.post("/v1/generate", json={"request": "Alert on reads of /etc/shadow"}).status_code == 503


@needs_api
def test_api_body_limit(client):
    from tetrascribe.api import MAX_BODY_BYTES

    r = client.post("/v1/verify", content=b"{}", headers={"content-length": str(MAX_BODY_BYTES + 1),
                                                          "content-type": "application/json"})
    assert r.status_code == 413


@pytest.mark.parametrize("base, url", [("http://127.0.0.1:8080/v1", "http://127.0.0.1:8080/v1/chat/completions"),
                                       ("http://h:1", "http://h:1/v1/chat/completions"),
                                       ("https://h/x/v1/chat/completions/", "https://h/x/v1/chat/completions")])
def test_chat_url(base, url):
    from tetrascribe.api import chat_url

    assert chat_url(base) == url


@pytest.mark.parametrize("base", ["ftp://h/v1", "http://user:pw@h/v1", "http://h/v1?x=1", "http://h:99999/v1", "h/v1"])
def test_chat_url_rejects(base):
    from tetrascribe.api import chat_url

    with pytest.raises(ValueError):
        chat_url(base)


SHADOW_ANSWER = """apiVersion: cilium.io/v1alpha1
kind: {kind}
metadata:
  name: shadow-read-alert
{ns}spec:
{sel}  kprobes:
  - call: security_file_permission
    syscall: false
    return: true
    args:
    - index: 0
      type: file
    - index: 1
      type: int
    returnArg:
      index: 0
      type: int
    selectors:
    - matchArgs:
      - index: 0
        operator: Equal
        values:
        - /etc/shadow
      - index: 1
        operator: Equal
        values:
        - "4"
"""
PLAIN_ANSWER = SHADOW_ANSWER.format(kind="TracingPolicy", ns="", sel="")
SCOPED_ANSWER = SHADOW_ANSWER.format(kind="TracingPolicyNamespaced", ns="  namespace: shop\n",
                                     sel="  podSelector:\n    matchLabels:\n      app: checkout\n")


class _FakeModel(BaseHTTPRequestHandler):
    answer = ""
    status = 200
    seen: list = []

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).seen.append((self.path, body))
        data = json.dumps({"choices": [{"message": {"content": type(self).answer}, "finish_reason": "stop"}]}).encode()
        self.send_response(type(self).status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):  # quiet
        pass


@pytest.fixture()
def fake_model():
    rng = random.Random()
    for _ in range(50):
        port = rng.randint(18100, 18999)
        try:
            srv = ThreadingHTTPServer(("127.0.0.1", port), _FakeModel)
            break
        except OSError:
            continue
    else:
        pytest.skip("no free port between 18100 and 18999")
    _FakeModel.seen, _FakeModel.status = [], 200
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}/v1"
    srv.shutdown()
    srv.server_close()
    t.join(5)


@needs_api
def test_api_generate_against_an_openai_compatible_server(fake_model):
    from fastapi.testclient import TestClient

    from tetrascribe.api import create_app

    _FakeModel.answer = "```yaml\n" + PLAIN_ANSWER + "```"
    c = TestClient(create_app(server=fake_model, timeout=10, cookbook=str(COOKBOOK)))
    assert c.get("/healthz").json()["generate"] is True
    out = c.post("/v1/generate", json={"request": "Alert when anything reads /etc/shadow"}).json()
    assert out["truncated"] is False and out["explain"]["policies"][0]["verdict"] == "ok"
    path, body = _FakeModel.seen[-1]
    assert path == "/v1/chat/completions"
    assert body["temperature"] == 0.0 and body["chat_template_kwargs"] == {"enable_thinking": False}
    assert body["messages"] == [{"role": "user", "content": "Alert when anything reads /etc/shadow"}]

    events = "\n".join(json.dumps(e) for e in tetragon_events())
    _FakeModel.answer = SCOPED_ANSWER
    rep = c.post("/v1/logs", json={"events": events, "generate": True}).json()
    assert rep["generated"]["explain"]["policies"][0]["verdict"] == "ok"
    assert rep["generated"]["explain"]["policies"][0]["guard"]["status"] == "clear"

    _FakeModel.status = 500
    assert c.post("/v1/generate", json={"request": "x"}).status_code == 502


def test_from_logs_sends_the_request_to_the_server(fake_model, tmp_path, capsys):
    _FakeModel.answer = SCOPED_ANSWER
    f = tmp_path / "events.json"
    f.write_text("\n".join(json.dumps(e) for e in tetragon_events()), encoding="utf-8")
    code = logs.main([str(f), "--server", fake_model, "--timeout", "10"])
    out = capsys.readouterr().out
    assert code == 0 and "Model answer:" in out and "OK" in out
    assert json.loads(_FakeModel.seen[-1][1]["messages"][0]["content"])["events"]
    # the cookbook's audit policy fires on every pod and allows sshd: the guard asks for a review
    _FakeModel.answer = cb("shadow-file-read.audit.yaml")
    assert logs.main([str(f), "--server", fake_model, "--timeout", "10"]) == 1
    assert "REVIEW" in capsys.readouterr().out


# ---------------------------------------------------------------- pre-commit hooks and the Docker image

def test_pre_commit_hooks_call_installed_scripts():
    hooks = yaml.safe_load((ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))
    scripts = _pyproject_scripts()
    assert {h["id"] for h in hooks} == {"tetrascribe-ci", "tetrascribe-ci-errors-only"}
    for h in hooks:
        assert h["entry"].split()[0] in scripts and h["language"] == "python"
        rx = re.compile(h["files"])
        assert rx.search("policies/a.yaml") and rx.search("b.yml") and not rx.search("c.json")


def test_pre_commit_passes_changed_files_to_tetrascribe_ci(tmp_path, monkeypatch, capsys):
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "good.yaml").write_text(cb("cron-write.audit.yaml"), encoding="utf-8")
    (tmp_path / "policies" / "broken.yaml").write_text(
        "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: b}\nspec:\n  kprobes: 7\n", encoding="utf-8")
    (tmp_path / "values.yaml").write_text("replicas: 2\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert ci.main(["policies/good.yaml", "values.yaml"]) == 0
    assert ci.main(["policies/good.yaml", "policies/broken.yaml"]) == 1
    assert ci.main(["--fail-on", "error", "policies/broken.yaml"]) == 1
    capsys.readouterr()


DOCKER_BLOCKED = ("pandas", "pyarrow", "dotenv", "torch", "transformers", "peft", "accelerate", "mcp", "adaption",
                  "huggingface_hub", "kaggle", "numpy", "httpx")


@needs_api
def test_toolkit_runs_with_only_the_docker_image_dependencies(tmp_path):
    """The image installs pyyaml, jsonschema, rich, typer, fastapi and uvicorn only: every toolkit command must work there."""
    docker = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    for dep in ("pyyaml", "jsonschema", "rich", "typer", "fastapi", "uvicorn"):
        assert dep in docker
    out = tmp_path / "cov.json"
    code = f"""
import importlib.abc, sys
BLOCKED = {DOCKER_BLOCKED!r}
class Block(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name.split('.')[0] in BLOCKED:
            raise ImportError('blocked for this test: ' + name)
sys.meta_path.insert(0, Block())
from tetrascribe import api, coverage, explain, logs, pack, toolbox, watch
api.create_app()
codes = [explain.main([{str(COOKBOOK / 'cron-write.audit.yaml')!r}]),
         coverage.main([{str(COOKBOOK / 'cron-write.audit.yaml')!r}, '-o', 'json', '--out', {str(out)!r}]),
         pack.main(['--recipe', 'netcat-exec', '--stdout']),
         toolbox.main(['verify', '--file', {str(COOKBOOK / 'cron-write.audit.yaml')!r}]),
         watch.main([{str(COOKBOOK)!r}, '--once', '--fail-on', 'never'])]
print('CODES', codes)
"""
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=300, env={**os.environ, "PYTHONIOENCODING": "utf-8", "COLUMNS": "120"})
    assert r.returncode == 0, r.stderr[-2000:]
    assert "CODES [0, 0, 0, 0, 0]" in r.stdout
    assert json.loads(out.read_text(encoding="utf-8"))["summary"]["covered"] == 1


def test_dockerfile_runs_as_a_non_root_user_with_a_healthcheck():
    docker = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    users = re.findall(r"^USER\s+(\S+)", docker, re.M)
    assert users and users[-1] not in ("root", "0")
    assert re.search(r"^HEALTHCHECK\b.*healthz", docker, re.M | re.S)
    ignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert ignore[0].strip() == "*" or "*" in [x.strip() for x in ignore]
    assert not any(x.strip().lstrip("!").startswith(".env") and x.strip().startswith("!") for x in ignore)


# ---------------------------------------------------------------- kubectl plugin

def _git_bash() -> str | None:
    candidates = [shutil.which("bash"), r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe", "/bin/bash"]
    for c in candidates:
        if c and Path(c).is_file() and "system32" not in c.lower() and "windowsapps" not in c.lower():
            return c
    return None


FAKE_KUBECTL = r"""#!/usr/bin/env bash
# a stand-in for kubectl get ... -o yaml that serves files from $FAKE_KUBE_DIR
echo "$*" >> "$FAKE_KUBE_DIR/calls.log"
[[ "$1" == "get" ]] || { echo "fake kubectl only does get" >&2; exit 1; }
shift
resource="$1"; shift
names=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -n|-o) shift 2 ;;
    -A) shift ;;
    *) names+=("$1"); shift ;;
  esac
done
if [[ ${#names[@]} -eq 1 ]]; then
  f="$FAKE_KUBE_DIR/one_${names[0]}.yaml"
  [[ -f "$f" ]] || { echo "Error from server (NotFound): ${resource} \"${names[0]}\" not found" >&2; exit 1; }
  cat "$f"
elif [[ "$resource" == tracingpoliciesnamespaced.cilium.io ]]; then
  cat "$FAKE_KUBE_DIR/namespaced.yaml"
else
  cat "$FAKE_KUBE_DIR/cluster.yaml"
fi
"""


@pytest.fixture()
def fake_cluster(tmp_path):
    bash = _git_bash()
    if bash is None:
        pytest.skip("no bash to run the plugin with")
    bindir, kube = tmp_path / "bin", tmp_path / "kube"
    bindir.mkdir()
    kube.mkdir()
    (bindir / "kubectl").write_bytes(FAKE_KUBECTL.encode())
    (bindir / "kubectl").chmod(0o755)
    shadow = as_live(cb("shadow-file-read.enforce.yaml"), "prod")
    cloud = as_live(cb("cloud-metadata-access.audit.yaml"))
    shell = as_live(cb("web-server-spawns-shell.audit.yaml"))
    (kube / "cluster.yaml").write_text(live_list(cloud, shell), encoding="utf-8")
    (kube / "namespaced.yaml").write_text(live_list(shadow), encoding="utf-8")
    for d in (shadow, cloud, shell):
        (kube / f"one_{d['metadata']['name']}.yaml").write_text(yaml.safe_dump(d), encoding="utf-8")
    env = {**os.environ, "PATH": str(bindir) + os.pathsep + os.environ.get("PATH", ""),
           "FAKE_KUBE_DIR": kube.as_posix(), "TETRASCRIBE_PYTHON": Path(sys.executable).as_posix(),
           "PYTHONIOENCODING": "utf-8", "TMPDIR": tmp_path.as_posix()}

    def run(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([bash, PLUGIN.as_posix(), *args], capture_output=True, text=True, encoding="utf-8",
                              errors="replace", env=env, timeout=300)

    run.kube = kube
    run.tmp = tmp_path
    return run


def test_plugin_verify_all_namespaces(fake_cluster):
    r = fake_cluster("verify", "-A")
    assert r.returncode == 0, r.stderr
    for name in ("shadow-file-read-enforce", "cloud-metadata-access-audit", "web-server-spawns-shell-audit"):
        assert name in r.stdout
    calls = (fake_cluster.kube / "calls.log").read_text().splitlines()
    assert calls == ["get tracingpolicies.cilium.io -o yaml", "get tracingpoliciesnamespaced.cilium.io -A -o yaml"]
    assert not [p for p in fake_cluster.tmp.iterdir() if p.name.startswith("kubectl-tetrascribe.")]  # temp dir removed


def test_plugin_explain_and_errors(fake_cluster):
    r = fake_cluster("explain", "shadow-file-read-enforce", "-n", "prod")
    assert r.returncode == 1 and "REVIEW" in r.stdout and "disable-kprobe-multi" in r.stdout
    assert "[cluster: shadow-file-read-enforce]" in r.stdout
    r = fake_cluster("explain", "cloud-metadata-access-audit", "--format", "json")
    rep = json.loads(r.stdout)
    assert r.returncode == 0 and rep["policies"][0]["verdict"] == "ok"
    assert any("uid" in x for x in rep["policies"][0]["server_fields_removed"])
    r = fake_cluster("explain", "nope")
    assert r.returncode == 2 and "NotFound" in r.stderr
    assert fake_cluster("frobnicate").returncode == 2
    assert fake_cluster().returncode == 2
    h = fake_cluster("--help")
    assert h.returncode == 0 and "kubectl tetrascribe explain" in h.stdout


def test_plugin_diff_against_a_local_file(fake_cluster):
    local = fake_cluster.tmp / "new.yaml"
    doc = yaml.safe_load(cb("shadow-file-read.enforce.yaml"))
    doc["kind"] = "TracingPolicyNamespaced"
    doc["metadata"]["namespace"] = "prod"
    doc["spec"]["kprobes"][0]["selectors"][0]["matchArgs"][0]["values"].append("/etc/master.passwd")
    local.write_text(yaml.safe_dump(doc), encoding="utf-8")
    r = fake_cluster("diff", "shadow-file-read-enforce", local.as_posix(), "-n", "prod")
    assert r.returncode == 1, r.stderr
    same = fake_cluster.tmp / "same.yaml"
    same.write_text(yaml.safe_dump(yaml.safe_load(cb("cloud-metadata-access.audit.yaml"))), encoding="utf-8")
    assert fake_cluster("diff", "cloud-metadata-access-audit", same.as_posix()).returncode == 0
    assert fake_cluster("diff", "cloud-metadata-access-audit").returncode == 2
    # the pack's version of the cluster policy only adds disable-kprobe-multi: no change in behavior
    packed = fake_cluster.tmp / "packed.yaml"
    doc = yaml.safe_load(cb("shadow-file-read.enforce.yaml"))
    doc["spec"]["options"] = [{"name": "disable-kprobe-multi", "value": "1"}]
    packed.write_text(yaml.safe_dump(doc), encoding="utf-8")
    r = fake_cluster("diff", "shadow-file-read-enforce", packed.as_posix(), "-n", "prod", "--format", "json")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["options_set_aside"]["new"] == [{"name": "disable-kprobe-multi", "value": "1"}]
    assert "They differ" in r.stderr
    doc["spec"]["options"].append({"name": "policy-mode", "value": "monitor"})
    packed.write_text(yaml.safe_dump(doc), encoding="utf-8")
    r = fake_cluster("diff", "shadow-file-read-enforce", packed.as_posix(), "-n", "prod")
    assert r.returncode == 2 and "policy-mode" in r.stderr
    assert fake_cluster("diff", "shadow-file-read-enforce", packed.as_posix(), "--format", "yaml").returncode == 2


def test_plugin_is_bash_with_lf_line_endings():
    raw = PLUGIN.read_bytes()
    assert raw.startswith(b"#!/usr/bin/env bash\n") and b"\r\n" not in raw
    assert not any(d.encode() in raw for d in DASHES)


# ---------------------------------------------------------------- writing style

def test_toolkit_files_have_no_long_dashes():
    owned = ["src/tetrascribe/" + f for f in ("api.py", "explain.py", "coverage.py", "pack.py", "logs.py", "watch.py",
                                              "toolbox.py")] + ["Dockerfile", ".dockerignore", ".pre-commit-hooks.yaml",
                                                                "plugins/kubectl-tetrascribe", "docs/cli.md"]
    for rel in owned:
        p = ROOT / rel
        if p.exists():
            text = p.read_text(encoding="utf-8")
            assert not any(d in text for d in DASHES), rel


# ---------------------------------------------------------------- regressions found in review

@needs_api
def test_api_body_limit_also_counts_chunked_bodies_without_a_length(client):
    """A body sent in chunks has no Content-Length: the limit must count bytes, not trust the header."""
    from tetrascribe.api import MAX_BODY_BYTES

    def chunks(n: int):
        body = json.dumps({"policy": "a" * n}).encode()
        for i in range(0, len(body), 1 << 20):
            yield body[i:i + (1 << 20)]

    r = client.post("/v1/verify", content=chunks(MAX_BODY_BYTES), headers={"content-type": "application/json"})
    assert r.request.headers.get("transfer-encoding") == "chunked" and "content-length" not in r.request.headers
    assert r.status_code == 413 and str(MAX_BODY_BYTES) in r.json()["detail"]
    ok = client.post("/v1/verify", content=iter([json.dumps({"policy": cb("cron-write.audit.yaml")}).encode()]),
                     headers={"content-type": "application/json"})
    assert ok.status_code == 200 and ok.json()["valid"] is True


@pytest.mark.parametrize("sock", [{"daddr": "203.0.113.7", "dport": "http"}, {"daddr": "203.0.113.7", "dport": {"x": 1}},
                                  {"daddr": "203.0.113.7", "dport": 70000}, {"daddr": "203.0.113.7", "dport": True},
                                  {"daddr": ["203.0.113.7"], "dport": 443}, {"daddr": "203.0.113.7", "dport": "\u00b2"}])
def test_from_logs_skips_connect_events_without_a_usable_address_or_port(sock):
    ev = _kprobe("/usr/bin/curl", "tcp_connect", [{"sock_arg": sock}], "2026-12-16T09:30:01.300Z")
    r, why = logs.normalize(ev)
    assert r is None and "sock_arg.daddr" in why
    with pytest.raises(logs.LogError):  # the only event is skipped: a LogError, not a crash
        logs.summarize_text(json.dumps(ev))


def test_from_logs_reads_a_port_written_as_digits():
    ev = _kprobe("/usr/bin/curl", "tcp_connect", [{"sock_arg": {"daddr": "203.0.113.7", "dport": "4444"}}], "t")
    assert logs.normalize(ev)[0]["event"] == {"t": "connect", "binary": "/usr/bin/curl", "daddr": "203.0.113.7", "dport": 4444}


def test_from_logs_ignores_fields_of_the_wrong_type():
    exec_list = _exec("/bin/sh", "", "/usr/local/bin/app", "t")
    exec_list["process_exec"]["process"]["binary"] = ["/bin/sh"]
    read_list = _kprobe("/usr/bin/cat", "security_file_permission", [{"file_arg": {"path": ["/etc/shadow"]}}, {"int_arg": 4}], "t")
    bprm_num = _kprobe("/usr/bin/bash", "security_bprm_check", [{"linux_binprm_arg": {"path": 7}}], "t")
    for ev in (exec_list, read_list, bprm_num):
        assert logs.normalize(ev)[0] is None
    odd_ns = _exec("/bin/sh", "", "/usr/local/bin/app", "t")
    odd_ns["process_exec"]["process"]["pod"]["namespace"] = 5
    assert logs.normalize(odd_ns)[0]["namespace"] is None


@pytest.mark.parametrize("text", ["[" * 200_000 + "]" * 200_000, '{"a":' * 100_000 + "1" + "}" * 100_000])
def test_from_logs_refuses_deeply_nested_json_without_crashing(text):
    with pytest.raises(logs.LogError):
        logs.summarize_text(text)


def test_from_logs_match_finds_text_outside_ascii():
    evs = tetragon_events()
    evs.append(_kprobe("/usr/bin/cat", "security_file_permission", [{"file_arg": {"path": "/data/r\u00e9sum\u00e9.txt"}},
                                                                    {"int_arg": 4}], "2026-12-16T09:30:02Z"))
    rep = logs.summarize_text("\n".join(json.dumps(e) for e in evs), match="r\u00e9sum\u00e9")
    assert rep["request"] and "\u00e9" in json.loads(rep["request"])["events"][-1]["path"]


def test_outputs_that_cannot_be_written_exit_2_with_a_message(tmp_path, capsys):
    blocker = tmp_path / "a-file"
    blocker.write_text("x", encoding="utf-8")
    assert pack.main(["--recipe", "netcat-exec", "--out", str(blocker)]) == 2
    assert "not a folder" in capsys.readouterr().err
    assert pack.main(["--recipe", "netcat-exec", "--out", str(blocker / "sub")]) == 2
    assert "cannot write the pack" in capsys.readouterr().err
    cron = str(COOKBOOK / "cron-write.audit.yaml")
    assert coverage.main([cron, "--out", str(blocker / "cov.html")]) == 2
    assert "cannot write" in capsys.readouterr().err
    live = tmp_path / "live.yaml"
    live.write_text(live_list(as_live(cb("cron-write.audit.yaml"))), encoding="utf-8")
    assert toolbox.main(["kube-export", str(live), "--out", str(blocker)]) == 2
    assert "cannot write" in capsys.readouterr().err


def test_explain_live_drops_controller_fields_too():
    doc = as_live(cb("cloud-metadata-access.audit.yaml"))
    doc["metadata"].update(finalizers=["example.com/cleanup"], generateName="cloud-",
                           ownerReferences=[{"apiVersion": "v1", "kind": "ConfigMap", "name": "owner", "uid": "1"}])
    rep = explain.explain_text(live_list(doc), live=True)
    p = rep["policies"][0]
    assert p["verdict"] == "ok", p["layers"]["syntax"]
    for f in ("finalizers", "ownerReferences", "generateName"):
        assert f"metadata.{f}" in p["server_fields_removed"]
    assert "Removed fields the cluster adds" in explain.to_text(rep)


def test_explain_reads_utf16_files_with_a_byte_order_mark(tmp_path):
    """Windows PowerShell 5.1 writes kubectl get -o yaml > file as UTF-16 with a byte order mark."""
    f = tmp_path / "live.yaml"
    f.write_bytes(b"\xff\xfe" + live_list(as_live(cb("cron-write.audit.yaml"))).replace("\n", "\r\n").encode("utf-16-le"))
    rep = explain.explain_text(explain.read_text(str(f)), live=True)
    assert [p["verdict"] for p in rep["policies"]] == ["ok"]
    bad = tmp_path / "bad.yaml"
    bad.write_bytes(b"\xff\xfe\x00\xd8")  # a lone surrogate
    with pytest.raises(explain.InputError, match="UTF-16"):
        explain.read_text(str(bad))


def test_explain_skips_other_kinds_in_one_document_and_checks_misspelled_policies(tmp_path, capsys):
    k = tmp_path / "kustomization.yaml"
    k.write_text("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n- a.yaml\n", encoding="utf-8")
    rep = explain.explain_text(k.read_text(encoding="utf-8"), label="kustomization.yaml")
    assert rep["policies"] == [] and "Kustomization" in rep["skipped"][0] and rep["exit_code"] == 1
    # a misspelled kind next to a good policy is a broken policy, not a document to skip
    typo = cb("cron-write.audit.yaml").replace("kind: TracingPolicy\n", "kind: TracingPolicyy\n")
    assert "TracingPolicyy" in typo
    rep = explain.explain_text(cb("netcat-exec.audit.yaml") + "\n---\n" + typo)
    assert [p["verdict"] for p in rep["policies"]] == ["ok", "do-not-apply"] and rep["exit_code"] == 1
    # a typed list, as kubectl get --raw returns it, is read like kind: List
    typed = yaml.safe_load(live_list(as_live(cb("cron-write.audit.yaml"))))
    typed.update(apiVersion="cilium.io/v1alpha1", kind="TracingPolicyList")
    rep = explain.explain_text(yaml.safe_dump(typed), live=True)
    assert [p["verdict"] for p in rep["policies"]] == ["ok"]
    # text that is not a mapping still goes to the verifier, which says why it is not a policy
    assert explain.explain_text("just a sentence")["policies"][0]["verdict"] == "do-not-apply"


def _contrast(a: str, b: str) -> float:
    def lum(h: str) -> float:
        c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_coverage_heatmap_text_meets_wcag_aa_contrast_in_both_themes():
    css = coverage.CSS
    blocks = re.findall(r"\.viz-root\{color-scheme:(light|dark);([^}]*)\}", css)
    assert {theme for theme, _ in blocks} == {"light", "dark"}
    for theme, body in blocks:
        var = dict(re.findall(r"--([a-z0-9-]+):(#[0-9a-f]{6})", body))
        for st in coverage.STATUSES:
            ratio = _contrast(var[f"s-{st}"], var[f"t-{st}"])
            assert ratio >= 4.5, (theme, st, round(ratio, 2))
    assert "opacity" not in re.search(r"\.cell i\{[^}]*\}", css).group(0)  # opacity would lower the contrast again


def test_coverage_html_tables_scroll_inside_their_own_region(index):
    html = coverage.to_html(coverage.coverage_from_texts([("a.yaml", cb("netcat-exec.audit.yaml"))], index))
    assert html.count("<table>") == 2
    assert html.count('<div class="table-wrap" role="region"') == 2 and html.count('tabindex="0"><table>') == 2
    assert re.search(r"\.table-wrap\{overflow-x:auto", coverage.CSS)


def test_toolbox_tests_run_without_the_api_extra():
    """Collect this file with FastAPI missing: only the API tests may be skipped."""
    code = (
        "import importlib.abc, sys\n"
        "class Block(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, name, path=None, target=None):\n"
        "        if name.split('.')[0] == 'fastapi':\n"
        "            raise ModuleNotFoundError('No module named ' + repr(name), name=name)\n"
        "sys.meta_path.insert(0, Block())\n"
        "import pytest\n"
        f"sys.exit(pytest.main(['-q', '-p', 'no:cacheprovider', '--co', {str(Path(__file__))!r}]))\n")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=120, cwd=str(ROOT), env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    m = re.search(r"(\d+) tests? collected", r.stdout)
    assert m and int(m.group(1)) > 60, r.stdout[-500:]
    assert "test_explain_override_on_security_hook_without_option_needs_review" in r.stdout


def test_kube_export_reads_a_cluster_listing_larger_than_a_policy_file(tmp_path, capsys):
    """managedFields make kubectl get -A -o yaml of a busy cluster larger than the 2 MB limit for one policy file."""
    items = []
    for i in range(4):
        d = as_live(cb("cron-write.audit.yaml"))
        d["metadata"]["name"] = f"cron-write-{i}"
        d["metadata"]["managedFields"] = [{"manager": "kubectl", "fieldsV1": {"f:spec": "x" * 600_000}}]
        items.append(d)
    live = tmp_path / "live.yaml"
    live.write_text(live_list(*items), encoding="utf-8")
    assert explain.MAX_INPUT_BYTES < live.stat().st_size < explain.MAX_LIVE_INPUT_BYTES
    assert toolbox.main(["kube-export", str(live), "--out", str(tmp_path / "out")]) == 0
    assert sorted(capsys.readouterr().out.split()) == [f"cron-write-{i}.yaml" for i in range(4)]
    with pytest.raises(explain.InputError):
        explain.read_text(str(live))  # a policy file keeps the 2 MB limit


def test_plugin_verify_fails_when_it_cannot_read_what_kubectl_returned(fake_cluster):
    """It used to print "No TracingPolicy found." and exit 0, a silent pass in CI."""
    (fake_cluster.kube / "cluster.yaml").write_bytes(b"apiVersion: v1\nkind: List\nitems: []\n# \xff\n")
    r = fake_cluster("verify")
    assert r.returncode == 2, r.stdout + r.stderr
    assert "No TracingPolicy found" not in r.stderr and "kube-export exit 2" in r.stderr
    (fake_cluster.kube / "cluster.yaml").write_text(live_list(), encoding="utf-8")
    r = fake_cluster("verify")
    assert r.returncode == 0 and "No TracingPolicy found" in r.stderr


def test_from_logs_reads_event_files_larger_than_a_policy_file(tmp_path, capsys):
    """A few minutes of tetra getevents -o json is several megabytes; the 2 MB policy limit stopped at about 2,000 events."""
    line = "\n".join(json.dumps(e) for e in tetragon_events()) + "\n"
    f = tmp_path / "events.json"
    f.write_text(line * (explain.MAX_INPUT_BYTES // len(line) + 50), encoding="utf-8")
    assert f.stat().st_size > explain.MAX_INPUT_BYTES
    assert logs.main([str(f)]) == 0
    out, err = capsys.readouterr()
    assert json.loads(out)["events"] and "Suspicious: event" in err
