"""The kernel loop's own logic, and the recorded kernel verdicts as a regression fixture for the simulator."""
import importlib.util
import json
import re
import struct
from pathlib import Path

import pytest
import yaml

from tetrascribe.catalog import HOOKS
from tetrascribe.verify import verify_text

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("kernel_loop", ROOT / "scripts" / "kernel_loop.py")
kl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kl)

REPORT = ROOT / "release" / "kernel_loop.json"


def done(ret=0, errno=0, wstatus=0, finished=1, reaped=1):
    return {"reaped": reaped, "wstatus": wstatus, "done": finished, "ret": ret, "errno": errno}


@pytest.mark.parametrize("kind,r,want", [
    ("file_read", done(ret=24), "ok"),
    ("file_read", done(ret=-1, errno=1), "denied"),
    ("file_read", done(ret=-1, errno=2), "error:errno 2"),
    ("file_write", done(wstatus=9, finished=0), "killed"),
    ("file_write", done(wstatus=11, finished=0), "error:signal 11"),
    ("exec", done(wstatus=42 << 8, finished=0), "ok"),
    ("exec", done(ret=-1, errno=1), "denied"),
    ("exec", done(ret=-1, errno=13), "error:errno 13"),
    ("connect", done(reaped=0, finished=0), "error:did not finish"),
])
def test_fate_reads_only_the_process_outcome(kind, r, want):
    assert kl.fate(kind, r) == want


def test_denied_means_the_errno_the_policy_returns():
    doc = yaml.safe_load("spec:\n  kprobes:\n  - selectors:\n    - matchActions:\n      - action: Override\n        argError: -13\n")
    assert kl.deny_errnos(doc) == {1, 13}
    assert kl.fate("file_read", done(ret=-1, errno=13), kl.deny_errnos(doc)) == "denied"
    assert kl.fate("file_read", done(ret=-1, errno=13)) == "error:errno 13"
    assert kl.deny_errnos({"spec": {"kprobes": [{"selectors": [{"matchActions": [{"action": "Sigkill"}]}]}]}}) == {1}


def test_policy_state_reads_tetras_json_and_nothing_else(monkeypatch):
    listing = '{"policies":[{"name":"p","state":"TP_STATE_ENABLED"},{"name":"q","state":"TP_STATE_LOAD_ERROR","error":"bad"}]}'
    monkeypatch.setattr(kl, "tetra", lambda *a: (0, listing + '\nlevel=warn msg="Could not find BPF map root"'))
    assert (kl.policy_state("p"), kl.policy_state("q"), kl.policy_state("r")) == ("TP_STATE_ENABLED", "TP_STATE_LOAD_ERROR bad", None)
    monkeypatch.setattr(kl, "tetra", lambda *a: (0, ""))
    assert kl.policy_state("p") is None
    # an answer that cannot be read is never taken for "the policy is gone"
    monkeypatch.setattr(kl, "tetra", lambda *a: (0, "level=warn msg=x"))
    assert kl.policy_state("p").startswith("unreadable")
    monkeypatch.setattr(kl, "tetra", lambda *a: (1, "connection refused"))
    assert kl.policy_state("p").startswith("unreadable")


def test_loading_is_not_a_final_state():
    assert not kl.settled(None)
    assert not kl.settled("TP_STATE_LOADING")
    assert kl.settled("TP_STATE_ENABLED")
    assert kl.settled("TP_STATE_LOAD_ERROR policy handler 'tracing' failed loading policy 'x'")


def test_load_causes_are_named_from_tetragons_message():
    multi = ("TP_STATE_LOAD_ERROR policy handler 'tracing' failed loading policy 'deny-exec-nc': override validation failed: "
             "can't override 'security_bprm_check' function with kprobe_multi, use --disable-kprobe-multi option")
    addr = ("TP_STATE_LOAD_ERROR policy handler 'tracing' failed loading policy 'kill-egress-ru': parseMatchArgs  error: "
            "writeMatchAddrsInMap error: MatchArgs value .ru invalid: parse IP: IP address is invalid")
    assert kl.NEEDS_NO_KPROBE_MULTI in multi
    assert "kprobe_multi" in kl.load_cause(multi) and "DAddr" in kl.load_cause(addr)
    assert kl.load_cause("something new") == "something new"


def test_kernel_verdict():
    assert kl.kernel_verdict("ok", "ok", []) == "none"
    assert kl.kernel_verdict("ok", "ok", ["POST"]) == "alert"
    assert kl.kernel_verdict("ok", "killed", ["SIGKILL"]) == "block"
    assert kl.kernel_verdict("ok", "denied", []) == "block"
    # an enforcement event without an effect on the process is not a block
    assert kl.kernel_verdict("ok", "ok", ["SIGKILL"]) == "alert"
    # an action that fails without any policy proves nothing
    assert kl.kernel_verdict("denied", "denied", ["OVERRIDE"]) is None
    assert kl.kernel_verdict("ok", "error:errno 2", []) is None


def test_shared_memory_layout_matches_the_c_structs():
    head = re.search(r"struct head \{(.*?)\};", kl.AGENT_C, re.S).group(1)
    names = [n.strip() for n in re.search(r"uint32_t ([^;]*);", head).group(1).split(",")]
    for off, name in ((kl.H_READY, "ready"), (kl.H_COLLECT, "collect"), (kl.H_COLLECTED, "collected"), (kl.H_QUIT, "quit"), (kl.H_FATAL, "fatal")):
        assert names[off // 4] == name
    assert 4 * len(names) + int(re.search(r"char note\[(\d+)\]", head).group(1)) == kl.HEAD_SIZE
    run = re.search(r"struct run \{(.*?)\};", kl.AGENT_C, re.S).group(1)
    sizes = [int(n) for n in re.findall(r"char \w+\[(\d+)\]", run)]
    assert re.findall(r"char (\w+)\[", run) == ["resolved", "exe", "note"] and 64 + sum(sizes) == kl.RUN_SIZE
    raw = (struct.pack("<5I2iIiIi", 1, 1, 1, 1, 0, -1, 1, 1, 9, 2, 0).ljust(64, b"\0") + b"/run/x".ljust(448, b"\0")
           + b"/usr/bin/cat".ljust(256, b"\0") + b"why".ljust(256, b"\0"))
    assert len(raw) == kl.RUN_SIZE
    r = kl.decode_run(raw)
    assert (r["wstatus"], r["effect"], r["resolved"], r["exe"], r["note"]) == (9, True, "/run/x", "/usr/bin/cat", "why")


def test_cause_uses_the_path_the_kernel_resolved():
    case = kl.realism_cases()[0]
    doc, ev = yaml.safe_load(case["text"]), case["events"][0]
    real = "/run/secrets/kubernetes.io/serviceaccount/..2026/token"
    assert kl.sim_verdict(doc, ev) == "alert"
    assert kl.cause_of(doc, ev, real, "alert", "none", []).startswith("path resolution")
    assert kl.cause_of(doc, ev, ev["path"], "alert", "none", []) == "unexplained"


def test_cause_uses_the_binary_the_kernel_resolved():
    """Run 49714752182: started as /bin/cat on debian:12-slim, matchBinaries matched /usr/bin/cat and not /bin/cat."""
    cases = {c["id"]: c for c in kl.realism_cases()}
    for title, kernel in (("calling binary /bin/cat on the same image", "none"), ("calling binary /usr/bin/cat on the same image", "alert")):
        doc, ev = yaml.safe_load(cases[title]["text"]), cases[title]["events"][0]
        assert ev["process"] == "/bin/cat" and kl.sim_verdict(doc, ev) != kernel
        assert kl.cause_of(doc, ev, "", kl.sim_verdict(doc, ev), kernel, [], "/usr/bin/cat").startswith("binary path resolution")
        assert kl.cause_of(doc, ev, "", kl.sim_verdict(doc, ev), kernel, []) == "unexplained"


def test_sample_covers_every_hook_in_audit_and_enforcement():
    cands, skipped = kl.load_candidates()
    chosen = kl.choose(cands, 2, 1)
    got = {(c["hook"], c["action"] != "Post") for c in chosen}
    assert got == {(h, e) for h in HOOKS for e in (False, True)}
    assert {c["source"] for c in chosen} == {"tuned", "gold"}
    assert [c["id"] for c in chosen] == [c["id"] for c in kl.choose(cands, 2, 1)]
    assert not any(c["id"].startswith("t7") for c in cands)
    assert skipped
    for c in chosen:  # nothing the safety lint refuses is ever loaded into a cluster
        assert not kl.unsafe_to_load(verify_text(c["text"]).lint_findings)


def test_summary_counts_add_up():
    ev = {"t": "exec", "process": "/bin/sh", "path": "/x", "pod_labels": None, "namespace": None}
    rows = [{"event": ev, "simulator": "block", "kernel": "block", "measured": "killed"},
            {"event": ev, "simulator": "alert", "kernel": "none", "measured": "ok", "cause": "because"},
            {"event": ev, "simulator": "none", "kernel": None, "measured": "error:errno 2", "why": "missing"}]
    p = {"source": "gold", "id": "t1-0001", "hook": "security_bprm_check", "action": "Sigkill", "loaded": True, "events": rows}
    multi = "TP_STATE_LOAD_ERROR ... with kprobe_multi, use --disable-kprobe-multi option"
    second = dict(p, action="Override", tetragon_flags=["disable-kprobe-multi"], default_flags_load_error=multi,
                  control_plane={"while_loaded": ["kubectl exec failed: read apiserver-kubelet-client.crt: operation not permitted"],
                                 "after_delete": []})
    s = kl.summarize([p, dict(p, loaded=False, load_error="API server: no", events=[]), second])
    assert (s["policies"], s["policies_loaded"], s["events"], s["events_compared"], s["events_agree"], s["events_disagree"]) == (3, 2, 6, 4, 2, 2)
    assert s["disagreement_causes"] == {"because": 2} and s["not_compared"] == {"missing": 2}
    assert s["not_loaded"] == {"the Kubernetes API server rejected the object": 1}
    assert s["second_pass"] == {f"{kl.load_cause(multi)}; with --disable-kprobe-multi: loaded": 1}
    assert s["by_tetragon_flags"] == {"--disable-kprobe-multi": {"compared": 2, "agree": 1}, "default": {"compared": 2, "agree": 1}}
    assert s["control_plane_broken_while_loaded"] == {"kubectl exec failed": ["gold t1-0001"]}


@pytest.fixture(scope="module")
def report():
    if not REPORT.exists():
        pytest.skip("no recorded run")
    return json.loads(REPORT.read_text(encoding="utf-8"))


def test_recorded_summary_matches_its_rows(report):
    assert report["summary"] == kl.summarize(report["policies"])
    assert report["realism_summary"] == kl.summarize(report["realism"])


def test_recorded_run_covers_all_hooks_and_modes(report):
    seen = {(p["hook"], p["action"] != "Post") for p in report["policies"] if p["loaded"]}
    assert seen == {(h, e) for h in HOOKS for e in (False, True)}
    for p in report["policies"]:
        kinds = {e["kernel"] for e in p["events"]}
        if p["loaded"] and p["events"]:
            assert "none" in kinds, f"{p['id']}: no near miss was measured"


def test_every_disagreement_has_a_cause(report):
    for p in report["policies"] + report["realism"]:
        for e in p["events"]:
            if e["kernel"] is not None and e["kernel"] != e["simulator"]:
                assert e["cause"] and e["cause"] != "unexplained", (p["id"], e)


def test_simulator_still_gives_the_verdicts_that_were_compared(report):
    """Changing the simulator must not silently change what was checked against the kernel."""
    for p in report["policies"] + report["realism"]:
        doc = yaml.safe_load(p["text"])
        for e in p["events"]:
            assert kl.sim_verdict(doc, e["event"]) == e["simulator"], (p["id"], e["event"])
