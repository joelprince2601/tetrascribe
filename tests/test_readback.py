"""The plain-English read-back says what the policy does: every filter, every binary operator, the scope and the action.

The first three tests are the cases where the earlier read-back (the training-intent templates) stated the opposite of
the policy or dropped a filter.
"""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest
import yaml

from tetrascribe import demo, readback
from tetrascribe.data.handwritten import FP, NotIn, f, mk, net, x
from tetrascribe.readback import NO_READBACK, read_back
from tetrascribe.render import render

ROOT = Path(__file__).resolve().parents[1]
BP, TC = "security_bprm_check", "tcp_connect"


def _doc(ir):
    return yaml.safe_load(render(ir))


def _sel(doc, i=0):
    return doc["spec"]["kprobes"][0]["selectors"][i]


def test_exec_postfix_is_not_read_as_an_allowlist():
    said = demo.read_back(mk(BP, "enforce", "Sigkill", x("Postfix", ["/xmrig"]), labels={"app": "web"}))
    assert said.startswith("Kill the process (SIGKILL) when any process executes a binary whose path ends with /xmrig,")
    assert "other than" not in said and "allow" not in said.lower()


def test_a_not_in_binary_filter_is_read_as_not_in():
    said = demo.read_back(mk(TC, "enforce", "Sigkill", net(["169.254.169.254"]), bins=NotIn("curl")))
    assert "a process running any binary other than /usr/bin/curl opens a TCP connection to 169.254.169.254" in said


def test_egress_not_daddr_with_a_port_keeps_both_filters():
    said = demo.read_back(mk(TC, "enforce", "Sigkill", net(["10.0.0.0/8"], ["443"], op_a="NotDAddr"), labels={"app": "web"}))
    assert "opens a TCP connection to an address outside 10.0.0.0/8 on port 443, in pods labeled app=web." in said


@pytest.mark.parametrize("kw,where", [
    ({}, "on every node, including processes on the host."),
    ({"labels": {"app": "web", "tier": "db"}}, "in pods labeled app=web and tier=db."),
    ({"ns": "payments"}, "in every pod in namespace payments."),
    ({"labels": {"app": "web"}, "ns": "payments"}, "in pods labeled app=web in namespace payments."),
])
def test_scope_and_the_host(kw, where):
    said = read_back(_doc(mk(BP, "enforce", "Sigkill", x("Equal", ["/usr/bin/nc"]), **kw)))
    assert where in said
    assert ("including processes on the host" in said) is (not kw)


def test_an_empty_pod_selector_and_pod_expressions():
    d = _doc(mk(BP, match=x("Equal", ["/usr/bin/nc"])))
    d["spec"]["podSelector"] = {}
    assert "in every pod (host processes are not covered)." in read_back(d)
    d["spec"]["podSelector"] = {"matchExpressions": [
        {"key": "k8s:io.kubernetes.pod.namespace", "operator": "In", "values": ["prod", "staging"]},
        {"key": "app", "operator": "NotIn", "values": ["web", "api"]},
        {"key": "tier", "operator": "Exists"}, {"key": "canary", "operator": "DoesNotExist"}]}
    assert ("in pods in namespace prod or staging, where label app is absent or has none of the values web, api, "
            "that have a label tier, that have no label canary.") in read_back(d)


def test_the_namespace_label_every_pod_has_is_read_for_what_it_selects():
    """Tetragon gives every pod k8s:io.kubernetes.pod.namespace: Exists on it is every pod, DoesNotExist is no pod."""
    d = _doc(mk(FP, "enforce", "Sigkill", f("Prefix", ["/etc/"])))
    d["spec"]["podSelector"] = {"matchExpressions": [{"key": "k8s:io.kubernetes.pod.namespace", "operator": "Exists"}]}
    said = read_back(d)
    assert "in every pod (host processes are not covered)." in said and "that have a label" not in said
    d["spec"]["podSelector"]["matchExpressions"].append({"key": "app", "operator": "Exists"})
    assert "in pods that have a label app." in read_back(d)
    d["spec"]["podSelector"] = {"matchExpressions": [{"key": "k8s:io.kubernetes.pod.namespace", "operator": "DoesNotExist"}]}
    assert "in no pod (Tetragon gives every pod the label k8s:io.kubernetes.pod.namespace" in read_back(d)


def test_values_are_said_as_tetragon_stores_them_and_never_with_raw_control_characters():
    d = _doc(mk(BP, "enforce", "Sigkill", x("Postfix", ["/xmrig"]), labels={"app": "web"}))
    _sel(d)["matchArgs"][0]["values"] = ["/xmrig\0"]
    assert "whose path ends with /xmrig, in pods labeled app=web." in read_back(d)  # Tetragon strips trailing NULs
    _sel(d)["matchArgs"][0]["values"] = ["/x\x1b[31mmrig"]
    _sel(d)["matchBinaries"] = [{"operator": "In", "values": ["/bin/s\u202eh"]}]
    d["spec"]["podSelector"] = {"matchExpressions": [{"key": "app", "operator": "In", "values": ["w\neb"]}]}
    said = read_back(d)
    assert r"ends with /x\x1b[31mmrig" in said and r"running /bin/s\u202eh" in said and r"is w\neb" in said
    assert said.isprintable()


@pytest.mark.parametrize("op,phrase", [
    ("Equal", "whose path is /etc/shadow or /etc/gshadow"),
    ("NotEqual", "whose path is anything other than /etc/shadow and /etc/gshadow"),
    ("Prefix", "whose path starts with /etc/shadow or /etc/gshadow"),
    ("Postfix", "whose path ends with /etc/shadow or /etc/gshadow"),
])
def test_every_path_operator(op, phrase):
    said = read_back(_doc(mk(FP, match=f(op, ["/etc/shadow", "/etc/gshadow"], "read"), labels={"app": "web"})))
    assert said.startswith(f"Report, without blocking, when any process reads a file {phrase}, in pods labeled app=web.")


@pytest.mark.parametrize("op,phrase", [
    ("In", "a process running /bin/sh or /bin/bash"),
    ("NotIn", "a process running any binary other than /bin/sh and /bin/bash"),
    ("Prefix", "a process whose binary path starts with /bin/sh or /bin/bash"),
    ("NotPrefix", "a process whose binary path does not start with /bin/sh or /bin/bash"),
    ("Postfix", "a process whose binary path ends with /bin/sh or /bin/bash"),
    ("NotPostfix", "a process whose binary path does not end with /bin/sh or /bin/bash"),
])
def test_every_binary_operator(op, phrase):
    d = _doc(mk("sys_setuid", "enforce", "Sigkill", bins={"operator": "In", "values": ["/bin/sh"]}, labels={"app": "web"}))
    _sel(d)["matchBinaries"] = [{"operator": op, "values": ["/bin/sh", "/bin/bash"]}]
    assert read_back(d).startswith(f"Kill the process (SIGKILL) when {phrase} calls setuid, in pods labeled app=web.")


@pytest.mark.parametrize("ops,phrase", [
    ((["10.0.0.0/8", "192.0.2.7"], None, "DAddr", "DPort"), "to an address in 10.0.0.0/8 or 192.0.2.7"),
    ((None, ["22", "3389"], "DAddr", "DPort"), "on port 22 or 3389"),
    ((None, ["22", "80"], "DAddr", "NotDPort"), "on a port other than 22 and 80"),
    ((None, ["8000:8080"], "DAddr", "DPort"), "on ports 8000:8080 (8000 to 8080)"),
])
def test_every_socket_operator(ops, phrase):
    addrs, ports, op_a, op_p = ops
    said = read_back(_doc(mk(TC, match=net(addrs, ports, op_a=op_a, op_p=op_p), labels={"app": "web"})))
    assert said == f"Report, without blocking, when any process opens a TCP connection {phrase}, in pods labeled app=web."


def test_actions_pids_arguments_and_selector_order():
    d = _doc(mk("sys_setuid", "enforce", "Override", [{"index": 0, "operator": "Equal", "values": ["0"]}],
                bins={"operator": "In", "values": ["/bin/sh"]}, labels={"app": "web"}))
    _sel(d)["matchActions"] = [{"action": "Post"}, {"action": "Override", "argError": -13}]
    _sel(d)["matchPIDs"] = [{"operator": "NotIn", "values": [1]}]
    d["spec"]["kprobes"][0]["selectors"].append({"matchActions": [{"action": "NoPost"}]})
    assert read_back(d) == (
        "Block the call (it fails with error -13, EACCES) and report it when a process running /bin/sh and with a PID "
        "other than 1 calls setuid, where the new UID is 0, in pods labeled app=web. Otherwise, send no event when any "
        "process calls setuid, in pods labeled app=web.")


def test_file_policies_say_what_security_file_permission_does_not_see():
    said = read_back(_doc(mk(FP, match=f("Prefix", ["/etc/"], "write"), labels={"app": "web"})))
    assert "mmap" in said and "truncation" in said
    assert "mmap" not in read_back(_doc(mk(BP, match=x("Equal", ["/usr/bin/nc"]))))


def test_byte_prefix_and_exec_parent_notes():
    said = read_back(_doc(mk(BP, match=x("Prefix", ["/tmp"]), bins={"operator": "In", "values": ["/bin/sh"]})))
    assert "/tmp also matches /tmpx" in said and "the parent" in said


@pytest.mark.parametrize("edit", [
    lambda d: d["spec"]["kprobes"][0].update(call="security_bprm_checks"),
    lambda d: _sel(d)["matchArgs"][0].update(operator="SubString"),
    lambda d: _sel(d).update(matchActions=[{"action": "Signal", "argSig": 9}]),
    lambda d: _sel(d).update(matchNamespaces=[{"namespace": "Pid", "operator": "In", "values": ["host_ns"]}]),
    lambda d: _sel(d).update(matchBinaries=[{"operator": "In", "values": ["/bin/sh"], "followChildren": True}]),
    lambda d: _sel(d).update(matchActions=[{"action": "Override", "argError": 0}]),
    lambda d: _sel(d)["matchArgs"].append({"index": 3, "operator": "Equal", "values": ["x"]}),
    lambda d: d["spec"].update(podSelector={"matchExpressions": [{"key": "app", "operator": "Near", "values": ["x"]}]}),
])
def test_shapes_it_does_not_cover_say_so(edit):
    d = _doc(mk(BP, "enforce", "Override", x("Equal", ["/usr/bin/nc"]), labels={"app": "web"}))
    edit(d)
    assert read_back(d) == NO_READBACK


def _words(text: str) -> set[str]:
    return {w.rstrip(".") for w in re.findall(r"[^\s,()]+", text)}


@pytest.mark.parametrize("s", ["t1", "t2", "t3", "t4", "t5", "t6"])
def test_read_back_is_total_and_faithful_on_every_gold_policy(s):
    n = 0
    for row in map(json.loads, (ROOT / "outputs" / "_reference" / "gold" / f"{s}.jsonl").read_text(encoding="utf-8").splitlines()):
        if row["output"].startswith("#"):
            continue
        d = yaml.safe_load(row["output"])
        said, words = read_back(d), _words(read_back(d))
        assert said != NO_READBACK, row["id"]
        sel = (d["spec"]["kprobes"][0].get("selectors") or [{}])[0]
        for m in sel.get("matchArgs") or []:
            if m["index"] == 0:
                assert all(v in words for v in m["values"]), (row["id"], said)
        for b in sel.get("matchBinaries") or []:
            assert all(v in words for v in b["values"]), (row["id"], said)
        for k, v in ((d["spec"].get("podSelector") or {}).get("matchLabels") or {}).items():
            assert f"{k}={v}" in words, (row["id"], said)
        enforces = any(a["action"] in ("Sigkill", "Override") for a in sel.get("matchActions") or [])
        assert said.startswith(("Kill", "Block")) is enforces and said.startswith("Report") is (not enforces), row["id"]
        negated = any(m["operator"].startswith("Not") for m in sel.get("matchArgs") or []) or any(
            b["operator"] == "NotIn" for b in sel.get("matchBinaries") or [])
        assert bool(re.search("other than|outside", said)) is negated, (row["id"], said)
        unscoped = not d["spec"].get("podSelector") and d["kind"] == "TracingPolicy"
        assert ("including processes on the host" in said) is unscoped, row["id"]
        n += 1
    assert n > 0


def test_demo_and_check_use_the_read_back():
    ir = mk(FP, "enforce", "Override", f("Equal", ["/etc/shadow"], "read"), labels={"app": "web"})
    text = render(ir)
    assert demo.read_back(ir) == demo.read_back(_doc(ir)) == readback.read_back(_doc(ir)) == demo.check(text)["readback"]
    multi = _doc(ir)
    multi["spec"]["kprobes"].append(copy.deepcopy(multi["spec"]["kprobes"][0]))
    shown = demo.check(yaml.safe_dump(multi, sort_keys=False))
    assert shown["ir"] is None and shown["readback"].count("Block the call") == 2  # beyond the IR, still read back
    assert demo.check(text.replace("security_file_permission", "nope"))["readback"] == ""  # invalid: nothing to say
