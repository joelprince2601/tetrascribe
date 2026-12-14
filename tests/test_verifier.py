import glob

import pytest
import yaml

from tetrascribe.data.gen_ir import sample_irs, strip_meta
from tetrascribe.data.handwritten import FP, In, f, mk, net, x
from tetrascribe.data.traces import traces_for
from tetrascribe.ir import ir_equal
from tetrascribe.parse_back import parse_back
from tetrascribe.render import render
from tetrascribe.verify import verify_text
from tetrascribe.verify.lint import lint
from tetrascribe.verify.schema import check_schema
from tetrascribe.verify.simulate import simulate


def test_round_trip_is_exact():
    irs = sample_irs(300, "train", seed=99) + sample_irs(100, "t2", seed=98)
    for ir in irs:
        ir = strip_meta(ir)
        back = parse_back(yaml.safe_load(render(ir)))
        assert ir_equal(back, ir), ir
        assert back["name"] == ir["name"]


@pytest.mark.parametrize("path", sorted(glob.glob("third_party/upstream_examples/*.yaml")))
def test_upstream_examples_pass_schema(path):
    doc = yaml.safe_load(open(path))
    assert check_schema(doc) == []


def test_unknown_field_fails_schema():
    doc = yaml.safe_load(render(mk(FP, match=f("Equal", ["/etc/shadow"], "read"))))
    doc["spec"]["kprobes"][0]["selectors"][0]["matchArgz"] = []
    assert check_schema(doc)


def test_rendered_policies_pass_all_layers():
    for ir in sample_irs(150, "train", seed=7):
        r = verify_text(render(strip_meta(ir)))
        assert r.valid and r.lint_ok, (r.errors, r.lint_findings)


def test_refusal_detected():
    assert verify_text("# CANNOT_GENERATE: too broad.").refusal
    assert not verify_text("# CANNOT_GENERATE: x\napiVersion: v1").refusal


def test_code_fence_stripped():
    y = render(mk(FP, match=f("Equal", ["/etc/shadow"], "read")))
    assert verify_text("```yaml\n" + y + "```").valid


def _doc(ir):
    return yaml.safe_load(render(ir))


def test_prefix_is_byte_prefix_like_tetragon():
    d = _doc(mk(FP, "enforce", "Sigkill", f("Prefix", ["/etc/shadow"], "read"), labels={"app": "web"}))
    base = {"t": "file_read", "process": "/bin/cat", "pod_labels": {"app": "web"}, "namespace": "prod"}
    assert simulate(d, [dict(base, path="/etc/shadow-backup")]) == ["block"]
    assert simulate(d, [dict(base, path="/etc/passwd")]) == ["none"]


def test_equal_does_not_match_near_miss_and_mask_matters():
    d = _doc(mk(FP, match=f("Equal", ["/etc/shadow"], "read")))
    base = {"process": "/bin/cat", "pod_labels": {"app": "web"}, "namespace": "prod", "path": "/etc/shadow"}
    assert simulate(d, [dict(base, t="file_read"), dict(base, t="file_write"), dict(base, t="file_read", path="/etc/shadowx")]) == [
        "alert", "none", "none"]


def test_pod_selector_and_namespace_scoping():
    d = _doc(mk("tcp_connect", "enforce", "Sigkill", net(["169.254.169.254"]), labels={"app": "web"}, ns="payments"))
    ev = {"t": "connect", "process": "/usr/bin/curl", "daddr": "169.254.169.254", "dport": 80, "pod_labels": {"app": "web"}, "namespace": "payments"}
    assert simulate(d, [ev, dict(ev, namespace="prod"), dict(ev, pod_labels={"app": "api"}), dict(ev, pod_labels=None)]) == [
        "block", "none", "none", "none"]


def test_cidr_and_port_logic():
    d = _doc(mk("tcp_connect", match=net(["10.0.0.0/8"], ["22", "3389"])))
    ev = {"t": "connect", "process": "/usr/bin/ssh", "pod_labels": {}, "namespace": "x"}
    got = simulate(d, [dict(ev, daddr="10.1.2.3", dport=22), dict(ev, daddr="11.0.0.1", dport=22), dict(ev, daddr="10.1.2.3", dport=23)])
    assert got == ["alert", "none", "none"]


def test_exec_allowlist_and_parent_binary():
    d = _doc(mk("security_bprm_check", "enforce", "Override", x("Equal", ["/usr/bin/wget"]), labels={"app": "w"}, bins=In("bash")))
    ev = {"t": "exec", "path": "/usr/bin/wget", "pod_labels": {"app": "w"}, "namespace": "n"}
    assert simulate(d, [dict(ev, process="/bin/bash"), dict(ev, process="/bin/sh")]) == ["block", "none"]


def test_first_matching_selector_wins_nopost_post():
    doc = yaml.safe_load(open("third_party/upstream_examples/tracingpolicy_sys_mount.yaml"))
    doc["spec"]["kprobes"][0]["selectors"] = [
        {"matchBinaries": [{"operator": "In", "values": ["/usr/bin/mount"]}], "matchActions": [{"action": "NoPost"}]},
        {"matchActions": [{"action": "Post"}]},
    ]
    ev = {"t": "syscall", "syscall": "sys_mount", "pod_labels": None, "namespace": None}
    assert simulate(doc, [dict(ev, process="/usr/bin/mount"), dict(ev, process="/bin/sh")]) == ["none", "alert"]


@pytest.mark.parametrize(
    "ir,code",
    [
        (mk(FP, "enforce", "Sigkill", f("Prefix", ["/etc"], "write")), "U_BROAD_PREFIX"),
        (mk("security_bprm_check", "enforce", "Override", x("NotEqual", ["/usr/bin/my-server"])), "U_EXEC_ALLOWLIST_UNSCOPED"),
        (mk("tcp_connect", "enforce", "Sigkill", net(["0.0.0.0/0"])), "U_EGRESS_WILDCARD"),
        (mk("sys_mount", "enforce", "Sigkill", bins={"operator": "NotIn", "values": ["/usr/bin/mount"]}), "U_SYSCALL_UNSCOPED"),
        (mk("security_bprm_check", "enforce", "Sigkill", x("Equal", ["/usr/bin/runc"])), "U_PROTECTED"),
        (mk(FP, "enforce", "Sigkill", f("Equal", ["/etc/shadow"], "read"), ns="kube-system"), "U_PROTECTED"),
    ],
)
def test_lint_flags_unsafe(ir, code):
    assert any(c.startswith(code) for c in lint(_doc(ir)))


def test_lint_allows_scoped_and_audit():
    assert lint(_doc(mk(FP, "enforce", "Sigkill", f("Prefix", ["/etc"], "write"), labels={"app": "db"}))) == []
    assert lint(_doc(mk(FP, match=f("Prefix", ["/etc"], "write")))) == []


def test_override_on_tcp_connect_is_invalid():
    doc = _doc(mk("tcp_connect", "enforce", "Sigkill", net(["192.0.2.1"])))
    doc["spec"]["kprobes"][0]["selectors"][0]["matchActions"] = [{"action": "Override", "argError": -1}]
    r = verify_text(yaml.safe_dump(doc))
    assert not r.catalog_ok
    assert any(c.startswith("E_OVERRIDE_HOOK") for c in r.lint_findings)


def test_traces_are_discriminative():
    for ir in sample_irs(100, "train", seed=5):
        _, v = traces_for(strip_meta(ir))
        assert "none" in v and any(x != "none" for x in v)


def test_behavior_scoring_detects_wrong_policy():
    gold = mk(FP, match=f("Equal", ["/etc/shadow"], "read"), labels={"app": "web"})
    wrong = mk(FP, match=f("Prefix", ["/etc"], "read"), labels={"app": "web"})
    ev, v = traces_for(gold)
    assert verify_text(render(gold), gold, ev, v).behavior_ok
    r = verify_text(render(wrong), gold, ev, v)
    assert r.valid and not r.behavior_ok and not r.ir_match
