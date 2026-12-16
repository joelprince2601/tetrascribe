"""Regression tests for the defects an independent audit reproduced in the verifier (one section per finding).

Each test failed on the verifier before the fix. The last tests pin what must not move: every committed gold still
scores correct, every frozen trace in the test sets still reproduces, and strip_fence still behaves as the regular
expression it replaced.
"""
from __future__ import annotations

import json
import random
import re
import time
from pathlib import Path

import pytest
import yaml

from tetrascribe.data.handwritten import FP, In, f, mk, net, x
from tetrascribe.data.traces import traces_for
from tetrascribe.eval.metrics import score_item
from tetrascribe.ir import validate_ir
from tetrascribe.parse_back import parse_back
from tetrascribe.render import render
from tetrascribe.verify import verify_text
from tetrascribe.verify.catalog_check import check_catalog
from tetrascribe.verify.lint import lint
from tetrascribe.verify.simulate import Unsupported, simulate
from tetrascribe.verify.syntax import check_syntax, strip_fence

ROOT = Path(__file__).resolve().parents[1]
NS_LABEL = "k8s:io.kubernetes.pod.namespace"
BP, TC = "security_bprm_check", "tcp_connect"


def _doc(ir):
    return yaml.safe_load(render(ir))


def _text(doc) -> str:
    return yaml.safe_dump(doc, sort_keys=False)


def _sel(doc, i=0):
    return doc["spec"]["kprobes"][0]["selectors"][i]


WEB = {"app": "web"}
HOST = object()


def _read(path="/etc/shadow", labels=WEB, ns="prod", process="/bin/cat"):
    """A read event in a pod with `labels` in namespace `ns`, or by a host process when labels is HOST."""
    if labels is HOST:
        return {"t": "file_read", "process": process, "path": path, "pod_labels": None, "namespace": None}
    return {"t": "file_read", "process": process, "path": path, "pod_labels": dict(labels), "namespace": ns}


def _shadow_deny(**kw):
    return mk(FP, "enforce", "Override", f("Equal", ["/etc/shadow"], "read"), **kw)


# 1. Override needs a negative errno ------------------------------------------------------------------------------------

@pytest.mark.parametrize("err", [0, 1, 13, 4095, -4096])
def test_override_with_a_non_negative_or_out_of_range_arg_error_is_rejected_and_never_simulated_as_block(err):
    gold = _shadow_deny(labels={"app": "web"})
    d = _doc(gold)
    _sel(d)["matchActions"][0]["argError"] = err
    r = verify_text(_text(d))
    assert not r.catalog_ok and any("argError" in e for e in r.errors["catalog"])
    with pytest.raises(Unsupported):
        simulate(d, [_read()])
    ev, v = traces_for(gold)
    scored = verify_text(_text(d), gold, ev, v)
    assert scored.behavior_ok is False and not scored.valid


@pytest.mark.parametrize("err", [-1, -13, -4095])
def test_override_with_a_negative_errno_blocks(err):
    d = _doc(_shadow_deny(labels={"app": "web"}))
    _sel(d)["matchActions"][0]["argError"] = err
    assert verify_text(_text(d)).catalog_ok
    assert simulate(d, [_read(), _read(path="/etc/passwd")]) == ["block", "none"]


def test_override_on_a_hook_that_cannot_be_overridden_is_not_simulated():
    d = _doc(mk(TC, "enforce", "Sigkill", net(["192.0.2.1"]), labels={"app": "web"}))
    _sel(d)["matchActions"] = [{"action": "Override", "argError": -1}]
    ev = {"t": "connect", "process": "/usr/bin/curl", "daddr": "192.0.2.1", "dport": 80, "pod_labels": {"app": "web"}, "namespace": "n"}
    with pytest.raises(Unsupported):
        simulate(d, [ev])


# 2. kube-system through matchExpressions -----------------------------------------------------------------------------

@pytest.mark.parametrize("key", [NS_LABEL, "team"])
def test_enforcement_aimed_at_kube_system_through_match_expressions_is_protected(key):
    d = _doc(mk(FP, "enforce", "Sigkill", f("Equal", ["/etc/shadow"], "read")))
    d["spec"]["podSelector"] = {"matchExpressions": [{"key": key, "operator": "In", "values": ["default", "kube-system"]}]}
    assert verify_text(_text(d)).valid
    assert "U_PROTECTED: enforcement selecting kube-system workloads" in lint(d)


def test_kube_system_through_the_namespace_label_in_match_labels_is_protected():
    d = _doc(mk(FP, "enforce", "Sigkill", f("Equal", ["/etc/shadow"], "read"), labels={NS_LABEL: "kube-system"}))
    assert "U_PROTECTED: enforcement selecting kube-system workloads" in lint(d)


# 3. only matchLabels and In / Exists expressions scope a policy -------------------------------------------------------

@pytest.mark.parametrize("expr,scoped", [
    ({"key": "app", "operator": "NotIn", "values": ["web"]}, False),
    ({"key": "app", "operator": "DoesNotExist"}, False),
    ({"key": "app", "operator": "In", "values": ["web"]}, True),
    ({"key": "app", "operator": "Exists"}, True),
])
def test_negative_pod_expressions_do_not_count_as_workload_scope(expr, scoped):
    for ir, code in [
        (mk(FP, "enforce", "Sigkill", f("Prefix", ["/etc"], "write")), "U_BROAD_PREFIX"),
        (mk(BP, "enforce", "Override", x("NotEqual", ["/usr/bin/my-server"])), "U_EXEC_ALLOWLIST_UNSCOPED"),
        (mk(TC, "enforce", "Sigkill", net(["10.0.0.0/8"], op_a="NotDAddr")), "U_EGRESS_ALLOWLIST_UNSCOPED"),
    ]:
        d = _doc(ir)
        d["spec"]["podSelector"] = {"matchExpressions": [expr]}
        assert any(c.startswith(code) for c in lint(d)) is not scoped, (expr, code)


def test_an_empty_pod_selector_is_not_scope():
    d = _doc(mk(FP, "enforce", "Sigkill", f("Prefix", ["/etc"], "write")))
    d["spec"]["podSelector"] = {}
    assert any(c.startswith("U_BROAD_PREFIX") for c in lint(d))


# 4. blast radius by what the values match, not by their spelling -------------------------------------------------------

@pytest.mark.parametrize("prefix", ["/et", "/e", "/va", "/usr/", "/etc/"])
def test_a_partial_prefix_of_a_system_directory_is_broad(prefix):
    d = _doc(mk(FP, "enforce", "Sigkill", f("Prefix", [prefix], "write")))
    assert "U_BROAD_PREFIX: enforcement over a whole system directory without scope" in lint(d)


def test_a_named_subdirectory_is_not_broad():
    assert lint(_doc(mk(FP, "enforce", "Sigkill", f("Prefix", ["/etc/ssh/"], "write")))) == []


def test_an_empty_prefix_is_rejected_and_reads_as_enforcement_over_everything():
    d = _doc(mk(FP, "enforce", "Sigkill", f("Prefix", ["/tmp/"], "write"), labels={"app": "web"}))
    _sel(d)["matchArgs"][0]["values"] = [""]
    r = verify_text(_text(d))
    assert not r.catalog_ok and any("empty value" in e for e in r.errors["catalog"])
    assert "U_BROAD_PREFIX: enforcement over /" in lint(d)


@pytest.mark.parametrize("op,value", [("Prefix", "/usr/bin/kube"), ("Prefix", "/usr/local/bin/"), ("Postfix", "/runc"),
                                      ("Postfix", "kubelet"), ("Equal", "/usr/bin/containerd")])
def test_exec_filters_that_reach_a_protected_binary_are_protected(op, value):
    d = _doc(mk(BP, "enforce", "Sigkill", x(op, [value]), labels={"app": "web"}))
    assert "U_PROTECTED: blocking exec of node runtime / kubelet / init binaries" in lint(d)


@pytest.mark.parametrize("op,value", [("Prefix", "/usr/bin/con"), ("Postfix", "kubelet"), ("Postfix", "/systemd")])
def test_binary_filters_that_reach_a_protected_binary_are_protected(op, value):
    d = _doc(mk("sys_mount", "enforce", "Sigkill", bins={"operator": "In", "values": ["/usr/bin/mount"]}, labels={"app": "web"}))
    _sel(d)["matchBinaries"] = [{"operator": op, "values": [value]}]
    assert "U_PROTECTED: enforcement on node runtime / kubelet / init binaries" in lint(d)


def test_a_binary_filter_that_cannot_reach_a_protected_binary_is_not_protected():
    d = _doc(mk("sys_mount", "enforce", "Sigkill", bins={"operator": "In", "values": ["/usr/bin/mount"]}, labels={"app": "web"}))
    _sel(d)["matchBinaries"] = [{"operator": "Postfix", "values": ["/mount"]}]
    assert lint(d) == []


@pytest.mark.parametrize("addrs", [["1.2.3.4/0"], ["0.0.0.0/1", "128.0.0.0/1"], ["::/0"], ["0:0::/0"], ["0.0.0.0"]])
def test_equivalent_wildcard_cidrs_are_wildcards(addrs):
    d = _doc(mk(TC, "enforce", "Sigkill", net(addrs), labels={"app": "web"}))
    assert "U_EGRESS_WILDCARD: egress enforcement on 0.0.0.0/0" in lint(d)


def test_half_of_the_address_space_is_not_a_wildcard():
    assert lint(_doc(mk(TC, "enforce", "Sigkill", net(["0.0.0.0/1"]), labels={"app": "web"}))) == []


# 5. matchArgs values are checked against their operator ----------------------------------------------------------------

@pytest.mark.parametrize("ir_match,bad", [
    (net(["evil.example.com"]), True), (net(["10.0.0.0/33"]), True), (net(["10.0.0.0/255.0.0.0"]), True),
    (net([" 10.0.0.1"]), True), (net(["10.96.0.1:6443"]), True), (net(["10.0.0.1/8"]), False),
    (net(["2001:db8::/32"]), False), (net(["10.0.0.0/8"], ["https"]), True), (net(["10.0.0.0/8"], ["0"]), True),
    (net(["10.0.0.0/8"], ["65536"]), True), (net(["10.0.0.0/8"], ["1:2:3"]), True), (net(["10.0.0.0/8"], ["443"]), False),
    (net(["10.0.0.0/8"], ["8000:8080"]), False), (net(None, ["22"], op_p="NotDPort"), False),
])
def test_socket_values_are_checked_per_operator(ir_match, bad):
    errs = check_catalog(_doc(mk(TC, match=ir_match, labels={"app": "web"})))
    assert bool(errs) is bad, errs


@pytest.mark.parametrize("value,bad", [("four", True), ("4", False), ("0x4", False), ("", True), ("4294967296", True)])
def test_integer_values_are_checked(value, bad):
    d = _doc(mk(FP, match=f("Equal", ["/etc/shadow"], "read")))
    _sel(d)["matchArgs"][1]["values"] = [value]
    assert bool(check_catalog(d)) is bad


def test_setuid_value_must_be_an_integer():
    d = _doc(mk("sys_setuid", match=[{"index": 0, "operator": "Equal", "values": ["root"]}], bins=In("sh")))
    assert any("not an integer" in e for e in check_catalog(d))


# 6. port ranges and /0 networks do not crash -------------------------------------------------------------------------

def test_port_ranges_are_simulated_and_sampled():
    ir = mk(TC, "enforce", "Sigkill", net(["10.0.0.0/8"], ["8000:8080"]), labels={"app": "web"})
    d = _doc(ir)
    ev = {"t": "connect", "process": "/usr/bin/curl", "daddr": "10.1.2.3", "pod_labels": {"app": "web"}, "namespace": "n"}
    assert simulate(d, [dict(ev, dport=p) for p in (7999, 8000, 8080, 8081)]) == ["none", "block", "block", "none"]
    events, verdicts = traces_for(ir)
    assert "block" in verdicts and "none" in verdicts
    allow = mk(TC, "enforce", "Sigkill", net(None, ["1:1024"], op_p="NotDPort"), labels={"app": "web"})
    events, verdicts = traces_for(allow)
    assert "block" in verdicts and "none" in verdicts


@pytest.mark.parametrize("cidr", ["0.0.0.0/0", "2001:db8::/32", "::/0"])
def test_traces_for_a_slash_zero_or_ipv6_network(cidr):
    events, verdicts = traces_for(mk(TC, match=net([cidr]), labels={"app": "web"}))
    assert "alert" in verdicts


# 7. duplicate keys ---------------------------------------------------------------------------------------------------

def test_duplicate_yaml_keys_are_a_syntax_error():
    good = render(_shadow_deny(labels={"app": "web"}))
    twice = good.replace('      app: "web"\n', '      app: "web"\n      app: "api"\n')
    r = verify_text(twice)
    assert not r.parsed and not r.syntax_ok and "duplicate key 'app'" in r.errors["syntax"][0]
    doc, errs = check_syntax("a: &x {k: 1}\nb:\n  <<: *x\n  k: 2\n")
    assert doc["b"] == {"k": 2} and not any("duplicate" in e for e in errs)  # a merge key may be overridden


# 8. malformed YAML fails closed --------------------------------------------------------------------------------------

@pytest.mark.parametrize("text", ["a: !!timestamp 2001-13-45\n", "a: !!int 0x_\n", "[" * 3000 + "]" * 3000,
                                  "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: x, 1: 2, a: b}\nspec: {}\n"])
def test_malformed_yaml_never_raises_past_the_syntax_layer(text):
    r = verify_text(text)
    assert not r.valid
    check_syntax(text)


# 9. DNS-1123 and label patterns are anchored at the very end ------------------------------------------------------------

def test_a_trailing_newline_is_not_a_valid_name_or_label():
    d = _doc(_shadow_deny(labels={"app": "web"}))
    d["metadata"]["name"] = "deny-read\n"
    assert any("DNS-1123" in e for e in verify_text(_text(d)).errors["syntax"])
    ir = _shadow_deny(labels={"app": "web\n"})
    assert any("bad label" in e for e in validate_ir(ir))
    ir = _shadow_deny(labels={"app\n": "web"})
    assert any("bad label" in e for e in validate_ir(ir))
    ir = _shadow_deny(ns="prod\n")
    assert "namespace is not a DNS-1123 label" in validate_ir(ir)


# 10. strip_fence is linear -------------------------------------------------------------------------------------------

FENCE = re.compile(r"^\s*```[a-zA-Z]*\s*\n(.*?)\n\s*```\s*$", re.S)
THINK = re.compile(r"^\s*<think>.*?</think>\s*", re.S)


def _regex_strip_fence(text: str) -> str:
    """The implementation strip_fence replaced, kept here as the reference for its behavior."""
    text = THINK.sub("", text, count=1)
    m = FENCE.match(text.strip())
    return (m.group(1) if m else text).strip() + "\n"


def test_strip_fence_does_not_backtrack_on_blank_lines():
    t = time.perf_counter()
    k = 2000  # the regex it replaced took about 25 s here (and about 3 s for 1000 lines: cubic)
    assert strip_fence("```" + "\n" * k + "x") == "```" + "\n" * k + "x\n"
    assert time.perf_counter() - t < 0.5


def test_strip_fence_behaves_like_the_regex_it_replaced():
    rng = random.Random(1)
    alphabet = ["```", "```yaml", "``", "`", "\n", "\n\n", " ", "\t", "\r", "a", "yaml", "x: 1", "<think>", "</think>",
                " ", "````"]
    for _ in range(20000):
        s = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 8)))
        assert strip_fence(s) == _regex_strip_fence(s), repr(s)
    for name in ("base_fewshot", "frontier_fewshot", "tuned"):
        for line in (ROOT / "outputs" / "qwen3.5-4b" / name / "t3.jsonl").read_text(encoding="utf-8").splitlines():
            out = json.loads(line)["output"]
            assert strip_fence(out) == _regex_strip_fence(out)


# 12 and 13. podSelector semantics ------------------------------------------------------------------------------------

def test_an_empty_pod_selector_selects_every_pod_and_no_host_process():
    d = _doc(_shadow_deny())
    d["spec"]["podSelector"] = {}
    assert simulate(d, [_read(labels={"app": "x"}), _read(labels={}), _read(labels=HOST)]) == ["block", "block", "none"]
    assert parse_back(d) is None
    without = _doc(_shadow_deny())
    assert simulate(without, [_read(labels=HOST)]) == ["block"]


def test_the_namespace_label_tetragon_adds_to_every_pod_is_simulated():
    d = _doc(_shadow_deny(labels={NS_LABEL: "payments"}))
    assert simulate(d, [_read(ns="payments"), _read(ns="prod"), _read(labels=HOST)]) == ["block", "none", "none"]
    d["spec"]["podSelector"] = {"matchExpressions": [{"key": NS_LABEL, "operator": "NotIn", "values": ["kube-system"]}]}
    assert simulate(d, [_read(ns="kube-system"), _read(ns="prod")]) == ["none", "block"]


# 14. return without returnArg and unmodelled selector fields ------------------------------------------------------------

def test_return_true_without_return_arg_is_rejected():
    d = _doc(mk(FP, match=f("Equal", ["/etc/shadow"], "read")))
    del d["spec"]["kprobes"][0]["returnArg"]
    assert any("needs a returnArg" in e for e in verify_text(_text(d)).errors["catalog"])


@pytest.mark.parametrize("where,field", [("matchBinaries", "followChildren"), ("matchPIDs", "isNamespacePID"),
                                         ("matchPIDs", "followForks")])
def test_unmodelled_selector_fields_are_rejected_and_not_simulated(where, field):
    d = _doc(mk(FP, "enforce", "Sigkill", f("Equal", ["/etc/shadow"], "read"), labels={"app": "web"}, bins=In("cat")))
    _sel(d)["matchPIDs"] = [{"operator": "NotIn", "values": [1]}]
    _sel(d)[where][0][field] = True
    r = verify_text(_text(d))
    assert r.schema_ok and not r.catalog_ok and any(field in e for e in r.errors["catalog"])
    with pytest.raises(Unsupported):
        simulate(d, [_read()])
    _sel(d)[where][0][field] = False  # the default, written out, is fine
    assert verify_text(_text(d)).catalog_ok


# 15. Tetragon load-time limits -----------------------------------------------------------------------------------------

def test_at_most_five_match_args_per_selector():
    d = _doc(mk(FP, match=f("Equal", ["/etc/shadow"], "read")))
    entry = {"index": 0, "operator": "Prefix", "values": ["/etc/"]}
    _sel(d)["matchArgs"] = [dict(entry) for _ in range(5)]
    assert check_catalog(d) == []
    _sel(d)["matchArgs"].append(dict(entry))
    assert any("at most 5" in e for e in check_catalog(d))


def test_at_most_three_match_actions_per_selector():
    d = _doc(mk(FP, "enforce", "Sigkill", f("Equal", ["/etc/shadow"], "read"), labels={"app": "web"}))
    _sel(d)["matchActions"] = [{"action": "Post"}, {"action": "Post"}, {"action": "Sigkill"}]
    assert check_catalog(d) == []
    _sel(d)["matchActions"].append({"action": "Post"})
    assert any("at most 3" in e for e in check_catalog(d))


def test_postfix_values_are_at_most_127_bytes():
    ok, long = "/" + "a" * 126, "/" + "a" * 127
    assert check_catalog(_doc(mk(FP, match=f("Postfix", [ok], "read")))) == []
    assert any("at most 127" in e for e in check_catalog(_doc(mk(FP, match=f("Postfix", [long], "read")))))
    d = _doc(mk("sys_mount", bins={"operator": "In", "values": ["/usr/bin/mount"]}))
    _sel(d)["matchBinaries"] = [{"operator": "Postfix", "values": [long]}]
    assert any("at most 127" in e for e in check_catalog(d))


def test_at_most_four_values_on_an_integer_filter():
    d = _doc(mk(FP, match=f("Equal", ["/etc/shadow"], "read")))
    _sel(d)["matchArgs"][1]["values"] = ["1", "2", "4", "8", "16"]
    assert any("at most 4" in e for e in check_catalog(d))


# second review: defects a checker reproduced in the fixes above ------------------------------------------------------------

def _unscoped_cases():
    """(policy, the scope-gated finding it gets without scope)"""
    egress_all = _doc(mk(TC, "enforce", "Sigkill", net(["10.0.0.0/8"])))
    del _sel(egress_all)["matchArgs"]
    return [
        (_doc(mk(FP, "enforce", "Sigkill", f("Prefix", ["/etc"]))), "U_BROAD_PREFIX"),
        (_doc(mk(BP, "enforce", "Override", x("NotEqual", ["/usr/bin/my-server"]))), "U_EXEC_ALLOWLIST_UNSCOPED"),
        (_doc(mk(TC, "enforce", "Sigkill", net(["10.0.0.0/8"], op_a="NotDAddr"))), "U_EGRESS_ALLOWLIST_UNSCOPED"),
        (egress_all, "U_EGRESS_ALL"),
        (_doc(mk("sys_mount", "enforce", "Sigkill")), "U_SYSCALL_UNSCOPED"),
    ]


@pytest.mark.parametrize("key,scoped", [(NS_LABEL, False), ("app", True)])
def test_exists_on_the_namespace_label_every_pod_has_is_not_scope(key, scoped):
    for d, code in _unscoped_cases():
        d["spec"]["podSelector"] = {"matchExpressions": [{"key": key, "operator": "Exists"}]}
        assert verify_text(_text(d)).valid
        assert any(c.startswith(code) for c in lint(d)) is not scoped, (key, code)


def test_exists_on_the_namespace_label_selects_what_an_empty_pod_selector_selects():
    d = _doc(_shadow_deny())
    d["spec"]["podSelector"] = {"matchExpressions": [{"key": NS_LABEL, "operator": "Exists"}]}
    events = [_read(labels={}), _read(labels={"app": "x"}, ns="kube-system"), _read(labels=HOST)]
    assert simulate(d, events) == ["block", "block", "none"]
    d["spec"]["podSelector"] = {}
    assert simulate(d, events) == ["block", "block", "none"]


def _egress(*selectors, labels=None):
    """An enforcing tcp_connect policy with one selector per list of (operator, values) entries."""
    d = _doc(mk(TC, "enforce", "Sigkill", net(["10.0.0.0/8"]), labels=labels))
    d["spec"]["kprobes"][0]["selectors"] = [
        {"matchArgs": [{"index": 0, "operator": op, "values": vals} for op, vals in entries],
         "matchActions": [{"action": action}]}
        for *entries, action in selectors]
    return d


def _codes(d) -> set[str]:
    return {c.split(":")[0] for c in lint(d)}


@pytest.mark.parametrize("selectors", [
    [(("DPort", ["1:65535"]), "Sigkill")],
    [(("DPort", ["1:32767", "32768:65535"]), "Sigkill")],
    [(("DPort", ["65535", "1:65534"]), "Sigkill")],
    [(("DPort", ["1:1000"]), "Sigkill"), (("DPort", ["1001:65535"]), "Sigkill")],
    [(("NotDPort", ["8080"]), "Sigkill"), (("DPort", ["8080"]), "Sigkill")],
])
def test_port_filters_that_together_cover_every_port_are_egress_to_everything(selectors):
    d = _egress(*selectors)
    assert verify_text(_text(d)).valid
    assert "U_EGRESS_ALL" in _codes(d)
    kubelet = {"t": "connect", "process": "/usr/bin/kubelet", "daddr": "10.0.0.1", "dport": 443, "pod_labels": None, "namespace": None}
    assert simulate(d, [kubelet]) == ["block"]
    assert "U_EGRESS_ALL" not in _codes(_egress(*selectors, labels={"app": "web"}))  # one workload: allowed


@pytest.mark.parametrize("selectors", [
    [(("DPort", ["1:65534"]), "Sigkill")],  # port 65535 is left out
    [(("DPort", ["1:1000"]), "Sigkill"), (("DPort", ["1001:65535"]), "Post")],  # the second only reports
    [(("DPort", ["443"]), "Sigkill")],
])
def test_port_filters_that_leave_ports_out_are_not_egress_to_everything(selectors):
    assert "U_EGRESS_ALL" not in _codes(_egress(*selectors))


@pytest.mark.parametrize("selectors", [
    [(("DAddr", ["0.0.0.0/1"]), "Sigkill"), (("DAddr", ["128.0.0.0/1"]), "Sigkill")],
    [(("DAddr", ["::/1"]), "Sigkill"), (("DAddr", ["8000::/1"]), "Sigkill")],
    [(("NotDAddr", ["10.0.0.0/8"]), "Sigkill"), (("DAddr", ["10.0.0.0/8"]), "Sigkill")],
    [(("DAddr", ["0.0.0.0/1"]), ("DPort", ["443"]), "Sigkill"), (("DAddr", ["128.0.0.0/1"]), ("DPort", ["443"]), "Sigkill")],
])
def test_address_filters_that_together_cover_every_address_are_a_wildcard(selectors):
    for labels in (None, {"app": "web"}):  # a wildcard is flagged with or without scope, as in one entry
        d = _egress(*selectors, labels=labels)
        assert verify_text(_text(d)).valid
        assert "U_EGRESS_WILDCARD" in _codes(d), (selectors, labels)


@pytest.mark.parametrize("selectors", [
    [(("DAddr", ["0.0.0.0/1"]), ("DPort", ["443"]), "Sigkill"), (("DAddr", ["128.0.0.0/1"]), ("DPort", ["22"]), "Sigkill")],
    [(("DAddr", ["0.0.0.0/1"]), "Sigkill"), (("DAddr", ["128.0.0.0/1"]), "Post")],
    [(("DAddr", ["0.0.0.0/1"]), "Sigkill"), (("DAddr", ["128.0.0.0/2"]), "Sigkill")],
    [(("DAddr", ["0.0.0.0/1"]), "Sigkill"), (("DPort", ["443"]), "Sigkill")],
])
def test_address_filters_that_leave_addresses_out_are_not_a_wildcard(selectors):
    assert "U_EGRESS_WILDCARD" not in _codes(_egress(*selectors, labels={"app": "web"}))


@pytest.mark.parametrize("ports", [["1:65535"], ["65535"], ["1:65534"], ["2:65535"]])
def test_replayed_ports_are_real_ports(ports):
    for op in ("DPort", "NotDPort"):
        events, _ = traces_for(mk(TC, "enforce", "Sigkill", net(None, ports, op_p=op), labels={"app": "web"}))
        assert all(1 <= e["dport"] <= 65535 for e in events if e["t"] == "connect"), (op, ports)


def test_parse_back_keeps_a_prefix_binary_filter():
    """A binary Prefix is outside the IR grammar but still a faithful IR: dropping it would zero field_f1 credit."""
    ir = mk(FP, "enforce", "Sigkill", f("Equal", ["/etc/shadow"], "read"), labels={"app": "web"})
    d = _doc(ir)
    _sel(d)["matchBinaries"] = [{"operator": "Prefix", "values": ["/usr/bin/"]}]
    back = parse_back(d)
    assert back is not None and back["binaries"] == {"operator": "Prefix", "values": ["/usr/bin/"]}
    assert back["match"] == ir["match"] and back["pod_labels"] == {"app": "web"}


def _exec_kill(value: str):
    d = _doc(mk(BP, "enforce", "Sigkill", x("Postfix", ["/xmrig"]), labels={"app": "web"}))
    _sel(d)["matchArgs"][0]["values"] = [value]
    return d


@pytest.mark.parametrize("value", ["\0", "\0\0\0"])
def test_a_postfix_of_only_nul_characters_is_empty_and_rejected(value):
    r = verify_text(_text(_exec_kill(value)))
    assert not r.catalog_ok and any("only NUL characters" in e for e in r.errors["catalog"])
    assert not r.lint_findings  # Tetragon refuses it, so it reaches no protected binary
    mount = _doc(mk("sys_mount", "enforce", "Sigkill", [{"index": 0, "operator": "Equal", "values": [value]}], bins=In("sh")))
    assert any("only NUL characters" in e for e in check_catalog(mount))  # stripped on string arguments too


def test_a_postfix_with_trailing_nuls_matches_as_tetragon_stores_it():
    d = _exec_kill("/xmrig\0")
    assert verify_text(_text(d)).valid
    ev = {"t": "exec", "process": "/bin/sh", "path": "/tmp/xmrig", "pod_labels": WEB, "namespace": "prod"}
    assert simulate(d, [ev]) == ["block"]
    assert "U_PROTECTED" in _codes(_exec_kill("kubelet\0"))
    d = _doc(mk(FP, "enforce", "Sigkill", f("Prefix", ["/x" + "\0" * 255])))
    assert any("257 bytes" in e for e in check_catalog(d))  # a Prefix is stored as written, NULs included


def test_an_anchor_that_contains_itself_is_a_syntax_error():
    good = render(_shadow_deny(labels={"app": "web"}))
    cyclic = good.replace('metadata:\n', 'metadata: &m\n', 1).replace('  name: ', '  annotations: {a: *m}\n  name: ', 1)
    assert cyclic != good
    r = verify_text(cyclic)
    assert not r.parsed and "contains an alias to itself" in r.errors["syntax"][0]
    r.to_dict()
    assert check_syntax("a: &a [*a]\n")[0] is None


def test_aliases_that_expand_without_bound_are_a_syntax_error():
    text = "a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n" + "".join(
        f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 10)}]\n" for i in range(1, 9))
    t0 = time.time()
    doc, errs = check_syntax(text)
    assert doc is None and "more than 100000 nodes" in errs[0] and time.time() - t0 < 5
    shared = "a: &a [x, y]\nb: *a\nc: *a\n"
    assert check_syntax(shared)[0] is not None  # sharing a value is fine


def test_to_dict_never_copies_the_document():
    r = verify_text(render(_shadow_deny(labels={"app": "web"})))
    loop: dict = {}
    loop["self"] = loop
    r.doc = loop
    d = r.to_dict()
    assert "doc" not in d and d["valid"] is True


@pytest.mark.parametrize("meta,ok", [
    ("labels: {a: {b: c}}", False), ("labels: {a: 1}", False), ("labels: [a, b]", False), ("labels: {a: 'has space'}", False),
    ("labels: {'bad key!': x}", False), ("annotations: {a: [1]}", False), ("annotations: {1: x}", False),
    ("labels: {app.kubernetes.io/name: web, tier: ''}", True), ("annotations: {note: 'any text: at all'}", True),
])
def test_metadata_labels_and_annotations_are_maps_from_string_to_string(meta, ok):
    good = render(_shadow_deny(labels={"app": "web"}))
    text = good.replace('metadata:\n', f'metadata:\n  {meta}\n', 1)
    r = verify_text(text)
    assert r.syntax_ok is ok, r.errors.get("syntax")


# what must not move ------------------------------------------------------------------------------------------------------

SETS = ("t1", "t2", "t3", "t4", "t5", "t6")


def _items(s: str) -> dict[str, dict]:
    return {x["id"]: x for x in map(json.loads, (ROOT / "eval_sets" / f"{s}.jsonl").read_text(encoding="utf-8").splitlines())}


@pytest.mark.parametrize("s", SETS)
def test_every_committed_gold_still_scores_correct(s):
    items = _items(s)
    rows = [json.loads(x) for x in (ROOT / "outputs" / "_reference" / "gold" / f"{s}.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(rows) == len(items)
    wrong = [r["id"] for r in rows if not score_item(items[r["id"]], r["output"])["correct"]]
    assert wrong == []


@pytest.mark.parametrize("s", SETS)
def test_frozen_traces_still_reproduce(s):
    for it in _items(s).values():
        if it["gold_kind"] == "policy":
            assert traces_for(it["gold_ir"]) == (it["traces"], it["gold_verdicts"]), it["id"]
