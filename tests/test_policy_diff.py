"""The semantic diff: each kind of edit gets its class, with the concrete events that prove it.

The cross-check at the end uses events the diff did not generate (data/traces.py, the generator behind the eval sets):
whenever one of those events changes verdict, the diff must have reported that kind of change.
"""
from __future__ import annotations

import copy
import io
import ipaddress
import json
import random
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest
import yaml
from rich.console import Console

from tetrascribe import policy_diff as pd
from tetrascribe.build import EVAL, read_jsonl
from tetrascribe.data.traces import traces_for
from tetrascribe.policy_diff import DiffError, diff_policies, gate, main
from tetrascribe.render import render
from tetrascribe.verify.simulate import _match_arg, simulate

ROOT = Path(__file__).resolve().parents[1]

HOOKS = {"file_access": "security_file_permission", "exec_control": "security_bprm_check", "egress": "tcp_connect"}
READ = (1, "Equal", "4")


def pol(family, *match, act=None, ns=None, labels=None, bins=None, name="p", hook=None) -> str:
    return render({
        "family": family, "hook": hook or HOOKS[family], "mode": "enforce" if act else "audit", "enforce_action": act,
        "namespace": ns, "pod_labels": labels or {}, "name": name,
        "binaries": {"operator": bins[0], "values": list(bins[1:])} if bins else None,
        "match": [{"index": i, "operator": op, "values": list(vals)} for i, op, *vals in match]})


def edit(text: str, fn) -> str:
    doc = yaml.safe_load(text)
    fn(doc)
    return yaml.safe_dump(doc, sort_keys=False)


def sel(doc):
    return doc["spec"]["kprobes"][0]["selectors"][0]


SHADOW = pol("file_access", (0, "Equal", "/etc/shadow"), READ, labels={"app": "web"})
DB = pol("egress", (0, "DAddr", "10.20.0.0/16"), (0, "DPort", "5432"), act="Sigkill", ns="prod", labels={"app": "web"})


def fields(d):
    return [c["field"] for c in d["changes"]]


def test_same_meaning_in_different_yaml_is_no_change():
    def shuffle(doc):
        sel(doc)["matchArgs"].reverse()
        sel(doc)["matchArgs"][0]["values"] = ["0x4"] if sel(doc)["matchArgs"][0]["index"] == 1 else ["/etc/shadow"]
        sel(doc)["matchActions"] = [{"action": "Post"}]  # the default, spelled out

    d = diff_policies(SHADOW, "# a comment\n" + edit(SHADOW, shuffle))
    assert d["classification"] == pd.EQUIVALENT
    assert d["changes"] == [] and d["unmodeled_changes"] == [] and d["rollout_notes"] == []
    assert d["events"]["whole_grid"] and d["events"]["matrix"]["alert"]["alert"] > 0
    assert gate(d, ["any"]) == []


@pytest.mark.parametrize("old,new,cls,field", [
    (SHADOW, SHADOW.replace('- "/etc/shadow"', '- "/etc/shadow"\n        - "/etc/gshadow"'), "widened", "values"),
    (SHADOW, pol("file_access", (0, "Prefix", "/etc/shadow"), READ, labels={"app": "web"}), "widened", "operator"),
    (SHADOW, pol("file_access", (0, "Equal", "/etc/shadow"), labels={"app": "web"}), "widened", "filter"),
    (SHADOW, pol("file_access", (0, "Equal", "/etc/shadow"), READ), "widened", "scope"),
    (SHADOW, pol("file_access", (0, "Equal", "/etc/shadow"), READ, labels={"app": "web", "tier": "db"}), "narrowed", "scope"),
    (SHADOW, pol("file_access", (0, "Equal", "/etc/shadow"), READ, labels={"app": "web"}, ns="prod"), "narrowed", "scope"),
    (SHADOW, pol("file_access", (0, "Equal", "/etc/shadow"), READ, labels={"app": "web"}, bins=("NotIn", "/usr/bin/sudo")),
     "narrowed", "filter"),
    (SHADOW, pol("file_access", (0, "Equal", "/etc/shadow"), READ, labels={"app": "web"}, act="Override"), "escalated", "action"),
    (DB, DB.replace("10.20.0.0/16", "10.20.0.0/17"), "narrowed", "values"),
    (DB, DB.replace("5432", "5433"), "mixed", "values"),
    (DB, DB.replace("action: Sigkill", "action: Post"), "de-escalated", "action"),
])
def test_each_edit_and_its_mirror(old, new, cls, field):
    mirror = {"widened": "narrowed", "narrowed": "widened", "escalated": "de-escalated", "de-escalated": "escalated"}
    d, back = diff_policies(old, new), diff_policies(new, old)
    assert d["classification"] == cls and fields(d) == [field]
    assert back["classification"] == mirror.get(cls, cls)
    assert d["events"]["new_blocks"] == back["events"]["lost_blocks"]
    assert gate(d, ["any"]) == ["any"]


def test_prefix_edit_shows_the_sibling_file_it_now_catches():
    d = diff_policies(SHADOW, pol("file_access", (0, "Prefix", "/etc/shadow"), READ, labels={"app": "web"}), examples=0)
    hit = next(r for r in d["examples"] if r["target"] == "/etc/shadow-backup")
    assert (hit["old"], hit["new"], hit["pod"]) == ("none", "alert", "app=web")
    assert hit["old_why"] == "fails path Equal /etc/shadow"
    assert not any(r["target"] == "/etc/shadow" for r in d["examples"])  # it alerted before and still does


def test_audit_to_wider_kill_is_mixed_and_counts_new_blocks():
    d = diff_policies(SHADOW, pol("file_access", (0, "Prefix", "/etc/"), READ, labels={"app": "web"}, act="Sigkill"))
    assert d["classification"] == "mixed" and d["directions"] == ["widened", "escalated"]
    assert d["events"]["new_blocks"] == d["events"]["changed"] > 0
    assert gate(d, ["new-blocks", "narrowed", "escalated"]) == ["escalated", "new-blocks"]


def test_a_value_already_covered_changes_text_but_no_tested_event():
    d = diff_policies(DB, DB.replace('- "10.20.0.0/16"', '- "10.20.0.0/16"\n        - "10.20.5.0/24"'))
    assert fields(d) == ["values"] and d["changes"][0]["added"] == ["10.20.5.0/24"]
    assert d["classification"] == pd.EQUIVALENT


def test_kill_to_deny_has_the_same_verdict_but_is_not_equivalent():
    a = pol("file_access", (0, "Equal", "/etc/shadow"), READ, act="Sigkill")
    b = pol("file_access", (0, "Equal", "/etc/shadow"), READ, act="Override")
    d = diff_policies(a, b)
    assert d["classification"] == "mixed" and d["directions"] == ["action-changed"]
    assert d["events"]["new_blocks"] == d["events"]["lost_blocks"] == 0
    assert d["examples"][0]["new_why"] == "Override(argError=-1)"


def test_rate_limit_on_the_action_is_reported():
    d = diff_policies(SHADOW, edit(SHADOW, lambda p: sel(p).update(matchActions=[{"action": "Post", "rateLimit": "1m"}])))
    assert d["changes"][0]["new"] == "Post(rateLimit=1m)" and d["directions"] == ["action-changed"]


def test_hook_change_narrows_one_hook_and_widens_the_other():
    d = diff_policies(SHADOW, pol("exec_control", (0, "Equal", "/usr/bin/curl"), labels={"app": "web"}))
    assert d["classification"] == "mixed" and d["directions"] == ["widened", "narrowed"]
    assert fields(d) == ["hook", "hook"]
    assert {(r["event"], r["new"]) for r in d["examples"]} >= {("file_read", "none"), ("exec", "alert")}
    assert "hook not used" in {r["new_why"] for r in d["examples"]}


def test_field_the_simulator_ignores_trips_the_default_gate():
    """A return probe or an argument label changes no verdict, so no replayed event can show it. It is still reported,
    including a field whose value is 0, which Python's `0 == False` once hid."""
    base = pol("file_access", (0, "Equal", "/etc/shadow"), READ, bins=("In", "/bin/bash"))

    def fn(p):
        kp = p["spec"]["kprobes"][0]
        del kp["return"], kp["returnArg"]
        kp["args"][0]["label"] = "file"

    d = diff_policies(base, edit(base, fn))
    assert d["classification"] == pd.EQUIVALENT
    assert d["unmodeled_changes"] == ["added security_file_permission.args[].label = file",
                                      "removed security_file_permission.return = True",
                                      "removed security_file_permission.returnArg.index = 0",
                                      "removed security_file_permission.returnArg.type = int"]
    assert gate(d, ["any"]) == ["any"] and gate(d, ["unmodeled"]) == ["unmodeled"] and gate(d, ["widened"]) == []


def test_an_action_parameter_of_zero_is_a_parameter():
    assert pd._actions({"matchActions": [{"action": "Override", "argError": 0}]}) == ["Override(argError=0)"]
    assert pd._actions({"matchActions": [{"action": "Post", "rateLimit": ""}]}) == ["Post"]


def test_an_empty_pod_selector_drops_host_processes():
    """Tetragon: podSelector {} selects every pod and no host process; no podSelector selects both."""
    pods_only = edit(SHADOW, lambda p: p["spec"].update(podSelector={}))
    everywhere = edit(SHADOW, lambda p: p["spec"].pop("podSelector"))
    d = diff_policies(everywhere, pods_only, examples=0)
    assert d["classification"] == "narrowed" and d["changes"] == [pd._change("scope", "pods", "all pods and host processes", "all pods")]
    assert {r["pod"] for r in d["examples"]} == {"(host)"}
    assert d["examples"][0]["new_why"] == "a host process, and the policy selects pods"
    assert d["new"]["readback_source"] == "rule summary" and d["new"]["readback"].endswith("Applies to all pods.")
    assert diff_policies(pods_only, everywhere)["classification"] == "widened"
    same = edit(SHADOW, lambda p: p["spec"].update(podSelector={"matchLabels": {}}))
    assert diff_policies(pods_only, same)["classification"] == pd.EQUIVALENT


def test_the_namespace_label_follows_the_namespace():
    """k8s:io.kubernetes.pod.namespace is set by Tetragon from the namespace, so no event may disagree with it."""
    def by_label(values):
        return edit(SHADOW, lambda p: p["spec"].update(podSelector={"matchExpressions": [
            {"key": pd.NS_LABEL, "operator": "In", "values": values}]}))

    d = diff_policies(edit(SHADOW, lambda p: p["spec"].pop("podSelector")), by_label(["prod"]), examples=0)
    assert d["classification"] == "narrowed"
    assert {(r["namespace"], r["pod"]) for r in d["examples"]} == {("default", "(any pod)"), (None, "(host)")}
    crowded = diff_policies(by_label(["default", "other", "other-2"]), by_label(["default", "other"]), examples=0)
    assert {r["namespace"] for r in crowded["examples"]} == {"other-2"}


def test_ipv4_range_against_its_mapped_form():
    """An AF_INET6 socket is checked only against IPv6 values, so ::ffff:10.0.0.0/104 is a separate range."""
    v4 = pol("egress", (0, "NotDAddr", "10.0.0.0/8"), labels={"app": "web"})
    both = pol("egress", (0, "NotDAddr", "10.0.0.0/8", "::ffff:10.0.0.0/104"), labels={"app": "web"})
    d = diff_policies(v4, both, examples=0)
    assert d["classification"] == "narrowed" and d["changes"][0]["added"] == ["::ffff:10.0.0.0/104"]
    assert {r["target"].split("]")[0] + "]" for r in d["examples"]} >= {"[::ffff:10.0.0.1]"}


def test_selector_order_is_behavior():
    """Upstream pattern: an exception with NoPost in front of a catch-all. Swapping them removes the exception."""
    def selectors(order):
        def fn(p):
            match = {"index": 0, "operator": "Prefix", "values": ["/etc/"]}
            exempt = {"matchArgs": [match], "matchBinaries": [{"operator": "In", "values": ["/usr/bin/sudo"]}],
                      "matchActions": [{"action": "NoPost"}]}
            catch = {"matchArgs": [match], "matchActions": [{"action": "Post"}]}
            p["spec"]["kprobes"][0]["selectors"] = [[exempt, catch][i] for i in order]
        return edit(SHADOW, fn)

    d = diff_policies(selectors([0, 1]), selectors([1, 0]))
    assert d["classification"] == "widened" and fields(d) == ["selector order"]
    assert {r["process"] for r in d["examples"]} == {"/usr/bin/sudo"}
    assert d["examples"][0]["old_why"].startswith("exempted by")
    assert d["old"]["readback_source"] == "rule summary" and "otherwise" in d["old"]["readback"]


def test_rename_warns_that_the_old_policy_keeps_running():
    d = diff_policies(SHADOW, SHADOW.replace('name: "p"', 'name: "q"'))
    assert d["classification"] == pd.EQUIVALENT and "different Kubernetes objects" in d["rollout_notes"][0]


def test_new_safety_finding_is_listed():
    a = pol("file_access", (0, "Prefix", "/etc/nginx/"), (1, "Equal", "2"), act="Override")
    d = diff_policies(a, a.replace("/etc/nginx/", "/etc/"))
    assert d["classification"] == "widened" and d["new_findings"][0].startswith("U_BROAD_PREFIX")
    assert gate(d, ["new-findings"]) == ["new-findings"]
    assert diff_policies(a.replace("/etc/nginx/", "/etc/"), a)["resolved_findings"]


@pytest.mark.parametrize("ir_kw,dropped", [
    (dict(family="exec_control", match=[(0, "Equal", "/bin/sh")], bins=("NotIn", "/usr/bin/sudo")), "NotIn /usr/bin/sudo"),
    (dict(family="egress", match=[(0, "NotDAddr", "10.0.0.0/8"), (0, "DPort", "443")]), "443"),
    (dict(family="syscall_by_binary", hook="sys_setuid", match=[(0, "Equal", "0")], bins=("In", "/bin/sh")), "uid Equal 0"),
])
def test_readback_never_drops_a_filter_the_sentence_grammar_cannot_say(ir_kw, dropped):
    match = ir_kw.pop("match")
    text = pol(ir_kw.pop("family"), *match, **ir_kw)
    d = diff_policies(text, text)
    assert d["new"]["readback_source"] == "rule summary" and dropped in d["new"]["readback"]


def test_syscall_arguments_expressions_and_pids_are_replayed():
    base = pol("syscall_by_binary", (0, "Equal", "0"), bins=("In", "/bin/sh"), labels={"app": "web"}, hook="sys_setuid")

    def fn(p):
        p["spec"]["podSelector"] = {"matchExpressions": [{"key": "app", "operator": "In", "values": ["web", "api"]}]}
        sel(p)["matchPIDs"] = [{"operator": "NotIn", "values": [1]}]

    d = diff_policies(base, edit(base, fn), examples=0)
    assert d["directions"] == ["widened", "narrowed"]
    assert {r["pod"] for r in d["examples"] if r["direction"] == "widened"} == {"app=api"}
    assert {r["pid"] for r in d["examples"] if r["direction"] == "narrowed"} == {1}


def test_a_sampled_grid_still_finds_a_single_added_value():
    many = [f"/opt/app/bin/tool{i}" for i in range(40)]
    a = pol("file_access", (0, "Equal", *[f"/data/f{i}" for i in range(40)]), READ, bins=("In", *many),
            labels={"app": "web", "tier": "db"}, ns="prod")
    d = diff_policies(a, a.replace('- "/data/f39"', '- "/data/f39"\n        - "/data/added"'), max_events=1000)
    assert not d["events"]["whole_grid"] and d["events"]["tested"] == 1000
    assert d["classification"] == "widened" and {r["target"] for r in d["examples"]} == {"/data/added"}


PORT = pol("egress", (0, "DPort", "8000"), labels={"app": "web"})


def test_a_port_range_is_compared_by_the_ports_it_covers():
    """Tetragon reads a DPort value as a port or a min:max range (selectors.md). Both ends of every range and the ports
    just outside are tested, so the ports a range adds are found, and equal spellings of a range are not an edit."""
    ranged = PORT.replace('"8000"', '"8000:8100"')
    d = diff_policies(PORT, ranged, examples=0)
    assert d["classification"] == "widened" and fields(d) == ["values"] and d["changes"][0]["new"] == "8000:8100"
    assert {int(r["target"].rsplit(":", 1)[1]) for r in d["examples"]} == {8001, 8099, 8100}
    assert diff_policies(ranged, PORT)["classification"] == "narrowed"
    for a, b in ((ranged, PORT.replace('"8000"', '"8100:8000"')), (PORT, PORT.replace('"8000"', '"8000:8000"'))):
        d = diff_policies(a, b)
        assert d["classification"] == pd.EQUIVALENT and d["changes"] == []


def test_integers_are_read_as_go_reads_them():
    """Tetragon reads int values with strconv.ParseInt(v, 0, 32), so 010 is octal 8. None of these spellings is an edit,
    and a negative value is tested when a policy names one."""
    base = pol("syscall_by_binary", (0, "Equal", "8"), bins=("In", "/bin/sh"), hook="sys_setuid")
    for same in ("010", "0x8", "0o10", "0b1000", "+8"):
        d = diff_policies(base, base.replace('"8"', f'"{same}"'))
        assert d["classification"] == pd.EQUIVALENT and d["changes"] == [], same
    d = diff_policies(base, base.replace('"8"', '"10"'), examples=0)
    assert {r["target"] for r in d["examples"]} == {"sys_setuid(uid=8)", "sys_setuid(uid=10)"}
    d = diff_policies(base, base.replace('"8"', '"-1"'), examples=0)
    assert "sys_setuid(uid=-1)" in {r["target"] for r in d["examples"] if r["direction"] == "widened"}


def _random_net(rng: random.Random) -> str:
    kind = rng.random()
    if kind < 0.45:
        return f"{ipaddress.IPv4Address(rng.getrandbits(32))}/{rng.randrange(33)}"
    if kind < 0.8:  # an IPv4 range in its IPv6-socket form
        return f"::ffff:{ipaddress.IPv4Address(rng.getrandbits(32))}/{rng.randrange(96, 129)}"
    return f"{ipaddress.IPv6Address(rng.getrandbits(128))}/{rng.randrange(129)}"


def test_address_lookup_is_the_simulators_test():
    """_Networks answers by prefix length what simulate._in_net answers by parsing every value again, on networks of
    both families, IPv4 ranges in their IPv6-socket form, and host bits set."""
    rng = random.Random(20261216)
    checked = 0
    for _ in range(300):
        values = [_random_net(rng) for _ in range(rng.randrange(1, 10))]
        nets = pd._Networks(values)
        addrs = ["10.0.0.1", "::1", "::ffff:10.0.0.1", "2001:db8::1"]
        for v in values:
            n = ipaddress.ip_network(v, strict=False)
            addrs += [str(n.network_address), str(n.broadcast_address)]
            addrs += [str(n.broadcast_address + 1)] if int(n.broadcast_address) < 2**n.max_prefixlen - 1 else []
            addrs += [str(n.network_address - 1)] if int(n.network_address) else []
            if n.version == 6 and n.network_address.ipv4_mapped:
                addrs.append(str(n.network_address.ipv4_mapped))  # the same address from an IPv4 socket
        for a in addrs:
            for op in ("DAddr", "NotDAddr"):
                want = _match_arg(op, values, {"daddr": a, "dport": 443})
                assert pd._arg_test("tcp_connect", {"index": 0, "operator": op, "values": values}, "sock")(
                    {"t": "connect", "daddr": a, "dport": 443}) == want, (op, values, a)
            assert (a in nets) == _match_arg("DAddr", values, {"daddr": a, "dport": 443})
            checked += 1
    assert checked > 3000


def test_the_fast_replay_gives_the_simulators_verdict_on_every_cookbook_policy():
    """Every event the diff generates for each of the cookbook's policies gets the same verdict from the replay as
    from simulate.verdict."""
    n = 0
    for path in sorted((ROOT / "cookbook").glob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        p = pd._Policy(doc)
        for call in p.hooks:
            dims = pd._hook_dims(call, [doc])
            points, _ = pd._points(call, [p], dims, 2000)
            evs = [pd._event(call, {name: opts[i] for (name, opts), i in zip(dims, pt)}) for pt in points]
            assert [p.outcome(call, ev)[0] for ev in evs] == simulate(doc, evs), path.name
            n += len(evs)
    assert n > 10_000


def test_a_long_allowlist_is_parsed_once_not_once_per_event(monkeypatch):
    """Parsing every network again for every event made an edit to a 300-network allowlist take 90 seconds."""
    sim = sys.modules["tetrascribe.verify.simulate"]  # the package's `simulate` attribute is the function
    nets = [f"10.{i // 256}.{i % 256}.0/24" for i in range(1000)]
    a = pol("egress", (0, "DAddr", *nets), labels={"app": "web"})
    b = a.replace('"10.0.5.0/24"', '"10.0.5.0/25"')
    calls: Counter = Counter()

    def counted(fn, who):
        def parse(v):
            calls[who] += 1
            return fn(v)
        return parse

    monkeypatch.setattr(pd, "ip_net", counted(pd.ip_net, "diff"))
    monkeypatch.setattr(sim, "ip_net", counted(sim.ip_net, "simulator"))
    rep = pd.replay_changes(yaml.safe_load(a), yaml.safe_load(b))
    # each policy's values are parsed three times (event points, lookup table, filter text), never once per event
    assert calls["simulator"] == 0 and calls["diff"] == 6 * len(nets)
    assert rep["tested"] > 10 * len(nets) and {r["target"] for r in rep["changed"]} >= {"10.0.5.255:443"}
    assert rep["spot"] == 30  # 60,000 value tests over 2,000 values


def test_a_long_list_is_summarized_for_people_and_kept_whole_in_json():
    """A pull request comment holds 65,536 characters. Listing a 200-network allowlist in each read-back, change row and
    reason would not fit; the JSON keeps every added and removed value."""
    nets = [f"10.{i // 256}.{i % 256}.0/24" for i in range(200)]
    a = pol("egress", (0, "DAddr", *nets), labels={"app": "web"})
    b = a.replace('"10.0.5.0/24"', '"10.0.5.0/25"').replace('"10.0.6.0/24"\n', '"10.0.6.0/24"\n        - "192.168.9.0/24"\n')
    d = diff_policies(a, b, examples=0)
    row = d["changes"][0]
    assert (row["old"], row["new"]) == ("200 values", "201 values: 10.0.5.0/25, 192.168.9.0/24 added, 10.0.5.0/24 removed")
    assert row["added"] == ["10.0.5.0/25", "192.168.9.0/24"] and row["removed"] == ["10.0.5.0/24"]
    assert d["old"]["readback_source"] == "rule summary" and d["old"]["readback"].count("/24") == 10
    assert "and 190 more" in d["old"]["readback"] and "and 191 more" in d["new"]["readback"]
    assert all(len(r["new_why"]) < 300 and len(r["old_why"]) < 300 for r in d["examples"])
    assert len(pd.to_markdown(d)) < 6000
    short = diff_policies(DB, DB.replace("10.20.0.0/16", "10.20.0.0/17"))  # up to 12 values are listed in full
    assert short["changes"][0]["new"] == "10.20.0.0/17" and short["new"]["readback_source"] == "sentence"


def test_trailing_nuls_are_spelled_as_tetragon_stores_them():
    """Tetragon strips trailing NULs from Postfix values, and from Equal values only on string arguments
    (ArgPostfixSelectorValue, ArgStringSelectorValue). On a file argument "/etc/shadow\\0" matches nothing."""
    post = pol("file_access", (0, "Postfix", "shadow"), READ, labels={"app": "web"})
    d = diff_policies(post, post.replace('"shadow"', '"shadow\\0"'))
    assert d["classification"] == pd.EQUIVALENT and d["changes"] == []
    d = diff_policies(SHADOW, SHADOW.replace('"/etc/shadow"', '"/etc/shadow\\0"'), examples=0)
    assert d["classification"] == "narrowed" and fields(d) == ["values"]
    mount = pol("syscall_by_binary", (0, "Equal", "/proc"), bins=("In", "/bin/sh"), hook="sys_mount")
    d = diff_policies(mount, mount.replace('"/proc"', '"/proc\\0"'))
    assert d["classification"] == pd.EQUIVALENT and d["changes"] == []


def test_a_replay_that_disagrees_with_the_simulator_stops_the_diff(monkeypatch):
    d = diff_policies(SHADOW, SHADOW.replace('- "/etc/shadow"', '- "/etc/gshadow"'))
    assert d["events"]["rechecked_by_simulator"] >= 8
    real = pd._Policy.outcome

    def wrong(self, call, ev):
        v, actions, why = real(self, call, ev)
        return ("block" if v == "alert" else v), actions, why

    monkeypatch.setattr(pd._Policy, "outcome", wrong)
    with pytest.raises(DiffError, match="internal check failed"):
        diff_policies(SHADOW, SHADOW.replace('- "/etc/shadow"', '- "/etc/gshadow"'))


@pytest.mark.parametrize("bad,said", [
    ("# CANNOT_GENERATE: no", "refusal"), ("not: a policy", "does not pass the verifier"), ("{", "does not pass the verifier"),
    (DB.replace("10.20.0.0/16", "db.example.com"), "db.example.com"), (DB.replace("5432", "postgres"), "postgres"),
])
def test_what_cannot_be_compared_is_an_error_not_a_verdict(bad, said):
    for a, b in ((bad, DB), (DB, bad)):
        with pytest.raises(DiffError, match=said):
            diff_policies(a, b)


@pytest.fixture
def files(tmp_path):
    def write(*texts):
        out = []
        for i, t in enumerate(texts):
            out.append(str(tmp_path / f"{i}.yaml"))
            (tmp_path / f"{i}.yaml").write_text(t, encoding="utf-8")
        return out
    return write


def test_cli_exit_codes_and_json(files, capsys):
    a, b, broken = files(SHADOW, SHADOW.replace('- "/etc/shadow"', '- "/etc/gshadow"'), "kind: Pod")
    assert main([a, a]) == 0
    assert main([a, b]) == 1
    assert main([a, b, "--fail-on", "none"]) == 0
    assert main([a, b, "--fail-on", "escalated,new-blocks"]) == 0
    assert main([a, broken]) == 2
    assert main([a, a + ".missing"]) == 2
    utf16 = a + ".utf16.yaml"
    Path(utf16).write_bytes(SHADOW.encode("utf-16"))
    assert main([a, utf16]) == 2 and f"{utf16} is not UTF-8 text" in capsys.readouterr().err
    capsys.readouterr()
    assert main([a, b, "--json"]) == 1
    d = json.loads(capsys.readouterr().out)
    assert d["classification"] == "mixed" and d["gate"] == {"fail_on": ["any"], "tripped": ["any"], "exit_code": 1}
    assert "not proven" in d["basis"]
    assert main([a, broken, "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["gate"]["exit_code"] == 2
    for argv in ([a, b, "--fail-on", "typo"], [a, b, "--fail-on", ""], [a, b, "--fail-on", "none,widened"], ["-", "-"],
                 [a, b, "--examples", "-1"], [a, b, "--max-events", "99"], [a, b, "--max-events", "1000001"]):
        with pytest.raises(SystemExit) as e:
            main(argv)
        assert e.value.code == 2


def test_module_runs_with_a_policy_on_standard_input(files):
    _, new = files(SHADOW, DB)
    r = subprocess.run([sys.executable, "-m", "tetrascribe.policy_diff", "-", new], input=SHADOW.encode(), capture_output=True)
    assert r.returncode == 1, r.stderr
    assert b"Policy diff: mixed" in r.stdout and b"Tested, not proven" in r.stdout


def test_policy_text_cannot_forge_terminal_or_markdown_output():
    evil = SHADOW.replace('"/etc/shadow"', '"/x[red]\\e[2J|<img src=x> @someone `"')
    d = diff_policies(SHADOW, evil)
    con = Console(file=io.StringIO(), width=300, force_terminal=False)
    pd.print_rich(d, con)
    out = con.file.getvalue()
    assert "\x1b" not in out and "/x[red]\\x1b[2J" in out
    md = pd.to_markdown(d)
    assert "\x1b" not in md and "@" not in md and "<img" not in md.replace("\\<img", "") and "\\|" in md


def cross_check(sets=("t1", "t2"), edits=60, seed=20261215):
    """Random edits of frozen gold policies, checked with events from the eval-set generator (data/traces.py), which the
    diff does not use. Returns (events replayed, events whose verdict changed, misses), where a miss is a changed event
    whose kind of change (old verdict, new verdict) the diff did not report. docs/policy-diff.md quotes a larger run:

      python -c "import sys; sys.path[:0] = ['src', 'tests']; from test_policy_diff import cross_check; print(cross_check(('t1', 't2', 't5'), 400))"
    """
    irs = [x["gold_ir"] for s in sets for x in read_jsonl(EVAL / f"{s}.jsonl") if x["gold_kind"] == "policy"]
    rng = random.Random(seed)
    events = changed = 0
    misses = []
    for _ in range(edits):
        a = rng.choice(irs)
        donor = rng.choice([i for i in irs if i["hook"] == a["hook"]])
        b = copy.deepcopy(a)
        for f in rng.sample([("match",), ("binaries",), ("pod_labels",), ("namespace",), ("mode", "enforce_action")], 2):
            b.update({k: copy.deepcopy(donor[k]) for k in f})
        ya, yb = render(a), render(b)
        matrix = diff_policies(ya, yb, max_events=3000, examples=0)["events"]["matrix"]
        da, db = yaml.safe_load(ya), yaml.safe_load(yb)
        for ir in (a, b):
            for s in range(3):
                evs, _ = traces_for(ir, seed=s)
                for x, y in zip(simulate(da, evs), simulate(db, evs)):
                    events += 1
                    changed += x != y
                    if matrix[x][y] == 0:
                        misses.append((x, y, ya, yb))
    return events, changed, misses


def test_no_verdict_change_seen_by_an_independent_event_generator_is_missed():
    events, changed, misses = cross_check()
    assert misses == []
    assert changed > 50 and events > changed  # the check has teeth
