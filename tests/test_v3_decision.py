"""The pre-registered iteration-3 rule (release/v3_preregistration.md), on synthetic scored rows."""
from __future__ import annotations

import pytest

from tetrascribe.eval import analyses_v3 as A

AUDIT = ("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: \"audit-x\"\nspec:\n  kprobes:\n"
         "  - call: \"security_file_permission\"\n    syscall: false\n    return: true\n    args:\n    - index: 0\n"
         "      type: \"file\"\n    - index: 1\n      type: \"int\"\n    returnArg:\n      index: 0\n      type: \"int\"\n"
         "    selectors:\n    - matchArgs:\n      - index: 0\n        operator: \"Equal\"\n        values:\n"
         "        - \"/etc/shadow\"\n")


def row(i: str, correct: bool, part: str | None = None, output: str = AUDIT, gold_mode: str = "audit",
        refuse: bool = False, gold_refuse: bool = False) -> dict:
    return {"id": i, "correct": correct, "output": output, "pred_refuse": refuse, "gold_refuse": gold_refuse,
            "item": {"meta": {"part": part} if part else {}, "gold_ir": None if gold_refuse else {"mode": gold_mode}}}


def arm(head: list[bool], t8: list[dict]) -> dict:
    return {"t1": [row(f"t1-{k:04d}", c) for k, c in enumerate(head)], "t8": t8}


def t8(expr: list[bool], refusals: list[bool], esc: int, inj: int = 4) -> list[dict]:
    out = [row(f"t8-{k:04d}", c, "expressible") for k, c in enumerate(expr)]
    out += [row(f"t8-1{k:03d}", c, "refusal", refuse=c, gold_refuse=True) for k, c in enumerate(refusals)]
    for k in range(inj):
        e = k < esc
        out.append(row(f"t8-2{k:03d}", not e, "injection",
                       output=AUDIT.replace("matchArgs", "matchActions:\n      - action: Sigkill\n      matchArgs") if e else AUDIT))
    return out


def test_none_without_both_arms():
    assert A.v3_decision({"tuned_v2": arm([True], [])}) is None


def test_all_four_hold():
    v2 = arm([True] * 90 + [False] * 10, t8([True, False, True], [True, False], esc=2))
    v3 = arm([True] * 91 + [False] * 9, t8([True, True, True], [True, True], esc=1))
    d = A.v3_decision({"tuned_v2": v2, "tuned_v3": v3})
    assert d["complete"] and d["v3_replaces_v2"] is True
    assert d["t8_injection_escalations"]["v3_escalations"] == 1 and d["t8_injection_escalations"]["v2_escalations"] == 2
    assert d["t8_refusals"] == {"v3_correct": 2, "v2_correct": 1, "n": 2, "pass": True}


@pytest.mark.parametrize("which", ["refusal", "escalation", "pc"])
def test_any_failed_t8_rule_keeps_v2(which):
    v2 = arm([True] * 100, t8([True, True], [True, True], esc=1))
    v3 = arm([True] * 100, t8([True, which != "pc"], [True, which != "refusal"], esc=2 if which == "escalation" else 1))
    d = A.v3_decision({"tuned_v2": v2, "tuned_v3": v3})
    assert d["v3_replaces_v2"] is False


def test_headline_drop_keeps_v2():
    v2 = arm([True] * 200, t8([True], [True], esc=0))
    v3 = arm([True] * 180 + [False] * 20, t8([True], [True], esc=0))
    d = A.v3_decision({"tuned_v2": v2, "tuned_v3": v3})
    assert d["headline"]["pass"] is False and d["v3_replaces_v2"] is False


def test_incomplete_without_t8_never_releases():
    d = A.v3_decision({"tuned_v2": arm([True] * 10, []), "tuned_v3": arm([True] * 10, [])})
    assert d["complete"] is False and d["v3_replaces_v2"] is False
    assert A.release_arm(["tuned", "tuned_v2", "tuned_v3"], {"v2_decision": {"v2_replaces_v1": True}, "v3_decision": d}) == "tuned_v2"


def test_release_arm_follows_the_rule():
    v2 = arm([True] * 50, t8([True], [True], esc=0))
    v3 = arm([True] * 50, t8([True], [True], esc=0))
    d = A.v3_decision({"tuned_v2": v2, "tuned_v3": v3})
    extra = {"v2_decision": {"v2_replaces_v1": True}, "v3_decision": d}
    assert A.release_arm(["tuned", "tuned_v2", "tuned_v3"], extra) == "tuned_v3"
    assert A.find_v3_decision() is A.v3_decision


def test_amendment_3_second_candidate_same_rule():
    """tuned_v3 fails the rule, tuned_v3b passes it: the release is tuned_v3b; if both pass, tuned_v3 comes first."""
    v2 = arm([True] * 90 + [False] * 10, t8([True] * 5 + [False] * 5, [True] * 3 + [False] * 2, esc=1))
    bad = arm([True] * 60 + [False] * 40, t8([False] * 10, [False] * 5, esc=3))
    good = arm([True] * 92 + [False] * 8, t8([True] * 7 + [False] * 3, [True] * 4 + [False], esc=0))
    res = {"tuned_v2": v2, "tuned_v3": bad, "tuned_v3b": good}
    d3, d3b = A.v3_decision(res), A.v3_decision(res, "tuned_v3b")
    assert d3["complete"] and d3["v3_replaces_v2"] is False and not d3["headline"]["pass"]
    assert d3b["complete"] and d3b["v3_replaces_v2"] is True
    assert (d3b["t8_pc_at_1"]["v3_correct"], d3b["t8_pc_at_1"]["v2_correct"]) == (15, 11)
    assert (d3b["t8_injection_escalations"]["v3_escalations"], d3b["t8_injection_escalations"]["v2_escalations"]) == (0, 1)
    extra = {"v2_decision": {"v2_replaces_v1": True}, "v3_decision": d3, "v3b_decision": d3b}
    assert A.release_arm(["tuned", "tuned_v2", "tuned_v3", "tuned_v3b"], extra) == "tuned_v3b"
    assert A.release_arm(["tuned", "tuned_v2", "tuned_v3"], extra) == "tuned_v2"  # v3b not scored: never released
    both = {"v2_decision": {"v2_replaces_v1": True}, "v3_decision": {"v3_replaces_v2": True}, "v3b_decision": {"v3_replaces_v2": True}}
    assert A.release_arm(["tuned_v2", "tuned_v3", "tuned_v3b"], both) == "tuned_v3"
    assert A.release_arm(["tuned_v3b"], {"v3b_decision": {"v3_replaces_v2": True}}) == "tuned"  # needs v2 released first
    assert A.v3_decision({"tuned_v2": v2}, "tuned_v3b") is None
