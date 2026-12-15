"""Gate for prompts rewritten or translated by Adaption."""
from tetrascribe.data.prompt_gate import added_literals, check_rewritten_prompt

IR = {"family": "egress", "hook": "tcp_connect", "mode": "audit", "enforce_action": None, "namespace": None,
      "pod_labels": {"tier": "edge"}, "binaries": None,
      "match": [{"index": 0, "operator": "DAddr", "values": ["192.0.2.0/24", "10.96.0.10"]}], "name": "x"}
ORIG = "Monitor outbound TCP connections to 192.0.2.0/24 or 10.96.0.10 in pods labeled tier=edge."


def test_faithful_rewrite_passes():
    new = "Watch and log TCP connects from tier=edge pods to 192.0.2.0/24 and 10.96.0.10; observe only."
    assert check_rewritten_prompt(new, IR, original=ORIG) == []


def test_structured_spec_is_allowed():
    new = ("# Task: Monitor egress\n\n## Requirements\n1. **Pods**: `tier=edge`\n2. **Destinations**: `192.0.2.0/24`, "
           "`10.96.0.10`\n3. **Mode**: report only")
    assert check_rewritten_prompt(new, IR, original=ORIG) == []


def test_retargeting_to_networkpolicy_is_dropped():
    new = "Create a Kubernetes NetworkPolicy that logs egress from tier=edge to 192.0.2.0/24 and 10.96.0.10."
    assert "retargeted_to_other_policy_language" in check_rewritten_prompt(new, IR, original=ORIG)


def test_added_enforcement_and_literals_are_dropped():
    new = "Monitor and block TCP connections from tier=edge to 192.0.2.0/24, 10.96.0.10 and 203.0.113.9."
    probs = check_rewritten_prompt(new, IR, original=ORIG)
    assert "audit_prompt_has_enforcement_verb" in probs and "added_literal" in probs


def test_missing_literal_is_dropped():
    assert any(p.startswith("missing:") for p in check_rewritten_prompt("Monitor TCP to 192.0.2.0/24 in tier=edge.", IR, original=ORIG))


def test_indic_case_suffix_is_not_a_new_literal():
    bn = "tier=edge পডগুলোতে 192.0.2.0/24 এবং 10.96.0.10-এ TCP সংযোগ মনিটর করুন।"
    assert added_literals(bn, IR, ORIG) == []
    assert added_literals("/etc/shadow-এর রিড", {**IR, "match": [{"index": 0, "operator": "Equal", "values": ["/etc/shadow"]}]},
                          "reads of /etc/shadow") == []


def test_too_long_is_dropped():
    assert "too_long" in check_rewritten_prompt(ORIG + " x" * 800, IR, original=ORIG)


def test_restated_ports_ranges_and_masks_are_not_new():
    ir = {**IR, "match": [{"index": 0, "operator": "DAddr", "values": ["192.168.0.0/16"]},
                          {"index": 0, "operator": "DPort", "values": ["8080", "23"]}]}
    orig = "Observe egress to 192.168.0.0/16 on port 8080 or 23 in tier=edge pods."
    new = ("Monitor tier=edge egress to `192.168.0.0/16` (192.168.0.0 to 192.168.255.255), a /16 range, "
           "on port 8080 or port 23.")
    assert added_literals(new, ir, orig) == []
    assert added_literals(new + " Also check 10.1.2.3 and port 9999.", ir, orig) == ["ip=10.1.2.3", "port=9999"]
