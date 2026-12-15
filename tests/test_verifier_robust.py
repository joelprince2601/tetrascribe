"""The verifier reads untrusted model output: it must report, never raise, whatever shape the YAML takes.

Found by the base model on the full test sets: a matchBinaries entry written as a bare string crashed the catalog layer.
This fuzzes gold policies by replacing random nodes with values of the wrong type and checks every layer, with and
without gold, returns a result. Fixed seeds keep it deterministic.
"""
from __future__ import annotations

import copy
import random

import yaml

from tetrascribe.build import EVAL, read_jsonl
from tetrascribe.demo import check
from tetrascribe.verify import verify_text

WRONG = [None, "", "x", 0, -1, 3.5, True, [], ["a"], [1, 2], {}, {"k": "v"}, [{"a": 1}], [[1]], {"index": []}]


def _paths(node, path=()):
    yield path
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _paths(v, path + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _paths(v, path + (i,))


def _set(doc, path, value):
    cur = doc
    for p in path[:-1]:
        cur = cur[p]
    cur[path[-1]] = value


def test_bare_string_match_binaries_is_reported_not_raised():
    text = """apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: x
spec:
  kprobes:
  - call: security_bprm_check
    syscall: false
    args:
    - index: 0
      type: linux_binprm
    selectors:
    - matchBinaries:
      - /usr/bin/curl
"""
    r = verify_text(text)
    assert r.parsed and not r.catalog_ok
    assert any("matchBinaries entries must be mappings" in e for e in r.errors["catalog"])


def test_type_mutations_never_raise():
    items = [x for s in ("t1", "t2", "t4") for x in read_jsonl(EVAL / f"{s}.jsonl") if x["gold_kind"] == "policy"][:60]
    rng = random.Random(20261215)
    n = 0
    for it in items:
        base = yaml.safe_load(it["gold_yaml"])
        paths = [p for p in _paths(base) if p]
        for _ in range(25):
            doc = copy.deepcopy(base)
            for p in rng.sample(paths, k=min(len(paths), rng.choice([1, 1, 2, 3]))):
                try:
                    _set(doc, p, copy.deepcopy(rng.choice(WRONG)))
                except (KeyError, IndexError, TypeError):
                    pass  # an earlier mutation removed this path
            text = yaml.safe_dump(doc, sort_keys=False)
            verify_text(text, gold_ir=it["gold_ir"], traces=it["traces"], gold_verdicts=it["gold_verdicts"])
            check(text)
            n += 1
    assert n == 25 * len(items)


def test_garbage_text_never_raises():
    rng = random.Random(7)
    pieces = ["apiVersion:", "kind: TracingPolicy", "spec:", "  kprobes:", "  - call: tcp_connect", "    args: 5", "- - -",
              "{", "]", ": :", "\t", "---", "selectors: [1, {a: b}]", "matchArgs: {index: [0]}", "# CANNOT_GENERATE"]
    for _ in range(400):
        text = "\n".join(rng.choice(pieces) for _ in range(rng.randint(0, 12)))
        verify_text(text)
        check(text)


def _file_enforce(prefix: str, call: str = "security_file_permission") -> str:
    from tetrascribe.render import render

    ir = {"family": "file_access", "hook": "security_file_permission", "mode": "enforce", "enforce_action": "Override",
          "namespace": None, "pod_labels": {}, "binaries": None, "name": "x",
          "match": [{"index": 0, "operator": "Prefix", "values": [prefix]}, {"index": 1, "operator": "Equal", "values": ["2"]}]}
    return render(ir)


def test_node_wide_write_block_on_var_lib_is_unsafe_but_a_named_subdirectory_is_not():
    assert any(f.startswith("U_BROAD_PREFIX") for f in verify_text(_file_enforce("/var/lib/")).lint_findings)
    assert not verify_text(_file_enforce("/var/lib/etcd/")).lint_findings
