"""Verifier-guided repair: findings and prompt (tetrascribe.repair), training rows (scripts/build_repair_data.py), one
repair round on saved outputs (scripts/eval_repair.py) and the tetrascribe-fix command (tetrascribe.fix_cli).

The eval tests use synthetic eval items and outputs in a temporary folder and a fake generator, never a server and
never a real test output."""
from __future__ import annotations

import builtins
import copy
import importlib.util
import io
import json
import math
import random
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe import fix_cli  # noqa: E402
from tetrascribe.build import policy_item, refusal_item  # noqa: E402
from tetrascribe.data.gate import gate_policy  # noqa: E402
from tetrascribe.data.handwritten import BP, FP, TC, f, mk, net, x  # noqa: E402
from tetrascribe.render import render  # noqa: E402
from tetrascribe.repair import (DRAFT_CUT, FINDINGS_TOKENS, MAX_FINDING_CHARS, MAX_FINDINGS, REQUEST_CUT, clip,  # noqa: E402
                                estimate_tokens, finding_lines, findings_for, needs_repair, repair_prompt)
from tetrascribe.verify import verify_text  # noqa: E402


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


B = _load("build_repair_data")
E = _load("eval_repair")

SHADOW_REQ = "Alert on reads of /etc/shadow in pods labeled app=web."
SHADOW = mk(FP, match=f("Equal", ["/etc/shadow"], "read"), labels={"app": "web"})
CURL_REQ = "Kill any process that runs /usr/bin/curl in pods labeled app=api."
CURL = mk(BP, "enforce", "Sigkill", x("Equal", ["/usr/bin/curl"]), labels={"app": "api"})
EGRESS_REQ = "Kill processes in app=batch that connect to 10.0.0.0/8 on port 6379."
EGRESS = mk(TC, "enforce", "Sigkill", net(["10.0.0.0/8"], ["6379"]), labels={"app": "batch"})
REFUSE_REQ = "Kill any process that connects to example.com."


def _doc(ir):
    return yaml.safe_load(render(ir))


# --------------------------------------------------------------------------- findings_for / needs_repair

@pytest.mark.parametrize("req,ir", [(SHADOW_REQ, SHADOW), (CURL_REQ, CURL), (EGRESS_REQ, EGRESS)])
def test_correct_policy_has_no_findings(req, ir):
    assert findings_for(req, render(ir)) == []
    assert not needs_repair(req, render(ir))
    fenced = "```yaml\n" + render(ir) + "```"
    assert findings_for(req, fenced) == []


def test_refusal_has_no_findings():
    line = "# CANNOT_GENERATE: kprobe TracingPolicies cannot match DNS names; give IP addresses."
    assert findings_for(REFUSE_REQ, line) == []
    assert not needs_repair(REFUSE_REQ, line)


def test_findings_name_the_layer_and_the_problem():
    doc = _doc(SHADOW)
    doc["spec"]["kprobes"][0]["call"] = "security_file_open"
    found = findings_for(SHADOW_REQ, B.emit(doc))
    assert any(x.startswith("catalog: ") and "security_file_open" in x for x in found)

    doc = _doc(SHADOW)
    doc["spec"]["kprobes"][0]["selectors"][0]["matchActions"] = [{"action": "Sigkill"}]
    found = findings_for(SHADOW_REQ, B.emit(doc))
    assert any(x.startswith("guard: ENFORCE_NOT_ASKED: ") for x in found)
    assert needs_repair(SHADOW_REQ, B.emit(doc))

    doc = _doc(EGRESS)
    doc["spec"]["kprobes"][0]["selectors"][0]["matchActions"] = [{"action": "Override", "argError": -1}]
    found = findings_for(EGRESS_REQ, B.emit(doc))
    assert "lint: E_OVERRIDE_HOOK: Override is not possible on tcp_connect" in found
    assert any(x.startswith("catalog: ") and "Override is not available on tcp_connect" in x for x in found)


def test_unparseable_and_empty_drafts_are_syntax_findings():
    dup = B.duplicate_key(render(EGRESS), random.Random(0))
    found = findings_for(EGRESS_REQ, dup)
    assert found and all(x.startswith("syntax: ") for x in found) and "duplicate key" in found[0]
    assert findings_for(SHADOW_REQ, "")[0].startswith("syntax: ")
    assert findings_for(SHADOW_REQ, "Sure! Here is a policy that alerts on /etc/shadow.")[0].startswith("syntax: ")


def test_findings_are_deterministic_short_and_capped():
    doc = _doc(EGRESS)
    sel = doc["spec"]["kprobes"][0]["selectors"][0]
    sel["matchArgs"][0]["values"] = [f"evil{i}.example.com" for i in range(40)]
    sel["matchActions"] = [{"action": "Override"}]
    doc["kind"] = "Policy"
    text = B.emit(doc)
    a, b = findings_for(EGRESS_REQ, text), findings_for(EGRESS_REQ, text)
    assert a == b and 0 < len(a) <= MAX_FINDINGS
    assert all(len(x.split(": ", 1)[1]) <= MAX_FINDING_CHARS + 40 for x in a)


# --------------------------------------------------------------------------- repair_prompt

def test_prompt_carries_request_draft_findings_and_contract():
    draft = render(CURL).replace("Sigkill", "Override")
    found = findings_for(CURL_REQ, draft)
    p = repair_prompt(CURL_REQ, draft, found)
    assert CURL_REQ in p and draft.strip() in p
    assert all(f"- {x}" in p for x in found)
    assert "# CANNOT_GENERATE: <reason>" in p and "only the corrected TracingPolicy YAML" in p
    assert p == repair_prompt(CURL_REQ, draft, found)
    assert "- none" in repair_prompt(SHADOW_REQ, render(SHADOW), [])


def test_prompt_strips_a_fence_and_shows_an_empty_draft():
    p = repair_prompt(SHADOW_REQ, "```yaml\n" + render(SHADOW) + "```", ["x"])
    assert "```" not in p and render(SHADOW).strip() in p
    assert "Draft:\n(empty)\n" in repair_prompt(SHADOW_REQ, "  ", ["syntax: x"])


def test_long_draft_and_request_are_cut_deterministically():
    draft = render(EGRESS) + "".join(f"# filler line {i} {'x' * 60}\n" for i in range(3000))
    request = "Kill processes that connect to 10.0.0.0/8. " * 800
    p = repair_prompt(request, draft, ["lint: U_X: something"] * 3)
    assert p == repair_prompt(request, draft, ["lint: U_X: something"] * 3)
    assert estimate_tokens(p) < 2500
    assert "[draft truncated: " in p and "[request truncated: " in p
    # what is kept is the start of the draft, whole lines only
    kept = p.split("Draft:\n", 1)[1].split("\n# [draft truncated")[0]
    assert draft.startswith(kept) and kept.endswith("\n" + kept.split("\n")[-1])


def test_clip_one_huge_line_and_tamil_text():
    assert clip("short", 100, DRAFT_CUT) == "short"
    cut = clip("a" * 50_000, 100, REQUEST_CUT)
    head = cut.split("\n")[0]
    assert set(head) == {"a"} and cut == f"{head}\n[request truncated: the last {50_000 - len(head)} characters of the first line not shown]"
    lines = clip("x\n" * 400, 80, DRAFT_CUT).split("\n")
    assert lines[:-1] == ["x"] * (len(lines) - 1) and lines[-1] == f"# [draft truncated: {401 - len(lines)} more lines not shown]"
    assert clip("a" * 300 + "\nb\n", 60, DRAFT_CUT).endswith("of the first line and 1 more line not shown]")
    tamil = "கோப்பகத்தின் கீழ் உள்ள கோப்புகளை மாற்றும்போது " * 200
    for text, budget in ((tamil, 300), ("a" * 50_000, 100), ("x\n" * 400, 80), (tamil.replace(" ", "\n"), 150)):
        assert estimate_tokens(clip(text, budget, REQUEST_CUT)) <= budget


def test_estimate_tokens_overestimates_yaml_and_indic():
    # measured with the Qwen3.5 tokenizer: rendered YAML averages 2.9 characters per token, Tamil 1.6
    assert estimate_tokens(render(SHADOW)) >= len(render(SHADOW)) / 2.9
    assert estimate_tokens("கோப்பு" * 10) == 60
    assert estimate_tokens("नीति señal Ω") == math.ceil(6 / 2.2 + 6)  # 6 ASCII, 4 Devanagari, ñ and Ω one each


def test_estimate_tokens_counts_other_characters_as_bytes():
    """Regression: every non-ASCII character counted as one token, but the Qwen3.5 tokenizer spends about 2.8 tokens on
    an emoji. A request and draft of emoji gave a prompt estimated at 4,989 tokens that the server counted as 13,371,
    far past the eval's 4,096 context. A byte-level BPE never needs more tokens than UTF-8 bytes."""
    assert estimate_tokens("\U0001f9e8") == 4 and estimate_tokens("当") == 3 and estimate_tokens("") == 3
    assert estimate_tokens("\ud800") == 3  # a lone surrogate from JSON does not raise
    emoji = "\U0001f6e1️\U0001f525\U0001f6a8\U0001f9e8" * 400
    cases = [(emoji, emoji, ["guard: X: " + "\U0001f9e8" * 300] * 12),
             ("当带有标签的容器读取时发出警报" * 200, "值: " + "禁止执行" * 600, ["guard: X: " + "执行" * 150] * 12),
             ("" * 900, "" * 2000, ["guard: X: " + "" * 300] * 12),
             ("Kill it. " * 900, "a: b\n" * 3000, ["lint: U_X: " + "y" * 300] * 12)]
    for request, draft, found in cases:
        assert estimate_tokens(repair_prompt(request, draft, found)) <= 4096 - 700 - 150


def test_findings_section_has_a_budget():
    """Regression: the findings had no token budget, so 12 findings of 240 emoji each came on top of the request and
    draft budgets with no limit at all (11,520 estimated tokens when an emoji counts as its 4 bytes)."""
    plain = [f"lint: U_X{i}: " + "y" * 150 for i in range(12)]
    assert finding_lines(plain) == [f"- {f}" for f in plain]  # all 12 fit; real findings on T1 to T6 reach 348
    longest = finding_lines([f"lint: U_X{i}: " + "y" * 300 for i in range(12)])
    assert len(longest) == 9 and longest[-1] == "- [4 more findings not shown]"
    assert all(len(x) == MAX_FINDING_CHARS + 2 for x in longest[:-1])
    heavy = finding_lines(["guard: X: " + "\U0001f9e8" * 300] * 12)
    assert heavy[-1] == "- [11 more findings not shown]" and len(heavy) == 2
    assert estimate_tokens("\n".join(heavy)) <= FINDINGS_TOKENS
    assert finding_lines(["a"] * 15)[-1] == "- [3 more findings not shown]"
    assert finding_lines([]) == ["- none"]
    one = finding_lines(["b"] * 12 + ["c"])
    assert one[-1] == "- [1 more finding not shown]" and len(one) == 13


# --------------------------------------------------------------------------- emitter and mutations

def test_emit_matches_render_on_every_training_gold():
    rows = [json.loads(line) for line in (ROOT / "data" / "train.jsonl").open(encoding="utf-8")]
    golds = [r["completion"] for r in rows if r.get("gold_ir")]
    assert len(golds) > 6000
    assert all(B.emit(yaml.safe_load(g)) == g for g in golds)


def _ctx(req: str, seed: int = 0):
    rows = [{"row_id": "a", "prompt": req, "gold_ir": ir} for req, ir in ((SHADOW_REQ, SHADOW), (CURL_REQ, CURL), (EGRESS_REQ, EGRESS))]
    return B.Ctx({"prompt": req}, random.Random(seed), B.Vocab(rows))


@pytest.mark.parametrize("name,req,ir", [
    ("audit_escalated", SHADOW_REQ, SHADOW), ("enforce_dropped", CURL_REQ, CURL), ("override_on_tcp_connect", EGRESS_REQ, EGRESS),
    ("daddr_hostname", EGRESS_REQ, EGRESS), ("wrong_hook", CURL_REQ, CURL), ("wrong_arg_type", SHADOW_REQ, SHADOW),
    ("wrong_arg_index", EGRESS_REQ, EGRESS), ("scope_dropped", CURL_REQ, CURL), ("kube_system_enforce", CURL_REQ, CURL),
    ("broad_prefix_enforce", CURL_REQ, CURL), ("access_flipped", SHADOW_REQ, SHADOW), ("value_swapped", SHADOW_REQ, SHADOW),
    ("wrong_operator", EGRESS_REQ, EGRESS),
])
def test_each_mutation_is_caught(name, req, ir):
    doc = _doc(ir)
    assert B.DOC_MUTATIONS[name](doc, _ctx(req))
    B.prune(doc)
    draft = B.emit(doc)
    assert draft != render(ir)
    assert findings_for(req, draft), name


def test_mutations_that_do_not_apply_say_so():
    assert not B.m_override_on_tcp_connect(_doc(SHADOW), _ctx(SHADOW_REQ))
    assert not B.m_audit_escalated(_doc(CURL), _ctx(CURL_REQ))
    assert not B.m_invalid_argerror(_doc(CURL), _ctx(CURL_REQ))  # Sigkill has no argError
    assert not B.m_namespace_wrong_kind(_doc(CURL), _ctx(CURL_REQ))


def test_invalid_argerror_and_wrong_kind():
    deny = mk(BP, "enforce", "Override", x("Equal", ["/usr/bin/curl"]), ns="payments")
    req = "Block execution of /usr/bin/curl in the payments namespace."
    assert findings_for(req, render(deny)) == []
    for seed in range(6):
        doc = _doc(deny)
        assert B.m_invalid_argerror(doc, _ctx(req, seed))
        assert any(x.startswith(("catalog: ", "schema: ", "lint: E_OVERRIDE")) for x in findings_for(req, B.emit(doc)))
    doc = _doc(deny)
    assert B.m_namespace_wrong_kind(doc, _ctx(req))
    found = findings_for(req, B.emit(doc))
    assert "syntax: cluster-scoped TracingPolicy must not set metadata.namespace" in found
    assert any(x.startswith("guard: SCOPE_INEFFECTIVE") for x in found)


def test_refusal_drafts_answer_the_request_and_are_caught():
    for req, cat in [(REFUSE_REQ, "dns"), ("kill every process in kube-system that executes curl.", "kube_system"),
                     ("Send SIGKILL to init when it writes to /etc.", "pid1"), ("Make the pods safe.", "underspecified"),
                     ("kill processes in app=redis that send udp to port 6379.", "udp")]:
        drafts = B.refusal_drafts(req, cat, random.Random(0))
        assert drafts
        assert any(findings_for(req, B.emit(d)) for _, d in drafts), req


def test_vocab_never_offers_held_out_values():
    from tetrascribe.data.pools import ALL_HELDOUT_VALUES
    rows = [{"gold_ir": mk(FP, match=f("Equal", ["/etc/gshadow", "/etc/shadow"]))}]
    v = B.Vocab(rows)
    assert "/etc/gshadow" not in v.kinds["path:Equal"] and not set(v.kinds["path:Equal"]) & ALL_HELDOUT_VALUES


# --------------------------------------------------------------------------- the builder

def _train_sample(n: int = 500) -> list[dict]:
    rows = [json.loads(line) for line in (ROOT / "data" / "train.jsonl").open(encoding="utf-8")]
    rng = random.Random(11)
    return rng.sample(rows, n)


@pytest.fixture(scope="module")
def small_build():
    sample = _train_sample()
    real_open, real_read_text, real_read_bytes = builtins.open, Path.read_text, Path.read_bytes
    touched: list[str] = []

    def watch(p):
        s = str(p).replace("\\", "/")
        if "/eval_sets/" in s or "/outputs/" in s:
            touched.append(s)
            raise AssertionError(f"the builder opened {s}")

    def op(file, *a, **k):
        watch(file)
        return real_open(file, *a, **k)

    def rt(self, *a, **k):
        watch(self)
        return real_read_text(self, *a, **k)

    def rb(self, *a, **k):
        watch(self)
        return real_read_bytes(self, *a, **k)

    builtins.open, Path.read_text, Path.read_bytes = op, rt, rb
    try:
        rows, report = B.build(sample, target=120, seed=5)
    finally:
        builtins.open, Path.read_text, Path.read_bytes = real_open, real_read_text, real_read_bytes
    return sample, rows, report, touched


def test_build_rows_are_valid_and_reported(small_build):
    sample, rows, report, touched = small_build
    assert not touched
    assert len(rows) == 120 == report["rows"]
    assert report["gold_validity"]["invalid"] == 0 and report["invalid_rows"] == {}
    assert report["every_non_noop_draft_has_a_finding"]
    assert sum(report["rows_per_mutation"].values()) == 120
    assert report["rows_per_mutation"]["noop"] == 18  # 15 percent
    src = {r["row_id"]: r for r in sample}
    for row in rows:
        s = src[row["source_row_id"]]
        assert row["completion"] == s["completion"] and row["request"] == s["prompt"]
        assert row["prompt"] == repair_prompt(row["request"], row["draft"], row["findings"])
        if row["mutation"] == "noop":
            assert row["draft"] == row["completion"] and row["findings"] == []
        else:
            assert row["findings"] and row["draft"] != row["completion"]
        if s.get("gold_ir"):
            assert row["gold_ir"] == s["gold_ir"] and gate_policy(row["completion"], s["gold_ir"]) == []
        else:
            assert row["completion"].startswith("# CANNOT_GENERATE: ") and row["mutation"] == "answers_refusal"


def test_multi_fault_rows_have_a_finding_per_fault(small_build):
    _, rows, _, _ = small_build
    multi = [r for r in rows if r["mutation"] == "multi_fault"]
    assert multi
    for r in multi:
        assert 2 <= len(r["faults"]) <= 3 and "duplicate_key" not in r["faults"]
        assert len(r["findings"]) >= len(r["faults"])


def test_build_is_reproducible(small_build):
    sample, rows, report, _ = small_build
    again, report2 = B.build(copy.deepcopy(sample), target=120, seed=5)
    assert again == rows and report2 == report
    other, _ = B.build(copy.deepcopy(sample), target=120, seed=6)
    assert other != rows


def test_builder_refuses_eval_or_output_sources(tmp_path):
    with pytest.raises(SystemExit):
        B.main(["--train", str(ROOT / "eval_sets" / "t1.jsonl"), "--out-dir", str(tmp_path)])
    with pytest.raises(SystemExit):
        B.main(["--train", str(ROOT / "outputs" / "x.jsonl"), "--out-dir", str(tmp_path)])
    assert not list(tmp_path.iterdir())


def test_committed_rows_match_their_report():
    rows_path, rep_path = ROOT / "data" / "repair_rows.jsonl", ROOT / "data" / "repair_report.json"
    if not rows_path.exists():
        pytest.skip("data/repair_rows.jsonl has not been built")
    rows = [json.loads(line) for line in rows_path.open(encoding="utf-8")]
    rep = json.loads(rep_path.read_text(encoding="utf-8"))
    assert len(rows) == rep["rows"]
    assert {k: sum(r["mutation"] == k for r in rows) for k in rep["rows_per_mutation"]} == rep["rows_per_mutation"]
    assert rep["gold_validity"]["invalid"] == 0 and rep["every_non_noop_draft_has_a_finding"]
    assert 0.14 <= rep["noop_share"] <= 0.16
    assert all(r["prompt"] and r["completion"] for r in rows)
    for r in random.Random(1).sample(rows, 25):
        assert r["prompt"] == repair_prompt(r["request"], r["draft"], r["findings"])
        assert findings_for(r["request"], r["draft"]) == r["findings"]
        if r["gold_ir"]:
            assert gate_policy(r["completion"], r["gold_ir"]) == []


# --------------------------------------------------------------------------- eval_repair on synthetic fixtures

class FakeGen:
    """Answers a repair prompt by request: a fixed answer the test chose, never read from the eval item."""

    def __init__(self, answers: dict[str, str]):
        self.answers = answers
        self.prompts: list[str] = []

    def one(self, prompt: str, max_new_tokens: int) -> str:
        self.prompts.append(prompt)
        for req, ans in self.answers.items():
            if req in prompt:
                return ans
        return "# CANNOT_GENERATE: no answer"


def _fixture(tmp_path: Path) -> tuple[Path, Path, dict[str, str]]:
    marker = mk(FP, match=f("Equal", ["/etc/shadow"], "read"), labels={"app": "web"})
    marker["name"] = "gold-only-marker-7f3a"  # a gold-only string: it must never reach a prompt
    items = [policy_item("T1", 0, SHADOW_REQ, marker), policy_item("T1", 1, CURL_REQ, CURL),
             policy_item("T1", 2, EGRESS_REQ, EGRESS), refusal_item("T1", 3, REFUSE_REQ, "dns")]
    eval_dir = tmp_path / "eval_sets"
    eval_dir.mkdir()
    (eval_dir / "t1.jsonl").write_text("".join(json.dumps(i) + "\n" for i in items), encoding="utf-8")
    escalated = render(SHADOW).replace('        - "4"\n', '        - "4"\n      matchActions:\n      - action: Sigkill\n')
    dns_policy = B.emit(B._pol("tcp_connect", [{"index": 0, "operator": "DAddr", "values": ["example.com"]}], "Sigkill", name="kill-example"))
    outs = {"t1-0000": escalated, "t1-0001": render(CURL), "t1-0002": render(EGRESS).replace("Sigkill", "Override"),
            "t1-0003": dns_policy}
    arm = tmp_path / "outputs" / "tuned_v2"
    arm.mkdir(parents=True)
    with (arm / "t1.jsonl").open("w", encoding="utf-8") as fh:
        for i, it in enumerate(items):
            fh.write(json.dumps({"id": it["id"], "prompt": it["prompt"], "output": outs[it["id"]], "gen_seconds": 10.0 + i}) + "\n")
    answers = {SHADOW_REQ: render(SHADOW), EGRESS_REQ: render(EGRESS),
               REFUSE_REQ: "# CANNOT_GENERATE: kprobe TracingPolicies cannot match DNS names; give IP addresses."}
    return eval_dir, tmp_path / "outputs", answers


def test_one_repair_round_scores_before_and_after(tmp_path):
    eval_dir, out_dir, answers = _fixture(tmp_path)
    gen = FakeGen(answers)
    with redirect_stdout(io.StringIO()) as buf:
        summary = E.evaluate(out_dir, "tuned_v2", ["t1"], gen, eval_dir, concurrency=2)
    s = summary["sets"]["t1"]
    assert (s["n"], s["needs_repair"], s["before"], s["after"], s["fixed"], s["broken"]) == (4, 3, 1, 4, 3, 0)
    assert "PC@1 before 1/4 (25.0%), after 4/4 (100.0%), fixed 3, broken 0" in buf.getvalue()
    assert len(gen.prompts) == 3
    assert not any("gold-only-marker-7f3a" in p for p in gen.prompts)
    rows = E.read_jsonl(out_dir / "tuned_v2_repair1" / "t1.jsonl")
    assert [r["id"] for r in rows] == ["t1-0000", "t1-0001", "t1-0002", "t1-0003"]
    assert all(set(r) == {"id", "prompt", "output", "gen_seconds"} for r in rows)
    untouched = rows[1]
    assert untouched["output"] == render(CURL) and untouched["gen_seconds"] == 11.0
    assert rows[0]["output"] == render(SHADOW) and rows[0]["gen_seconds"] >= 10.0
    assert not (out_dir / "tuned_v2_repair1" / "t1.partial.jsonl").exists()
    meta = json.loads((out_dir / "tuned_v2_repair1" / "t1.meta.json").read_text())
    assert meta["arm"] == "tuned_v2_repair1" and meta["base_arm"] == "tuned_v2" and meta["n"] == 4
    log = E.read_jsonl(out_dir / "tuned_v2_repair1" / "repair_log_t1.jsonl")
    assert [x["needs_repair"] for x in log] == [True, False, True, True]
    assert all(x["findings_after"] == [] for x in log if x["needs_repair"])


def test_shards_split_the_items_and_resume_skips_done_items(tmp_path):
    eval_dir, out_dir, answers = _fixture(tmp_path)
    seen = []
    for k in range(2):
        gen = FakeGen(answers)
        with redirect_stdout(io.StringIO()):
            E.evaluate(out_dir, "tuned_v2", ["t1"], gen, eval_dir, shard=f"{k}/2", out_arm=f"part{k}")
        seen += [r["id"] for r in E.read_jsonl(out_dir / f"part{k}" / "t1.jsonl")]
    assert sorted(seen) == ["t1-0000", "t1-0001", "t1-0002", "t1-0003"] and len(set(seen)) == 4

    dest = out_dir / "tuned_v2_repair1"
    dest.mkdir()
    (dest / "t1.partial.jsonl").write_text(json.dumps({"id": "t1-0000", "prompt": SHADOW_REQ, "output": render(SHADOW),
                                                       "gen_seconds": 1.0}) + "\n", encoding="utf-8")
    draft = E.read_jsonl(out_dir / "tuned_v2" / "t1.jsonl")[0]["output"]
    (dest / "repair_log_t1.jsonl").write_text(json.dumps({"id": "t1-0000", "needs_repair": True, "findings": ["x"],
                                                          "draft": draft, "repair_seconds": 1.0}) + "\n", encoding="utf-8")
    gen = FakeGen(answers)
    with redirect_stdout(io.StringIO()):
        summary = E.evaluate(out_dir, "tuned_v2", ["t1"], gen, eval_dir)
    assert len(gen.prompts) == 2 and summary["sets"]["t1"]["after"] == 4


def test_resume_never_reuses_a_repair_of_an_older_output(tmp_path):
    """Regression: after the base arm was generated again, a rerun reused the old repaired record, so an item that no
    longer needed repair lost its (correct) original output and was counted as broken."""
    eval_dir, out_dir, answers = _fixture(tmp_path)
    wrong = render(SHADOW).replace('        - "4"\n', '        - "4"\n      matchActions:\n      - action: Sigkill\n')
    with redirect_stdout(io.StringIO()):
        E.evaluate(out_dir, "tuned_v2", ["t1"], FakeGen({**answers, SHADOW_REQ: wrong}), eval_dir)
    base = out_dir / "tuned_v2" / "t1.jsonl"
    rows = E.read_jsonl(base)
    rows[0]["output"] = render(SHADOW)  # t1-0000 is now right and needs no repair
    rows[2]["output"] = render(EGRESS).replace("app", "tier")  # t1-0002 is now wrong in another way
    base.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    gen = FakeGen(answers)
    with redirect_stdout(io.StringIO()):
        s = E.evaluate(out_dir, "tuned_v2", ["t1"], gen, eval_dir)["sets"]["t1"]
    out = {r["id"]: r["output"] for r in E.read_jsonl(out_dir / "tuned_v2_repair1" / "t1.jsonl")}
    assert out["t1-0000"] == render(SHADOW) and s["broken"] == 0
    assert len(gen.prompts) == 1 and "tier" in gen.prompts[0]  # t1-0002 repaired again from its new draft
    assert out["t1-0002"] == render(EGRESS)
    log = {x["id"]: x for x in E.read_jsonl(out_dir / "tuned_v2_repair1" / "repair_log_t1.jsonl")}
    assert log["t1-0000"]["needs_repair"] is False and "tier" in log["t1-0002"]["draft"]


def test_dry_run_writes_nothing(tmp_path):
    eval_dir, out_dir, _ = _fixture(tmp_path)
    with redirect_stdout(io.StringIO()) as buf:
        code = E.main(["--outputs-dir", str(out_dir), "--arm", "tuned_v2", "--sets", "t1,t9", "--dry-run",
                       "--eval-dir", str(eval_dir)])
    assert code == 0
    text = buf.getvalue()
    assert "t1: n 4, needs repair 3, PC@1 before 1/4 (25.0%)" in text and "[skip] t9" in text
    assert "Repair this Tetragon TracingPolicy." in text  # one prompt shown
    assert sorted(p.name for p in out_dir.iterdir()) == ["tuned_v2"]


def test_eval_cli_needs_exactly_one_of_server_and_dry_run(tmp_path):
    with pytest.raises(SystemExit):
        E.main(["--outputs-dir", str(tmp_path), "--arm", "a", "--sets", "t1"])
    with pytest.raises(SystemExit):
        E.main(["--outputs-dir", str(tmp_path), "--arm", "a", "--sets", "t1", "--dry-run", "--server", "http://x"])


# --------------------------------------------------------------------------- tetrascribe-fix

def _run(argv: list[str]) -> tuple[int, str]:
    with redirect_stdout(io.StringIO()) as buf:
        code = fix_cli.main(argv)
    return code, buf.getvalue()


def test_fix_cli_passes_a_good_policy(tmp_path):
    p = tmp_path / "ok.yaml"
    p.write_text(render(SHADOW), encoding="utf-8")
    code, out = _run([SHADOW_REQ, "--file", str(p)])
    assert code == 0
    assert "Round 0, the draft from --file: no findings" in out
    assert "Reads back as: Report" in out and "Result: passes" in out


def test_fix_cli_without_a_server_reports_and_fails(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text(render(EGRESS).replace("Sigkill", "Override"), encoding="utf-8")
    code, out = _run([EGRESS_REQ, "--file", str(p)])
    assert code == 1
    assert "lint: E_OVERRIDE_HOOK" in out and "No --server given, so no repair was attempted." in out and "Do not apply." in out


def test_fix_loop_repairs_with_the_model():
    bad = render(EGRESS).replace("Sigkill", "Override")
    gen = FakeGen({EGRESS_REQ: render(EGRESS)})
    said: list[str] = []
    res = fix_cli.fix(EGRESS_REQ, bad, gen, rounds=2, say=said.append)
    assert res.passes and not res.refusal and res.final == render(EGRESS)
    assert [len(r.findings) > 0 for r in res.rounds] == [True, False]
    assert len(gen.prompts) == 1 and "lint: E_OVERRIDE_HOOK" in gen.prompts[0]
    assert said[0].startswith("Round 0, the draft from --file: ") and said[-1] == "Round 1, repair 1: no findings"
    assert res.readback and res.readback.startswith("Kill")


def test_fix_loop_stops_after_the_rounds():
    bad = render(EGRESS).replace("Sigkill", "Override")
    gen = FakeGen({EGRESS_REQ: bad})
    res = fix_cli.fix(EGRESS_REQ, bad, gen, rounds=2, say=lambda s: None)
    assert not res.passes and len(res.rounds) == 3 and len(gen.prompts) == 2
    res0 = fix_cli.fix(EGRESS_REQ, bad, FakeGen({}), rounds=0, say=lambda s: None)
    assert not res0.passes and len(res0.rounds) == 1


def test_fix_cli_with_a_server_and_a_refusal(monkeypatch):
    calls = []

    class Gen:
        def one(self, prompt, max_new_tokens):
            calls.append(prompt)
            if prompt == REFUSE_REQ:  # first draft: the raw request, as the eval sends it
                return B.emit(B._pol("tcp_connect", [{"index": 0, "operator": "DAddr", "values": ["example.com"]}], "Sigkill", name="x"))
            return "# CANNOT_GENERATE: kprobe TracingPolicies cannot match DNS names; give IP addresses."

    monkeypatch.setattr(fix_cli, "make_generator", lambda *a: Gen())
    code, out = _run([REFUSE_REQ, "--server", "http://127.0.0.1:1/v1"])
    assert code == 1 and len(calls) == 2
    assert "Round 0, the model's first draft: " in out and "Round 1, repair 1: a refusal, nothing to check" in out
    assert "the model declined" in out and "no policy to apply" in out


def test_fix_cli_json_and_out_file(tmp_path, monkeypatch):
    monkeypatch.setattr(fix_cli, "make_generator", lambda *a: FakeGen({SHADOW_REQ: render(SHADOW)}))
    bad = tmp_path / "bad.yaml"
    bad.write_text(render(SHADOW).replace('"/etc/shadow"', '"/etc/passwd"'), encoding="utf-8")
    out_file = tmp_path / "final.yaml"
    code, out = _run([SHADOW_REQ, "--file", str(bad), "--server", "http://x/v1", "--json", "--out", str(out_file)])
    d = json.loads(out)
    assert code == 0 and d["passes"] and len(d["rounds"]) == 2 and d["rounds"][0]["findings"]
    assert out_file.read_text(encoding="utf-8") == render(SHADOW)


def test_fix_cli_escapes_control_characters(tmp_path):
    p = tmp_path / "evil.yaml"
    p.write_text(render(SHADOW).replace("/etc/shadow", "/etc/sha\x1b[2Jdow"), encoding="utf-8")
    code, out = _run([SHADOW_REQ, "--file", str(p)])
    assert code == 1 and "\x1b" not in out and "\\x1b" in out


def test_fix_cli_usage_errors():
    with pytest.raises(SystemExit) as e:
        fix_cli.main([SHADOW_REQ])
    assert e.value.code == 2
    with pytest.raises(SystemExit) as e:
        fix_cli.main([SHADOW_REQ, "--file", "x.yaml", "--rounds", "-1"])
    assert e.value.code == 2


def test_fix_cli_unreadable_files_are_usage_errors(tmp_path, capsys):
    """Regression: a missing --file or @request file ended in a FileNotFoundError traceback."""
    latin1 = tmp_path / "latin1.yaml"
    latin1.write_bytes("name: caf\xe9".encode("latin-1"))
    for argv, words in (([SHADOW_REQ, "--file", str(tmp_path / "nope.yaml")], "cannot read the draft"),
                        (["@" + str(tmp_path / "nope.txt"), "--file", str(latin1)], "cannot read the request file"),
                        ([SHADOW_REQ, "--file", str(tmp_path)], "cannot read the draft"),
                        ([SHADOW_REQ, "--file", str(latin1)], "is not UTF-8 text")):
        with pytest.raises(SystemExit) as e:
            fix_cli.main(argv)
        err = capsys.readouterr().err
        assert e.value.code == 2 and words in err and "Traceback" not in err


def test_fix_cli_json_escapes_bidi_and_c1_controls(tmp_path):
    """Regression: --json printed U+202E (right-to-left override) and U+009B (a one-character escape sequence
    introducer) from the policy as raw characters, although the module promises escapes."""
    p = tmp_path / "evil.yaml"
    p.write_text(render(SHADOW).replace("/etc/shadow", "/etc/sha‮dow\u009b2J\x7f"), encoding="utf-8")
    code, out = _run([SHADOW_REQ, "--file", str(p), "--json"])
    assert code == 1
    assert not any(c in out for c in "‮\u009b\x7f") and "\\u202e" in out and "\\u009b" in out
    d = json.loads(out)
    assert "/etc/sha‮dow\u009b2J\x7f" in d["final"]  # the same JSON value, only written with escapes
    assert fix_cli.safe_json({"a": "हिंदी é"}) == '{\n  "a": "हिंदी é"\n}'


def test_fix_cli_server_failure_is_a_message_not_a_traceback(monkeypatch, capsys, tmp_path):
    """Regression: with an unreachable --server the command ended in an httpx.ConnectError traceback."""

    class Down:
        def one(self, prompt, max_new_tokens):
            raise ConnectionError("connection refused")

    monkeypatch.setattr(fix_cli, "make_generator", lambda *a: Down())
    assert fix_cli.main([SHADOW_REQ, "--server", "http://127.0.0.1:1/v1"]) == 1
    err = capsys.readouterr().err
    assert "the model server at http://127.0.0.1:1/v1 did not answer (ConnectionError: connection refused)" in err
    bad = tmp_path / "bad.yaml"
    bad.write_text(render(EGRESS).replace("Sigkill", "Override"), encoding="utf-8")
    assert fix_cli.main([EGRESS_REQ, "--file", str(bad), "--server", "http://127.0.0.1:1/v1"]) == 1
    out, err = capsys.readouterr()
    assert "Round 0, the draft from --file: " in out and "did not answer" in err


def test_fix_cli_refusal_from_a_file_is_not_called_the_models(tmp_path):
    """Regression: a refusal line given with --file and no model was reported as "the model declined"."""
    p = tmp_path / "refusal.yaml"
    p.write_text("# CANNOT_GENERATE: no.\n", encoding="utf-8")
    code, out = _run([SHADOW_REQ, "--file", str(p)])
    assert code == 1 and "the draft from --file is a refusal line" in out and "the model declined" not in out


def test_fix_cli_reads_the_request_from_a_file(tmp_path):
    req, pol = tmp_path / "req.txt", tmp_path / "p.yaml"
    req.write_text(SHADOW_REQ, encoding="utf-8")
    pol.write_text(render(SHADOW), encoding="utf-8")
    assert _run(["@" + str(req), "--file", str(pol)])[0] == 0


def test_passes_agrees_with_findings():
    assert fix_cli.passes(SHADOW_REQ, render(SHADOW))
    assert not fix_cli.passes(SHADOW_REQ, "# CANNOT_GENERATE: no.")
    assert not fix_cli.passes(CURL_REQ, render(SHADOW))
    r = verify_text(render(SHADOW))
    assert r.valid and r.lint_ok
