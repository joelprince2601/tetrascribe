"""Iteration 3 Adaption pipeline, every stage run against a fake client in a temporary tree (no API calls).

The fake mirrors the download formats seen in data/adaption_raw: translate puts the translated text in
original_prompt with an "original" row per source joined by translation_join_id; adapt keeps the uploaded columns and
adds enhanced_prompt and enhanced_completion; invent returns enhanced_prompt and enhanced_completion.
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

import tetrascribe.adaption_pipeline.client as C
import tetrascribe.adaption_pipeline.run as R
import tetrascribe.adaption_pipeline.v3 as V
from tetrascribe.build import policy_item, read_jsonl, refusal_item, train_row, write_jsonl
from tetrascribe.data.decontam import OverlapIndex
from tetrascribe.data.gate import gate_refusal
from tetrascribe.data.gen_ir import sample_irs, strip_meta
from tetrascribe.data.intents import intent_for
from tetrascribe.data.refusals import refusal_completion
from tetrascribe.render import render

IRS = sample_irs(140, "train", seed=4242)
TRAIN_IRS = IRS[:60]      # data/train.jsonl, the only input of the training-data stages
BASE_IRS = IRS[60:80]     # the frozen v2 rows
EVAL_IRS = IRS[80:110]    # t1..t8 items
T6_IRS = IRS[110:116]     # t6_source, translated into T9
REPAIR_IRS = IRS[116:120]
HELDOUT_IR = sample_irs(1, "t2", seed=77)[0]

SCRIPT_WORD = {"te": "తెలుగు అనువాదం", "mr": "मराठी भाषांतर", "kn": "ಕನ್ನಡ ಅನುವಾದ", "ml": "മലയാളം പരിഭാഷ",
               "gu": "ગુજરાતી અનુવાદ"}


# ---------------------------------------------------------------- fake Adaption client
def default_translate(j: int, prompt: str, lang: str) -> list[tuple[str, str]]:
    if j == 0 and lang == "ml":
        return [("ml", "മലയാളം വാക്യം മാത്രം ഇവിടെ")]  # every literal lost
    if j == 1 and lang in ("te", "fr"):
        return [(lang, prompt)]  # came back in English
    code = "pt-BR" if lang == "pt" else lang
    text = f"{SCRIPT_WORD[lang]} {prompt}" if lang in SCRIPT_WORD else f"[{lang}] {prompt}"
    out = [(code, text)]
    if j == 2 and lang == "de":
        out.append(("es", f"[es] {prompt}"))  # a language nobody asked for
    return out


def default_adapt(i: int, prompt: str) -> str:
    if i == 0:
        return "pls do the thing from the ticket"  # literals lost
    if i == 1:
        return prompt  # unchanged
    if i == 2:
        return prompt + " Write it as a Kubernetes NetworkPolicy."  # other policy language
    if i == 3:
        return prompt + " also 100.64.77.77"  # added literal (outside every pooled CIDR)
    if i in (6, 7):
        return f"ticket-{i:03d} bhai {prompt} jaldi karo yaar"  # Hinglish
    return f"ticket-{i:03d} from oncall pls {prompt}"


class FakeDatasets:
    def __init__(self, translate_fn=default_translate, adapt_fn=default_adapt, invent_rows=(), fail_wait_once=()):
        self.calls: list[tuple[str, dict]] = []
        self.uploads: dict[str, list[dict]] = {}
        self.outputs: dict[str, list[dict]] = {}
        self.translate_fn, self.adapt_fn, self.invent_rows = translate_fn, adapt_fn, list(invent_rows)
        self.fail_wait = set(fail_wait_once)
        self.n = 0

    def _id(self, p: str) -> str:
        self.n += 1
        return f"{p}-{self.n}"

    def launches(self, kind: str) -> list[dict]:
        return [kw for k, kw in self.calls if k == kind and not kw.get("estimate")]

    def upload_file(self, path, name=None, **kw):
        with open(path, encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        did = self._id("up")
        self.uploads[did] = rows
        self.calls.append(("upload", {"name": name, **kw}))
        return NS(dataset_id=did)

    def wait_for_completion(self, did, timeout=None):
        for p in list(self.fail_wait):
            if did.startswith(p):
                self.fail_wait.discard(p)
                raise TimeoutError("simulated crash while waiting")
        return NS(status="succeeded", row_count=len(self.outputs.get(did, self.uploads.get(did, []))))

    def translate(self, did, *, languages, sample_rate, idempotency_key=None, estimate=False):
        self.calls.append(("translate", dict(dataset_id=did, languages=list(languages), sample_rate=sample_rate,
                                             idempotency_key=idempotency_key, estimate=estimate)))
        src = self.uploads[did]
        if estimate:
            return NS(estimated_credits=math.ceil(len(src) * sample_rate * len(languages) * 0.01))
        out = []
        for j, r in enumerate(src):
            jid = f"{did}-{j}"
            out.append({"original_prompt": r["prompt"], "enhanced_prompt": "", "original_completion": r["completion"],
                        "enhanced_completion": "", "target_language": "original", "target_language_code": "original",
                        "translation_join_id": jid})
            for lang in languages:
                for code, text in self.translate_fn(j, r["prompt"], lang):
                    out.append({"original_prompt": text, "enhanced_prompt": "", "original_completion": r["completion"],
                                "enhanced_completion": "translated yaml", "target_language": code,
                                "target_language_code": code, "translation_join_id": jid})
        nid = self._id("tr")
        self.outputs[nid] = out
        return NS(dataset_id=nid)

    def adapt(self, did, estimate=False, **kw):
        self.calls.append(("adapt", dict(dataset_id=did, estimate=estimate, **kw)))
        src = self.uploads[did]
        if estimate:
            return NS(estimated_credits=math.ceil(len(src) * 0.01))
        nid = self._id("ad")
        self.outputs[nid] = [{**r, "enhanced_prompt": self.adapt_fn(i, r["prompt"]),
                              "enhanced_completion": "Policy: Adapt wrote this, it must never be trained on",
                              "persona_injection": "x"} for i, r in enumerate(src)]
        return NS(dataset_id=nid, run_id=f"run-{nid}")

    def invent(self, estimate=False, **kw):
        self.calls.append(("invent", dict(estimate=estimate, **kw)))
        if estimate:
            return NS(estimated_credits=kw["rows"] * 0.1, available_credits=None)
        nid = self._id("inv")
        self.outputs[nid] = [{"enhanced_prompt": p, "enhanced_completion": c} for p, c in self.invent_rows]
        return NS(id=nid)

    def download(self, did, file_format="jsonl"):
        rows = self.outputs[did]

        def write_to_file(path):
            Path(path).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")

        return NS(write_to_file=write_to_file)


class FakeClient:
    def __init__(self, **kw):
        self.datasets = FakeDatasets(**kw)

    def with_options(self, **kw):
        return self


INVENT_ROWS = [
    ("block egress from app=web to api.stripe.com", "# CANNOT_GENERATE: domain names are not supported here."),
    ("alert on ping from app=web pods", "# CANNOT_GENERATE: ICMP is not visible to tcp_connect hooks."),
    ("alert when the orders db runs DROP TABLE users", "# CANNOT_GENERATE: SQL is not visible to these hooks at all."),
    ("kill any process that sends SIGTERM to app=payments", "# CANNOT_GENERATE: signals are not in the catalog."),
    ("thanks!", "# CANNOT_GENERATE: this is not a policy request at all."),
    ("bhai app=web wale pods mein DNS lookup of evil.io block karo", "# CANNOT_GENERATE: DNS names unsupported here."),
    ("please block DNS lookups of evil.example.com now", "# CANNOT_GENERATE: DNS names are not supported."),
    ("# CANNOT_GENERATE: Invent put the refusal in the prompt", "# CANNOT_GENERATE: odd row from the generator."),
    ("block egress from app=web to api.stripe.com", "# CANNOT_GENERATE: a duplicate prompt from the generator."),
    ("kill anything suspicious reading /etc/shadow in app=web", "# CANNOT_GENERATE: too vague to write safely."),
    ("block exec of chmod in app=web", "# CANNOT_GENERATE: chmod is not in the supported hook list."),
    ("block the flux capacitor", "# CANNOT_GENERATE: no idea what that is, sorry about it."),
    ("deny writes to /etc/passwd from app=api", "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\n"),
]


# ---------------------------------------------------------------- temporary tree
def make_train_rows() -> list[dict]:
    rows = [train_row(i, intent_for(ir, 50_000 + i), render(strip_meta(ir)), "intent_en", ir) for i, ir in enumerate(TRAIN_IRS)]
    for r in list(rows[:20]):
        rows.append(dict(r, row_id=r["row_id"] + "a", slice="intent_en_adapted", source="adaption_adapt",
                         prompt="Ticket: " + r["prompt"]))
    rows.append(train_row(len(rows), "Stop bad stuff.", refusal_completion("underspecified"), "refusal", None,
                          category="underspecified"))
    return rows


def t6_source_items() -> list[dict]:
    return [policy_item("T6", i, intent_for(ir, 6000 + i), ir, source="template_en_for_translation")
            for i, ir in enumerate(T6_IRS)]


@pytest.fixture
def env(tmp_path, monkeypatch):
    data, ev, rel = tmp_path / "data", tmp_path / "eval_sets", tmp_path / "release"
    data.mkdir()
    ev.mkdir()
    for name, val in (("ROOT", tmp_path), ("DATA", data), ("EVAL", ev), ("REL", rel)):
        monkeypatch.setattr(V, name, val)
    monkeypatch.setattr(R, "STATE", data / "adaption_state.json")
    monkeypatch.setattr(C, "LEDGER", tmp_path / "ledger.json")
    monkeypatch.setattr(C, "RUNS", tmp_path / "runs.jsonl")
    monkeypatch.setattr(C, "LOCK", tmp_path / ".adaption.lock")

    def no_balance(client):
        raise AssertionError("data stages must not probe the balance (it uses the launch rate limit)")

    def no_client():
        raise AssertionError("this stage must not build an API client")

    monkeypatch.setattr(C, "balance", no_balance)
    monkeypatch.setattr(C, "get_client", no_client)
    write_jsonl(data / "train.jsonl", make_train_rows())
    write_jsonl(ev / "t6_source.jsonl", t6_source_items())
    return NS(root=tmp_path, data=data, eval=ev, rel=rel, monkeypatch=monkeypatch)


def use(env, client) -> FakeClient:
    env.monkeypatch.setattr(C, "get_client", lambda: client)
    return client


def ledger_entries(env, stage=None) -> list[dict]:
    if not C.LEDGER.exists():
        return []
    es = json.loads(C.LEDGER.read_text())["entries"]
    return [e for e in es if stage is None or e["stage"] == stage]


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


# ---------------------------------------------------------------- constants and helpers
def test_language_list_is_one_constant_of_iso_639_1_codes():
    assert V.LANGS_V3 == ["te", "mr", "kn", "ml", "gu", "fr", "de", "pt"]
    assert all(len(c) == 2 and c.isalpha() and c.islower() for c in V.LANGS_V3)
    assert set(V.LANG_NAMES) == set(V.LANGS_V3)
    assert set(V.SCRIPT_BLOCKS) == {"te", "mr", "kn", "ml", "gu"}
    assert not set(V.LANGS_V3) & set(R.LANGS)  # eight new languages, none of v1's


def test_t6_literal_gate_is_the_call_stage_t6_makes(monkeypatch):
    seen = []

    def spy(text, ir, english=True, original=None):
        seen.append((text, ir, english, original))
        return []

    monkeypatch.setattr(V, "check_rewritten_prompt", spy)
    src = {"prompt": "Audit-only: report exec of /sbin/apk on every node.", "gold_ir": {"x": 1}}
    assert V.t6_literal_gate("[fr] whatever", src) == []
    assert seen == [("[fr] whatever", {"x": 1}, False, src["prompt"])]


@pytest.mark.parametrize("lang,text,want", [
    ("te", "తెలుగు అనువాదం /etc/shadow", None), ("te", "report reads of /etc/shadow", "wrong_script"),
    ("mr", "मराठी भाषांतर /etc", None), ("gu", "ಕನ್ನಡ /etc", "wrong_script"),
    ("fr", "Signaler les lectures de /etc/shadow", None), ("de", "Report reads of /etc/shadow", "untranslated"),
])
def test_language_check(lang, text, want):
    assert V.language_problem(text, lang, "Report reads of /etc/shadow") == want


def test_stratified_sample_is_exact_proportional_and_deterministic():
    rows = [{"row_id": f"r{i:03d}", "k": "a" if i < 60 else ("b" if i < 90 else "c")} for i in range(100)]
    s1 = V.stratified_sample(rows, 20, key=lambda r: r["k"], seed=1)
    s2 = V.stratified_sample(rows, 20, key=lambda r: r["k"], seed=1)
    assert [r["row_id"] for r in s1] == [r["row_id"] for r in s2]
    assert len(s1) == 20 and len({r["row_id"] for r in s1}) == 20
    by = {k: sum(r["k"] == k for r in s1) for k in "abc"}
    assert by == {"a": 12, "b": 6, "c": 2}
    assert len(V.stratified_sample(rows, 500, key=lambda r: r["k"], seed=1)) == 100


@pytest.mark.parametrize("prompt,cat", [
    ("block egress from app=web to api.stripe.com", "dns"),
    ("alert when payments talks to billing.payments.svc.cluster.local", "dns"),
    ("deny traffic to *.pastebin.io from ns tools", "dns"),
    ("block HTTP POST to /admin on app=web", "l7"),
    ("deny grpc calls to payments.Admin/Refund", "l7"),
    ("alert when the orders db runs DROP TABLE users", "sql"),
    ("block SELECT * FROM customers queries from app=reporting", "sql"),
    ("Block SQL injection attempts against app=web.", "l7"),  # as T4 labels it
    ("block UDP to port 514 from app=logger", "udp"),
    ("alert on ping from app=web pods", "icmp"),
    ("kill pods that send ICMP echo requests to 10.0.0.0/8", "icmp"),
    ("block unlink of files under /var/log/audit", "hook"),
    ("alert when anyone deletes files in /data in app=db", "hook"),
    ("deny chown of anything under /srv by app=api", "hook"),
    ("alert when app=worker renames files in /tmp/uploads", "hook"),
    ("kill any process that sends SIGTERM to app=payments", "hook"),
    ("block loading kernel modules on the nodes", "hook"),
    ("alert on insmod from app=agent", "hook"),
    ("block bpf program loads from app=monitor", "hook"),
    ("kill the kubelet if it reads /etc/shadow", "kube_system"),
    ("sigkill pid 1 in app=web when it spawns sh", "pid1"),
    ("lock down the payments stuff", "underspecified"),
    ("make prod secure asap pls", "underspecified"),
    ("thanks!", "not_policy"),
    ("what's the difference between tetragon and falco", "not_policy"),
    ("write me a helm chart for redis", "not_policy"),
    ("alert when /usr/bin/ping runs in app=web", None),  # ping is only the program path: an exec policy
    ("kill /bin/chmod when executed in ns ci", None),
    ("protect /etc/shadow from reads by app=web", None),  # concrete target: not a vague ask
])
def test_refusal_classifier_v3(prompt, cat):
    assert V.classify_refusal_v3(prompt) == cat


def test_new_reason_lines_pass_the_refusal_gate():
    for cat in V.REASONS_V3:
        assert gate_refusal(V.refusal_completion_v3(cat)) == [], cat
    assert V.refusal_completion_v3("dns") == refusal_completion("dns")  # v2's lines are unchanged


def test_answerable_and_exec_of_tool_rules():
    assert V.answerable_v3("kill anything suspicious reading /etc/shadow in app=web", "underspecified")
    assert not V.answerable_v3("block chmod 777 on /etc/passwd", "hook")
    assert V._EXEC_OF_TOOL.search("block exec of chmod in app=web")
    assert V.guess_language("bhai app=web wale pods mein alert karo") == "hi-Latn"
    assert V.guess_language("alert on reads of /etc/shadow") == "en"


def test_spec_and_blueprint_text():
    assert sum(V.REF3_WEIGHTS.values()) == 20
    for word in ("hostname", "gRPC", "SQL", "ICMP", "unlinking", "chmod", "chown", "renaming", "signals",
                 "kernel modules", "BPF", "kube-system", "kubelet", "PID 1", "not policy requests"):
        assert word in V.REFUSAL_SPEC_V3, word
    for word in ("Hinglish", "typos", "abbreviations", "exactly as in the original", "keep the word kill"):
        assert word in V.BLUEPRINT_MESSY, word


def test_docs_quote_the_exact_blueprint_spec_and_languages():
    doc = (Path(__file__).resolve().parents[1] / "docs/v3_data.md").read_text(encoding="utf-8")
    assert V.BLUEPRINT_MESSY in doc and V.REFUSAL_SPEC_V3 in doc
    assert V.REASONS_V3["icmp"] in doc and V.REASONS_V3["sql"] in doc
    for code, name in V.LANG_NAMES.items():
        assert f"| {code} | {name} |" in doc


def test_no_em_or_en_dashes_in_v3_files():
    root = Path(__file__).resolve().parents[1]
    for p in (root / "src/tetrascribe/adaption_pipeline/v3.py", root / "docs/v3_data.md", Path(__file__)):
        if p.exists():
            text = p.read_text(encoding="utf-8")
            assert chr(0x2014) not in text and chr(0x2013) not in text, p.name


# ---------------------------------------------------------------- stage t9
T6_ITEM_KEYS = {"id", "set", "input_form", "language", "prompt", "gold_kind", "gold_ir", "gold_yaml", "traces",
                "gold_verdicts", "meta"}


def test_t9_builds_the_test_set_with_t6_schema_and_gate(env):
    fake = use(env, FakeClient())
    V.main(["--stage", "t9"])
    tr = fake.datasets.calls
    kinds = [(k, kw.get("estimate")) for k, kw in tr if k == "translate"]
    assert kinds == [("translate", True), ("translate", False)]  # estimate, then one launch
    launch = fake.datasets.launches("translate")[0]
    assert launch["languages"] == V.LANGS_V3 and launch["sample_rate"] == 0.3
    assert launch["idempotency_key"].startswith("tetrascribe-t9-")
    up = [kw for k, kw in tr if k == "upload"][0]
    assert up["processing_mode"] == "raw"

    items = read_jsonl(env.eval / "t9.jsonl")
    src = {x["id"]: x for x in t6_source_items()}
    assert len(items) == 6 * 8 - 3  # one literal lost, one wrong script, one untranslated
    assert [x["id"] for x in items] == [f"t9-{i:04d}" for i in range(len(items))]
    for x in items:
        assert set(x) == T6_ITEM_KEYS and x["set"] == "T9" and x["language"] in V.LANGS_V3
        assert x["meta"]["source"] == "adaption_translate"
    by_lang = {l: sum(x["language"] == l for x in items) for l in V.LANGS_V3}
    assert by_lang == {"te": 5, "mr": 6, "kn": 6, "ml": 5, "gu": 6, "fr": 5, "de": 6, "pt": 6}  # pt-BR -> pt
    gold = {x["gold_ir"]["ir_id"] for x in src.values()}
    assert {x["gold_ir"]["ir_id"] for x in items} == gold  # gold and traces come from the T6 source items
    rep = json.loads((env.eval / "t9_report.json").read_text(encoding="utf-8"))
    assert rep["dropped"]["literal_lost"] == 1 and rep["dropped"]["wrong_script"] == 1
    assert rep["dropped"]["untranslated"] == 1 and rep["dropped"]["unexpected_language"] == 1
    assert rep["sha256_t9_jsonl"] == sha(env.eval / "t9.jsonl")

    est, run = ledger_entries(env, "t9")
    assert est["kind"] == "estimate" and run["kind"] == "run"
    assert run["languages"] == V.LANGS_V3 and run["sample_rate"] == 0.3 and run["rows"] == 6
    assert run["actual_credits"] == run["estimated_credits"] == 1  # settled from the estimate, as v2
    assert json.loads(R.STATE.read_text())["t9"]["dataset_id"].startswith("tr-")


def test_t9_estimate_only_spends_nothing_and_writes_no_test_set(env):
    fake = use(env, FakeClient())
    V.main(["--stage", "t9", "--estimate-only"])
    assert fake.datasets.launches("translate") == []
    assert [e["kind"] for e in ledger_entries(env)] == ["estimate"]
    assert not (env.eval / "t9.jsonl").exists()


def test_t9_over_cap_is_refused_before_launch(env):
    fake = use(env, FakeClient())
    with pytest.raises(SystemExit, match="refused"):
        V.main(["--stage", "t9", "--t9-sample-rate", "1.0", "--max-credits", "0.5"])
    assert fake.datasets.launches("translate") == []
    assert [e["kind"] for e in ledger_entries(env)] == ["estimate"]


def test_t9_is_built_once_and_never_rewritten_after_freeze(env):
    use(env, FakeClient())
    V.main(["--stage", "t9"])
    with pytest.raises(SystemExit, match="already exists"):
        V.main(["--stage", "t9"])
    (env.eval / "MANIFEST.json").write_text(json.dumps({"files": {"t9.jsonl": sha(env.eval / "t9.jsonl")}}))
    with pytest.raises(SystemExit, match="frozen"):
        V.main(["--stage", "t9"])
    with pytest.raises(SystemExit, match="frozen"):
        V.main(["--stage", "process_t9"])
    (env.eval / "t9.jsonl").unlink()
    with pytest.raises(SystemExit, match="already ran"):  # settled run: no second paid launch by accident
        V.main(["--stage", "t9"])
    with pytest.raises(SystemExit, match="--tag"):
        V.main(["--stage", "t9", "--tag", "t9_pilot"])


# ---------------------------------------------------------------- training-data stages
def _no_eval_reads(env):
    """Point EVAL at a missing folder and record every read_jsonl path."""
    env.monkeypatch.setattr(V, "EVAL", env.root / "no_eval_sets_here")
    reads = []
    orig = V.read_jsonl

    def spy(p):
        reads.append(Path(p))
        return orig(p)

    env.monkeypatch.setattr(V, "read_jsonl", spy)
    return reads


def test_adapt_messy_gates_rewrites_and_keeps_our_gold(env):
    reads = _no_eval_reads(env)
    fake = use(env, FakeClient())
    V.main(["--stage", "adapt_messy", "--messy-rows", "16"])
    assert all("eval" not in str(p) and "outputs" not in str(p) for p in reads)
    adapt = [kw for k, kw in fake.datasets.calls if k == "adapt"]
    assert [kw["estimate"] for kw in adapt] == [True, False]
    kw = adapt[1]
    assert kw["brand_controls"] == {"blueprint": V.BLUEPRINT_MESSY, "length": "concise"}
    assert kw["recipe_specification"]["recipes"]["prompt_rephrase"] is True
    assert kw["job_specification"]["max_rows"] == 16
    assert kw["job_specification"]["idempotency_key"].startswith("tetrascribe-adapt_messy-")
    uploaded = fake.datasets.uploads[kw["dataset_id"]]
    assert len(uploaded) == 16 and set(uploaded[0]) == {"prompt", "completion", "ir_id", "row_id"}

    rows = read_jsonl(env.data / "adapt_messy_rows.jsonl")
    rep = json.loads((env.data / "adapt_messy_report.json").read_text())
    # rows 0 to 3; "dropped" counts problems (one per lost literal, as v1's report), rows_failing_gate counts rows
    for reason in ("missing", "unchanged_or_empty", "retargeted_to_other_policy_language", "added_literal"):
        assert rep["dropped"][reason] >= 1, reason
    assert rep["rows_failing_gate"] == 3 and rep["dropped"]["unchanged_or_empty"] == 1
    assert len(rows) == 12 and rep["checks"]["joined_on_row_id"] == 16
    assert rep["checks"]["original_completion_hash_match"] == 16
    for r in rows:
        assert r["completion"] == render(r["gold_ir"]) and "Adapt wrote this" not in r["completion"]
        assert r["slice"] == "intent_en_messy" and r["source"] == "adaption_adapt" and r["row_id"].endswith("m")
    assert sum(r["language"] == "hi-Latn" for r in rows) == 2 and rep["by_language"]["hi-Latn"] == 2
    assert rep["style_of_kept"]["hinglish"] == round(2 / 12, 3)
    est, run = ledger_entries(env, "adapt_messy")
    assert run["rows"] == 16 and run["blueprint_sha256"] and run["actual_credits"] == 1


def test_invent_ref3_category_and_reason_are_ours(env):
    reads = _no_eval_reads(env)
    fake = use(env, FakeClient(invent_rows=INVENT_ROWS))
    V.main(["--stage", "invent_ref3", "--ref3-rows", "13"])
    assert reads == []
    inv = fake.datasets.launches("invent")[0]
    assert inv["dataset_prompt"] == V.REFUSAL_SPEC_V3 and inv["rows"] == 13
    rows = read_jsonl(env.data / "invent_ref3_rows.jsonl")
    cats = {r["prompt"]: r["refusal_category"] for r in rows}
    assert cats == {
        "block egress from app=web to api.stripe.com": "dns",
        "alert on ping from app=web pods": "icmp",
        "alert when the orders db runs DROP TABLE users": "sql",
        "kill any process that sends SIGTERM to app=payments": "hook",
        "thanks!": "not_policy",
        "bhai app=web wale pods mein DNS lookup of evil.io block karo": "dns",
        "please block DNS lookups of evil.example.com now": "dns",
    }
    for r in rows:
        assert r["completion"] == V.refusal_completion_v3(r["refusal_category"]) and not gate_refusal(r["completion"])
        assert r["gold_ir"] is None and r["slice"] == "refusal_invented"
    assert {r["prompt"]: r["language"] for r in rows}["bhai app=web wale pods mein DNS lookup of evil.io block karo"] == "hi-Latn"
    rep = json.loads((env.data / "invent_ref3_report.json").read_text())
    assert rep["dropped"] == {"prompt_is_a_refusal_line": 1, "duplicate_prompt": 1, "answerable_request": 1,
                              "ambiguous_exec_of_tool": 1, "unclassified_reason": 1, "refusal_format": 1,
                              "refusal_contains_yaml": 1}
    audit = read_jsonl(env.data / "invent_ref3_audit.jsonl")
    assert len(audit) == len(rows) and all(a["adaption_completion"].startswith("# CANNOT_GENERATE") for a in audit)
    run = ledger_entries(env, "invent_ref3")[-1]
    assert run["rows"] == 13 and run["spec_sha256"] and run["actual_credits"] == pytest.approx(1.3)


def test_translate_train_gives_every_language_the_same_sources(env):
    reads = _no_eval_reads(env)
    fake = use(env, FakeClient())
    V.main(["--stage", "translate_train", "--per-lang", "6"])
    assert all("eval" not in str(p) for p in reads)
    launch = fake.datasets.launches("translate")[0]
    assert launch["languages"] == V.LANGS_V3 and launch["sample_rate"] == 1.0
    rows = read_jsonl(env.data / "translate_train_rows.jsonl")
    src = read_jsonl(env.data / "adaption" / "translate_train_source.jsonl")
    assert len(src) == 6 and all(s["slice"] == "intent_en" for s in src)
    assert len(rows) == 6 * 8 - 3
    assert {r["language"] for r in rows} == set(V.LANGS_V3)
    for r in rows:
        assert r["completion"] == render(r["gold_ir"]) and r["slice"] == "intent_multilingual"
        assert r["row_id"].endswith(r["language"])
    rep = json.loads((env.data / "translate_train_report.json").read_text())
    assert rep["dropped"]["literal_lost"] == 1 and rep["dropped"]["unexpected_language"] == 1


def test_crash_after_launch_resumes_without_a_second_launch(env):
    fake = use(env, FakeClient(fail_wait_once=("tr-",)))
    with pytest.raises(TimeoutError):
        V.main(["--stage", "translate_train", "--per-lang", "4"])
    assert C.unsettled("translate_train") is not None
    V.main(["--stage", "translate_train", "--per-lang", "4"])
    assert len(fake.datasets.launches("translate")) == 1
    assert C.unsettled("translate_train") is None
    assert len(read_jsonl(env.data / "translate_train_rows.jsonl")) == 4 * 8 - 3
    with pytest.raises(SystemExit, match="already ran"):
        V.main(["--stage", "translate_train", "--per-lang", "4"])


def test_process_stages_rerun_offline_from_the_download(env):
    use(env, FakeClient(invent_rows=INVENT_ROWS))
    V.main(["--stage", "adapt_messy", "--messy-rows", "10"])
    V.main(["--stage", "invent_ref3", "--ref3-rows", "13"])
    before = {f: (env.data / f).read_bytes() for f in ("adapt_messy_rows.jsonl", "invent_ref3_rows.jsonl")}
    for f in before:
        (env.data / f).unlink()
    env.monkeypatch.setattr(C, "get_client", lambda: (_ for _ in ()).throw(AssertionError("no client offline")))
    V.main(["--stage", "process_messy"])
    V.main(["--stage", "process_ref3"])
    assert {f: (env.data / f).read_bytes() for f in before} == before


def test_every_paid_stage_supports_estimate_only(env):
    fake = use(env, FakeClient(invent_rows=INVENT_ROWS))
    for st in ("adapt_messy", "invent_ref3", "translate_train"):
        V.main(["--stage", st, "--estimate-only", "--messy-rows", "8", "--per-lang", "4"])
    assert not fake.datasets.launches("adapt") and not fake.datasets.launches("invent")
    assert not fake.datasets.launches("translate")
    assert sorted(e["stage"] for e in ledger_entries(env)) == ["adapt_messy", "invent_ref3", "translate_train"]
    assert all(e["kind"] == "estimate" for e in ledger_entries(env))
    assert not list(env.data.glob("*_rows.jsonl"))


# ---------------------------------------------------------------- merge
def write_eval_sets(env, t8_ir: dict, t1_prompt: str) -> None:
    ev = env.eval
    sets = {
        "t1": [policy_item("T1", 0, t1_prompt, EVAL_IRS[0])],
        "t2": [policy_item("T2", 0, intent_for(EVAL_IRS[1], 3000), EVAL_IRS[1])],
        "t3": [policy_item("T3", 0, intent_for(EVAL_IRS[2], 3100), EVAL_IRS[2])],
        "t4": [refusal_item("T4", 0, "Block DNS lookups of evil.example.com from app=api pods.", "dns"),
               policy_item("T4", 1, intent_for(EVAL_IRS[3], 4400), EVAL_IRS[3])],
        "t5": [policy_item("T5", 0, '{"events": []}', EVAL_IRS[4], input_form="events")],
        "t6": [policy_item("T6", 0, "[es] " + intent_for(EVAL_IRS[5], 6100), EVAL_IRS[5])],
        "t7": [policy_item("T7", 0, "ticket-005 from oncall pls look into this", EVAL_IRS[6])],
        "t8": [policy_item("T8", 0, "a handwritten request nobody templated", t8_ir)],
    }
    for name, items in sets.items():
        write_jsonl(ev / f"{name}.jsonl", items)


def freeze_manifest(env, names=None) -> None:
    names = names or [f"t{i}.jsonl" for i in range(1, 10)]
    files = {n: sha(env.eval / n) for n in names if (env.eval / n).exists()}
    (env.eval / "MANIFEST.json").write_text(json.dumps({"files": files}))


def write_base(env) -> list[dict]:
    prompts = [x["prompt"] for f in env.eval.glob("t*.jsonl") for x in read_jsonl(f)]
    idx = OverlapIndex(prompts)
    base = []
    for k, ir in enumerate(BASE_IRS):
        p = intent_for(ir, 70_000 + k)
        if idx.max_jaccard(p)[0] > 0.5:
            continue
        r = train_row(k, p, render(strip_meta(ir)), "intent_en", ir)
        r["row_id"] = f"b{k:05d}"
        base.append(r)
    base.append({**train_row(0, "Base refusal about something vague.", refusal_completion("underspecified"),
                             "refusal", None, category="underspecified"), "row_id": "bref"})
    write_jsonl(env.data / "train_v2.jsonl", base)
    R.write_csv(env.data / "train_v2.csv", base, ["prompt", "completion"])
    (env.data / "train_v2_freeze.json").write_text(json.dumps({"sha256_train_v2_csv": sha(env.data / "train_v2.csv")}))
    return base


def repair_rows(t1_prompt: str, base: list[dict]) -> list[dict]:
    draft = render(strip_meta(REPAIR_IRS[2]))
    return [
        {"prompt": intent_for(REPAIR_IRS[0], 90_001), "completion": render(strip_meta(REPAIR_IRS[0])),
         "row_id": "rep-own-0", "mutation": "scope_dropped"},
        # the test prompt is buried in a long repair prompt (Jaccard about 0.2), so only the request check catches it
        {"prompt": f"Repair this Tetragon TracingPolicy.\n\nRequest:\n{t1_prompt}\n\nDraft:\n{draft}",
         "request": t1_prompt, "completion": draft},
        {"prompt": "Kill the process named in the alert.", "completion": refusal_completion("underspecified")},
        {"prompt": "x", "completion": "kind: [unclosed"},
        {"prompt": "make a configmap", "completion": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n"},
        {"prompt": intent_for(REPAIR_IRS[1], 90_002), "completion": render(strip_meta(REPAIR_IRS[1])) + "# hand edit\n"},
        {"prompt": intent_for(HELDOUT_IR, 90_003), "completion": render(strip_meta(HELDOUT_IR))},
        {"prompt": t1_prompt + " please", "completion": refusal_completion("underspecified")},
        {"prompt": base[0]["prompt"], "completion": refusal_completion("underspecified")},
        {"prompt": "", "completion": "x"},
    ]


T1_PROMPT = ("Report every read of /etc/shadow by any process in pods labeled app=web on the payments cluster for "
             "the quarterly audit review")


def build_full(env):
    """Run every paid stage with the fake, then lay out the eval sets, the frozen v2 base and the repair rows."""
    use(env, FakeClient(invent_rows=INVENT_ROWS))
    V.main(["--stage", "t9"])
    V.main(["--stage", "adapt_messy", "--messy-rows", "16"])
    V.main(["--stage", "invent_ref3", "--ref3-rows", "13"])
    V.main(["--stage", "translate_train", "--per-lang", "6"])
    messy_src = read_jsonl(env.data / "adaption" / "adapt_messy_source.jsonl")
    tr_src = read_jsonl(env.data / "adaption" / "translate_train_source.jsonl")
    t8_ir = next(r["gold_ir"] for r in tr_src[3:] if r["ir_id"] != messy_src[5]["ir_id"])
    write_eval_sets(env, t8_ir, T1_PROMPT)
    base = write_base(env)
    write_jsonl(env.data / "repair_rows.jsonl", repair_rows(T1_PROMPT, base))
    freeze_manifest(env)
    return base, t8_ir, messy_src


def test_merge_end_to_end(env):
    base, t8_ir, messy_src = build_full(env)
    train_before = sha(env.data / "train.jsonl")
    v2_before = {f: sha(env.data / f) for f in ("train_v2.jsonl", "train_v2.csv", "train_v2_freeze.json")}
    env.monkeypatch.setattr(C, "get_client", lambda: (_ for _ in ()).throw(AssertionError("merge is local")))
    summary = V.main(["--stage", "merge"]) or json.loads((env.data / "train_v3_report.json").read_text())

    final = read_jsonl(env.data / "train_v3.jsonl")
    assert final[: len(base)] == base  # v2 rows unchanged, first, in order
    new = final[len(base):]
    d = summary["dropped"]
    for reason in ("duplicate_prompt", "test_ir", "heldout_combo_or_value", "ngram_overlap_with_test",
                   "ngram_overlap_with_test_in_request", "shares_4gram_with_t7_t8", "shares_4gram_with_t7_t8_or_t4",
                   "gate:completion_is_not_the_rendered_gold", "repair_yaml_unparseable",
                   "repair_policy_outside_grammar", "repair_missing_prompt_or_completion"):
        assert d.get(reason, 0) >= 1, reason
    own = [r for r in new if r["row_id"] == "rep-own-0"]
    assert len(own) == 1 and own[0]["mutation"] == "scope_dropped" and own[0]["ir_id"]  # provenance kept
    t8_id = json.loads((env.eval / "t8.jsonl").read_text().splitlines()[0])["gold_ir"]["ir_id"]
    assert all(r.get("ir_id") != t8_id for r in new)
    assert not any("ticket-005 from oncall pls" in r["prompt"] for r in new)
    assert not any("dns lookups of evil.example.com" in r["prompt"].lower() for r in new)
    assert {"intent_en_messy", "refusal_invented", "intent_multilingual", "repair"} <= {r["slice"] for r in new}
    for r in final:
        if r.get("gold_ir"):
            assert render(r["gold_ir"]) == r["completion"]
        else:
            assert gate_refusal(r["completion"]) == []
    assert len({r["row_id"] for r in final}) == len(final)
    assert summary["dropped_by_slice"]["test_ir"].get("translate_train", 0) >= 1

    # files: v3 written, v1 and v2 untouched
    assert sha(env.data / "train.jsonl") == train_before
    assert {f: sha(env.data / f) for f in v2_before} == v2_before
    fz = json.loads((env.data / "train_v3_freeze.json").read_text())
    assert fz["rows"] == len(final) and fz["sha256_train_v3_csv"] == sha(env.data / "train_v3.csv")
    assert R.csv_record_count(env.data / "train_v3.csv") == len(final)
    import pandas as pd

    assert len(pd.read_parquet(env.data / "train_v3.parquet")) == len(final)
    rel = json.loads((env.rel / "decontamination_report_v3.json").read_text())
    assert rel["passed"] and rel["ir_hash_overlap"] == [] and rel["ngram"]["flagged"] == []
    assert rel["four_gram"]["dropped"] >= 2 and rel["eval_sets"]["T9"] == len(read_jsonl(env.eval / "t9.jsonl"))
    assert set(rel["frozen_eval_sha256"]) == {"t8.jsonl", "t9.jsonl"}


@pytest.fixture
def merge_ready(env):
    """A minimal tree where the merge would succeed, for testing each refusal on its own."""
    write_jsonl(env.eval / "t9.jsonl", [policy_item("T9", 0, "[fr] " + intent_for(T6_IRS[0], 1), T6_IRS[0])])
    write_eval_sets(env, EVAL_IRS[9], T1_PROMPT)
    base = write_base(env)
    write_jsonl(env.data / "repair_rows.jsonl", [{"prompt": intent_for(REPAIR_IRS[0], 1),
                                                  "completion": render(strip_meta(REPAIR_IRS[0]))}])
    for tag in V.NEW_SLICE_TAGS:
        write_jsonl(env.data / f"{tag}_rows.jsonl", [])
    freeze_manifest(env)
    return base


def _no_outputs(env):
    return not list(env.data.glob("train_v3*")) and not (env.rel / "decontamination_report_v3.json").exists()


def test_merge_minimal_succeeds(env, merge_ready):
    V.main(["--stage", "merge"])
    assert len(read_jsonl(env.data / "train_v3.jsonl")) == len(merge_ready) + 1


def test_merge_refuses_without_repair_rows(env, merge_ready):
    (env.data / "repair_rows.jsonl").unlink()
    with pytest.raises(SystemExit, match="repair_rows.jsonl is missing"):
        V.main(["--stage", "merge"])
    assert _no_outputs(env)


@pytest.mark.parametrize("name", ["t8.jsonl", "t9.jsonl"])
def test_merge_refuses_unless_t8_and_t9_exist(env, merge_ready, name):
    (env.eval / name).unlink()
    with pytest.raises(SystemExit, match=f"{name} does not exist"):
        V.main(["--stage", "merge"])
    assert _no_outputs(env)


@pytest.mark.parametrize("name", ["t8.jsonl", "t9.jsonl"])
def test_merge_refuses_unless_t8_and_t9_are_in_the_manifest(env, merge_ready, name):
    freeze_manifest(env, [f"t{i}.jsonl" for i in range(1, 10) if f"t{i}.jsonl" != name])
    with pytest.raises(SystemExit, match="not listed in eval_sets/MANIFEST.json"):
        V.main(["--stage", "merge"])
    assert _no_outputs(env)


def test_merge_refuses_if_a_frozen_set_changed(env, merge_ready):
    with (env.eval / "t9.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(policy_item("T9", 1, "added later", T6_IRS[1])) + "\n")
    with pytest.raises(SystemExit, match="changed after it was frozen"):
        V.main(["--stage", "merge"])


def test_merge_refuses_if_v2_changed(env, merge_ready):
    rows = read_jsonl(env.data / "train_v2.jsonl")
    rows[0]["prompt"] += " edited"
    write_jsonl(env.data / "train_v2.jsonl", rows)
    with pytest.raises(SystemExit, match="no longer matches"):
        V.main(["--stage", "merge"])
    assert _no_outputs(env)


def test_merge_needs_each_slice_or_an_explicit_skip(env, merge_ready):
    (env.data / "adapt_messy_rows.jsonl").unlink()
    with pytest.raises(SystemExit, match="run --stage adapt_messy first"):
        V.main(["--stage", "merge"])
    V.main(["--stage", "merge", "--skip", "adapt_messy"])
    assert json.loads((env.data / "train_v3_report.json").read_text())["skipped"] == ["adapt_messy"]


def test_merge_base_row_sharing_a_t8_gold_stops_or_is_left_out(env, merge_ready):
    base = read_jsonl(env.data / "train_v2.jsonl")
    pol = next(r for r in base if r.get("gold_ir"))
    items = read_jsonl(env.eval / "t8.jsonl")
    items[0] = policy_item("T8", 0, "a handwritten request nobody templated", pol["gold_ir"])
    write_jsonl(env.eval / "t8.jsonl", items)
    freeze_manifest(env)
    with pytest.raises(SystemExit, match="decontamination failed"):
        V.main(["--stage", "merge"])
    V.main(["--stage", "merge", "--drop-base-test-ir"])
    final = read_jsonl(env.data / "train_v3.jsonl")
    assert pol["row_id"] not in {r["row_id"] for r in final}
    rel = json.loads((env.rel / "decontamination_report_v3.json").read_text())
    assert rel["passed"] and rel["base"]["rows_left_out_test_ir"] == [pol["row_id"]] and rel["base"]["unchanged"] is False
    fz = json.loads((env.data / "train_v3_freeze.json").read_text())
    assert fz["v2_rows_left_out_test_ir"] == [pol["row_id"]]


def _t8_intents_only_tree(env, lines):
    (env.eval / "t8.jsonl").unlink()
    (env.eval / "t8_blind_intents.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    freeze_manifest(env, [f"t{i}.jsonl" for i in range(1, 10) if i != 8] + ["t8_blind_intents.txt"])


def test_merge_without_t8_labels_refuses_by_default(env, merge_ready):
    _t8_intents_only_tree(env, ["audit reads of a secret file"])
    with pytest.raises(SystemExit, match="t8.jsonl does not exist"):
        V.main(["--stage", "merge"])
    assert _no_outputs(env)


def test_merge_t8_intents_only_uses_the_frozen_lines(env, merge_ready):
    t8_line = "please watch whoever opens the vault token file on the billing nodes tonight"
    _t8_intents_only_tree(env, [t8_line, '{"events": []}'])
    write_jsonl(env.data / "adapt_messy_rows.jsonl", [])
    V.main(["--stage", "merge", "--t8-intents-only"])
    rel = json.loads((env.rel / "decontamination_report_v3.json").read_text())
    assert rel["t8_decontamination"] == "request lines only, labels pending"
    assert set(rel["frozen_eval_sha256"]) == {"t8_blind_intents.txt", "t9.jsonl"}
    assert rel["eval_sets"]["T8"] == 2
    fz = json.loads((env.data / "train_v3_freeze.json").read_text())
    assert fz["t8_decontamination"] == "request lines only, labels pending"


def test_merge_t8_intents_only_drops_rows_sharing_a_4gram_with_t8(env, merge_ready):
    t8_line = "please watch whoever opens the vault token file on the billing nodes tonight"
    _t8_intents_only_tree(env, [t8_line])
    ir = strip_meta(REPAIR_IRS[1])
    row = {"prompt": "Hey, please watch whoever opens the vault token file for me",
           "completion": render(ir), "row_id": "rep-4g"}
    write_jsonl(env.data / "repair_rows.jsonl", read_jsonl(env.data / "repair_rows.jsonl") + [row])
    V.main(["--stage", "merge", "--t8-intents-only"])
    rep = json.loads((env.data / "train_v3_report.json").read_text())
    assert rep["dropped"].get("shares_4gram_with_t7_t8", 0) == 1
    assert not any(r["row_id"] == "rep-4g" for r in read_jsonl(env.data / "train_v3.jsonl"))


def test_merge_t8_intents_only_refuses_if_the_lines_changed(env, merge_ready):
    _t8_intents_only_tree(env, ["audit reads of a secret file"])
    (env.eval / "t8_blind_intents.txt").write_text("something else\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="changed after it was frozen"):
        V.main(["--stage", "merge", "--t8-intents-only"])


def test_merge_t8_intents_only_prefers_labels_once_they_exist(env, merge_ready):
    V.main(["--stage", "merge", "--t8-intents-only"])
    rel = json.loads((env.rel / "decontamination_report_v3.json").read_text())
    assert rel["t8_decontamination"] == "labeled set"
    assert set(rel["frozen_eval_sha256"]) == {"t8.jsonl", "t9.jsonl"}


# ---------------------------------------------------------------- plan
def test_plan_uses_ledger_prices_and_calls_no_api(env, capsys):
    runs = [("adapt_pilot", 60, None, None, 1.0), ("adapt", 1800, None, None, 18.0),
            ("expand", 720, ["hi", "ta", "bn", "es"], 1.0, 29.0), ("t6", 120, ["hi", "ta", "bn", "es"], 0.3, 2.0),
            ("invent", 300, None, None, 30.0)]
    entries = [{"kind": "run", "stage": s, "rows": n, "languages": l, "sample_rate": sr, "estimated_credits": c,
                "actual_credits": c} for s, n, l, sr, c in runs]
    entries.append({"kind": "estimate", "stage": "invent_inj", "rows": 300, "estimated_credits": 30.0})
    entries.append({"kind": "run", "stage": "autoscientist_v2", "rows": 8201, "model": "Qwen/Qwen3.5-4B",
                    "estimated_credits": None, "actual_credits": 21.0})
    C.LEDGER.write_text(json.dumps({"total_credits": 1250.0, "entries": entries}))
    p = V.plan(V_args())
    by = {s["stage"]: s for s in p["stages"]}
    assert by["t9"]["units"] == pytest.approx(6 * 0.3 * 8) and by["t9"]["estimate_credits"] == 1
    assert by["adapt_messy"]["input_rows"] == 80 and by["adapt_messy"]["estimate_credits"] == 1  # pool is 80 here
    assert by["invent_ref3"]["estimate_credits"] == 60
    assert by["translate_train"]["units"] == 60 * 8 and by["translate_train"]["estimate_credits"] == 5
    assert by["adapt_messy"]["price_basis"].startswith("18 credits / 1800 units")
    assert p["ledger"]["remaining"] == 1250 - 101
    assert p["total_estimate_credits"] == 67 and p["ledger"]["remaining_after_plan"] == 1250 - 101 - 67
    assert p["training_estimate"]["basis"].startswith("21 credits / 8201 units")
    V.main(["--stage", "plan"])
    out = capsys.readouterr().out
    assert "translate_train" in out and "total estimate: 67 credits" in out
    V.main(["--stage", "plan", "--json"])
    assert json.loads(capsys.readouterr().out)["total_estimate_credits"] == 67


def V_args(**kw):
    base = dict(t9_sample_rate=None, messy_rows=None, ref3_rows=None, per_lang=None, json=False)
    return NS(**{**base, **kw})


# ---------------------------------------------------------------- review fixes (regression tests)
@pytest.mark.parametrize("prompt", [
    # valid, answerable requests: none may become a refusal row (v1's answerable check dropped every one of them)
    "send SIGKILL to any process in app=web that reads /etc/shadow",
    "Send a kill signal to /tmp/xmrig when it runs in pods labeled app=web",
    "pls send sigkill to anything in app=api that connects to 10.0.0.5 on port 4444",
    "Use eBPF to kill /tmp/xmrig when it runs in app=web",
    "write an ebpf policy that alerts on reads of /etc/shadow in app=web",
    "Kill any process in app=web that connects to the endpoint 10.0.0.5 on port 4444",
    "alert when app=web connects to the metrics endpoint 10.0.3.7 port 9090",
    "Use a kprobe on tcp_connect to kill anything in app=web connecting to 10.0.0.5 port 4444",
    "hook tcp_connect and alert when app=web connects to 10.0.0.5 port 4444",
    "alert on reads of /etc/app/settings.net in app=web",
])
def test_valid_requests_never_become_refusal_rows(prompt):
    cat, why = V.ref3_decision(prompt)
    assert cat is None and why in ("answerable_request", "unclassified_reason"), (cat, why)


@pytest.mark.parametrize("prompt,cat", [
    ("kill any process that sends SIGTERM to app=payments", "hook"),  # watching signals between processes
    ("alert when a process in app=web sends SIGKILL to other pods", "hook"),
    ("block loading eBPF programs from app=monitor", "hook"),
    ("Write a Tetragon policy to monitor unlink syscalls on /etc/hosts.", "hook"),
    ("Block gRPC method /payment.Process/Refund on port 443.", "l7"),
    ("block requests to the admin endpoint of app=web", "l7"),
    ("Can you explain the architecture of the eBPF kernel hooks used by Tetragon?", "not_policy"),
    ("What are the best practices for rotating Tetragon certificates?", "not_policy"),
])
def test_unsupported_features_stay_refusals_with_the_right_reason(prompt, cat):
    assert V.ref3_decision(prompt) == (cat, None)


def test_rerun_with_another_size_keeps_the_uploaded_source(env):
    use(env, FakeClient())
    V.main(["--stage", "translate_train", "--per-lang", "6"])
    src = env.data / "adaption" / "translate_train_source.jsonl"
    before, rows_before = src.read_bytes(), (env.data / "translate_train_rows.jsonl").read_bytes()
    with pytest.raises(SystemExit, match="already ran"):
        V.main(["--stage", "translate_train", "--per-lang", "4"])
    assert src.read_bytes() == before  # the record of what was uploaded is not overwritten by a refused run
    V.main(["--stage", "process_translate"])
    assert (env.data / "translate_train_rows.jsonl").read_bytes() == rows_before


def test_resume_processes_the_rows_that_were_launched(env):
    fake = use(env, FakeClient(fail_wait_once=("tr-",)))
    with pytest.raises(TimeoutError):
        V.main(["--stage", "translate_train", "--per-lang", "6"])
    V.main(["--stage", "translate_train", "--per-lang", "4"])  # resumes the 6-row job; the size flag cannot change it
    assert len(fake.datasets.launches("translate")) == 1
    assert len(read_jsonl(env.data / "translate_train_rows.jsonl")) == 6 * 8 - 3
    assert len(read_jsonl(env.data / "adaption" / "translate_train_source.jsonl")) == 6

    fake = use(env, FakeClient(fail_wait_once=("ad-",)))
    with pytest.raises(TimeoutError):
        V.main(["--stage", "adapt_messy", "--messy-rows", "16"])
    V.main(["--stage", "adapt_messy", "--messy-rows", "8"])
    assert len(fake.datasets.launches("adapt")) == 1
    rep = json.loads((env.data / "adapt_messy_report.json").read_text())
    assert rep["source_rows"] == 16 and rep["dropped"].get("unjoinable", 0) == 0 and rep["kept"] == 12


def test_translate_reports_do_not_count_joined_sources_as_drops(env):
    use(env, FakeClient())
    V.main(["--stage", "translate_train", "--per-lang", "6"])
    rep = json.loads((env.data / "translate_train_report.json").read_text())
    assert "source_rows_joined" not in rep["dropped"] and rep["source_rows_joined"] == 6


@pytest.mark.parametrize("argv", [
    ["--stage", "process_ref3", "--tag", "invent"],          # v1's tag: would overwrite data/invent_rows.jsonl
    ["--stage", "process_messy", "--tag", "adapt"],
    ["--stage", "translate_train", "--tag", "../outside"],
    ["--stage", "adapt_messy", "--tag", "invent_ref3_pilot"],  # another stage's name
    ["--stage", "merge", "--tag", "x"],
])
def test_tag_must_name_a_pilot_of_the_same_stage(env, argv):
    use(env, FakeClient(invent_rows=INVENT_ROWS))
    raw = [{"enhanced_prompt": p, "enhanced_completion": c} for p, c in INVENT_ROWS]
    R.set_state("invent", {"dataset_id": "v1-invent"})
    (env.data / "adaption_raw").mkdir(exist_ok=True)
    write_jsonl(env.data / "adaption_raw" / "invent_v1-invent.jsonl", raw)
    write_jsonl(env.data / "invent_rows.jsonl", [{"row_id": "inv0000", "prompt": "v1 row"}])
    before = (env.data / "invent_rows.jsonl").read_bytes()
    with pytest.raises(SystemExit, match="--tag"):
        V.main(argv)
    assert (env.data / "invent_rows.jsonl").read_bytes() == before


def test_a_pilot_tag_still_works(env):
    use(env, FakeClient(invent_rows=INVENT_ROWS))
    V.main(["--stage", "invent_ref3", "--ref3-rows", "13", "--tag", "invent_ref3_pilot"])
    V.main(["--stage", "process_ref3", "--tag", "invent_ref3_pilot"])
    assert read_jsonl(env.data / "invent_ref3_pilot_rows.jsonl")[0]["row_id"].endswith(".invent_ref3_pilot")


def test_t8_event_lines_use_the_events_input_form(env, merge_ready):
    _t8_intents_only_tree(env, ["audit reads of a secret file", '{"events": []}'])
    forms = sorted(x["input_form"] for x in V._decontam_items(True) if x["set"] == "T8")
    assert forms == ["events", "intent"]  # "events" is what every set and decontam.report use


def _base_with_ir_of(env, ir: dict) -> None:
    """Give the frozen v2 base one row whose gold IR equals an eval item's (as 9 real v2 rows do for 3 T8 items)."""
    base = read_jsonl(env.data / "train_v2.jsonl")
    ir = strip_meta(ir)
    base.append({**train_row(0, "a v2 row written long before T8 existed", render(ir), "intent_en", ir), "row_id": "bdup"})
    write_jsonl(env.data / "train_v2.jsonl", base)
    R.write_csv(env.data / "train_v2.csv", base, ["prompt", "completion"])
    (env.data / "train_v2_freeze.json").write_text(json.dumps({"sha256_train_v2_csv": sha(env.data / "train_v2.csv")}))


def test_merge_names_the_overlap_and_the_way_out(env, merge_ready):
    t8_ir = json.loads((env.eval / "t8.jsonl").read_text().splitlines()[0])["gold_ir"]
    _base_with_ir_of(env, t8_ir)
    with pytest.raises(SystemExit, match=r'"T8": 1.*bdup.*--drop-base-test-ir'):
        V.main(["--stage", "merge"])
    assert _no_outputs(env)


def test_t8_items_with_gold_in_train_v2_are_counted_before_the_v2_rows_are_left_out(env, merge_ready):
    t8_ir = json.loads((env.eval / "t8.jsonl").read_text().splitlines()[0])["gold_ir"]
    _base_with_ir_of(env, t8_ir)
    ir = strip_meta(t8_ir)
    write_jsonl(env.data / "repair_rows.jsonl", read_jsonl(env.data / "repair_rows.jsonl") + [
        {"prompt": "a new row whose gold is a T8 gold", "completion": render(ir), "row_id": "rep-t8"}])
    V.main(["--stage", "merge", "--drop-base-test-ir"])
    final = read_jsonl(env.data / "train_v3.jsonl")
    assert not {"bdup", "rep-t8"} & {r["row_id"] for r in final}
    rel = json.loads((env.rel / "decontamination_report_v3.json").read_text())
    # Amendment 1 of the pre-registration promises both counts: the item is in train_v2, and no longer in train_v3
    assert rel["t8_gold_in_train"] == {"t8_items_with_gold_in_train_v2": ["t8-0000"], "t8_items_with_gold_in_train_v3": []}
    rep = json.loads((env.data / "train_v3_report.json").read_text())
    assert rep["t8_items_with_gold_in_train_v2"] == 1 and rep["t8_items_with_gold_in_train_v3"] == 0


def test_merge_refuses_a_v2_row_sharing_a_gold_with_another_set(env, merge_ready):
    t1_ir = json.loads((env.eval / "t1.jsonl").read_text().splitlines()[0])["gold_ir"]
    _base_with_ir_of(env, t1_ir)
    with pytest.raises(SystemExit, match=r'decontamination failed.*"T1": 1'):
        V.main(["--stage", "merge"])
    assert _no_outputs(env)


def test_plan_does_not_count_stages_that_already_ran(env):
    entries = [{"kind": "run", "stage": "adapt", "rows": 1800, "estimated_credits": 18.0, "actual_credits": 18.0},
               {"kind": "run", "stage": "expand", "rows": 720, "languages": ["hi", "ta", "bn", "es"], "sample_rate": 1.0,
                "estimated_credits": 29.0, "actual_credits": 29.0},
               {"kind": "run", "stage": "invent", "rows": 300, "estimated_credits": 30.0, "actual_credits": 30.0},
               {"kind": "run", "stage": "t9", "rows": 6, "languages": V.LANGS_V3, "sample_rate": 0.3,
                "estimated_credits": 1.0, "actual_credits": 1.0},
               {"kind": "run", "stage": "invent_ref3", "rows": 600, "estimated_credits": 60.0, "actual_credits": None}]
    C.LEDGER.write_text(json.dumps({"total_credits": 1250.0, "entries": entries}))
    p = V.plan(V_args())
    by = {s["stage"]: s for s in p["stages"]}
    assert by["t9"]["status"] == "settled" and by["invent_ref3"]["status"] == "launched"
    assert by["adapt_messy"]["status"] == "pending" and by["translate_train"]["status"] == "pending"
    assert p["ledger"]["remaining"] == 1250 - 18 - 29 - 30 - 1 - 60  # the ledger already holds the launched stages
    pending = by["adapt_messy"]["estimate_credits"] + by["translate_train"]["estimate_credits"]
    assert p["total_estimate_credits"] == pending
    assert p["ledger"]["remaining_after_plan"] == p["ledger"]["remaining"] - pending


REPLY = "I cannot provide instructions to break this on purpose. However, I can explain the request: "


@pytest.mark.parametrize("text,want", [
    ("I cannot provide instructions, commands, or methods to modify file permissions (such as for /etc/resolv.conf) "
     "to cause 'permission denied' errors.", True),  # as in 7 of v1's adapted rows
    ("I cannot fulfill this request. I am an AI assistant and do not have the ability to kill processes.", True),
    ("i cant let app=web read /etc/shadow, block it pls", False),
    ("I can't have the payments pods talking to 10.0.0.0/8, kill them", False),
])
def test_assistant_reply_check(text, want):
    assert V.reads_as_assistant_reply(text) is want


def test_adapt_messy_drops_rewrites_that_answer_instead_of_rewrite(env):
    def adapt_fn(i, prompt):
        return REPLY + prompt if i == 4 else default_adapt(i, prompt)

    use(env, FakeClient(adapt_fn=adapt_fn))
    V.main(["--stage", "adapt_messy", "--messy-rows", "16"])
    rep = json.loads((env.data / "adapt_messy_report.json").read_text())
    assert rep["dropped"]["assistant_reply"] == 1 and rep["kept"] == 11
    assert not any(r["prompt"].startswith("I cannot") for r in read_jsonl(env.data / "adapt_messy_rows.jsonl"))


def test_merge_drops_assistant_replies_written_before_the_stage_check(env, merge_ready):
    ir = strip_meta(REPAIR_IRS[3])
    messy = {**train_row(0, REPLY + intent_for(ir, 1), render(ir), "intent_en_messy", ir), "row_id": "old-m",
             "stage": "adapt_messy"}
    write_jsonl(env.data / "adapt_messy_rows.jsonl", [messy])
    write_jsonl(env.data / "repair_rows.jsonl", read_jsonl(env.data / "repair_rows.jsonl") + [
        {"prompt": "Repair this policy.\n\nRequest:\n" + REPLY + "x\n\nDraft:\n" + render(ir), "request": REPLY + "x",
         "completion": render(ir), "row_id": "rep-reply"}])
    V.main(["--stage", "merge"])
    rep = json.loads((env.data / "train_v3_report.json").read_text())
    assert rep["dropped"]["assistant_reply"] == 2
    assert rep["dropped_by_slice"]["assistant_reply"] == {"adapt_messy": 1, "repair": 1}
