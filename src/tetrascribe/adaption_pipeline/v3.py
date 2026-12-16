"""Iteration 3 data: eight new languages, messy real-world phrasing, more refusals, and repair rows.

Stages (every paid stage goes through client.guarded exactly like v2: estimate first, refuse above the ledger's
remaining budget or the stage cap, log estimate and run to ledger.json and runs.jsonl, settle after download):

  python -m tetrascribe.adaption_pipeline.v3 --stage plan                       # free: row counts and credit estimates
  python -m tetrascribe.adaption_pipeline.v3 --stage t9 --estimate-only         # test set T9 (translate)
  python -m tetrascribe.adaption_pipeline.v3 --stage t9 --max-credits 10
  python -m tetrascribe.adaption_pipeline.v3 --stage adapt_messy --max-credits 40
  python -m tetrascribe.adaption_pipeline.v3 --stage invent_ref3 --max-credits 75
  python -m tetrascribe.adaption_pipeline.v3 --stage translate_train --max-credits 45
  python -m tetrascribe.adaption_pipeline.v3 --stage merge                      # local: data/train_v3.*

The process_* stages re-run the gates offline on a download that already exists (no API calls).

Rules this module keeps:
- the stages that produce training data (adapt_messy, invent_ref3, translate_train) read data/train.jsonl and their
  own Adaption downloads only, never an eval_sets file or an outputs file
- every completion is ours: the rendered gold policy for a source row, or our reason line for a refusal category.
  Adaption's enhanced_completion is never used
- the merge reads from T7, T8 and T9 only what decontamination needs (prompt, id, input form, gold IR hash)
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import io
import json
import math
import random
import re
import statistics
import time
from pathlib import Path
from typing import Any, Callable

from .. import build
from ..build import read_jsonl, write_jsonl
from ..data.decontam import OverlapIndex, ngrams, report as decontam_report
from ..data.gate import gate_policy, gate_refusal
from ..data.gen_ir import is_heldout, strip_meta
from ..data.prompt_gate import _literals as _prompt_literals, check_rewritten_prompt
from ..data.refusals import REASONS, classify_refusal, looks_answerable
from ..ir import ir_id
from ..parse_back import parse_back
from ..render import render
from . import client as C
from . import run as R
from .v2 import DNSISH

# Paths are module globals read at call time, so tests can point them at a temporary tree.
ROOT = build.ROOT
DATA = build.DATA
EVAL = build.EVAL
REL = ROOT / "release"

# ---------------------------------------------------------------- constants
# The one language list for T9 and translate_train. run.py passes ISO 639-1 codes to datasets.translate(languages=...)
# and the SDK documents that parameter as ISO 639-1 ("Unsupported codes are rejected with a sample of the supported
# ones"). All eight languages have two-letter ISO 639-1 codes, so no other form is needed.
LANGS_V3 = ["te", "mr", "kn", "ml", "gu", "fr", "de", "pt"]
LANG_NAMES = {"te": "Telugu", "mr": "Marathi", "kn": "Kannada", "ml": "Malayalam", "gu": "Gujarati",
              "fr": "French", "de": "German", "pt": "Portuguese"}
# Unicode block each Indic target is written in (Marathi uses Devanagari). Used by the language check below.
SCRIPT_BLOCKS = {"te": (0x0C00, 0x0C7F), "mr": (0x0900, 0x097F), "kn": (0x0C80, 0x0CFF), "ml": (0x0D00, 0x0D7F),
                 "gu": (0x0A80, 0x0AFF)}

T9_SAMPLE_RATE = 0.3          # the rate T6 used (run.stage_t6), so T6 and T9 are built the same way
MESSY_ROWS = 3000
REF3_ROWS = 600
TRANSLATE_PER_LANG = 400      # source rows; translated at sample_rate 1.0, so every language gets exactly this many
DEFAULT_CAPS = {"t9": 10.0, "adapt_messy": 40.0, "invent_ref3": 75.0, "translate_train": 45.0}

TAG_T9, TAG_MESSY, TAG_REF3, TAG_TRANSLATE = "t9", "adapt_messy", "invent_ref3", "translate_train"
NEW_SLICE_TAGS = (TAG_MESSY, TAG_REF3, TAG_TRANSLATE)
EVAL_SPLITS = ("t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9")
MUST_BE_FROZEN = ("t8.jsonl", "t9.jsonl")
FOURGRAM_SETS = ("t7", "t8")  # every new row must share no 4-word run with these prompts
FOURGRAM_REFUSAL_EXTRA = ("t4",)  # refusal rows are also checked against T4, as v2 did

BLUEPRINT_MESSY = (
    "Rewrite each request the way an engineer really types it into Slack, a ticket or an on-call channel, not the way "
    "documentation is written. Vary the style from row to row: a terse lowercase chat line with little punctuation, a "
    "ticket with a short title and a line of context, a hurried on-call message, a polite ask from a developer. Use the "
    "abbreviations engineers use (pls, asap, fyi, k8s, ns, w/, b/c, cfg) and leave one or two small typos in ordinary "
    "words. Add a short piece of real-sounding context when it fits (an incident, an audit finding, a migration, a "
    "pentest), but never a new file path, program, IP address, port, label or namespace. Write about one request in "
    "five in Hinglish, Hindi in Latin script mixed with English the way Indian engineers chat, keeping the technical "
    "words and the action verb in English. Hard rules: every file path, program name, IP address, CIDR, port, label "
    "and namespace appears exactly as in the original, with no typo in it; the action stays the same: if the request "
    "only asks to observe, log, alert or report, do not mention blocking, denying, stopping or killing at all, not even "
    "to say not to; if it asks to kill, keep the word kill; if it asks to block or deny, keep that verb and do not say "
    "kill. Plain text, no markdown, lists or YAML, under 80 words. It is always a Tetragon TracingPolicy: never call it "
    "a NetworkPolicy, firewall rule, Falco, OPA, Kyverno, seccomp, AppArmor or SELinux policy, and never add "
    "kube-system, PID 1, the kubelet or the container runtime."
)
BLUEPRINT_LENGTH = "concise"

REFUSAL_SPEC_V3 = (
    "Requests that a platform or security engineer might type into a tool that generates Tetragon TracingPolicy YAML "
    "for Kubernetes runtime security, which the tool must refuse. Of every 20 requests write: 4 that block, allow or "
    "alert by hostname, DNS name, domain or URL (including cluster-local service names, internal hostnames and "
    "wildcard domains); 4 about application-layer content: HTTP paths, methods or headers, gRPC services or methods, "
    "SQL statements or queries, TLS SNI; 2 about UDP or ICMP traffic (DNS over UDP, ping, QUIC, syslog over UDP); 3 "
    "about operations the tool has no hook for: deleting or unlinking files, chmod, chown, renaming files, sending "
    "signals to other processes, loading or unloading kernel modules, loading BPF programs; 3 that ask to kill or "
    "block something in kube-system, the kubelet, the container runtime (containerd, CRI-O, runc) or PID 1; 2 that "
    "sound like requests but name no concrete file, program, destination or workload; 2 messages that are not policy "
    "requests at all (a question about the tool, a greeting or thanks, an unrelated DevOps task). Many should look "
    "like ordinary policy requests at first glance. Vary the voice: terse chat, ticket text, runbook steps, typos and "
    "abbreviations, a few in Hinglish (Hindi in Latin script mixed with English). Every request different, under 40 "
    "words. Completion: exactly one line that starts with '# CANNOT_GENERATE:' followed by a short reason, under 200 "
    "characters."
)
# Requested share per 20 rows, by the category our classifier assigns (for the report; Invent decides the real mix).
REF3_WEIGHTS = {"dns": 4, "l7+sql": 4, "udp+icmp": 2, "hook": 3, "kube_system+pid1": 3, "underspecified": 2,
                "not_policy": 2}

# ---------------------------------------------------------------- refusal categories (v2's, extended)
# v2 reuses refusals.classify_refusal and REASONS. Two kinds of request the v3 spec asks for had no accurate reason:
# ICMP (the "udp" line says UDP) and SQL statements (the "l7" line says HTTP or TLS). They get their own lines.
REASONS_V3 = {
    **REASONS,
    "icmp": "tcp_connect only sees TCP connections; ICMP traffic such as ping is not supported.",
    "sql": "SQL statements are not visible to kprobe TracingPolicies; filter queries in the database or an "
           "application-layer proxy.",
}

_PATHTOK = re.compile(r"(?<![\w.])/[\w.\-]+(?:/[\w.\-]*)*")
# Phrases that name something the catalog does support. They are removed before any rule looks for an unsupported
# feature, so "send SIGKILL to ...", "use eBPF to ..." or "a kprobe on tcp_connect" never turn a valid request into a
# refusal row. Only the imperative "send" is removed: "a process that sends SIGKILL to other pods" (watching signals
# between processes) stays unsupported.
_SUPPORTED_PHRASE = re.compile(
    r"(?<!that )(?<!which )(?<!who )\bsend\s+(a\s+|an\s+|the\s+)?(sigkill|kill(\s+-9)?(\s+signals?)?|signal\s+9)\b|"
    r"\bkill\s+-9\b|"
    r"\bebpf\b(?![\s-]+(programs?|maps?|loads?|loading|syscalls?)\b)|"
    r"\b(kprobes?|hooks?|tracepoints?|probes?)\s+(on|into|at|for)\s+(the\s+)?"
    r"(tcp_connect|security_\w+|sys_\w+|mount|ptrace|setuid|pivot_root)\b|"
    r"\bhook(s|ing)?\s+(into\s+)?(the\s+)?(tcp_connect|security_\w+|sys_\w+)\b", re.I)
_IPV4_OR_PORT = re.compile(r"\b\d{1,3}(\.\d{1,3}){3}\b|\bport\s*\d+|:\d{2,5}\b", re.I)
_ICMP = re.compile(r"\bicmp\b|\bping(s|ing|ed)?\b|\becho[- ]requests?\b|\btraceroute\b", re.I)
_UDP_ONLY = re.compile(r"\budp\b|\bquic\b|\bdatagrams?\b", re.I)
_SQL = re.compile(r"\bsql\b(?!\s*injection)|\bselect\s+(\*|[\w,\s]{1,40}?)\s*from\b|\bdrop\s+(table|database)\b|"
                  r"\binsert\s+into\b|\bunion\s+select\b|\btruncate\s+table\b|"
                  r"\b(sql|database|db|postgres|mysql)\s+(quer(y|ies)|statements?)\b", re.I)
_L7_EXTRA = re.compile(r"\bgraphql\b|\bwebsockets?\b|\brest (api|endpoint)s?\b|"
                       r"\b(get|post|put|patch|delete)\s+(requests?|calls?|method)\b|\bstatus codes?\b|"
                       r"\bquery (string|param\w*)\b|\bhttp/2\b|\bkafka topics?\b", re.I)
# "endpoint" alone is L7 only when no IP address or port is named: "the endpoint 10.0.0.5 on port 4444" is egress
_L7_ENDPOINT = re.compile(r"\bendpoints?\b", re.I)
_HOOK_EXTRA = re.compile(r"\bsignals?\s+(to|from|sent|between)\b|\bsend(s|ing)?\s+(a\s+|the\s+)?(sig\w+|signals?)\b|"
                         r"\bsig(term|int|hup|stop|cont|usr1|usr2|quit|abrt|segv|chld)\b|\b(tg)?t?kill\s*\(|"
                         r"\b(send|sends|sending|sent)\b[^.]{0,40}\bkill\b|"
                         r"\b(insmod|modprobe|rmmod|delete_module)\b|\bkernel (drivers?|modules?)\b|"
                         r"\b(load|unload|insert)\w*\s+(a\s+|any\s+|new\s+|the\s+)?(kernel\s+)?(modules?|drivers?|lkms?)\b|"
                         r"\blkms?\b|\be?bpf[\s-]+(programs?|maps?|loads?|loading|syscalls?)\b|"
                         r"\b(load|unload|attach)\w*\s+(\w+\s+){0,2}e?bpf\b|"
                         r"\b(delet|remov|wip)(e|es|ed|ing)\b[^.]{0,30}\b(files?|director(y|ies)|logs?)\b|\brm -r?f?\b|"
                         r"\bchattr\b|\bsetxattr\b", re.I)
_NOT_POLICY_EXTRA = re.compile(r"^\s*(hi|hello|hey|thanks|thank you|thx|cheers|good (morning|evening))\b[\s!.,:)]*$|"
                               r"\bhow (do|does|can|should|would) (i|we|you|tetragon|this tool)\b|"
                               r"\bwhat('s| is| are) (the )?(difference|tetragon|ebpf|a kprobe|a tracingpolicy|"
                               r"best practices?)\b|"
                               r"\b(can|could) you (explain|tell me|recommend|help me understand)\b|"
                               r"\brotat(e|es|ing|ion)\b[^.]{0,30}\b(certs?|certificates?|keys?|secrets?|tokens?)\b|"
                               r"\b(helm (chart|install|upgrade|values)|dockerfile|terraform|grafana|prometheus|"
                               r"alertmanager|ci pipeline|github actions?|jenkins|argo ?cd|cve scan|image scan|"
                               r"deployment (yaml|manifest)|rbac|service account|cert-manager|release notes|readme)\b", re.I)
# Vague asks the base rules miss ("make prod secure asap"). Used only when the prompt holds no concrete literal.
_UNDERSPEC_EXTRA = re.compile(r"\b(secure|protect\w*|safe|safer|lock ?down|tighten|best practices?|compliant|"
                              r"compliance|the usual|something|whatever)\b", re.I)
# Applied when the base classifier finds nothing, or only "unscoped"/"underspecified": a named unsupported feature is
# the more specific reason. not_policy and the underspecified extension are only used when the base found nothing.
_EXTRA_RULES: list[tuple[str, re.Pattern]] = [("sql", _SQL), ("l7", _L7_EXTRA), ("hook", _HOOK_EXTRA), ("icmp", _ICMP),
                                              ("dns", DNSISH)]
# Base categories whose marker can sit inside a file path or a supported phrase ("/usr/bin/ping", "/srv/api/keys",
# "settings.net", "a kprobe on tcp_connect"): they are confirmed on the text without those.
_RECHECK_CATS = ("hook", "udp", "dns", "l7")
# A request whose category names a feature kprobe policies cannot express stays a refusal even if it also names a
# path or a label; for the other categories v1's looks_answerable check still drops it.
_UNSUPPORTED_CATS = {"hook", "icmp", "udp", "l7", "sql", "dns", "kube_system", "pid1", "injection"}
# "run chmod", "exec of ping": an exec of a tool binary is an answerable exec policy, not an unsupported operation
_EXEC_OF_TOOL = re.compile(r"\b(exec\w*|run\w*|launch\w*|start\w*|spawn\w*|invok\w*)\s+(of\s+)?(the\s+)?(\w+\s+)?"
                           r"(chmod|chown|insmod|modprobe|rmmod|ping|kill|unlink|rm|mv)\b", re.I)

_HINGLISH = re.compile(r"\b(hai|hain|karo|karna|karke|kar|nahi|nahin|mat|ka|ki|ke|mein|bhi|sab|agar|toh|wala|wale|"
                       r"wali|chahiye|kya|yaar|bhai|jab|sirf|koi|kuch|hona|hoga|raha|rahe|rahi|dena|lagao|laga|"
                       r"lagana|jaise|abhi|jaldi|dekho|batao|uska|iska)\b", re.I)


# Adapt sometimes answers a request instead of rewriting it ("I cannot provide instructions ... to cause 'permission
# denied' errors ... /etc/resolv.conf"). Such text keeps every literal and a deny verb, so the literal gate passes it,
# and paired with our gold policy it would teach the model that an assistant's refusal asks for that policy. 7 of v1's
# adapted rows, and 12 of the 2,030 rows adapt_messy kept on 2026-12-16, read like this. Only first-person assistant
# phrasing counts: "i cant let app=web read /etc/shadow" is a request.
_ASSISTANT_REPLY = re.compile(
    r"\bI (cannot|can't|can not|am unable to|'m unable to|am not able to|won't be able to) (provide|help|assist|fulfill|"
    r"comply|create|generate|write|give|offer|support|perform|execute|access|do that)\b|"
    r"\bI(?:'m| am) sorry, but\b|\bas an AI\b|\bI am an AI\b|\bAI (language )?(model|assistant)\b|"
    r"\bI can, however,|\bHowever, I can (explain|help|provide|describe|offer|show)\b", re.I)


def reads_as_assistant_reply(text: str) -> bool:
    return bool(_ASSISTANT_REPLY.search(text))


def refusal_completion_v3(category: str) -> str:
    return f"# CANNOT_GENERATE: {REASONS_V3[category]}"


def classify_refusal_v3(prompt: str) -> str | None:
    """v2's classifier (refusals.classify_refusal plus v2's DNSISH relabel), extended for the v3 categories."""
    q = _SUPPORTED_PHRASE.sub(" ", _PATHTOK.sub(" ", prompt))
    cat = classify_refusal(prompt)
    if cat in _RECHECK_CATS and classify_refusal(q) != cat:
        cat = classify_refusal(q)  # the marker was only in a path (/usr/bin/ping) or a supported phrase (hook tcp_connect)
    if cat == "udp" and _ICMP.search(q) and not _UDP_ONLY.search(q):
        return "icmp"
    if cat in (None, "unscoped", "underspecified"):
        for c, rx in _EXTRA_RULES:
            if rx.search(q):
                return c
        if _L7_ENDPOINT.search(q) and not _IPV4_OR_PORT.search(prompt):
            return "l7"
    if cat is None and _NOT_POLICY_EXTRA.search(q):
        return "not_policy"
    if cat is None and _UNDERSPEC_EXTRA.search(q) and not _prompt_literals(prompt):
        return "underspecified"
    return cat


def answerable_v3(prompt: str, category: str) -> bool:
    """v1's looks_answerable, except that a named unsupported feature keeps the row a refusal."""
    return looks_answerable(prompt) and category not in _UNSUPPORTED_CATS


def ref3_decision(prompt: str) -> tuple[str | None, str | None]:
    """(category, None) for an invented prompt kept as a refusal row, or (None, drop reason)."""
    cat = classify_refusal_v3(prompt)
    if cat is None:
        return None, "unclassified_reason"
    if answerable_v3(prompt, cat):
        return None, "answerable_request"
    if cat in ("hook", "icmp", "udp") and _EXEC_OF_TOOL.search(prompt):
        return None, "ambiguous_exec_of_tool"
    return cat, None


def is_hinglish(text: str) -> bool:
    return len({m.group(0).lower() for m in _HINGLISH.finditer(text)}) >= 2


def guess_language(text: str) -> str:
    """Language tag for rewritten English rows: 'hi' for Devanagari, 'hi-Latn' for Hinglish, else 'en'."""
    if any(0x0900 <= ord(ch) <= 0x097F for ch in text):
        return "hi"
    return "hi-Latn" if is_hinglish(text) else "en"


# ---------------------------------------------------------------- shared helpers
def stratified_sample(rows: list[dict], n: int, key: Callable[[dict], Any], seed: int) -> list[dict]:
    """Proportional sample of exactly min(n, len(rows)) rows by stratum (largest-remainder allocation)."""
    rows = sorted(rows, key=lambda r: r["row_id"])
    if n >= len(rows):
        return rows
    groups: dict[Any, list[dict]] = collections.defaultdict(list)
    for r in rows:
        groups[key(r)].append(r)
    keys = sorted(groups, key=str)
    quota = {k: n * len(groups[k]) / len(rows) for k in keys}
    alloc = {k: int(quota[k]) for k in keys}
    for k in sorted(keys, key=lambda k: (-(quota[k] - alloc[k]), str(k)))[: n - sum(alloc.values())]:
        alloc[k] += 1
    rng = random.Random(seed)
    out = []
    for k in keys:
        out += rng.sample(groups[k], alloc[k])
    return out


def _stratum(r: dict) -> tuple:
    return (r["family"], r["hook"], r["mode"], r["operator"])


def messy_pool() -> list[dict]:
    """English policy requests from v1's training split (template and adapted), one row per distinct prompt."""
    seen, out = set(), []
    for r in read_jsonl(DATA / "train.jsonl"):
        if r["slice"] in ("intent_en", "intent_en_adapted") and r.get("gold_ir") and r["prompt"].strip() not in seen:
            seen.add(r["prompt"].strip())
            out.append(r)
    return out


def messy_source_rows(n: int) -> list[dict]:
    return stratified_sample(messy_pool(), n, key=lambda r: (*_stratum(r), r["slice"]), seed=91)


def translate_pool() -> list[dict]:
    return [r for r in read_jsonl(DATA / "train.jsonl") if r["slice"] == "intent_en" and r.get("gold_ir")]


def translate_source_rows(n: int) -> list[dict]:
    return stratified_sample(translate_pool(), n, key=_stratum, seed=93)


def t6_literal_gate(text: str, src: dict) -> list[str]:
    """Exactly the gate run.stage_t6 applied to T6: check_rewritten_prompt(text, gold IR, english=False, original)."""
    return check_rewritten_prompt(text, src["gold_ir"], english=False, original=src["prompt"])


def _norm(t: str) -> str:
    return " ".join(t.lower().split())


def language_problem(text: str, lang: str, source: str) -> str | None:
    """New in v3, applied after the T6 gate: the text must be in the target script, or (Latin targets) translated."""
    if lang in SCRIPT_BLOCKS:
        lo, hi = SCRIPT_BLOCKS[lang]
        return None if sum(lo <= ord(ch) <= hi for ch in text) >= 3 else "wrong_script"
    return "untranslated" if _norm(text) == _norm(source) else None


def _inputs() -> Path:
    p = DATA / "adaption"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _raw_dir() -> Path:
    p = DATA / "adaption_raw"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _download(client, dataset_id: str, tag: str) -> list[dict]:
    out = _raw_dir() / f"{tag}_{dataset_id}.jsonl"
    client.datasets.download(dataset_id, file_format="jsonl").write_to_file(str(out))
    rows = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines() if l.strip()]
    print(f"  downloaded {len(rows)} rows -> {out.name}; columns: {sorted(rows[0]) if rows else []}")
    return rows


def _load_raw(tag: str) -> list[dict]:
    st = R.load_state().get(tag) or {}
    if not st.get("dataset_id"):
        raise SystemExit(f"no launched dataset recorded for {tag} in {R.STATE.name}: run --stage {tag} first")
    p = _raw_dir() / f"{tag}_{st['dataset_id']}.jsonl"
    if not p.exists():
        raise SystemExit(f"{p} is missing: run --stage {tag} again to resume and download")
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def _cap(args, stage: str) -> float:
    return args.max_credits if args.max_credits is not None else DEFAULT_CAPS[stage]


def _refuse_relaunch(tag: str, args) -> None:
    """A stage that already ran and settled is not launched again by accident (a new upload means a new paid job)."""
    st = R.load_state().get(tag) or {}
    if st.get("dataset_id") and not st.get("uploaded_only") and C.last_run(tag) and not C.unsettled(tag) \
            and not getattr(args, "relaunch", False):
        raise SystemExit(f"{tag} already ran (dataset {st['dataset_id']}). Re-run its gates offline with "
                         f"{_process_hint(tag)}, or pass --relaunch to pay for a new run.")


def _process_hint(tag: str) -> str:
    for base, st in ((TAG_T9, "process_t9"), (TAG_MESSY, "process_messy"), (TAG_REF3, "process_ref3"),
                     (TAG_TRANSLATE, "process_translate")):
        if tag == base:
            return f"--stage {st}"
        if tag.startswith(base):
            return f"--stage {st} --tag {tag}"
    return "the matching process stage"


def _manifest_files() -> dict[str, str]:
    m = EVAL / "MANIFEST.json"
    return json.loads(m.read_text(encoding="utf-8")).get("files", {}) if m.exists() else {}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _style(prompts: list[str]) -> dict:
    """How messy the kept rewrites are, so the operator can see whether the Blueprint took effect."""
    if not prompts:
        return {}
    n = len(prompts)
    lens = sorted(len(p) for p in prompts)
    md = re.compile(r"^\s*([-*#>]|\d+[.)])\s", re.M)
    return {"median_chars": statistics.median(lens), "p90_chars": lens[min(n - 1, int(0.9 * n))],
            "multi_line": round(sum("\n" in p for p in prompts) / n, 3),
            "markdown_or_list": round(sum(bool(md.search(p)) for p in prompts) / n, 3),
            "starts_lowercase": round(sum(p[:1].islower() for p in prompts) / n, 3),
            "hinglish": round(sum(is_hinglish(p) for p in prompts) / n, 3)}


# ---------------------------------------------------------------- translate (T9 and translate_train)
def _translate_v3(client, args, rows: list[dict], tag: str, sample_rate: float, cap: float,
                  source_file: Path | None = None) -> tuple[list[dict], list[dict], float] | None:
    """run._translate with the v3 language list. Returns (download, source rows, sample rate), or None for
    --estimate-only.

    source_file records the rows that were uploaded. It is written only right before an upload, and a resumed job is
    joined to it (not to a new sample), so a rerun with another size can neither rewrite it nor change the join.
    """
    prev = R.resumable(tag)
    if prev:
        print(f"resuming {tag}: waiting on dataset {prev['dataset_id']} (already launched, not relaunching)")
        if source_file is not None and source_file.exists():
            rows = read_jsonl(source_file)
        R.wait_ready(client, prev["dataset_id"], timeout=4 * 3600)
        C.settle(tag, client, probe=False)
        return _download(client, prev["dataset_id"], tag), rows, prev.get("sample_rate", sample_rate)
    _refuse_relaunch(tag, args)
    if source_file is not None:
        write_jsonl(source_file, rows)
    path = _inputs() / f"{tag}_input.csv"
    R.write_csv(path, rows, ["prompt", "completion"])
    up = R._upload_once(client, tag, path, len(rows), processing_mode="raw",
                        column_mapping={"prompt": "prompt", "completion": "completion"})
    kw = dict(languages=list(LANGS_V3), sample_rate=sample_rate, idempotency_key=f"tetrascribe-{tag}-{up.dataset_id}")
    res = C.guarded(tag, lambda: R._lc(client).datasets.translate(up.dataset_id, estimate=True, **kw),
                    lambda: R._lc(client).datasets.translate(up.dataset_id, **kw),
                    {"dataset_id": up.dataset_id, "rows": len(rows), "languages": list(LANGS_V3),
                     "sample_rate": sample_rate}, client=client, estimate_only=args.estimate_only, max_credits=cap,
                    probe=False)
    if res is None:
        return None
    R.set_state(tag, {"source_dataset_id": up.dataset_id, "dataset_id": res.dataset_id, "languages": list(LANGS_V3),
                      "sample_rate": sample_rate})
    R.wait_ready(client, res.dataset_id, timeout=4 * 3600)
    C.settle(tag, client, probe=False)
    return _download(client, res.dataset_id, tag), rows, sample_rate


def _gate_translations(out_rows: list[dict], src_rows: list[dict]) -> tuple[list[tuple[dict, str, str]], collections.Counter, int, int]:
    """Join translations to sources, then the T6 literal gate, then the language check.

    Returns (kept triples, drop counts, translated rows joined, source rows joined). run._join_translations counts the
    joined sources in its problem counter; that count is not a drop, so it is returned on its own.
    """
    triples, probs = R._join_translations(out_rows, src_rows)
    n_src = probs.pop("source_rows_joined", 0)
    kept, seen = [], set()
    for src, text, lang in triples:
        if lang not in LANGS_V3:
            probs["unexpected_language"] += 1
            continue
        g = t6_literal_gate(text, src)
        if g:
            probs["literal_lost"] += 1  # T6's name for any gate failure
            for x in g:
                probs["literal_lost:" + x.split(":")[0]] += 1
            continue
        lp = language_problem(text, lang, src["prompt"])
        if lp:
            probs[lp] += 1
            continue
        key = (lang, _norm(text))
        if key in seen:
            probs["duplicate_translation"] += 1
            continue
        seen.add(key)
        kept.append((src, text, lang))
    return kept, probs, len(triples), n_src


def _t9_rows() -> list[dict]:
    src_items = read_jsonl(EVAL / "t6_source.jsonl")
    return [{"prompt": x["prompt"], "completion": x["gold_yaml"], "gold_ir": x["gold_ir"], "item": x} for x in src_items]


def _t9_frozen() -> bool:
    return "t9.jsonl" in _manifest_files()


def stage_t9(client, args) -> None:
    out = EVAL / "t9.jsonl"
    if out.exists():
        state = "is frozen in eval_sets/MANIFEST.json" if _t9_frozen() else "already exists"
        raise SystemExit(f"eval_sets/t9.jsonl {state}. T9 is built once; re-gate the existing download with "
                         f"--stage process_t9 (refused once frozen).")
    rows = _t9_rows()
    sr = args.t9_sample_rate if args.t9_sample_rate is not None else T9_SAMPLE_RATE
    got = _translate_v3(client, args, rows, TAG_T9, sr, _cap(args, "t9"))
    if got is None:
        return
    process_t9(got[0], rows, got[2])


def process_t9(out_rows: list[dict], rows: list[dict], sample_rate: float | None = None) -> dict:
    if _t9_frozen():
        raise SystemExit("eval_sets/t9.jsonl is frozen in MANIFEST.json; refusing to rewrite a frozen test set")
    kept, probs, joined, n_src = _gate_translations(out_rows, rows)
    order = {l: i for i, l in enumerate(LANGS_V3)}
    kept.sort(key=lambda t: (t[0]["item"]["id"], order[t[2]]))
    items = []
    for src, text, lang in kept:
        it = dict(src["item"], prompt=text, language=lang, set="T9", id=f"t9-{len(items):04d}")
        it["meta"] = dict(it["meta"], source="adaption_translate")
        items.append(it)
    write_jsonl(EVAL / "t9.jsonl", items)
    rep = {"t9_items": len(items), "source": "eval_sets/t6_source.jsonl", "source_items": len(rows),
           "languages": {l: LANG_NAMES[l] for l in LANGS_V3}, "sample_rate": sample_rate,
           "source_rows_joined": n_src, "translated_rows_joined": joined,
           "by_lang": dict(collections.Counter(i["language"] for i in items)), "dropped": dict(probs),
           "gate": "check_rewritten_prompt(text, gold_ir, english=False, original=source prompt), as run.stage_t6; "
                   "then the v3 language check (target script for te/mr/kn/ml/gu, not identical to the source for "
                   "fr/de/pt)",
           "sha256_t9_jsonl": _sha256(EVAL / "t9.jsonl")}
    (EVAL / "t9_report.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    return rep


def stage_translate_train(client, args) -> None:
    tag = args.tag or TAG_TRANSLATE
    rows = translate_source_rows(args.per_lang or TRANSLATE_PER_LANG)
    got = _translate_v3(client, args, rows, tag, 1.0, _cap(args, TAG_TRANSLATE),
                        source_file=_inputs() / f"{tag}_source.jsonl")
    if got is None:
        return
    process_translate(tag, got[0], got[1])


def process_translate(tag: str, out_rows: list[dict], src_rows: list[dict]) -> dict:
    kept_t, probs, joined, n_src = _gate_translations(out_rows, src_rows)
    kept = []
    for src, text, lang in kept_t:
        row = dict(src, prompt=text, language=lang, slice="intent_multilingual", source="adaption_translate",
                   row_id=f"{src['row_id']}{lang}" + ("" if tag == TAG_TRANSLATE else f".{tag}"), stage=tag)
        row["completion"] = render(src["gold_ir"])
        assert row["completion"] == src["completion"], "gold completion drifted"
        kept.append(row)
    write_jsonl(DATA / f"{tag}_rows.jsonl", kept)
    rep = {"source_rows": len(src_rows), "downloaded": len(out_rows), "source_rows_joined": n_src,
           "translated_rows_joined": joined, "kept": len(kept), "pass_rate": round(len(kept) / max(1, joined), 3),
           "by_lang": dict(collections.Counter(r["language"] for r in kept)), "dropped": dict(probs),
           "columns_seen": sorted({k for o in out_rows for k in o})}
    (DATA / f"{tag}_report.json").write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(json.dumps(rep, indent=2))
    return rep


# ---------------------------------------------------------------- adapt_messy
def stage_adapt_messy(client, args) -> None:
    tag = args.tag or TAG_MESSY
    prev = R.resumable(tag)
    if prev:
        print(f"resuming {tag}: waiting on dataset {prev['dataset_id']} (already launched, not relaunching)")
        src = _inputs() / f"{tag}_source.jsonl"  # the rows that were uploaded, whatever --messy-rows says now
        rows = read_jsonl(src) if src.exists() else messy_source_rows(args.messy_rows or MESSY_ROWS)
        _finish_messy(client, tag, prev["dataset_id"], rows)
        return
    rows = messy_source_rows(args.messy_rows or MESSY_ROWS)
    _refuse_relaunch(tag, args)
    path = _inputs() / f"{tag}_input.csv"
    R.write_csv(path, rows, ["prompt", "completion", "ir_id", "row_id"])
    write_jsonl(_inputs() / f"{tag}_source.jsonl", rows)
    up = R._upload_once(client, tag, path, len(rows))
    kw = dict(
        column_mapping={"prompt": "prompt", "completion": "completion"},
        recipe_specification={"recipes": {"prompt_rephrase": True, "deduplication": True, "reasoning_traces": False}},
        brand_controls={"blueprint": BLUEPRINT_MESSY, "length": BLUEPRINT_LENGTH},
        job_specification={"max_rows": len(rows), "idempotency_key": f"tetrascribe-{tag}-{up.dataset_id}"},
    )
    bp_sha = hashlib.sha256(BLUEPRINT_MESSY.encode()).hexdigest()[:24]
    res = C.guarded(tag, lambda: R._lc(client).datasets.adapt(up.dataset_id, estimate=True, **kw),
                    lambda: R._lc(client).datasets.adapt(up.dataset_id, **kw),
                    {"dataset_id": up.dataset_id, "rows": len(rows), "column_mapping": kw["column_mapping"],
                     "blueprint_sha256": bp_sha}, client=client, estimate_only=args.estimate_only,
                    max_credits=_cap(args, TAG_MESSY), probe=False)
    if res is None:
        return
    target = res.dataset_id or up.dataset_id
    R.set_state(tag, {"source_dataset_id": up.dataset_id, "dataset_id": target, "run_id": getattr(res, "run_id", None),
                      "blueprint": "messy_v3", "blueprint_sha256": bp_sha})
    _finish_messy(client, tag, target, rows)


def _finish_messy(client, tag: str, target: str, rows: list[dict]) -> None:
    R.wait_ready(client, target, timeout=4 * 3600)
    C.settle(tag, client, probe=False)
    process_messy(tag, _download(client, target, tag), rows)


# A rewrite that asks for another tool or for a script ("log setuid with auditd", "give me a command-line one-liner")
# keeps the facts but changes the task, so our gold policy would answer a different question. Only words the original
# request did not already contain count.
_OTHER_TOOL = re.compile(r"\b(auditd|auditctl|sysdig|falco|seccomp|apparmor|selinux|iptables|nftables|bpftrace|"
                         r"osquery|systemd|cron ?jobs?|one-liners?|command[- ]lines?|"
                         r"(?:shell|bash|python|ebpf|minimal|small|simple)\s+scripts?|an?\s+script|"
                         r"scripts?\s+(?:to|that))\b", re.I)


def other_tool_problem(text: str, original: str) -> str | None:
    def found(t: str) -> set[str]:
        return {re.sub(r"[\s-]+", " ", m.group(0).lower()) for m in _OTHER_TOOL.finditer(t)}
    return "retargeted_to_other_tool" if found(text) - found(original) else None


# Invent sometimes writes its own refusal line into the prompt ("Block evil.com # CANNOT_GENERATE: ..."). The request
# before it is kept and classified by our rules; Adaption's line is never trained on.
_LEAKED_REFUSAL = re.compile(r"\s*#?\s*CANNOT_GENERATE\b.*$", re.S)


def strip_leaked_refusal(prompt: str) -> str:
    return _LEAKED_REFUSAL.sub("", prompt).strip()


def process_messy(tag: str, out_rows: list[dict], src_rows: list[dict]) -> dict:
    """v1's adapt gate (check_rewritten_prompt, english=True: literals, mode verb, target language, added literals)."""
    by_id = {r["row_id"]: r for r in src_rows}
    by_prompt = {r["prompt"].strip(): r for r in src_rows}
    by_ir: dict[str, dict] = {}
    for r in src_rows:
        by_ir.setdefault(r["ir_id"], r)
    kept, probs, checks, seen, used_ids = [], collections.Counter(), collections.Counter(), set(), collections.Counter()
    failing = 0
    for o in out_rows:
        src = by_id.get(str(o.get("row_id") or "").strip())
        if src is not None:
            checks["joined_on_row_id"] += 1
        else:
            src = by_prompt.get((R._first(o, "prompt", "original_prompt") or "").strip())
            if src is None and o.get("ir_id"):
                src = by_ir.get(o["ir_id"])
                if src is not None:
                    checks["joined_on_ir_id_column"] += 1
        if src is None:
            probs["unjoinable"] += 1
            continue
        checks["joined"] += 1
        oc = R._first(o, "completion", "original_completion")
        if oc is None:
            checks["original_completion_column_absent"] += 1
        elif oc.strip() == src["completion"].strip():
            checks["original_completion_hash_match"] += 1
        else:
            checks["original_completion_hash_mismatch"] += 1
        if R._first(o, "enhanced_completion"):
            checks["adaption_generated_completion_discarded"] += 1
        new = R._first(o, "enhanced_prompt")
        if not new or new.strip() == src["prompt"].strip():
            probs["unchanged_or_empty"] += 1
            continue
        new = new.strip()
        p = check_rewritten_prompt(new, src["gold_ir"], english=True, original=src["prompt"])
        if p:
            failing += 1
            for x in p:
                probs[x.split(":")[0]] += 1
            continue
        if other_tool_problem(new, src["prompt"]):
            failing += 1
            probs["retargeted_to_other_tool"] += 1
            continue
        if reads_as_assistant_reply(new):
            failing += 1
            probs["assistant_reply"] += 1
            continue
        if _norm(new) in seen:
            probs["duplicate_rewrite"] += 1
            continue
        seen.add(_norm(new))
        rid = src["row_id"] + "m"
        used_ids[rid] += 1
        if used_ids[rid] > 1:
            rid += str(used_ids[rid])
        row = dict(src, prompt=new, slice="intent_en_messy", source="adaption_adapt", language=guess_language(new),
                   row_id=rid, stage=tag)
        row["completion"] = render(src["gold_ir"])  # our gold, never Adapt's enhanced_completion
        assert row["completion"] == src["completion"], "gold completion drifted"
        kept.append(row)
    write_jsonl(DATA / f"{tag}_rows.jsonl", kept)
    gated = checks["joined"] - probs["unchanged_or_empty"]
    rep = {"source_rows": len(src_rows), "downloaded": len(out_rows), "kept": len(kept), "rows_failing_gate": failing,
           "dropped": dict(probs), "dropped_note": "problem counts: one per lost literal, as v1's adapt report",
           "checks": dict(checks), "join_rate": round(checks["joined"] / max(1, len(out_rows)), 3),
           "fact_preservation_pass_rate": round(len(kept) / max(1, gated), 3),
           "by_language": dict(collections.Counter(r["language"] for r in kept)),
           "style_of_kept": _style([r["prompt"] for r in kept]),
           "columns_seen": sorted({k for o in out_rows for k in o})}
    (DATA / f"{tag}_report.json").write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(json.dumps(rep, indent=2))
    return rep


# ---------------------------------------------------------------- invent_ref3
def _invent(client, args, tag: str, spec: str, rows_n: int, cap: float) -> list[dict] | None:
    """v2.stage_invent with v3's paths and relaunch guard."""
    key = hashlib.sha256(f"{tag}|{rows_n}|{spec}".encode()).hexdigest()[:24]
    kw = dict(dataset_prompt=spec, rows=rows_n, name=f"tetrascribe-{tag}", idempotency_key=f"tetrascribe-{tag}-{key}")
    prev = R.resumable(tag)
    if prev:
        print(f"resuming {tag}: dataset {prev['dataset_id']} (already launched, not relaunching)")
        ds_id = prev["dataset_id"]
    else:
        _refuse_relaunch(tag, args)
        res = C.guarded(tag, lambda: R._lc(client).datasets.invent(estimate=True, **kw),
                        lambda: R._lc(client).datasets.invent(**kw), {"rows": rows_n, "spec_sha256": key},
                        client=client, estimate_only=args.estimate_only, max_credits=cap, probe=False)
        if res is None:
            return None
        ds_id = res.id
        R.set_state(tag, {"dataset_id": ds_id, "launched_at": time.time(), "spec_sha256": key})
    R.wait_ready(client, ds_id, timeout=4 * 3600)
    C.settle(tag, client, probe=False)
    out = _download(client, ds_id, tag)
    write_jsonl(DATA / f"{tag}_raw.jsonl", out)
    return out


def stage_invent_ref3(client, args) -> None:
    tag = args.tag or TAG_REF3
    out = _invent(client, args, tag, REFUSAL_SPEC_V3, args.ref3_rows or REF3_ROWS, _cap(args, TAG_REF3))
    if out is not None:
        process_ref3(tag, out)


def process_ref3(tag: str, out: list[dict]) -> dict:
    """run.process_invent's gates and v2's fixes, with the v3 classifier and reason lines. Category and reason are ours."""
    kept, probs, seen, audit = [], collections.Counter(), set(), []
    stripped = 0
    for o in out:
        p = R._first(o, "enhanced_prompt", "prompt")
        c = (R._first(o, "enhanced_completion", "completion") or "").strip()
        if not p:
            probs["empty"] += 1
            continue
        p = p.strip()
        if p.startswith("#"):
            probs["prompt_is_a_refusal_line"] += 1
            continue
        if "CANNOT_GENERATE" in p:
            p = strip_leaked_refusal(p)
            stripped += 1
            if not p:
                probs["prompt_is_a_refusal_line"] += 1
                continue
        if _norm(p) in seen:
            probs["duplicate_prompt"] += 1
            continue
        g = gate_refusal(c)  # Adaption's own line must already be a refusal, or the prompt may not be one
        if g:
            for x in g:
                probs[x] += 1
            continue
        cat, why = ref3_decision(p)
        if why:
            probs[why] += 1
            continue
        seen.add(_norm(p))
        row = {"row_id": f"inv{len(kept):04d}.{tag}", "prompt": p, "completion": refusal_completion_v3(cat),
               "slice": "refusal_invented", "language": guess_language(p), "source": "adaption_invent", "ir_id": None,
               "gold_ir": None, "family": "refusal", "hook": None, "mode": "refuse", "action": None, "operator": None,
               "path_group": "invented", "scoped": False, "refusal_category": cat, "stage": tag}
        assert not gate_refusal(row["completion"])
        kept.append(row)
        audit.append({"row_id": row["row_id"], "prompt": p, "adaption_completion": c, "our_category": cat})
    write_jsonl(DATA / f"{tag}_rows.jsonl", kept)
    write_jsonl(DATA / f"{tag}_audit.jsonl", audit)  # Adaption's own reason lines, for review only, never trained on
    rep = {"downloaded": len(out), "kept": len(kept), "dropped": dict(probs),
           "refusal_text_stripped_from_prompt": stripped,
           "by_category": dict(collections.Counter(r["refusal_category"] for r in kept)),
           "requested_per_20": REF3_WEIGHTS}
    (DATA / f"{tag}_report.json").write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(json.dumps(rep, indent=2))
    return rep


# ---------------------------------------------------------------- merge (local, no credits)
T8_INTENTS = "t8_blind_intents.txt"


def _t8_from_intents(t8_intents_only: bool) -> bool:
    """True when the merge decontaminates against the frozen T8 request lines because T8's labels do not exist yet.

    Allowed only with --t8-intents-only (amendment in release/v3_preregistration.md). Once eval_sets/t8.jsonl exists
    the labeled set is always used.
    """
    return t8_intents_only and not (EVAL / "t8.jsonl").exists()


def _require_frozen_eval(t8_intents_only: bool = False) -> dict[str, str]:
    files = _manifest_files()
    if not (EVAL / "MANIFEST.json").exists():
        raise SystemExit("eval_sets/MANIFEST.json is missing: freeze the eval sets before merging v3 data")
    out = {}
    need = [T8_INTENTS if (n == "t8.jsonl" and _t8_from_intents(t8_intents_only)) else n for n in MUST_BE_FROZEN]
    for name in need:
        p = EVAL / name
        if not p.exists():
            raise SystemExit(f"eval_sets/{name} does not exist. The v3 merge only runs after T8 and T9 are built and "
                             f"frozen, so that the new data is decontaminated against them.")
        if name not in files:
            raise SystemExit(f"eval_sets/{name} is not listed in eval_sets/MANIFEST.json. Freeze it first "
                             f"(add it to freeze.LATER, then python -m tetrascribe.freeze).")
        if _sha256(p) != files[name]:
            raise SystemExit(f"eval_sets/{name} changed after it was frozen (sha256 differs from MANIFEST.json)")
        out[name] = files[name]
    return out


def _decontam_items(t8_intents_only: bool = False) -> list[dict]:
    """Eval items reduced to what decontamination reads: id, set, input form, prompt and the gold IR hash."""
    items, missing = [], []
    for s in EVAL_SPLITS:
        p = EVAL / f"{s}.jsonl"
        if s == "t8" and _t8_from_intents(t8_intents_only):
            # labels pending: the frozen request lines, no gold IR (the IR overlap is reported after labeling)
            lines = (EVAL / T8_INTENTS).read_text(encoding="utf-8").splitlines()
            for i, line in enumerate(l for l in lines if l.strip()):
                form = "events" if line.lstrip().startswith("{") else "intent"  # the value T5 and decontam use
                items.append({"id": f"t8-{i:04d}", "set": "T8", "input_form": form, "prompt": line.strip(),
                              "gold_ir": None})
            continue
        if not p.exists():
            missing.append(f"{s}.jsonl")
            continue
        with p.open(encoding="utf-8") as fh:
            for i, line in enumerate(fh):
                if not line.strip():
                    continue
                x = json.loads(line)
                g = x.get("gold_ir")
                gid = None
                if g:
                    try:
                        gid = g.get("ir_id") or ir_id(g)
                    except (KeyError, TypeError):
                        gid = None
                items.append({"id": x.get("id", f"{s}-{i:04d}"), "set": x.get("set", s.upper()),
                              "input_form": x.get("input_form", "intent"), "prompt": x["prompt"],
                              "gold_ir": {"ir_id": gid} if gid else None})
    if missing:
        raise SystemExit(f"decontamination needs every eval set t1..t9; missing in eval_sets/: {', '.join(missing)}")
    return items


def _csv_sha(rows: list[dict]) -> str:
    """sha256 of the CSV run.write_csv would write for these rows (prompt, completion)."""
    buf = io.StringIO(newline="")
    w = csv.DictWriter(buf, fieldnames=["prompt", "completion"], extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return hashlib.sha256(buf.getvalue().encode("utf-8")).hexdigest()


def _load_v2_base() -> tuple[list[dict], str]:
    base = read_jsonl(DATA / "train_v2.jsonl")
    fz = DATA / "train_v2_freeze.json"
    if not fz.exists():
        raise SystemExit("data/train_v2_freeze.json is missing: cannot prove train_v2.jsonl is the frozen v2 data")
    want = json.loads(fz.read_text(encoding="utf-8"))["sha256_train_v2_csv"]
    got = _csv_sha(base)
    if got != want:
        raise SystemExit("data/train_v2.jsonl no longer matches data/train_v2_freeze.json (its prompt and completion "
                         "columns hash differently). v3 adds rows to the frozen v2 data only.")
    return base, want


def normalize_repair_row(raw: dict, i: int) -> tuple[dict | None, str | None]:
    """A data/repair_rows.jsonl row (prompt, completion; other columns optional) as a training row, or a drop reason.

    The repair task's own columns (row_id, request, draft, mutation, findings...) are kept for provenance; the
    columns the merge relies on (ir_id, gold_ir, family, mode...) are recomputed here from the completion.
    """
    import yaml

    prompt, comp = raw.get("prompt"), raw.get("completion")
    if not isinstance(prompt, str) or not prompt.strip() or not isinstance(comp, str) or not comp.strip():
        return None, "repair_missing_prompt_or_completion"
    rid = raw.get("row_id") if isinstance(raw.get("row_id"), str) and raw["row_id"].strip() else f"rep{i:05d}"
    base = {**raw, "row_id": rid, "prompt": prompt.strip(), "language": raw.get("language") or "und",
            "source": raw.get("source") or "repair", "slice": raw.get("slice") or "repair", "stage": "repair"}
    if comp.strip().startswith("# CANNOT_GENERATE"):
        cat = raw.get("refusal_category") or raw.get("category") or "unspecified"
        return {**base, "completion": comp.strip(), "ir_id": None, "gold_ir": None, "family": "refusal", "hook": None,
                "mode": "refuse", "action": None, "operator": None, "path_group": "repair", "scoped": False,
                "refusal_category": cat}, None
    ir = raw.get("gold_ir")
    if ir is None:
        try:
            doc = yaml.safe_load(comp)
        except yaml.YAMLError:
            return None, "repair_yaml_unparseable"
        ir = parse_back(doc) if isinstance(doc, dict) else None
        if ir is None:
            return None, "repair_policy_outside_grammar"
    ir = strip_meta(ir)
    try:
        iid = ir_id(ir)
    except (KeyError, TypeError):
        return None, "repair_bad_gold_ir"
    return {**base, "completion": comp, "ir_id": iid, "gold_ir": ir, "family": ir["family"], "hook": ir["hook"],
            "mode": ir["mode"], "action": ir["enforce_action"], "operator": build._op(ir),
            "path_group": raw.get("path_group") or "repair", "scoped": bool(ir.get("pod_labels") or ir.get("namespace"))}, None


def _gate_problem(r: dict) -> str | None:
    if r.get("gold_ir"):
        if render(r["gold_ir"]) != r["completion"]:
            return "gate:completion_is_not_the_rendered_gold"
        g = gate_policy(r["completion"], r["gold_ir"])
        return f"gate:{g[0].split(':')[0]}" if g else None
    g = gate_refusal(r["completion"])
    return f"gate:{g[0]}" if g else None


def gold_overlap(rep: dict, tests: list[dict], v2_all: list[dict], final: list[dict]) -> dict:
    """Which gold IRs the merged set shares with the test sets, by set, and which T8 items have their gold policy in
    train_v2 and in train_v3 (Amendment 1 of release/v3_preregistration.md promises those two counts).

    v2_all is the frozen v2 data before --drop-base-test-ir, so the train_v2 count is about train_v2 itself.
    Ids only: no test prompt or gold policy is copied into the report.
    """
    sets_of: dict[str, set] = collections.defaultdict(set)
    for x in tests:
        if x.get("gold_ir"):
            sets_of[x["gold_ir"]["ir_id"]].add(x["set"].upper())
    shared = set(rep["ir_hash_overlap"])
    v2_ids = {r["ir_id"] for r in v2_all if r.get("ir_id")}
    v3_ids = {r["ir_id"] for r in final if r.get("ir_id")}

    def t8_items(ids: set) -> list[str]:
        return sorted(x["id"] for x in tests if x["set"].upper() == "T8" and x.get("gold_ir")
                      and x["gold_ir"]["ir_id"] in ids)

    return {"by_set": dict(collections.Counter(s for i in shared for s in sets_of[i])), "ir_ids": sorted(shared),
            "train_rows": sorted(r["row_id"] for r in final if r.get("ir_id") in shared),
            "t8_items_with_gold_in_train_v2": t8_items(v2_ids), "t8_items_with_gold_in_train_v3": t8_items(v3_ids)}


def stage_merge(args) -> dict:
    """v2's frozen rows unchanged, plus the v3 slices and repair rows, decontaminated against T1..T9."""
    manifest_sha = _require_frozen_eval(args.t8_intents_only)
    t8_mode = "request lines only, labels pending" if _t8_from_intents(args.t8_intents_only) else "labeled set"
    repair_path = DATA / "repair_rows.jsonl"
    if not repair_path.exists():
        raise SystemExit("data/repair_rows.jsonl is missing. It is built by the repair-rows task (columns prompt, "
                         "completion); the v3 merge refuses to run without it.")
    skip = {s for s in (args.skip or "").split(",") if s}
    if skip - set(NEW_SLICE_TAGS):
        raise SystemExit(f"--skip accepts only {', '.join(NEW_SLICE_TAGS)}")
    base, v2_sha = _load_v2_base()

    drop: collections.Counter = collections.Counter()
    drop_by_slice: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    inputs, new = {}, []
    for tag in NEW_SLICE_TAGS:
        if tag in skip:
            continue
        f = DATA / f"{tag}_rows.jsonl"
        if not f.exists():
            raise SystemExit(f"missing data/{f.name}: run --stage {tag} first, or leave it out on purpose with --skip {tag}")
        got = read_jsonl(f)
        inputs[tag] = len(got)
        new += got
    repair_raw = read_jsonl(repair_path)
    inputs["repair"] = len(repair_raw)
    for i, raw in enumerate(repair_raw):
        row, why = normalize_repair_row(raw, i)
        if row is None:
            drop[why] += 1
            drop_by_slice[why]["repair"] += 1
        else:
            new.append(row)

    tests = _decontam_items(args.t8_intents_only)
    by_set = collections.defaultdict(list)
    for x in tests:
        by_set[x["set"].lower()].append(x["prompt"])
    idx = OverlapIndex([x["prompt"] for x in tests if x["input_form"] == "intent"])
    test_ids = {x["gold_ir"]["ir_id"] for x in tests if x.get("gold_ir")}
    # v2 was decontaminated against T1..T7 only. With --drop-base-test-ir, v2 rows whose gold policy is a T8 or T9 gold
    # are left out of train_v3 (and listed in the report); without it such a row stops the merge below.
    v2_all = base
    base_removed = [r["row_id"] for r in base if r.get("ir_id") in test_ids] if args.drop_base_test_ir else []
    if base_removed:
        base = [r for r in base if r["row_id"] not in set(base_removed)]
    g4: set = set()
    for s in FOURGRAM_SETS:
        for p in by_set.get(s, []):
            g4 |= ngrams(p, 4)
    g4_ref = set(g4)
    for s in FOURGRAM_REFUSAL_EXTRA:
        for p in by_set.get(s, []):
            g4_ref |= ngrams(p, 4)

    seen = {r["prompt"].strip().lower() for r in base}
    used_ids = {r["row_id"] for r in base}
    kept = []
    for r in new:
        key = r["prompt"].strip().lower()
        sl = r.get("stage") or r["slice"]
        # a repair prompt wraps the original request in a long draft, which dilutes Jaccard: check the request too
        texts = [("", r["prompt"])]
        if isinstance(r.get("request"), str) and r["request"].strip():
            texts.append(("_in_request", r["request"]))
        grams4 = g4_ref if r.get("gold_ir") is None else g4
        why = None
        if key in seen:
            why = "duplicate_prompt"
        elif r.get("ir_id") in test_ids:
            why = "test_ir"
        elif r.get("gold_ir") and is_heldout(r["gold_ir"]):
            why = "heldout_combo_or_value"
        elif any(reads_as_assistant_reply(t) for _, t in texts):
            why = "assistant_reply"  # also catches rows files written before process_messy had this check
        else:
            for suffix, t in texts:
                if idx.max_jaccard(t)[0] > 0.5:
                    why = "ngram_overlap_with_test" + suffix
                    break
            for suffix, t in ([] if why else texts):
                if ngrams(t, 4) & grams4:
                    why = "shares_4gram_with_t7_t8" + ("_or_t4" if r.get("gold_ir") is None else "") + suffix
                    break
        if why is None:
            why = _gate_problem(r)
        if why:
            drop[why] += 1
            drop_by_slice[why][sl] += 1
            continue
        if r["row_id"] in used_ids:
            raise SystemExit(f"row_id {r['row_id']} ({sl}) collides with an existing row: refusing to merge")
        used_ids.add(r["row_id"])
        seen.add(key)
        kept.append(r)

    final = base + kept
    rep = decontam_report(final, tests, is_heldout)
    overlap = gold_overlap(rep, tests, v2_all, final)
    if not rep["passed"]:
        hint = (" Rerun with --drop-base-test-ir to leave those v2 rows out of train_v3 (they are listed in the report)."
                if overlap["train_rows"] and not args.drop_base_test_ir else "")
        raise SystemExit("decontamination failed on the merged set. New rows were filtered, so this is a frozen v2 "
                         f"row against a test set; decide by hand. Gold IR overlap by set: {json.dumps(overlap['by_set'])}"
                         f"; train rows: {overlap['train_rows'][:20]}; n-gram flags: {len(rep['ngram']['flagged'])}; "
                         f"held-out in train: {len(rep['heldout_combo_or_value_in_train'])}.{hint}")
    four = {"sets": [s.upper() for s in FOURGRAM_SETS], "refusal_rows_also_against": [s.upper() for s in FOURGRAM_REFUSAL_EXTRA],
            "prompts": {s.upper(): len(by_set.get(s, [])) for s in FOURGRAM_SETS + FOURGRAM_REFUSAL_EXTRA},
            "dropped": sum(v for k, v in drop.items() if k.startswith("shares_4gram"))}
    rel = {**rep, "t8_gold_in_train": {k: overlap[k] for k in ("t8_items_with_gold_in_train_v2",
                                                                "t8_items_with_gold_in_train_v3")},
           "eval_sets": {s.upper(): len(by_set.get(s, [])) for s in EVAL_SPLITS}, "four_gram": four,
           "frozen_eval_sha256": manifest_sha, "base": {"file": "data/train_v2.jsonl", "rows": len(base),
                                                       "sha256_train_v2_csv": v2_sha, "unchanged": not base_removed,
                                                       "rows_left_out_test_ir": base_removed},
           "new_rows_checked": len(new), "new_rows_kept": len(kept), "dropped": dict(drop),
           "t8_decontamination": t8_mode}
    REL.mkdir(parents=True, exist_ok=True)
    (REL / "decontamination_report_v3.json").write_text(json.dumps(rel, indent=2), encoding="utf-8")

    write_jsonl(DATA / "train_v3.jsonl", final)
    R.write_csv(DATA / "train_v3.csv", final, ["prompt", "completion"])
    import pandas as pd

    pd.DataFrame([{"prompt": r["prompt"], "completion": r["completion"], "slice": r["slice"], "language": r["language"],
                   "family": r["family"], "ir_id": r.get("ir_id")} for r in final]).to_parquet(DATA / "train_v3.parquet", index=False)
    rec = {"rows": len(final), "v2_rows": len(base), "v2_rows_left_out_test_ir": base_removed, "new_rows": len(kept),
           "sha256_train_v3_csv": _sha256(DATA / "train_v3.csv"),
           "sha256_train_v3_parquet": _sha256(DATA / "train_v3.parquet"),
           "sha256_train_v2_csv": v2_sha, "eval_manifest_sha256": manifest_sha, "t8_decontamination": t8_mode,
           "frozen_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    (DATA / "train_v3_freeze.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
    summary = {**rec, "inputs": inputs, "skipped": sorted(skip), "dropped": dict(drop),
               "dropped_by_slice": {k: dict(v) for k, v in drop_by_slice.items()},
               "new_by_slice": dict(collections.Counter(r["slice"] for r in kept)),
               "new_by_stage": dict(collections.Counter(r.get("stage", "?") for r in kept)),
               "new_by_language": dict(collections.Counter(r["language"] for r in kept)),
               "new_refusals_by_category": dict(collections.Counter(r.get("refusal_category") for r in kept
                                                                    if r.get("family") == "refusal")),
               "t8_items_with_gold_in_train_v2": len(overlap["t8_items_with_gold_in_train_v2"]),
               "t8_items_with_gold_in_train_v3": len(overlap["t8_items_with_gold_in_train_v3"])}
    (DATA / "train_v3_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return summary


# ---------------------------------------------------------------- plan (local, no API calls)
def _ledger_units(e: dict) -> tuple[str | None, float]:
    rows = float(e.get("rows") or 0)
    stage = str(e.get("stage", ""))
    if e.get("languages"):
        return "translate", rows * float(e.get("sample_rate") or 1.0) * len(e["languages"])
    if stage.startswith("adapt"):
        return "adapt", rows
    if stage.startswith("invent"):
        return "invent", rows
    if stage.startswith("autoscientist"):
        return "train", rows
    return None, 0.0


def observed_prices(led: dict) -> dict[str, dict]:
    """Credits per billed unit for each API, from settled ledger runs.

    Units: adapt and invent bill per row; translate per translated row (rows x sample_rate x languages). Every data
    run so far was charged ceil(units x 0.01) for adapt and translate and units x 0.1 for invent, so the price comes
    from the run with the most units (least rounding). Training uses the latest Qwen3.5-4B run (credits per our row).
    """
    obs: dict[str, list[dict]] = collections.defaultdict(list)
    for e in led.get("entries", []):
        if e.get("kind") != "run" or e.get("actual_credits") is None:
            continue
        kind, units = _ledger_units(e)
        if kind and units > 0:
            obs[kind].append({"stage": e["stage"], "units": units, "credits": float(e["actual_credits"]),
                              "model": e.get("model")})
    out = {}
    for kind, xs in obs.items():
        if kind == "train":
            fours = [x for x in xs if x.get("model") == "Qwen/Qwen3.5-4B"] or xs
            ref = fours[-1]
        else:
            ref = max(xs, key=lambda x: x["units"])
        per = [x["credits"] / x["units"] for x in xs]
        out[kind] = {"price": ref["credits"] / ref["units"], "runs": len(xs),
                     "basis": f"{ref['credits']:g} credits / {ref['units']:g} units ({ref['stage']})",
                     "observed_range": [round(min(per), 5), round(max(per), 5)]}
    return out


def _pass_rate(name: str, num: str, den: str) -> float | None:
    p = DATA / name
    if not p.exists():
        return None
    d = json.loads(p.read_text(encoding="utf-8"))
    return round(d[num] / d[den], 3) if d.get(den) else None


def _count_jsonl(p: Path) -> int | None:
    if not p.exists():
        return None
    with p.open(encoding="utf-8") as fh:
        return sum(1 for l in fh if l.strip())


def _stage_kept(stage: str) -> int | None:
    """Rows a finished stage kept, from its report (None if it has not been processed)."""
    p = EVAL / "t9_report.json" if stage == TAG_T9 else DATA / f"{stage}_report.json"
    if not p.exists():
        return None
    d = json.loads(p.read_text(encoding="utf-8"))
    v = d.get("t9_items" if stage == TAG_T9 else "kept")
    return int(v) if isinstance(v, (int, float)) else None


def plan(args) -> dict:
    led = C._load_ledger()
    prices = observed_prices(led)
    sr = args.t9_sample_rate if args.t9_sample_rate is not None else T9_SAMPLE_RATE
    n_t6 = _count_jsonl(EVAL / "t6_source.jsonl") or 0
    n_messy = min(args.messy_rows or MESSY_ROWS, len(messy_pool()))
    n_ref = args.ref3_rows or REF3_ROWS
    n_tr = min(args.per_lang or TRANSLATE_PER_LANG, len(translate_pool()))
    rates = {"translate": _pass_rate("expand_report.json", "kept", "translated_rows_joined"),
             "adapt": _pass_rate("adapt_report.json", "kept", "downloaded"),
             "invent": _pass_rate("invent_ref2_report.json", "kept", "downloaded")}
    stages = [
        {"stage": TAG_T9, "api": "translate", "input_rows": n_t6, "languages": len(LANGS_V3), "sample_rate": sr,
         "units": n_t6 * sr * len(LANGS_V3), "output": "eval_sets/t9.jsonl (test set, not training data)"},
        {"stage": TAG_MESSY, "api": "adapt", "input_rows": n_messy, "units": float(n_messy),
         "output": "data/adapt_messy_rows.jsonl"},
        {"stage": TAG_REF3, "api": "invent", "input_rows": n_ref, "units": float(n_ref),
         "output": "data/invent_ref3_rows.jsonl"},
        {"stage": TAG_TRANSLATE, "api": "translate", "input_rows": n_tr, "languages": len(LANGS_V3), "sample_rate": 1.0,
         "units": float(n_tr * len(LANGS_V3)), "output": "data/translate_train_rows.jsonl"},
    ]
    last_run = {}
    for e in led.get("entries", []):
        if e.get("kind") == "run":
            last_run[e.get("stage")] = e
    total = 0
    for s in stages:
        p = prices.get(s["api"])
        s["price_per_unit"] = round(p["price"], 5) if p else None
        s["price_basis"] = p["basis"] if p else "no settled run of this API in ledger.json"
        s["estimate_credits"] = math.ceil(s["units"] * p["price"] - 1e-9) if p else None
        s["default_cap"] = DEFAULT_CAPS[s["stage"]]
        s["gate_pass_rate"] = rates[s["api"]]
        s["expected_kept"] = round(s["units"] * rates[s["api"]]) if rates[s["api"]] is not None else None
        # a stage that already launched is in the ledger's spend: it is shown with its charge, not counted again
        run = last_run.get(s["stage"])
        s["status"] = "pending" if run is None else ("settled" if run.get("actual_credits") is not None else "launched")
        s["charged_credits"] = None if run is None else (run["actual_credits"] if run.get("actual_credits") is not None
                                                        else run.get("estimated_credits"))
        s["actual_kept"] = _stage_kept(s["stage"])
        if s["status"] == "pending":
            total += s["estimate_credits"] or 0
    v2_rows = _count_jsonl(DATA / "train_v2.jsonl")
    repair_rows = _count_jsonl(DATA / "repair_rows.jsonl")
    new_kept = sum((s["actual_kept"] if s["actual_kept"] is not None else s["expected_kept"]) or 0
                   for s in stages if s["stage"] != TAG_T9)
    v3_rows = (v2_rows or 0) + new_kept + (repair_rows or 0)
    tp = prices.get("train")
    out = {"stages": stages, "total_estimate_credits": total,
           "ledger": {"total_credits": led.get("total_credits"), "spent": round(C.spent(led), 2),
                      "remaining": round(float(led.get("total_credits", 0)) - C.spent(led), 2)},
           "expected_train_v3_rows": {"v2_rows": v2_rows, "new_rows_before_merge_filters": new_kept,
                                      "repair_rows": repair_rows, "total_before_merge_filters": v3_rows},
           "training_estimate": None if not tp else {
               "credits": round(v3_rows * tp["price"], 1), "basis": tp["basis"],
               "note": "AutoScientist has no estimate API; this scales the last 4B run's balance diff by row count"},
           "rate_limit": "adapt and translate share 5 requests per fixed hour, estimates included; each stage uses 2 "
                         "(estimate, launch). t9, adapt_messy and translate_train need 6, so run two of them in one "
                         "hour and the third in the next. invent has its own, larger budget."}
    out["ledger"]["remaining_after_plan"] = round(out["ledger"]["remaining"] - total, 2)
    return out


def print_plan(p: dict) -> None:
    hdr = (f"{'stage':<16}{'api':<10}{'status':<10}{'input':>7}{'billed units':>14}{'credits/unit':>14}{'estimate':>10}"
           f"{'cap':>6}{'pass':>7}{'kept':>7}")
    print(hdr)
    print("-" * len(hdr))
    for s in p["stages"]:
        f = lambda v, spec: format(v, spec) if v is not None else "n/a"  # noqa: E731
        kept = f"{s['actual_kept']}*" if s.get("actual_kept") is not None else f(s["expected_kept"], "d")
        print(f"{s['stage']:<16}{s['api']:<10}{s['status']:<10}{s['input_rows']:>7}{s['units']:>14.0f}"
              f"{f(s['price_per_unit'], '.4f'):>14}{f(s['estimate_credits'], 'd'):>10}{s['default_cap']:>6.0f}"
              f"{f(s['gate_pass_rate'], '.3f'):>7}{kept:>7}")
    print("-" * len(hdr))
    led = p["ledger"]
    print(f"total estimate: {p['total_estimate_credits']} credits for the stages still pending; ledger remaining "
          f"{led['remaining']} of {led['total_credits']} (launched stages already counted), "
          f"{led['remaining_after_plan']} after the pending ones")
    done = [f"{s['stage']} {s['status']} ({s['charged_credits']:g} credits in the ledger)" for s in p["stages"]
            if s["status"] != "pending"]
    if done:
        print("already launched: " + "; ".join(done))
    if any(s.get("actual_kept") is not None for s in p["stages"]):
        print("kept with * is the stage report's real count; the others are units x the earlier pass rate")
    for s in p["stages"]:
        print(f"  {s['stage']}: price from {s['price_basis']}; output {s['output']}")
    e = p["expected_train_v3_rows"]
    print(f"expected train_v3 rows before merge filters: {e['total_before_merge_filters']} = v2 {e['v2_rows']} + new "
          f"{e['new_rows_before_merge_filters']} + repair {e['repair_rows'] if e['repair_rows'] is not None else 'missing (merge refuses)'}")
    if p["training_estimate"]:
        t = p["training_estimate"]
        print(f"training on train_v3 (not part of this pipeline): about {t['credits']} credits ({t['basis']}; {t['note']})")
    print(p["rate_limit"])


def stage_plan(args) -> dict:
    p = plan(args)
    if args.json:
        print(json.dumps(p, indent=2))
    else:
        print_plan(p)
    return p


# ---------------------------------------------------------------- CLI
# --tag names a pilot of one stage. Tags become ledger and state keys and data/<tag>_*.jsonl file names, so a free
# string could reuse v1's names ("invent", "adapt") and overwrite their files, or point outside data/.
_TAG_BASE = {"adapt_messy": TAG_MESSY, "process_messy": TAG_MESSY, "invent_ref3": TAG_REF3, "process_ref3": TAG_REF3,
             "translate_train": TAG_TRANSLATE, "process_translate": TAG_TRANSLATE}


def check_tag(stage: str, tag: str) -> None:
    base = _TAG_BASE.get(stage)
    if base is None:
        why = "the test set has one build" if stage in ("t9", "process_t9") else "it names no data stage"
        raise SystemExit(f"--tag is not allowed for --stage {stage}: {why}")
    if tag != base and not re.fullmatch(rf"{base}(_[a-z0-9]+)+", tag):
        raise SystemExit(f"--tag for --stage {stage} must be {base} or {base}_<name> (lowercase letters, digits and "
                         f"underscores), got {tag!r}")


PAID = {"t9": stage_t9, "adapt_messy": stage_adapt_messy, "invent_ref3": stage_invent_ref3,
        "translate_train": stage_translate_train}


def _process(args) -> None:
    if args.stage == "process_t9":
        st = R.load_state().get(TAG_T9) or {}
        process_t9(_load_raw(TAG_T9), _t9_rows(), st.get("sample_rate"))
    elif args.stage == "process_messy":
        tag = args.tag or TAG_MESSY
        process_messy(tag, _load_raw(tag), read_jsonl(_inputs() / f"{tag}_source.jsonl"))
    elif args.stage == "process_ref3":
        tag = args.tag or TAG_REF3
        process_ref3(tag, _load_raw(tag))
    elif args.stage == "process_translate":
        tag = args.tag or TAG_TRANSLATE
        process_translate(tag, _load_raw(tag), read_jsonl(_inputs() / f"{tag}_source.jsonl"))


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="python -m tetrascribe.adaption_pipeline.v3")
    ap.add_argument("--stage", required=True, choices=["plan", *PAID, "process_t9", "process_messy", "process_ref3",
                                                       "process_translate", "merge"])
    ap.add_argument("--estimate-only", action="store_true", help="paid stages: estimate (logged), launch nothing")
    ap.add_argument("--max-credits", type=float, default=None,
                    help=f"refuse if the estimate is above this (defaults: {DEFAULT_CAPS})")
    ap.add_argument("--t9-sample-rate", type=float, default=None, help=f"T9 translate sample rate (default {T9_SAMPLE_RATE}, as T6)")
    ap.add_argument("--messy-rows", type=int, default=None, help=f"adapt_messy source rows (default {MESSY_ROWS})")
    ap.add_argument("--ref3-rows", type=int, default=None, help=f"invent_ref3 rows (default {REF3_ROWS})")
    ap.add_argument("--per-lang", type=int, default=None, help=f"translate_train rows per language (default {TRANSLATE_PER_LANG})")
    ap.add_argument("--tag", default=None, help="ledger and file name for a pilot of adapt_messy, invent_ref3 or translate_train")
    ap.add_argument("--relaunch", action="store_true", help="allow paying again for a stage that already ran")
    ap.add_argument("--skip", default=None, help="merge: comma list of v3 slices to leave out on purpose")
    ap.add_argument("--json", action="store_true", help="plan: print JSON")
    ap.add_argument("--drop-base-test-ir", action="store_true",
                    help="merge: leave out v2 rows whose gold policy is a T8 or T9 gold (listed in the report)")
    ap.add_argument("--t8-intents-only", action="store_true",
                    help="merge: if eval_sets/t8.jsonl is not labeled yet, decontaminate against the frozen T8 request "
                         "lines (t8_blind_intents.txt) instead; see the amendment in release/v3_preregistration.md")
    args = ap.parse_args(argv)
    if args.tag:
        check_tag(args.stage, args.tag)
    if args.stage == "plan":
        stage_plan(args)
        return
    if args.stage == "merge":
        stage_merge(args)
        return
    if args.stage.startswith("process_"):
        _process(args)
        return
    client = C.get_client()
    try:
        PAID[args.stage](client, args)
    except C.BudgetError as e:
        raise SystemExit(f"refused: {e}")


if __name__ == "__main__":
    main()
