"""Gate for prompts rewritten by Adaption (rephrase or translation).

The completion is ours and fixed, so the danger is a prompt that no longer specifies it.
A rewritten prompt is kept only if:
- every literal value of the IR (paths, suffixes, IPs, ports, labels, namespace, binaries) survives
- (English only) the mode survives: audit prompts gain no enforcement verb, enforce prompts keep one,
  and the verb still picks the same action (kill -> Sigkill, block/deny/prevent -> Override)
- the target artifact survives: the rewrite does not ask for a different policy language (Kubernetes
  NetworkPolicy, OPA/Gatekeeper, Falco, a firewall rule...) that the original did not name
- it adds no literal value (IP, path, port, label) that is in neither the original nor the IR
- it fits a sane prompt budget: at most 1,500 characters. Adapt's prompt_rephrase turns requests into structured
  task specs (headings, lists) whatever the Blueprint says, so long specs are allowed; they read like tickets.
"""
from __future__ import annotations

import re

from ..ir import IR
from .intents import _REV
from .pools import METADATA_IP

NEGATED = re.compile(r"\b(no|not|don'?t|do not|without|never|nothing to|instead of|rather than|avoid)\s+(\w+\s+){0,2}?(block|kill|enforc|deny|terminat|stop|prevent)\w*", re.I)
KILL = re.compile(r"\b(kill|killed|killing|terminate|terminated|terminating|termination|sigkill|kill -9)\b", re.I)
FOREIGN = re.compile(r"\b(network\s*polic(y|ies)|cilium\s*network|firewall|iptables|nftables|falco|opa\b|open policy agent|"
                     r"gatekeeper|kyverno|seccomp|apparmor|selinux|calico|istio|authorizationpolicy|psp\b|pod security)\w*", re.I)
DENY = re.compile(r"\b(block\w*|den(y|ied|ies|ying)|prevent\w*|reject\w*|eperm|permission denied|fail\w*|forbid\w*|disallow\w*|stop\w*|refus\w*|not be able|shouldn'?t be able|never be|nobody should|must not|enforce\w*|allowlist|allow list|only allow\w*)\b", re.I)


def required_literals(ir: IR) -> list[list[str]]:
    """Each inner list is a set of alternatives; at least one must appear."""
    req: list[list[str]] = []
    for m in ir["match"]:
        if ir["hook"] == "security_file_permission" and m["index"] == 1:
            continue
        for v in m["values"]:
            alts = [v]
            if ir["hook"] == "security_bprm_check" and v in _REV:
                alts.append(_REV[v])
            if v == METADATA_IP:
                alts.append("metadata")
            req.append(alts)
    if ir.get("binaries"):
        for v in ir["binaries"]["values"]:
            req.append([v] + ([_REV[v]] if v in _REV else []))
    for k, v in (ir.get("pod_labels") or {}).items():
        req.append([v])
        req.append([k])
    if ir.get("namespace"):
        req.append([ir["namespace"]])
    return req


def _contains(text: str, token: str) -> bool:
    if "/" in token or "." in token or token.isdigit():
        if token.isdigit():
            return re.search(rf"(?<![\d.]){re.escape(token)}(?![\d])", text) is not None
        return token in text
    return re.search(rf"(?<![\w-]){re.escape(token)}(?![\w-])", text, re.I) is not None


def missing_literals(text: str, ir: IR) -> list[str]:
    return [alts[0] for alts in required_literals(ir) if not any(_contains(text, a) for a in alts)]


def mode_problems(text: str, ir: IR) -> list[str]:
    t = NEGATED.sub(" ", text)
    kill, deny = bool(KILL.search(t)), bool(DENY.search(t))
    if ir["mode"] == "audit":
        return ["audit_prompt_has_enforcement_verb"] if (kill or deny) else []
    if not (kill or deny):
        return ["enforce_prompt_lost_enforcement_verb"]
    if ir["hook"] == "tcp_connect":
        return []
    if ir["enforce_action"] == "Sigkill" and not kill:
        return ["sigkill_prompt_lost_kill_verb"]
    if ir["enforce_action"] == "Override" and kill:
        return ["override_prompt_gained_kill_verb"]
    return []


_IP = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?(?!\d|\.\d)", re.ASCII)  # a sentence-final period is fine
_PATH = re.compile(r"(?<![\w.])/(?:[\w.\-]+/?)+", re.ASCII)
_PORT = re.compile(r"\bports?\s*:?\s*`?(\d{2,5})", re.I | re.ASCII)
_LABEL = re.compile(r"\b([a-z][\w.\-]*)=([\w.\-]*\w)", re.ASCII)  # ASCII: Indic case suffixes are not part of a literal
MAX_PROMPT_CHARS = 1500


def _literals(t: str) -> set[tuple[str, str]]:
    return ({("ip", x) for x in _IP.findall(t)} | {("path", x.rstrip("/.-")) for x in _PATH.findall(t)} |
            {("port", x) for x in _PORT.findall(t)} | {("label", f"{k}={v}") for k, v in _LABEL.findall(t)})


def _in_networks(ip: str, nets: list[str]) -> bool:
    import ipaddress

    try:
        a = ipaddress.ip_address(ip)
        return any(a in ipaddress.ip_network(n, strict=False) for n in nets)
    except ValueError:
        return False


def added_literals(text: str, ir: IR, original: str) -> list[str]:
    """Literal values in the rewrite that appear in neither the original prompt nor the IR (hallucinated targets).

    Not counted: any number already in the original ("port 8080 or 23"), an IP inside a requested CIDR (a rewrite
    that spells out "192.168.0.0 to 192.168.255.255"), and bare CIDR masks such as "/12".
    """
    allowed = _literals(original) | {("path", v.rstrip("/")) for m in ir["match"] for v in m["values"]}
    allowed |= {("path", b) for b in (ir.get("binaries") or {}).get("values", [])}
    allowed |= {("label", f"{k}={v}") for k, v in (ir.get("pod_labels") or {}).items()}
    allowed |= {("ip", v.split("/")[0]) for m in ir["match"] for v in m["values"] if _IP.fullmatch(v)}
    allowed |= {("port", n) for n in re.findall(r"(?<![\d.])\d{2,5}(?![\d.])", original, re.ASCII)}
    allowed |= {("port", v) for m in ir["match"] for v in m["values"] if v.isdigit()}
    nets = [v for m in ir["match"] for v in m["values"] if _IP.fullmatch(v)] + [m.group(0) for m in _IP.finditer(original)]
    extra = set()
    for k, v in _literals(text) - allowed:
        if k == "path" and re.fullmatch(r"/\d+", v):
            continue
        if k == "ip" and _in_networks(v, nets):
            continue
        extra.add(f"{k}={v}")
    return sorted(extra)


def foreign_targets(text: str, original: str | None) -> list[str]:
    """Other policy languages named by the rewrite but not by the original."""
    had = {m.group(1).lower().replace(" ", "") for m in FOREIGN.finditer(original or "")}
    return sorted({m.group(1).lower().replace(" ", "") for m in FOREIGN.finditer(text)} - had)


def check_rewritten_prompt(text: str, ir: IR, english: bool = True, original: str | None = None) -> list[str]:
    if not text or not text.strip():
        return ["empty"]
    probs = [f"missing:{m}" for m in missing_literals(text, ir)]
    if english:
        probs += mode_problems(text, ir)
    if "apiVersion" in text or "kprobes:" in text:
        probs.append("prompt_contains_yaml")
    if foreign_targets(text, original):
        probs.append("retargeted_to_other_policy_language")
    if original and added_literals(text, ir, original):
        probs.append("added_literal")
    if len(text.strip()) > MAX_PROMPT_CHARS:
        probs.append("too_long")
    return probs
