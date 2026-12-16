"""TracingPolicy dict -> IR (inverse of render for the generated grammar). None if outside it."""
from __future__ import annotations

from typing import Any

from .catalog import HOOKS
from .ir import IR


def parse_back(doc: dict[str, Any]) -> IR | None:
    try:
        return _parse(doc)
    except (KeyError, TypeError, AttributeError, ValueError):
        return None


def _parse(doc: dict[str, Any]) -> IR | None:
    kind = doc.get("kind")
    if kind not in ("TracingPolicy", "TracingPolicyNamespaced"):
        return None
    md = doc["metadata"]
    spec = doc["spec"]
    if set(spec) - {"podSelector", "kprobes"}:
        return None
    ps = spec.get("podSelector")
    if ps is not None and set(ps) - {"matchLabels"}:
        return None
    labels = {str(k): str(v) for k, v in ((ps or {}).get("matchLabels") or {}).items()}
    if ps is not None and not labels:
        # an empty podSelector selects every pod and no host process; the IR's {} means no podSelector at all
        return None
    kps = spec["kprobes"]
    if len(kps) != 1:
        return None
    kp = kps[0]
    hook = HOOKS.get(kp["call"])
    if hook is None:
        return None
    sels = kp.get("selectors") or []
    if len(sels) > 1:
        return None
    sel = sels[0] if sels else {}
    if set(sel) - {"matchArgs", "matchBinaries", "matchActions"}:
        return None
    match = [
        {"index": int(m["index"]), "operator": str(m["operator"]), "values": [str(v) for v in m["values"]]}
        for m in sel.get("matchArgs") or []
    ]
    mbs = sel.get("matchBinaries") or []
    if len(mbs) > 1:
        return None
    binaries = None
    if mbs:
        binaries = {"operator": str(mbs[0]["operator"]), "values": [str(v) for v in mbs[0]["values"]]}
    acts = sel.get("matchActions") or []
    if not acts or [a.get("action") for a in acts] == ["Post"]:
        mode, action = "audit", None
    elif len(acts) == 1 and acts[0].get("action") == "Sigkill":
        mode, action = "enforce", "Sigkill"
    elif len(acts) == 1 and acts[0].get("action") == "Override" and acts[0].get("argError") == -1:
        mode, action = "enforce", "Override"
    else:
        return None
    return {
        "family": hook.family,
        "hook": hook.call,
        "mode": mode,
        "enforce_action": action,
        "namespace": md.get("namespace") if kind == "TracingPolicyNamespaced" else None,
        "pod_labels": labels,
        "binaries": binaries,
        "match": match,
        "name": str(md.get("name", "")),
    }
