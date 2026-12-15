"""Layer 1: syntax. One YAML document, right apiVersion and kind, DNS-1123 name, spec present."""
from __future__ import annotations

import re
from typing import Any

import yaml

from ..ir import DNS1123

REFUSAL_PREFIX = "# CANNOT_GENERATE:"
KINDS = ("TracingPolicy", "TracingPolicyNamespaced")
FENCE = re.compile(r"^\s*```[a-zA-Z]*\s*\n(.*?)\n\s*```\s*$", re.S)


THINK = re.compile(r"^\s*<think>.*?</think>\s*", re.S)


def strip_fence(text: str) -> str:
    """Remove a leading empty or filled <think> block and one surrounding markdown code fence (applied to every eval arm)."""
    text = THINK.sub("", text, count=1)
    m = FENCE.match(text.strip())
    return (m.group(1) if m else text).strip() + "\n"


def is_refusal(text: str) -> bool:
    t = text.strip()
    return t.startswith(REFUSAL_PREFIX) and "\n" not in t


def check_syntax(text: str) -> tuple[dict[str, Any] | None, list[str]]:
    errs: list[str] = []
    try:
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError as e:
        return None, [f"yaml parse error: {str(e).splitlines()[0]}"]
    if len(docs) != 1:
        return None, [f"expected exactly one YAML document, got {len(docs)}"]
    doc = docs[0]
    if not isinstance(doc, dict):
        return None, ["top level is not a mapping"]
    if doc.get("apiVersion") != "cilium.io/v1alpha1":
        errs.append(f"apiVersion must be cilium.io/v1alpha1, got {doc.get('apiVersion')!r}")
    if doc.get("kind") not in KINDS:
        errs.append(f"kind must be one of {KINDS}, got {doc.get('kind')!r}")
    md = doc.get("metadata")
    if not isinstance(md, dict):
        errs.append("metadata missing")
    else:
        name = md.get("name")
        if not isinstance(name, str) or not DNS1123.match(name) or len(name) > 63:
            errs.append(f"metadata.name is not a DNS-1123 label: {name!r}")
        if doc.get("kind") == "TracingPolicyNamespaced":
            ns = md.get("namespace")
            if not isinstance(ns, str) or not DNS1123.match(ns):
                errs.append("TracingPolicyNamespaced needs metadata.namespace")
        elif "namespace" in md:
            errs.append("cluster-scoped TracingPolicy must not set metadata.namespace")
        extra = set(md) - {"name", "namespace", "labels", "annotations"}
        if extra:
            errs.append(f"unexpected metadata fields: {sorted(extra)}")
    if not isinstance(doc.get("spec"), dict):
        errs.append("spec missing or not a mapping")
    return doc, errs
