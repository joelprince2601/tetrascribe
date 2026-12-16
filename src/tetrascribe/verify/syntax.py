"""Layer 1: syntax. One YAML document, right apiVersion and kind, DNS-1123 name, spec present.

YAML that the API server's decoder (go-yaml) would refuse is refused here too: a duplicate key, an anchor whose value
contains itself, and aliases that expand the document beyond MAX_NODES. metadata.labels and metadata.annotations
must be maps from string to string (Kubernetes ObjectMeta), with valid keys and, for labels, valid values.
"""
from __future__ import annotations

import re
from typing import Any

import yaml
from yaml.constructor import ConstructorError

from ..ir import DNS1123, LABEL_KEY, LABEL_VAL

REFUSAL_PREFIX = "# CANNOT_GENERATE:"
KINDS = ("TracingPolicy", "TracingPolicyNamespaced")
FENCE_OPEN = re.compile(r"```[a-zA-Z]*\s*")
MERGE_TAG = "tag:yaml.org,2002:merge"
# Our bound, not Tetragon's: the largest committed model output expands to 253 nodes. Aliases are shared objects after
# loading, so a few lines can expand to millions of nodes for anything that walks the tree (a billion-laughs document).
MAX_NODES = 100_000


THINK = re.compile(r"^\s*<think>.*?</think>\s*", re.S)


def strip_fence(text: str) -> str:
    """Remove a leading empty or filled <think> block and one surrounding markdown code fence (applied to every eval arm).

    Line based: an opening line of three backticks and an optional language tag, a last line of three backticks, and
    at least one line between them. This is what the earlier single regular expression matched, without its
    backtracking on an opening fence followed by many blank lines.
    """
    text = THINK.sub("", text, count=1).strip()
    lines = text.split("\n")
    if len(lines) >= 3 and FENCE_OPEN.fullmatch(lines[0]) and lines[-1].strip() == "```":
        text = "\n".join(lines[1:-1])
    return text.strip() + "\n"


def is_refusal(text: str) -> bool:
    t = text.strip()
    return t.startswith(REFUSAL_PREFIX) and "\n" not in t


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects a mapping with the same key twice. PyYAML keeps the last value silently, so a policy
    could say one thing to a reader and another to whatever consumes it."""

    def construct_mapping(self, node: yaml.Node, deep: bool = False) -> dict[Any, Any]:
        if isinstance(node, yaml.MappingNode):
            seen: set[Any] = set()
            for key_node, _ in node.value:
                if key_node.tag == MERGE_TAG:
                    continue
                key = self.construct_object(key_node, deep=True)
                try:
                    dup = key in seen
                except TypeError:  # unhashable key: SafeConstructor reports it below
                    continue
                if dup:
                    raise ConstructorError("while constructing a mapping", node.start_mark,
                                           f"found duplicate key {key!r}", key_node.start_mark)
                seen.add(key)
        return super().construct_mapping(node, deep=deep)


def _yaml_error(e: Exception) -> str:
    if isinstance(e, yaml.MarkedYAMLError) and e.problem:
        where = f" (line {e.problem_mark.line + 1})" if e.problem_mark is not None else ""
        return f"yaml parse error: {e.problem}{where}"
    if isinstance(e, RecursionError):
        return "yaml parse error: nested too deeply"
    first = str(e).splitlines()[0] if str(e) else ""
    return f"yaml parse error: {first or type(e).__name__}"


def load_documents(text: str) -> list[Any]:
    """Every non-empty YAML document in the text. Raises on malformed YAML and on duplicate keys."""
    return [d for d in yaml.load_all(text, Loader=_UniqueKeyLoader) if d is not None]


def alias_problem(doc: Any) -> str | None:
    """Why go-yaml would refuse this loaded document's aliases: one that contains itself (a cycle), or an expansion
    beyond MAX_NODES. Iterative, and each shared object is counted once per use without walking it again."""
    size: dict[int, int] = {}  # id -> expanded size of a finished container
    open_ids: set[int] = set()  # containers on the current path
    keep: list[Any] = []  # keeps every visited object alive, so no id is reused during the walk
    stack: list[tuple[Any, bool]] = [(doc, False)]
    while stack:
        obj, done = stack.pop()
        if not isinstance(obj, (dict, list)):
            continue
        i = id(obj)
        if done:
            kids = list(obj.keys()) + list(obj.values()) if isinstance(obj, dict) else obj
            total = 1 + sum(size.get(id(k), 1) for k in kids)
            if total > MAX_NODES:
                return f"aliases expand the document to more than {MAX_NODES} nodes"
            size[i] = total
            open_ids.discard(i)
            continue
        if i in open_ids:
            return "an anchor's value contains an alias to itself"
        if i in size:
            continue
        keep.append(obj)
        open_ids.add(i)
        stack.append((obj, True))
        kids = list(obj.keys()) + list(obj.values()) if isinstance(obj, dict) else obj
        for k in kids:
            if isinstance(k, (dict, list)):
                if id(k) in open_ids:
                    return "an anchor's value contains an alias to itself"
                stack.append((k, False))
    return None


def _qualified_name(k: Any) -> bool:
    """A Kubernetes label or annotation key: an optional DNS subdomain prefix (at most 253) and a name (at most 63)."""
    if not isinstance(k, str) or not LABEL_KEY.fullmatch(k):
        return False
    prefix, _, name = k.rpartition("/")
    return len(name) <= 63 and len(prefix) <= 253


def _metadata_map_errors(md: dict[str, Any]) -> list[str]:
    errs = []
    for field in ("labels", "annotations"):
        if field not in md or md[field] is None:
            continue
        m = md[field]
        if not isinstance(m, dict):
            errs.append(f"metadata.{field} must be a map from string to string")
            continue
        for k, v in m.items():
            if not isinstance(k, str) or not isinstance(v, str):
                errs.append(f"metadata.{field} must be a map from string to string, got {k!r}: {type(v).__name__}")
            elif not _qualified_name(k):
                errs.append(f"metadata.{field} key {k!r} is not a valid Kubernetes key")
            elif field == "labels" and (len(v) > 63 or not LABEL_VAL.fullmatch(v)):
                errs.append(f"metadata.labels value {v!r} is not a valid label value")
    return errs


def check_syntax(text: str) -> tuple[dict[str, Any] | None, list[str]]:
    errs: list[str] = []
    try:
        docs = load_documents(text)
    except Exception as e:  # noqa: BLE001 - untrusted text: YAMLError, but also ValueError, RecursionError, ... fail closed
        return None, [_yaml_error(e)]
    if len(docs) != 1:
        return None, [f"expected exactly one YAML document, got {len(docs)}"]
    bad_alias = alias_problem(docs[0])
    if bad_alias:
        return None, [f"yaml parse error: {bad_alias}"]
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
            errs.append(f"unexpected metadata fields: {sorted(map(str, extra))}")
        errs += _metadata_map_errors(md)
    if not isinstance(doc.get("spec"), dict):
        errs.append("spec missing or not a mapping")
    return doc, errs
