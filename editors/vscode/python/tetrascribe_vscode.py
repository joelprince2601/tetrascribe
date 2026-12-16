"""Outline of the TracingPolicy documents in a YAML text, for the hover of the TetraScribe VS Code extension.

  python tetrascribe_vscode.py outline < policy.yaml

Reads YAML text on standard input and prints one JSON object. For each TracingPolicy or TracingPolicyNamespaced
document (also items of a kind: List) it gives where the metadata.name and every hook entry are written, as 0-based
lines and UTF-16 columns (the way VS Code counts), and two plain-English read-backs of the whole policy and of each hook
entry on its own:

  readback   tetrascribe.readback.read_back, the strict read-back that the cookbook and tetrascribe-explain show. It
             covers kprobes on the hooks in the verifier's catalog and is null for any other shape, and for a policy
             that also has hooks of another type (it would leave them out).
  described  tetrascribe.ci.describe, the read-back the GitHub Action prints. It covers every hook type, one line per
             selector, and is given for every policy.

Neither read-back says whether the policy is valid: the extension shows the checker's findings next to it.
No model, no network, nothing is written. Needs the tetrascribe package importable by this Python. Exit status: 0 with
the JSON, 2 if standard input is not UTF-8.
"""
from __future__ import annotations

import copy
import json
import re
import sys
from typing import Any

import yaml

from tetrascribe import readback
from tetrascribe.ci import HOOK_LISTS, clean, describe

SCHEMA_VERSION = 1
MAX_NODES = 50_000  # as tetrascribe.ci: a document with more values (after alias expansion) is skipped
_MARKER = re.compile(r"^(?:---|\.\.\.)(?=\s|$)", re.M)
# the key that names the hook in each list
CALL_KEY = {"kprobes": "call", "tracepoints": "event", "lsmhooks": "hook", "uprobes": "path", "usdts": "name",
            "fentries": "call"}


def chunks(text: str) -> list[tuple[int, str]]:
    """(index of the first character, text) of each YAML document, split at --- and ... lines."""
    cuts = [0] + [m.start() for m in _MARKER.finditer(text) if m.start()] + [len(text)]
    out = []
    for a, b in zip(cuts, cuts[1:]):
        chunk = text[a:b]
        out.append((a, "   " + chunk[3:] if chunk.startswith("...") else chunk))
    return out


class Text:
    """Converts character indexes of the whole text to VS Code positions."""

    def __init__(self, text: str):
        self.text = text
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def pos(self, index: int) -> dict[str, int]:
        lo, hi = 0, len(self.starts) - 1
        while lo < hi:  # last line start <= index
            mid = (lo + hi + 1) // 2
            if self.starts[mid] <= index:
                lo = mid
            else:
                hi = mid - 1
        col = self.text[self.starts[lo]:index]
        return {"line": lo, "character": len(col.encode("utf-16-le")) // 2}

    def range(self, start: int, end: int) -> dict[str, Any]:
        return {"start": self.pos(start), "end": self.pos(end)}


def _size(node: yaml.Node, seen: dict[int, int], open_: set[int]) -> int:
    if id(node) in open_:
        raise ValueError("an alias refers to itself")
    if id(node) in seen:
        return seen[id(node)]
    open_.add(id(node))
    total = 1
    if isinstance(node, yaml.MappingNode):
        total += sum(_size(k, seen, open_) + _size(v, seen, open_) for k, v in node.value)
    elif isinstance(node, yaml.SequenceNode):
        total += sum(_size(v, seen, open_) for v in node.value)
    open_.discard(id(node))
    if total > MAX_NODES:
        raise ValueError("too many values")
    seen[id(node)] = total
    return total


def _get(node: Any, key: str) -> tuple[yaml.Node, yaml.Node] | None:
    if isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            if isinstance(k, yaml.ScalarNode) and k.value == key:
                return k, v
    return None


def _prune(v: Any) -> Any:
    """Drop null fields, as the API server does (tetrascribe.ci does the same before its read-back)."""
    if isinstance(v, dict):
        return {k: _prune(x) for k, x in v.items() if x is not None}
    if isinstance(v, list):
        return [_prune(x) for x in v]
    return v


def _readbacks(doc: dict[str, Any]) -> tuple[str | None, list[str]]:
    try:
        strict = readback.read_back(doc)
    except Exception:  # noqa: BLE001 - untrusted input of any shape; the strict read-back is optional
        strict = readback.NO_READBACK
    try:
        lines = [clean(x, 2000) for x in describe(doc)]
    except Exception:  # noqa: BLE001 - only reachable with field types the schema check rejects
        lines = []
    return (None if strict == readback.NO_READBACK else clean(strict, 4000)), lines


def _one_hook(doc: dict[str, Any], section: str, entry: Any) -> dict[str, Any]:
    """The policy with only this hook entry, so the read-back speaks of it alone."""
    sub = copy.copy(doc)
    spec = {k: v for k, v in doc["spec"].items() if k not in HOOK_LISTS}
    spec[section] = [entry]
    sub["spec"] = spec
    return sub


def policy_outline(doc: dict[str, Any], node: yaml.MappingNode, where: Text, offset: int) -> dict[str, Any]:
    def rng(a: yaml.Node, b: yaml.Node | None = None) -> dict[str, Any]:
        return where.range(offset + a.start_mark.index, offset + (b or a).end_mark.index)

    md = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    out: dict[str, Any] = {
        "kind": str(doc.get("kind")),
        "name": str(md["name"]) if md.get("name") is not None else None,
        "namespace": str(md["namespace"]) if md.get("namespace") is not None else None,
        "range": rng(node),
        "name_range": None,
    }
    meta = _get(node, "metadata")
    name = _get(meta[1], "name") if meta else None
    if name:
        out["name_range"] = rng(name[0], name[1])
    out["readback"], out["described"] = _readbacks(doc)
    spec = doc.get("spec")
    if isinstance(spec, dict) and any(spec.get(s) for s in HOOK_LISTS if s != "kprobes"):
        out["readback"] = None  # the strict read-back speaks of kprobes only, so it would leave these hooks out
    hooks = []
    spec_node = _get(node, "spec")
    for section in HOOK_LISTS:
        pair = _get(spec_node[1], section) if spec_node else None
        values = spec.get(section) if isinstance(spec, dict) else None
        if not pair or not isinstance(pair[1], yaml.SequenceNode) or not isinstance(values, list):
            continue
        for i, (item, value) in enumerate(zip(pair[1].value, values)):
            if not isinstance(value, dict):
                continue
            key = _get(item, CALL_KEY[section])
            call = value.get(CALL_KEY[section])
            if section == "tracepoints":
                call = f"{value.get('subsystem')}/{value.get('event')}"
            strict, lines = _readbacks(_one_hook(doc, section, value))
            hooks.append({
                "section": section, "index": i, "call": clean(call, 300) if call is not None else None,
                "range": rng(item),
                # the line VS Code shows the hover on: the entry's first line, and the line of its call key
                "call_range": rng(key[0], key[1]) if key else None,
                "readback": strict, "described": lines,
            })
    out["hooks"] = hooks
    return out


def outline(text: str) -> dict[str, Any]:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    where = Text(text)
    policies = []
    for offset, chunk in chunks(text):
        if "TracingPolic" not in chunk:
            continue
        loader = yaml.SafeLoader(chunk)
        try:
            node = loader.get_single_node()
            if node is None:
                continue
            _size(node, {}, set())
            doc = loader.construct_document(node)
        except Exception:  # noqa: BLE001 - a broken document has no outline; the checker's findings say why
            continue
        finally:
            loader.dispose()
        items: list[tuple[Any, yaml.Node]] = [(doc, node)]
        if isinstance(doc, dict) and doc.get("kind") == "List" and isinstance(doc.get("items"), list):
            pair = _get(node, "items")
            if pair and isinstance(pair[1], yaml.SequenceNode):
                items = list(zip(doc["items"], pair[1].value))
        for d, n in items:
            if isinstance(d, dict) and isinstance(n, yaml.MappingNode) and str(d.get("kind")).startswith("TracingPolic"):
                policies.append(policy_outline(_prune(d), n, where, offset))
    return {"schema_version": SCHEMA_VERSION, "policies": policies}


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv != ["outline"]:
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    try:
        text = sys.stdin.buffer.read().decode("utf-8-sig")
    except UnicodeDecodeError as e:
        print(f"tetrascribe_vscode: the input is not UTF-8 ({e.reason})", file=sys.stderr)
        return 2
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stdout.write(json.dumps(outline(text), ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
