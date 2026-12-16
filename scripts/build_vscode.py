"""Build the generated parts of the VS Code extension in editors/vscode.

  python scripts/build_vscode.py            # write the files
  python scripts/build_vscode.py --check    # exit 1 if a generated file is missing or out of date

What it writes, all derived from files in this repository:

  schemas/tracingpolicy.schema.json   JSON Schema (draft-07) for TracingPolicy and TracingPolicyNamespaced, converted
                                      from the pinned Tetragon v1.8.0 CRDs in src/tetrascribe/schemas/ with the same
                                      rules as the verifier's layer 2 (verify/schema.py), except that descriptions are
                                      kept for hover. Documents of any other kind are not checked.
  snippets/tetragon.json              one snippet per cookbook recipe variant (cookbook/index.json and the YAML files
                                      next to it), one full-policy snippet and one kprobes-entry snippet per hook in
                                      the catalog (catalog.HOOKS, rendered by render.render).
  media/icon.png                      128x128 icon, drawn here (no image library).
  LICENSE                             copy of the repository's LICENSE.

Nothing here reads eval_sets or outputs.
"""
from __future__ import annotations

import argparse
import copy
import json
import math
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe.catalog import HOOKS  # noqa: E402
from tetrascribe.render import render  # noqa: E402
from tetrascribe.verify.schema import CRD_FILES  # noqa: E402

EXT = ROOT / "editors" / "vscode"
SCHEMA_OUT = EXT / "schemas" / "tracingpolicy.schema.json"
SNIPPETS_OUT = EXT / "snippets" / "tetragon.json"
ICON_OUT = EXT / "media" / "icon.png"
LICENSE_OUT = EXT / "LICENSE"
CRD_DIR = ROOT / "src" / "tetrascribe" / "schemas"
COOKBOOK = ROOT / "cookbook"
KINDS = ("TracingPolicy", "TracingPolicyNamespaced")
# "", "T", "Tr", ... "TracingPolicyNamespaced": every start of the longer kind, which includes the shorter one
KIND_PREFIX = "^" + "".join("(" + c for c in KINDS[1]) + ")?" * len(KINDS[1]) + "$"

# ---------------------------------------------------------------- JSON Schema from the CRDs

# ObjectMeta keys that ci.py accepts (ci._OBJECT_META). The CRD only says {type: object}; these give completion.
META_PROPS: dict[str, dict[str, Any]] = {
    "name": {"type": "string", "description": "Name of the policy. Lowercase letters, digits, '-' and '.', at most 253 "
             "characters, starting and ending with a letter or digit."},
    "generateName": {"type": "string", "description": "Prefix for a name the API server generates, used when name is not set."},
    "namespace": {"type": "string", "description": "For TracingPolicyNamespaced: the namespace the policy applies in. A "
                  "cluster-wide TracingPolicy ignores it (Kubernetes drops the field)."},
    "labels": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Labels on the policy object."},
    "annotations": {"type": "object", "additionalProperties": {"type": "string"},
                    "description": "Annotations on the policy object."},
    "finalizers": {"type": "array", "items": {"type": "string"}},
    "ownerReferences": {"type": "array", "items": {"type": "object"}},
    "uid": {"type": "string", "description": "Set by the API server."},
    "resourceVersion": {"type": "string", "description": "Set by the API server."},
    "generation": {"type": "integer", "description": "Set by the API server."},
    "creationTimestamp": {"type": ["string", "null"], "description": "Set by the API server."},
    "deletionTimestamp": {"type": ["string", "null"], "description": "Set by the API server."},
    "deletionGracePeriodSeconds": {"type": "integer", "description": "Set by the API server."},
    "selfLink": {"type": "string", "description": "Set by the API server."},
    "managedFields": {"type": "array", "items": {"type": "object"}, "description": "Set by the API server."},
}


def convert(node: Any) -> Any:
    """verify/schema.py's _convert, keeping descriptions. Unknown fields fail, as in the verifier."""
    if isinstance(node, list):
        return [convert(x) for x in node]
    if not isinstance(node, dict):
        return node
    out: dict[str, Any] = {}
    preserve = node.get("x-kubernetes-preserve-unknown-fields") is True
    int_or_string = node.get("x-kubernetes-int-or-string") is True
    for k, v in node.items():
        if k.startswith("x-kubernetes") or k == "format":
            continue
        if k == "properties":
            out[k] = {pk: convert(pv) for pk, pv in v.items()}
        elif k in ("items", "additionalProperties", "not") and isinstance(v, dict):
            out[k] = convert(v)
        elif k in ("allOf", "anyOf", "oneOf"):
            out[k] = [convert(x) for x in v]
        else:
            out[k] = copy.deepcopy(v)
    if int_or_string:
        out.pop("type", None)
        out["type"] = ["integer", "string"]
    if "properties" in out and "additionalProperties" not in out and not preserve:
        out["additionalProperties"] = False
    return out


def _crd_schema(kind: str) -> dict[str, Any]:
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)  # the same result, faster with libyaml
    crd = yaml.load((CRD_DIR / CRD_FILES[kind]).read_text(encoding="utf-8"), Loader=loader)
    (version,) = crd["spec"]["versions"]
    assert crd["spec"]["group"] == "cilium.io" and version["name"] == "v1alpha1", "the pinned CRD changed version"
    return version["schema"]["openAPIV3Schema"]


def build_schema() -> dict[str, Any]:
    raw = {k: _crd_schema(k) for k in KINDS}
    spec = convert(raw["TracingPolicy"]["properties"]["spec"])
    if convert(raw["TracingPolicyNamespaced"]["properties"]["spec"]) != spec:
        raise SystemExit("the two CRDs define different specs; build_schema assumes one shared spec")
    top = convert(raw["TracingPolicy"])
    top["properties"]["apiVersion"]["enum"] = ["cilium.io/v1alpha1"]
    top["properties"]["kind"]["enum"] = list(KINDS)
    top["properties"]["metadata"] = {"$ref": "#/definitions/metadata"}
    top["properties"]["spec"] = {"$ref": "#/definitions/spec"}
    # as in verify/schema.py: layer 2 requires these four
    top["required"] = sorted(set(top.get("required", [])) | {"apiVersion", "kind", "metadata", "spec"})
    top["title"] = "Tetragon TracingPolicy"
    top["description"] = ("A Tetragon TracingPolicy (cluster-wide) or TracingPolicyNamespaced, as defined by the "
                          "Tetragon v1.8.0 CRDs.")
    return {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "$comment": ("Generated by scripts/build_vscode.py from src/tetrascribe/schemas/ (Tetragon v1.8.0 CRDs, commit "
                     "a5a667837d4b1ecd9018797994bb4e39b98702e1). Do not edit by hand."),
        # A document whose kind is something else (a Deployment in the same file) is not checked. A document without a
        # kind, or whose kind is still being typed (any start of "TracingPolicyNamespaced"), is, so completion works.
        "if": {"properties": {"kind": {"pattern": KIND_PREFIX}}},
        "then": {"$ref": "#/definitions/policy"},
        "else": {},
        "definitions": {
            "policy": top,
            "metadata": {"type": "object", "description": "Kubernetes object metadata.", "properties": META_PROPS,
                         "additionalProperties": False},
            "spec": spec,
        },
    }


# ---------------------------------------------------------------- snippets

def _escape(s: str, in_placeholder: bool = False) -> str:
    s = s.replace("\\", "\\\\").replace("$", "\\$")
    return s.replace("}", "\\}") if in_placeholder else s


def _choice(options: list[str]) -> str:
    return "|" + ",".join(o.replace("\\", "\\\\").replace(",", "\\,").replace("|", "\\|") for o in options) + "|"


def snippetize(text: str, spans: list[tuple[int, int, Any]]) -> str:
    """Snippet text with a tab stop on each (start, end, choices) span of text, numbered in order, and $0 at the end.

    choices is None for a plain placeholder whose default is the span's text, or a list whose first item is the span's
    text for a choice. Everything else is escaped, so the snippet resolves to exactly `text`.
    """
    out, at = [], 0
    for n, (start, end, choices) in enumerate(sorted(spans), start=1):
        assert start >= at, "overlapping tab stops"
        out.append(_escape(text[at:start]))
        value = text[start:end]
        if choices:
            assert choices[0] == value, (choices, value)
            out.append("${" + str(n) + _choice(choices) + "}")
        else:
            out.append("${" + str(n) + ":" + _escape(value, True) + "}")
        at = end
    out.append(_escape(text[at:]))
    body = "".join(out)
    if not body.endswith("\n"):
        body += "\n"
    return body + "$0"


def _node_at(node: yaml.Node, path: tuple[str, ...]) -> yaml.Node | None:
    for part in path:
        if not isinstance(node, yaml.MappingNode):
            return None
        node = next((v for k, v in node.value if isinstance(k, yaml.ScalarNode) and k.value == part), None)
        if node is None:
            return None
    return node


def _value_span(text: str, node: yaml.ScalarNode) -> tuple[int, int]:
    """The characters of a scalar's value, inside its quotes if it has them."""
    start, end = node.start_mark.index, node.end_mark.index
    if node.style in ('"', "'"):
        start, end = start + 1, end - 1
    assert text[start:end] == node.value, "a value with escapes cannot be a tab stop"
    return start, end


def recipe_snippets() -> dict[str, dict[str, Any]]:
    index = json.loads((COOKBOOK / "index.json").read_text(encoding="utf-8"))
    out: dict[str, dict[str, Any]] = {}
    for r in index["recipes"]:
        for variant in ("audit", "enforce"):
            v = r["variants"].get(variant)
            if not v:
                continue
            text = (COOKBOOK / v["file"]).read_text(encoding="utf-8").replace("\r\n", "\n")
            node = yaml.compose(text)
            spans: list[tuple[int, int, Any]] = []
            for path in (("metadata", "name"), ("metadata", "namespace")):
                n = _node_at(node, path)
                if isinstance(n, yaml.ScalarNode):
                    spans.append((*_value_span(text, n), None))
            labels = _node_at(node, ("spec", "podSelector", "matchLabels"))
            if isinstance(labels, yaml.MappingNode):
                spans += [(*_value_span(text, val), None) for _, val in labels.value]
            prefix = f"tetragon-{r['id']}" + ("-enforce" if variant == "enforce" else "")
            mode = "it reports and blocks nothing." if variant == "audit" else r.get("enforce_note") or "it enforces."
            techniques = ", ".join(r["techniques"])
            out[f"Tetragon recipe: {r['title']} ({variant})"] = {
                "prefix": prefix,
                "description": f"Cookbook recipe {r['id']}, {variant} variant: {mode} ATT&CK {techniques}. "
                               f"{r['why']} Tune: {r['tune']}",
                "body": snippetize(text, spans).split("\n"),
            }
    return out


# Example values for each hook's snippet. Every value is a tab stop; choices list the first value first.
HOOK_EXAMPLES: dict[str, dict[str, Any]] = {
    "security_file_permission": {
        "name": "read-etc-shadow",
        "match": [{"index": 0, "operator": ["Equal", "NotEqual", "Prefix", "Postfix"], "values": ["/etc/shadow"]},
                  {"index": 1, "operator": ["Equal"], "values": [["4", "2"]]}],
        "note": "Argument 1 is the access mask: 4 is a read, 2 is a write.",
    },
    "security_bprm_check": {
        "name": "exec-netcat",
        "match": [{"index": 0, "operator": ["Equal", "NotEqual", "Prefix", "Postfix"], "values": ["/usr/bin/nc"]}],
        "note": "Argument 0 is the path of the program being started.",
    },
    "tcp_connect": {
        "name": "connect-cloud-metadata",
        "match": [{"index": 0, "operator": ["DAddr", "NotDAddr"], "values": ["169.254.169.254/32"]},
                  {"index": 0, "operator": ["DPort", "NotDPort"], "values": ["80"]}],
        "note": "Argument 0 is the socket: filter on DAddr (address or CIDR) and DPort.",
    },
    "sys_mount": {
        "name": "mount-by-shell",
        "binaries": {"operator": ["In", "NotIn"], "values": ["/usr/bin/mount"]},
        "note": "The syscall is filtered by the program that makes it.",
    },
    "sys_ptrace": {
        "name": "ptrace-outside-debuggers",
        "binaries": {"operator": ["NotIn", "In"], "values": ["/usr/bin/gdb"]},
        "note": "The syscall is filtered by the program that makes it.",
    },
    "sys_setuid": {
        "name": "setuid-root-from-python",
        "binaries": {"operator": ["In", "NotIn"], "values": ["/usr/bin/python3"]},
        "match": [{"index": 0, "operator": ["Equal", "NotEqual"], "values": ["0"]}],
        "note": "Argument 0 is the new user ID.",
    },
    "sys_pivot_root": {
        "name": "pivot-root-by-unshare",
        "binaries": {"operator": ["In", "NotIn"], "values": ["/usr/bin/unshare"]},
        "note": "The syscall is filtered by the program that makes it.",
    },
}
ACTIONS = ["Post", "Sigkill"]  # Post (report) first, so the default snippet blocks nothing


def _hook_text(call: str) -> tuple[str, list[tuple[str, Any]]]:
    """The rendered policy with sentinels in place of every example value, and each sentinel's choices or default."""
    ex = HOOK_EXAMPLES[call]
    marks: list[tuple[str, Any]] = []

    def mark(value: Any) -> str:
        s = f"@@{len(marks)}@@"
        marks.append((s, value))
        return s

    ir = {"family": HOOKS[call].family, "hook": call, "mode": "enforce", "enforce_action": mark(ACTIONS),
          "namespace": None, "pod_labels": {}, "name": mark(ex["name"]), "binaries": None, "match": []}
    if "binaries" in ex:
        b = ex["binaries"]
        ir["binaries"] = {"operator": mark(b["operator"]), "values": [mark(v) for v in b["values"]]}
    for m in ex.get("match", []):
        ir["match"].append({"index": m["index"], "operator": mark(m["operator"]), "values": [mark(v) for v in m["values"]]})
    return render(ir), marks


def _from_marks(text: str, marks: list[tuple[str, Any]]) -> tuple[str, list[tuple[int, int, Any]]]:
    """Replace sentinels by their default values and return the spans to turn into tab stops."""
    spans: list[tuple[int, int, Any]] = []
    for sentinel, value in marks:
        at = text.find(sentinel)
        if at < 0:
            continue  # not in this part of the text
        assert text.count(sentinel) == 1
        choices = value if isinstance(value, list) else None
        default = choices[0] if choices else value
        if choices is not None and len(choices) == 1:
            choices = None  # one option: a plain placeholder
        text = text[:at] + default + text[at + len(sentinel):]
        spans = [(s + (len(default) - len(sentinel) if s > at else 0), e + (len(default) - len(sentinel) if e > at else 0), c)
                 for s, e, c in spans]
        spans.append((at, at + len(default), choices))
    return text, spans


def hook_snippets() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for call, hook in HOOKS.items():
        rendered, marks = _hook_text(call)
        ex = HOOK_EXAMPLES[call]
        text, spans = _from_marks(rendered, marks)
        override = "Override (with argError) is also possible on this hook." if hook.override_capable else \
            "Override is not possible on this hook."
        out[f"Tetragon hook: {call} (policy)"] = {
            "prefix": f"tetragon-hook-{call}",
            "description": f"A whole TracingPolicy on {call} ({hook.family}), as TetraScribe renders it. {ex['note']} "
                           f"The action starts as Post (report only); Sigkill kills the process. {override}",
            "body": snippetize(text, spans).split("\n"),
        }
        lines = rendered.split("\n")
        start = lines.index("  kprobes:") + 1
        entry = "\n".join(line[2:] for line in lines[start:])
        text, spans = _from_marks(entry, marks)
        out[f"Tetragon hook: {call} (kprobes entry)"] = {
            "prefix": f"tetragon-kprobe-{call}",
            "description": f"One kprobes list entry on {call}, to add under spec.kprobes. {ex['note']}",
            "body": snippetize(text, spans).split("\n"),
        }
    return out


def build_snippets() -> dict[str, dict[str, Any]]:
    return {**hook_snippets(), **recipe_snippets()}


# ---------------------------------------------------------------- icon

def _seg_dist(px: float, py: float, a: tuple[float, float], b: tuple[float, float]) -> float:
    ax, ay = a
    bx, by = b
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def build_icon(size: int = 128, ss: int = 4) -> bytes:
    """A tetrahedron seen from above (outer triangle, edges to a raised apex) over a dark rounded square, with a check
    mark: the policy, and the verifier that checks it. Pixels near an edge get 4x4 supersampling for anti-aliasing."""
    bg_top, bg_bottom = (16, 42, 58), (9, 24, 34)
    edge, inner, check = (226, 240, 245), (45, 212, 191), (250, 204, 21)
    s = size / 128
    top, left, right = (64 * s, 18 * s), (16 * s, 100 * s), (112 * s, 100 * s)
    apex = (64 * s, 70 * s)
    outer = [(top, left), (left, right), (right, top)]
    spokes = [(apex, top), (apex, left), (apex, right)]
    tick = [((74 * s, 98 * s), (86 * s, 110 * s)), ((86 * s, 110 * s), (110 * s, 84 * s))]
    w_outer, w_inner, w_tick, halo, corner = 7.0 * s, 4.0 * s, 8.0 * s, 3.0 * s, 22 * s

    def distances(px: float, py: float) -> tuple[float, float, float, float]:
        cx, cy = min(max(px, corner), size - corner), min(max(py, corner), size - corner)
        return (math.hypot(px - cx, py - cy) - corner, min(_seg_dist(px, py, a, b) for a, b in spokes) - w_inner / 2,
                min(_seg_dist(px, py, a, b) for a, b in outer) - w_outer / 2,
                min(_seg_dist(px, py, a, b) for a, b in tick) - w_tick / 2)

    def sample(px: float, py: float) -> tuple[float, ...] | None:
        d_shape, d_spoke, d_outer, d_tick = distances(px, py)
        if d_shape > 0:
            return None
        t = py / size
        col: tuple[float, ...] = tuple(bg_top[i] * (1 - t) + bg_bottom[i] * t for i in range(3))
        if d_spoke <= 0:
            col = inner
        if d_outer <= 0:
            col = edge
        if d_tick <= halo:  # dark outline so the check reads over the edge
            col = bg_bottom
        if d_tick <= 0:
            col = check
        return col

    rows = []
    for y in range(size):
        row = bytearray([0])  # filter type 0
        for x in range(size):
            cx, cy = x + 0.5, y + 0.5
            # a pixel whose center is more than a pixel from every boundary has one color
            ds = distances(cx, cy)
            if all(abs(d) > 0.75 for d in (*ds, ds[3] - halo)):
                pts = [(cx, cy)]
            else:
                pts = [(x + (sx + 0.5) / ss, y + (sy + 0.5) / ss) for sy in range(ss) for sx in range(ss)]
            cols = [c for c in (sample(px, py) for px, py in pts) if c is not None]
            if not cols:
                row += b"\x00\x00\x00\x00"
                continue
            row += bytes(round(sum(c[i] for c in cols) / len(cols)) for i in range(3))
            row.append(round(255 * len(cols) / len(pts)))
        rows.append(bytes(row))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)  # 8-bit RGBA
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"".join(rows), 9))
            + chunk(b"IEND", b""))


# ---------------------------------------------------------------- main

def outputs() -> dict[Path, bytes]:
    return {
        SCHEMA_OUT: (json.dumps(build_schema(), indent=1, ensure_ascii=False) + "\n").encode("utf-8"),
        SNIPPETS_OUT: (json.dumps(build_snippets(), indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
        ICON_OUT: build_icon(),
        LICENSE_OUT: (ROOT / "LICENSE").read_bytes(),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="do not write; exit 1 if a generated file differs")
    a = ap.parse_args(argv)
    stale = []
    for path, data in outputs().items():
        rel = path.relative_to(ROOT).as_posix()
        if path.exists() and path.read_bytes() == data:
            print(f"up to date: {rel}")
            continue
        if a.check:
            stale.append(rel)
            print(f"out of date: {rel}")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        print(f"wrote {rel} ({len(data):,} bytes)")
    if stale:
        print("Run python scripts/build_vscode.py to update them.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
