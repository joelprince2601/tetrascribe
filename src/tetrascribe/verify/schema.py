"""Layer 2: validate against the pinned CRD openAPIV3Schema, converted to strict JSON Schema.

Conversion rules:
- drop x-kubernetes-* keys (CEL x-kubernetes-validations are server-side only and are not checked here)
- x-kubernetes-preserve-unknown-fields: true -> additionalProperties allowed
- x-kubernetes-int-or-string: true -> type [integer, string]
- every other object that declares properties gets additionalProperties: false, so unknown fields FAIL
- `format` keys (int32, int64) are dropped; ints are still checked as integers
"""
from __future__ import annotations

import copy
from functools import lru_cache
from importlib import resources
from typing import Any

import jsonschema
import yaml

CRD_FILES = {
    "TracingPolicy": "cilium.io_tracingpolicies.yaml",
    "TracingPolicyNamespaced": "cilium.io_tracingpoliciesnamespaced.yaml",
}


def _convert(node: Any) -> Any:
    if isinstance(node, list):
        return [_convert(x) for x in node]
    if not isinstance(node, dict):
        return node
    out: dict[str, Any] = {}
    preserve = node.get("x-kubernetes-preserve-unknown-fields") is True
    int_or_string = node.get("x-kubernetes-int-or-string") is True
    for k, v in node.items():
        if k.startswith("x-kubernetes") or k in ("format", "description"):
            continue
        if k == "properties":
            out[k] = {pk: _convert(pv) for pk, pv in v.items()}
        elif k in ("items", "additionalProperties", "not") and isinstance(v, dict):
            out[k] = _convert(v)
        elif k in ("allOf", "anyOf", "oneOf"):
            out[k] = [_convert(x) for x in v]
        else:
            out[k] = copy.deepcopy(v)
    if int_or_string:
        out.pop("type", None)
        out["type"] = ["integer", "string"]
    if "properties" in out and "additionalProperties" not in out and not preserve:
        out["additionalProperties"] = False
    return out


@lru_cache(maxsize=4)
def json_schema_for(kind: str) -> dict[str, Any]:
    text = resources.files("tetrascribe").joinpath("schemas", CRD_FILES[kind]).read_text(encoding="utf-8")
    crd = yaml.safe_load(text)
    raw = crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]
    schema = _convert(raw)
    # metadata is {type: object} in the CRD; layer 1 checks its contents.
    schema["properties"]["metadata"] = {"type": "object"}
    schema["required"] = sorted(set(schema.get("required", [])) | {"apiVersion", "kind", "metadata", "spec"})
    return schema


@lru_cache(maxsize=4)
def _validator(kind: str) -> jsonschema.protocols.Validator:
    schema = json_schema_for(kind)
    cls = jsonschema.validators.validator_for(schema, default=jsonschema.Draft7Validator)
    return cls(schema)


def check_schema(doc: dict[str, Any]) -> list[str]:
    kind = doc.get("kind")
    if kind not in CRD_FILES:
        return [f"no CRD for kind {kind!r}"]
    errs = []
    for e in sorted(_validator(kind).iter_errors(doc), key=lambda e: list(e.absolute_path)):
        path = "/".join(str(p) for p in e.absolute_path) or "<root>"
        errs.append(f"{path}: {e.message[:200]}")
    return errs
