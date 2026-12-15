"""Compare the verifier's syntax + schema layers with a real Kubernetes API server.

Every model output (and every gold policy) that parses as one YAML mapping addressed to the Tetragon CRDs
(apiVersion cilium.io/v1alpha1, kind TracingPolicy or TracingPolicyNamespaced) is sent to
`kubectl create --dry-run=server --validate=strict` on a cluster with the pinned Tetragon v1.8.0 CRDs installed.
The server's verdict is compared with ours (syntax_ok and schema_ok).

    python scripts/k8s_dryrun.py --out release/k8s_dryrun.json          # needs kubectl and a cluster
    python scripts/k8s_dryrun.py --collect-only                         # no cluster: just count the population

Disagreements are listed in full, split by direction:
- we_reject_server_accepts: places where the verifier is stricter than the API server (some by design);
- we_accept_server_rejects: places where the verifier would let through a policy the cluster refuses.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe.verify import verify_text  # noqa: E402
from tetrascribe.verify.syntax import KINDS, is_refusal, strip_fence  # noqa: E402

OUT_ROOT = ROOT / "outputs"
SOURCES = {
    "gold": OUT_ROOT / "_reference" / "gold",
    **{arm: OUT_ROOT / "qwen3.5-4b" / arm for arm in ("tuned", "base_fewshot", "base_zero", "frontier_fewshot", "frontier_zero")},
}
SETS = ("t1", "t2", "t3", "t4", "t5", "t6")


def addressed_to_tetragon(text: str) -> dict | None:
    """The single mapping a server would route to the Tetragon CRDs, or None."""
    try:
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError:
        return None
    if len(docs) != 1 or not isinstance(docs[0], dict):
        return None
    d = docs[0]
    if d.get("apiVersion") != "cilium.io/v1alpha1" or d.get("kind") not in KINDS:
        return None
    return d


def collect() -> list[dict]:
    items = []
    for source, folder in SOURCES.items():
        for s in SETS:
            f = folder / f"{s}.jsonl"
            if not f.exists():
                continue
            for line in f.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                row = json.loads(line)
                text = strip_fence(row.get("output") or "")
                if is_refusal(text):
                    continue
                doc = addressed_to_tetragon(text)
                if doc is None:
                    continue
                r = verify_text(text)
                ns = (doc.get("metadata") or {}).get("namespace") if isinstance(doc.get("metadata"), dict) else None
                items.append({
                    "source": source, "id": row["id"], "text": text,
                    "namespace": ns if isinstance(ns, str) else None,
                    "ours_ok": bool(r.syntax_ok and r.schema_ok),
                    "ours_errors": (r.errors.get("syntax") or []) + (r.errors.get("schema") or []),
                })
    return items


def kubectl(args: list[str], stdin: str | None = None) -> tuple[int, str]:
    p = subprocess.run(["kubectl", *args], input=stdin, capture_output=True, text=True, encoding="utf-8")
    return p.returncode, (p.stdout + p.stderr).strip()


def server_verdict(item: dict) -> tuple[bool, str]:
    code, out = kubectl(["create", "--dry-run=server", "--validate=strict", "-o", "name", "-f", "-"], item["text"])
    return code == 0, out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "release" / "k8s_dryrun.json"))
    ap.add_argument("--collect-only", action="store_true")
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()

    items = collect()
    by_source = Counter(i["source"] for i in items)
    print(f"{len(items)} documents addressed to the Tetragon CRDs: {dict(by_source)}")
    if args.collect_only:
        print(f"ours accept: {sum(i['ours_ok'] for i in items)}")
        return

    _, server_version = kubectl(["version", "-o", "json"])
    try:
        server_version = json.loads(server_version)["serverVersion"]["gitVersion"]
    except Exception:  # noqa: BLE001
        server_version = "unknown"
    for ns in sorted({i["namespace"] for i in items if i["namespace"] and i["namespace"] != "default"}):
        code, out = kubectl(["create", "namespace", ns])
        if code != 0 and "AlreadyExists" not in out:
            print(f"namespace {ns!r} not created: {out}")

    t0 = time.time()
    with ThreadPoolExecutor(args.workers) as ex:
        verdicts = list(ex.map(server_verdict, items))
    for item, (ok, msg) in zip(items, verdicts):
        item["server_ok"] = ok
        item["server_message"] = msg
        if ok and not item["ours_ok"]:
            # what the server would actually store, to show what our stricter rule protects against
            code, out = kubectl(["create", "--dry-run=server", "--validate=strict", "-o", "json", "-f", "-"], item["text"])
            try:
                md = json.loads(out)["metadata"]
                item["server_stored_metadata"] = {k: md[k] for k in ("name", "namespace") if k in md}
            except Exception:  # noqa: BLE001
                item["server_stored_metadata"] = {"error": out[-300:]}

    table: dict[str, Counter] = defaultdict(Counter)
    for i in items:
        cell = ("accept" if i["ours_ok"] else "reject") + "/" + ("accept" if i["server_ok"] else "reject")
        table[i["source"]][cell] += 1
        table["all"][cell] += 1

    def brief(i: dict) -> dict:
        out = {"source": i["source"], "id": i["id"], "ours_errors": i["ours_errors"],
               "server_message": i["server_message"][-600:], "text": i["text"]}
        if "server_stored_metadata" in i:
            out["server_stored_metadata"] = i["server_stored_metadata"]
        return out

    report = {
        "what": "verifier syntax+schema layers vs `kubectl create --dry-run=server --validate=strict` with the pinned Tetragon v1.8.0 CRDs",
        "kubernetes": server_version,
        "documents": len(items),
        "by_source": dict(by_source),
        "agree": sum(i["ours_ok"] == i["server_ok"] for i in items),
        "table": {k: dict(v) for k, v in table.items()},
        "seconds": round(time.time() - t0, 1),
        "we_reject_server_accepts": [brief(i) for i in items if not i["ours_ok"] and i["server_ok"]],
        "we_accept_server_rejects": [brief(i) for i in items if i["ours_ok"] and not i["server_ok"]],
    }
    Path(args.out).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("kubernetes", "documents", "agree", "table")}, indent=2))
    print(f"we reject, server accepts: {len(report['we_reject_server_accepts'])}")
    dropped = [i for i in report["we_reject_server_accepts"]
               if any("must not set metadata.namespace" in e for e in i["ours_errors"])]
    print(f"  of which cluster-scoped with a namespace: {len(dropped)}; namespace the server stored: "
          f"{dict(Counter(i['server_stored_metadata'].get('namespace', 'none (cluster-wide)') if 'error' not in i['server_stored_metadata'] else 'error' for i in dropped))}")
    print(f"we accept, server rejects: {len(report['we_accept_server_rejects'])}")


if __name__ == "__main__":
    main()
