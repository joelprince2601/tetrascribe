"""T5 event-log items against the v1 training prompts: the decontamination report skipped them (audit finding).

Writes release/t5_event_overlap.json with every T5 item whose 8-gram Jaccard against any training prompt exceeds 0.5.
The frozen test file is not changed; analyses.py reports T5 with and without these items.
"""
from __future__ import annotations

import json
from pathlib import Path

from tetrascribe.data.decontam import THRESH, OverlapIndex

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    train = [json.loads(l) for l in (ROOT / "data" / "train.jsonl").open(encoding="utf-8")]
    idx = OverlapIndex(r["prompt"] for r in train)
    items = [json.loads(l) for l in (ROOT / "eval_sets" / "t5.jsonl").open(encoding="utf-8")]
    flagged, mx = [], 0.0
    for t in items:
        j, i = idx.max_jaccard(t["prompt"])
        mx = max(mx, j)
        if j > THRESH:
            flagged.append({"test_id": t["id"], "jaccard": round(j, 3), "train_prompt": train[i]["prompt"][:200]})
    out = {"set": "t5", "items": len(items), "train_rows": len(train), "threshold": THRESH, "max_jaccard": round(mx, 3),
           "flagged": flagged, "note": "Event logs share background events (benign execs, DNS lookups) with training logs."}
    (ROOT / "release" / "t5_event_overlap.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(f"{len(flagged)} of {len(items)} T5 items above {THRESH} (max {mx:.3f})")


if __name__ == "__main__":
    main()
