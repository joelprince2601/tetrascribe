"""The CLI report: exit code, read-back, replay and refusal handling, on gold and broken policies."""
from __future__ import annotations

import json
from pathlib import Path

from rich.console import Console

import tetrascribe.cli as cli

GOLD = Path(__file__).resolve().parents[1] / "outputs" / "_reference" / "gold" / "t1.jsonl"


def _run(text: str) -> tuple[int, str]:
    con = Console(record=True, width=160)
    cli.con = con
    code = cli.show(text)
    return code, con.export_text()


def test_gold_passes_with_readback_and_replay():
    row = json.loads(GOLD.read_text(encoding="utf-8").splitlines()[0])
    code, out = _run(row["output"])
    assert code == 0
    assert "Reads back as:" in out
    assert "behavior replay" in out
    assert "Safe to review and apply." in out
    assert "ns=None" not in out


def test_broken_policy_is_not_applied():
    row = json.loads(GOLD.read_text(encoding="utf-8").splitlines()[0])
    code, out = _run(row["output"].replace("security_bprm_check", "security_bprm_checks"))
    assert code == 1
    assert "Do not apply." in out


def test_refusal_is_shown_not_verified():
    code, out = _run("# CANNOT_GENERATE: enforcement on kube-system can take down the cluster.")
    assert code == 0
    assert "CANNOT_GENERATE" in out
