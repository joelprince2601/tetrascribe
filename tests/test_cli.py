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


def _policy(**edit) -> str:
    """A valid, scoped egress kill policy with some text replaced."""
    import yaml

    from tetrascribe.data.handwritten import mk, net
    from tetrascribe.render import render

    text = render(mk("tcp_connect", "enforce", "Sigkill", net(["10.20.0.0/16"], ["5432"]), labels={"app": "web"}))
    for old, new in edit.items():
        text = text.replace(old, new)
    assert yaml.safe_load(text)
    return text


def test_untrusted_text_is_printed_not_read_as_markup():
    code, out = _run("# CANNOT_GENERATE: see [bold]the docs[/] and [red]")
    assert code == 0 and "[bold]the docs[/] and [red]" in out
    row = json.loads(GOLD.read_text(encoding="utf-8").splitlines()[0])
    text = row["output"].replace('"/usr/bin/sudo"', '"/usr/bin/[/]sudo"')
    code, out = _run(text)  # the old CLI raised rich.errors.MarkupError on the read-back here
    assert code == 0 and "/usr/bin/[/]sudo" in out.split("Reads back as:", 1)[1]


def _raw_controls(out: str) -> list[str]:
    import unicodedata

    return [c for c in out if c not in "\n\t" and (unicodedata.category(c) == "Cc" or c in cli.BIDI)]


def test_control_characters_never_reach_the_terminal_raw():
    """An escape sequence in a value would recolor, retitle or rewrite the terminal; NUL and bidi overrides hide text."""
    from tetrascribe.data.handwritten import mk, net
    from tetrascribe.render import render

    hostile = {"operator": "In", "values": ["/usr/bin/cu\x1b]0;owned\x07rl", "/bin/s\u202eh"]}
    code, out = _run(render(mk("tcp_connect", "enforce", "Sigkill", net(["10.20.0.0/16"]), labels={"app": "web"}, bins=hostile)))
    assert code == 0 and "behavior replay" in out and not _raw_controls(out)
    assert r"running /usr/bin/cu\x1b]0;owned\x07rl or /bin/s\u202eh" in " ".join(out.split())
    code, out = _run("# CANNOT_GENERATE: \x1b[31mred\x00")
    assert code == 0 and not _raw_controls(out) and r"\x1b[31mred\x00" in out
    code, out = _run(_policy() + "# \x1b[2J\u202e\n")  # raw control characters in the YAML text itself
    assert not _raw_controls(out) and r"\x1b[2J\u202e" in out


def test_port_ranges_and_a_slash_zero_network_are_replayed_without_a_traceback():
    code, out = _run(_policy(**{'"5432"': '"5432:5439"'}))
    assert code == 0 and "behavior replay" in out and "ports 5432:5439 (5432 to 5439)" in " ".join(out.split())
    code, out = _run(_policy(**{'"10.20.0.0/16"': '"0.0.0.0/0"'}))
    assert code == 1 and "U_EGRESS_WILDCARD" in out and "Do not apply." in out


def test_a_failing_replay_says_behavior_not_checked(monkeypatch):
    def boom(ir, seed=None):
        raise ValueError("no sample for this shape")

    monkeypatch.setattr(cli, "traces_for", boom)
    code, out = _run(_policy())
    assert code == 0 and "behavior not checked: ValueError: no sample for this shape" in " ".join(out.split())
    assert "Safe to review and apply." in out


def test_a_policy_outside_the_sampler_grammar_is_read_back_but_not_replayed():
    two = _policy() + _policy().split("  kprobes:\n", 1)[1]
    code, out = _run(two)
    flat = " ".join(out.split())  # the console wraps long lines
    assert code == 0 and flat.count("Kill the process (SIGKILL)") == 2 and "behavior not checked" in flat
