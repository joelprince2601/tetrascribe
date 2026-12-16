"""Stage the live demo Space (space/) into a clean folder; upload it to Hugging Face only with --push.

  python scripts/build_live_space.py                         # stage into a new temporary folder and print its path
  python scripts/build_live_space.py --out build/live --ref <commit>
  python scripts/build_live_space.py --ref HEAD --push       # stage, then upload to JoelPrince26/tetrascribe-live

--ref is the commit of github.com/joelprince2601/tetrascribe that the image installs the tetrascribe package from
(default main). HEAD means the local commit, which must already be on GitHub. Pin a commit for a push: with "main",
a rebuild can pick up different verifier code than the one you tested.

Staging copies only the files the Space needs, with LF line endings (a CRLF start.sh does not run in the container),
and stops if a text file has a long dash, if the README front matter is not a Docker Space on port 7860, or if the
Dockerfile has no TETRASCRIBE_REF argument to pin. --push goes through scripts/publish.py (secret scan, then upload).
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPACE = ROOT / "space"
LIVE_SPACE = "JoelPrince26/tetrascribe-live"
FILES = ["Dockerfile", "README.md", "app.py", "boot.py", "requirements.txt", "start.sh",
         "static/index.html", "static/app.js", "static/app.css"]
REF_LINE = re.compile(r"^ARG TETRASCRIBE_REF=.*$", re.M)


def resolve_ref(ref: str) -> str:
    if ref != "HEAD":
        return ref
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def stage(out: Path, ref: str = "main") -> Path:
    """Copy the Space's files into `out` (which must not exist yet or be empty), pinned to `ref`. Returns `out`."""
    if not re.fullmatch(r"[A-Za-z0-9._/-]{1,100}", ref) or ".." in ref:
        raise SystemExit(f"--ref {ref!r} is not a branch, tag or commit name")
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise SystemExit(f"{out} is not empty")
    for rel in FILES:
        src = SPACE / rel
        if not src.is_file():
            raise SystemExit(f"missing {src}")
        text = src.read_text(encoding="utf-8").replace("\r\n", "\n")
        if "\u2014" in text or "\u2013" in text:
            raise SystemExit(f"{rel} has an em or en dash; use a comma, colon or parentheses")
        if rel == "Dockerfile":
            if not REF_LINE.search(text):
                raise SystemExit("Dockerfile has no 'ARG TETRASCRIBE_REF=' line to pin")
            text = REF_LINE.sub(f"ARG TETRASCRIBE_REF={ref}", text)
        if rel == "README.md":
            parts = text.split("---", 2)
            front = parts[1] if len(parts) == 3 and not parts[0].strip() else ""
            if not re.search(r"^sdk: docker$", front, re.M) or not re.search(r"^app_port: 7860$", front, re.M):
                raise SystemExit("README.md front matter must say sdk: docker and app_port: 7860")
        dst = out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(text.encode("utf-8"))
    return out


def push(folder: Path) -> None:
    sys.path.insert(0, str(ROOT / "scripts"))
    import publish  # loads .env; tokens are never printed

    files = {p.relative_to(folder).as_posix(): p for p in sorted(folder.rglob("*")) if p.is_file()}
    publish.hf_upload(LIVE_SPACE, "space", files, "TetraScribe live demo", space_sdk="docker")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=None, help="folder to stage into (default: a new temporary folder)")
    ap.add_argument("--ref", default="main", help="tetrascribe commit, tag or branch the image installs; HEAD = local commit")
    ap.add_argument("--push", action="store_true", help=f"upload the staged folder to the Space {LIVE_SPACE}")
    a = ap.parse_args(argv)
    out = Path(a.out) if a.out else Path(tempfile.mkdtemp(prefix="tetrascribe_live_"))
    ref = resolve_ref(a.ref)
    stage(out, ref)
    print(f"staged {len(FILES)} files in {out} (tetrascribe package at {ref})")
    if a.push:
        push(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
