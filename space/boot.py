"""Container boot for the TetraScribe live Space: fetch and check the model files, then run llama-server on localhost.

start.sh runs this in the background while the web app already answers. Progress goes to a small JSON file (BOOT_STATE)
that app.py reads for /api/health. If llama-server exits, it is started again, at most MAX_RESTARTS times.

Everything is set by environment variables; the defaults are the Space's:
  MODEL_DIR                     where downloads go (~/models)
  BASE_REPO, BASE_FILE, BASE_REVISION, BASE_SHA256
                                the Q4_0 base GGUF, pinned to the checksum the CPU evaluation uses
  LORA_REPO, LORA_FILE, LORA_REVISION, LORA_SHA256
                                the TetraScribe LoRA as a GGUF adapter (LORA_SHA256 empty: checksum shown, not checked)
  BASE_PATH, LORA_PATH          use these local files instead of downloading (checksums are still checked)
  LLAMA_SERVER                  path of the llama-server binary
  LLAMA_PORT                    localhost port of llama-server (8081)
  LLAMA_THREADS                 CPU threads (default: the CPUs this container may use, read from the cgroup quota)
  LLAMA_CTX                     context size in tokens (8192)
  BOOT_STATE                    state file for the app
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

# The same files and build as .github/workflows/eval.yml. The revisions are the commits these checksums were read at.
DEFAULTS = {
    "BASE_REPO": "bartowski/Qwen_Qwen3.5-4B-GGUF",
    "BASE_FILE": "Qwen_Qwen3.5-4B-Q4_0.gguf",
    "BASE_REVISION": "4168f45a16a1290d65a4ec0fa312ae917a4c15d6",
    "BASE_SHA256": "3e977de32dfb9377ff827f210091cce5d3c05c7b0f0b9b0c8005df7c0677a49b",
    "LORA_REPO": "JoelPrince26/tetrascribe-qwen3.5-4b",
    "LORA_FILE": "gguf/tetrascribe-lora-f16.gguf",
    "LORA_REVISION": "55aae7c690af3f2be5690ba36bda648ef285e2bd",
    "LORA_SHA256": "38974276e529ddf7189d56e7b8c33569080c3e72938b997b59ef86b5f144851a",
    "LLAMA_SERVER": "/opt/llama/llama-server",
    "LLAMA_PORT": "8081",
    "LLAMA_CTX": "8192",
    "BOOT_STATE": "/tmp/tetrascribe_boot.json",
}
MAX_RESTARTS = 3


def env(name: str) -> str:
    return os.environ.get(name, DEFAULTS.get(name, ""))


def write_state(phase: str, detail: str = "", **extra: object) -> None:
    """Replace the state file in one step, so the app never reads half of it."""
    path = Path(env("BOOT_STATE"))
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({"phase": phase, "detail": detail, "time": time.time(), **extra}), encoding="utf-8")
    os.replace(tmp, path)
    print(f"[boot] {phase}: {detail}", flush=True)


def sha256_file(path: Path, chunk: int = 1 << 24) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


class ChecksumError(Exception):
    pass


def fetch(prefix: str, download: Callable[..., str] | None = None) -> dict[str, str]:
    """Download (or take from <prefix>_PATH) one model file and check its sha256. Returns what was served."""
    local = os.environ.get(f"{prefix}_PATH")
    repo, name, rev, want = env(f"{prefix}_REPO"), env(f"{prefix}_FILE"), env(f"{prefix}_REVISION"), env(f"{prefix}_SHA256").lower()
    if local:
        path = Path(local)
        if not path.is_file():
            raise FileNotFoundError(f"{prefix}_PATH={local} does not exist")
        source = f"local file {path.name}"
    else:
        if download is None:
            from huggingface_hub import hf_hub_download as download
        write_state("downloading", f"{repo}/{name}")
        path = Path(download(repo_id=repo, filename=name, revision=rev or None, local_dir=env("MODEL_DIR") or str(Path.home() / "models")))
        source = f"{repo}/{name}@{rev or 'main'}"
    write_state("verifying", f"sha256 of {path.name}")
    got = sha256_file(path)
    if want and got != want:
        if not local:
            path.unlink(missing_ok=True)  # a bad download must not be picked up by the next start
        raise ChecksumError(f"{path.name}: sha256 {got} does not match the pinned {want}")
    return {"path": str(path), "source": source, "sha256": got, "checked": bool(want)}


def cpu_threads(cgroup_root: str = "/sys/fs/cgroup") -> int:
    """CPUs this container may use. os.cpu_count() reports the host's CPUs, not a container's CPU quota."""
    if os.environ.get("LLAMA_THREADS"):
        return max(1, int(os.environ["LLAMA_THREADS"]))
    quota = None
    root = Path(cgroup_root)
    try:  # cgroup v2: "max 100000" or "200000 100000"
        q, p = (root / "cpu.max").read_text().split()[:2]
        if q != "max":
            quota = int(q) / int(p)
    except (OSError, ValueError):
        try:  # cgroup v1
            q = int((root / "cpu" / "cpu.cfs_quota_us").read_text())
            p = int((root / "cpu" / "cpu.cfs_period_us").read_text())
            if q > 0 and p > 0:
                quota = q / p
        except (OSError, ValueError):
            pass
    try:
        visible = len(os.sched_getaffinity(0))
    except AttributeError:  # not on Linux
        visible = os.cpu_count() or 1
    return max(1, min(visible, math.ceil(quota))) if quota else visible


def llama_command(server: str, base: str, lora: str, port: int, threads: int, ctx: int) -> list[str]:
    """The server flags of scripts/cpu_eval.py (greedy, thinking off, 64-token ubatch, checkpoint spacing 32), with one
    slot so requests run one at a time, and bound to localhost so only the app can reach it."""
    return [server, "-m", base, "--lora", lora, "--host", "127.0.0.1", "--port", str(port),
            "-c", str(ctx), "-np", "1", "-t", str(threads),
            "--reasoning", "off", "--no-webui", "--temp", "0", "--top-k", "1", "--seed", "0",
            "-ub", "64", "-cms", "32"]


def main() -> int:
    try:
        base = fetch("BASE")
        lora = fetch("LORA")
    except Exception as e:  # noqa: BLE001 - reported to the app, which shows it on the page
        write_state("failed", f"{type(e).__name__}: {e}")
        return 1
    threads = cpu_threads()
    cmd = llama_command(env("LLAMA_SERVER"), base["path"], lora["path"], int(env("LLAMA_PORT")), threads, int(env("LLAMA_CTX")))
    info = {"base": base, "lora": lora, "threads": threads, "llama_build": os.environ.get("LLAMA_BUILD", ""),
            "command": " ".join(Path(c).name if c in (base["path"], lora["path"], cmd[0]) else c for c in cmd)}
    for attempt in range(MAX_RESTARTS + 1):
        write_state("starting", f"llama-server on {threads} threads" + (f", restart {attempt}" if attempt else ""), **info)
        proc = subprocess.Popen(cmd, stdout=sys.stdout, stderr=sys.stderr)
        write_state("running", f"llama-server pid {proc.pid}", **info)
        code = proc.wait()
        write_state("failed" if attempt == MAX_RESTARTS else "restarting", f"llama-server exited with code {code}", **info)
        time.sleep(5)
    return 1


if __name__ == "__main__":
    sys.exit(main())
