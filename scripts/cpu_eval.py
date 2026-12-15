"""CPU evaluation with llama.cpp: no GPU needed.

Starts llama-server on a GGUF (optionally with a LoRA adapter converted to GGUF), waits until it is healthy, runs the
requested arms on the pre-registered subset (eval_sets/cpu_subset.json), then stops the server.

  python scripts/cpu_eval.py --gguf models/Qwen_Qwen3.5-4B-Q8_0.gguf --arms base_zero,base_fewshot
  python scripts/cpu_eval.py --gguf models/Qwen_Qwen3.5-4B-Q8_0.gguf --lora checkpoints/tuned-lora-f16.gguf --arms tuned

Environment: LLAMA_BIN = folder with llama-server(.exe). Threads default to the physical core count.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]


def wait_healthy(url: str, proc: subprocess.Popen, timeout: float = 900) -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        if proc.poll() is not None:
            raise SystemExit(f"llama-server exited with code {proc.returncode}")
        try:
            if httpx.get(url + "/health", timeout=5).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(3)
    raise SystemExit("llama-server did not become healthy")


def keep_awake() -> None:
    """Windows: ask the OS not to idle-sleep while this process runs (no setting is changed)."""
    if os.name == "nt":
        import ctypes

        ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001)  # ES_CONTINUOUS | ES_SYSTEM_REQUIRED


def main() -> None:
    keep_awake()
    ap = argparse.ArgumentParser()
    ap.add_argument("--gguf", required=True)
    ap.add_argument("--lora", default=None)
    ap.add_argument("--arms", required=True)
    ap.add_argument("--model", default="Qwen/Qwen3.5-4B", help="base model id: decides outputs/<tag>/")
    ap.add_argument("--sets", default="t3,t4,t1,t2,t5,t6", help="order matters: T3 and T4 first")
    ap.add_argument("--subset", default=str(ROOT / "eval_sets" / "cpu_subset.json"), help="'' for the full test sets")
    ap.add_argument("--shard", default=None, help="K/N, passed to run_eval: this runner's slice of every set")
    ap.add_argument("--out-dir", default=None, help="passed to run_eval (default outputs/)")
    ap.add_argument("--parallel", type=int, default=4)
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--ctx", type=int, default=16384)
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--ubatch", type=int, default=64)
    ap.add_argument("--note", default=None, help="recorded in meta files, e.g. 'llama.cpp b13304, Q8_0'")
    args = ap.parse_args()

    bin_dir = Path(os.environ.get("LLAMA_BIN", ROOT.parent / "tools" / "llama.cpp" / "bin"))
    exe = bin_dir / ("llama-server.exe" if os.name == "nt" else "llama-server")
    cmd = [str(exe), "-m", args.gguf, "-c", str(args.ctx), "-np", str(args.parallel), "-t", str(args.threads),
           "--port", str(args.port), "--reasoning", "off", "--no-webui", "--temp", "0", "--top-k", "1", "--seed", "0",
           # hybrid (linear + full attention) models only reuse a cached prefix up to a context checkpoint, which llama.cpp
           # places one ubatch before the end of each prompt: a 64-token ubatch lets the shared few-shot prefix be reused
           "-ub", str(args.ubatch), "-cms", "32"]
    if args.lora:
        cmd += ["--lora", args.lora]
    (ROOT / "outputs").mkdir(exist_ok=True)
    log = open(ROOT / "outputs" / f"llama_server_{int(time.time())}.log", "w", encoding="utf-8")
    print(" ".join(cmd), flush=True)
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    url = f"http://127.0.0.1:{args.port}"
    try:
        wait_healthy(url, proc)
        note = args.note or f"llama.cpp, {Path(args.gguf).name}" + (f" + LoRA {Path(args.lora).name}" if args.lora else "")
        for arm in args.arms.split(","):
            run = [sys.executable, "-m", "tetrascribe.eval.run_eval", "--arm", arm, "--model", args.model,
                   "--backend", "openai", "--base-url", url + "/v1", "--api-model", "tetrascribe",
                   "--sets", args.sets, "--concurrency", str(args.parallel), "--backend-note", note]
            if args.subset:
                run += ["--subset", args.subset]
            if args.shard:
                run += ["--shard", args.shard]
            if args.out_dir:
                run += ["--out-dir", args.out_dir]
            rc = subprocess.call(run, cwd=ROOT)
            if rc != 0:
                raise SystemExit(f"arm {arm} failed with code {rc}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()


if __name__ == "__main__":
    main()
