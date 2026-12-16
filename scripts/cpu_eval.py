"""CPU evaluation with llama.cpp: no GPU needed.

Starts llama-server on a GGUF (optionally with a LoRA adapter converted to GGUF), waits until it is healthy, runs the
requested arms on the pre-registered subset (eval_sets/cpu_subset.json), then stops the server.

  python scripts/cpu_eval.py --gguf models/Qwen_Qwen3.5-4B-Q8_0.gguf --arms base_zero,base_fewshot
  python scripts/cpu_eval.py --gguf models/Qwen_Qwen3.5-4B-Q8_0.gguf --lora checkpoints/tuned-lora-f16.gguf --arms tuned
  # the mini arm: a LoRA on Qwen3.5-2B, stored next to the 4B arms so one report compares them
  python scripts/cpu_eval.py --gguf models/Qwen_Qwen3.5-2B-Q4_0.gguf --lora mini-lora-f16.gguf --arms tuned_mini \
      --model Qwen/Qwen3.5-2B --out-tag qwen3.5-4b
  # one repair round (scripts/eval_repair.py) on outputs that already exist, on the same server and shard
  python scripts/cpu_eval.py --gguf models/Qwen_Qwen3.5-4B-Q4_0.gguf --lora tetrascribe-v2-lora-f16.gguf --arms tuned_v2 \
      --stages repair --sets t3,t7 --subset ''

Stages: generate (run_eval, the default) and repair. The repair stage runs
  python scripts/eval_repair.py --outputs-dir <out-dir>/<tag> --arm ARM --sets S1,S2 --server http://127.0.0.1:PORT/v1 \
      [--shard K/N] --concurrency P --backend-note NOTE
which writes <out-dir>/<tag>/<ARM>_repair1/<set>.jsonl. With --repair-from, the arm's finished <set>.jsonl files are
first copied from that folder (searched recursively); they must be whole sets, merged from every runner's slice, because
eval_repair.py takes its own slice with --shard. A set whose file is missing or unfinished is left out of the repair and
named on stderr.

Environment: LLAMA_BIN = folder with llama-server(.exe). Threads default to the physical core count.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
STAGES = ("generate", "repair")


def model_tag(model: str) -> str:
    """outputs/<tag>/ from a base model id; the same rule as tetrascribe.eval.run_eval.model_tag."""
    return model.split("/")[-1].lower()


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


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser()
    ap.add_argument("--gguf", required=True)
    ap.add_argument("--lora", default=None)
    ap.add_argument("--arms", required=True)
    ap.add_argument("--model", default="Qwen/Qwen3.5-4B", help="base model id: decides outputs/<tag>/ unless --out-tag is set")
    ap.add_argument("--out-tag", default=None, help="store under outputs/<out-tag>/ (tuned_mini: qwen3.5-4b, next to the 4B arms)")
    ap.add_argument("--sets", default="t3,t4,t1,t2,t5,t6", help="order matters: T3 and T4 first")
    ap.add_argument("--subset", default=str(ROOT / "eval_sets" / "cpu_subset.json"), help="'' for the full test sets")
    ap.add_argument("--shard", default=None, help="K/N, passed to run_eval and eval_repair: this runner's slice of every set")
    ap.add_argument("--out-dir", default=None, help="passed to run_eval (default outputs/); relative paths are from the repo root")
    ap.add_argument("--stages", default="generate", help="comma list from: generate, repair (one round of scripts/eval_repair.py)")
    ap.add_argument("--repair-from", default=None, help="repair stage: folder to copy the arm's finished <set>.jsonl files from")
    ap.add_argument("--repair-script", default=str(ROOT / "scripts" / "eval_repair.py"))
    ap.add_argument("--parallel", type=int, default=4)
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--ctx", type=int, default=16384)
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--ubatch", type=int, default=64)
    ap.add_argument("--note", default=None, help="recorded in meta files, e.g. 'llama.cpp b13304, Q8_0'")
    args = ap.parse_args(argv)
    stages = [s.strip() for s in args.stages.split(",") if s.strip()]
    bad = [s for s in stages if s not in STAGES]
    if not stages or bad:
        ap.error(f"--stages: choose from {', '.join(STAGES)}")
    if "generate" in stages and "repair" in stages and args.shard:
        ap.error("--stages generate,repair with --shard: the repair needs whole sets; merge the slices, then run the repair stage")
    args.stages = stages
    return args


def server_cmd(exe: Path, args: argparse.Namespace) -> list[str]:
    cmd = [str(exe), "-m", args.gguf, "-c", str(args.ctx), "-np", str(args.parallel), "-t", str(args.threads),
           "--port", str(args.port), "--reasoning", "off", "--no-webui", "--temp", "0", "--top-k", "1", "--seed", "0",
           # hybrid (linear + full attention) models only reuse a cached prefix up to a context checkpoint, which llama.cpp
           # places one ubatch before the end of each prompt: a 64-token ubatch lets the shared few-shot prefix be reused
           "-ub", str(args.ubatch), "-cms", "32"]
    if args.lora:
        cmd += ["--lora", args.lora]
    return cmd


def out_root(args: argparse.Namespace) -> Path:
    """Where run_eval writes (it runs from the repo root, so a relative --out-dir is relative to it)."""
    if not args.out_dir:
        return ROOT / "outputs"
    p = Path(args.out_dir)
    return p if p.is_absolute() else ROOT / p


def tag_dir(args: argparse.Namespace) -> Path:
    return out_root(args) / (args.out_tag or model_tag(args.model))


def generate_cmd(arm: str, args: argparse.Namespace, url: str, note: str) -> list[str]:
    run = [sys.executable, "-m", "tetrascribe.eval.run_eval", "--arm", arm, "--model", args.model,
           "--backend", "openai", "--base-url", url + "/v1", "--api-model", "tetrascribe",
           "--sets", args.sets, "--concurrency", str(args.parallel), "--backend-note", note]
    if args.out_tag:
        run += ["--out-tag", args.out_tag]
    if args.subset:
        run += ["--subset", args.subset]
    if args.shard:
        run += ["--shard", args.shard]
    if args.out_dir:
        run += ["--out-dir", args.out_dir]
    return run


def _slice_of(meta: Path) -> str | None:
    """The shard a finished <set>.jsonl was generated as (run_eval records it; merge_shards sets it to null)."""
    if not meta.exists():
        return None
    return json.loads(meta.read_text(encoding="utf-8")).get("shard") or None


def stage_outputs(src: Path, dest: Path, arm: str, sets: list[str]) -> list[str]:
    """Copy the arm's finished <set>.jsonl files found under src into dest/<arm>/; return the sets that are there.

    The files must hold the arm's whole set, not one runner's slice: eval_repair.py takes its slice with --shard K/N by
    position among the items that have outputs, so a single slice would be cut again. Merge the slices first
    (scripts/merge_shards.py); a file whose meta names a shard is refused. A set with only <set>.partial.jsonl (a
    generation the job timeout stopped) is not repaired, and a set found twice under src is an error, not a guess.
    """
    target = dest / arm
    have = []
    for s in sets:
        if (target / f"{s}.jsonl").exists() and src.resolve() == dest.resolve():
            found = [target / f"{s}.jsonl"]
        else:
            found = sorted(p for p in src.rglob(f"{s}.jsonl") if p.parent.name == arm)
        if len(found) > 1:
            raise SystemExit(f"{arm} {s}: more than one {s}.jsonl under {src}: " + ", ".join(map(str, found)))
        if not found:
            partial = any(p.parent.name == arm for p in src.rglob(f"{s}.partial.jsonl"))
            print(f"[repair] {arm} {s}: " + ("unfinished (partial) set" if partial else "no outputs") + f" under {src}, not repaired",
                  file=sys.stderr)
            continue
        shard = _slice_of(found[0].with_name(f"{s}.meta.json"))
        if shard:
            raise SystemExit(f"{arm} {s}: {found[0]} is the slice of shard {shard}, not the whole set; "
                             "merge the slices with scripts/merge_shards.py and repair from the merged folder")
        if found[0].resolve() != (target / f"{s}.jsonl").resolve():
            target.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(found[0], target / f"{s}.jsonl")
            meta = found[0].with_name(f"{s}.meta.json")
            if meta.exists():
                shutil.copyfile(meta, target / f"{s}.meta.json")
        have.append(s)
    return have


def repair_cmd(arm: str, args: argparse.Namespace, url: str, sets: list[str], note: str | None = None) -> list[str]:
    cmd = [sys.executable, args.repair_script, "--outputs-dir", str(tag_dir(args)), "--arm", arm, "--sets", ",".join(sets),
           "--server", url + "/v1"]
    if args.shard:
        cmd += ["--shard", args.shard]
    cmd += ["--concurrency", str(args.parallel)]
    if note:
        cmd += ["--backend-note", note]
    return cmd


def run_repair(arm: str, args: argparse.Namespace, url: str, note: str | None = None) -> int:
    """One repair round for one arm on the running server. Returns the script's exit code (0 when nothing to repair)."""
    sets = [s.strip() for s in args.sets.split(",") if s.strip()]
    src = Path(args.repair_from) if args.repair_from else tag_dir(args)
    have = stage_outputs(src, tag_dir(args), arm, sets)
    if not have:
        print(f"[repair] {arm}: none of {','.join(sets)} has finished outputs, nothing to repair", file=sys.stderr)
        return 0
    return subprocess.call(repair_cmd(arm, args, url, have, note), cwd=ROOT)


def main(argv: list[str] | None = None) -> None:
    keep_awake()
    args = parse_args(argv)
    if "repair" in args.stages and not Path(args.repair_script).exists():
        raise SystemExit(f"repair stage: {args.repair_script} not found")
    bin_dir = Path(os.environ.get("LLAMA_BIN", ROOT.parent / "tools" / "llama.cpp" / "bin"))
    exe = bin_dir / ("llama-server.exe" if os.name == "nt" else "llama-server")
    cmd = server_cmd(exe, args)
    (ROOT / "outputs").mkdir(exist_ok=True)
    log = open(ROOT / "outputs" / f"llama_server_{int(time.time())}.log", "w", encoding="utf-8")
    print(" ".join(cmd), flush=True)
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    url = f"http://127.0.0.1:{args.port}"
    try:
        wait_healthy(url, proc)
        note = args.note or f"llama.cpp, {Path(args.gguf).name}" + (f" + LoRA {Path(args.lora).name}" if args.lora else "")
        for arm in args.arms.split(","):
            if "generate" in args.stages:
                rc = subprocess.call(generate_cmd(arm, args, url, note), cwd=ROOT)
                if rc != 0:
                    raise SystemExit(f"arm {arm} failed with code {rc}")
            if "repair" in args.stages:
                rc = run_repair(arm, args, url, note)
                if rc != 0:
                    raise SystemExit(f"repair of {arm} failed with code {rc}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()


if __name__ == "__main__":
    main()
