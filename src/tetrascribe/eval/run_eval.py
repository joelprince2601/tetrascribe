"""Generate outputs for an arm on the frozen eval sets. Greedy, max_new_tokens 700, same prompts for every arm.

  python -m tetrascribe.eval.run_eval --arm base_zero --model Qwen/Qwen3.5-4B --sets t1,t2,t3,t4,t5,t6
  python -m tetrascribe.eval.run_eval --arm tuned --model Qwen/Qwen3.5-4B --adapter checkpoints/autoscientist
  python -m tetrascribe.eval.run_eval --arm gold --sets t1      # writes gold outputs: sanity check for metrics
  # CPU route: llama-server (OpenAI compatible) with the base GGUF, and the LoRA as a GGUF adapter for the tuned arm
  python -m tetrascribe.eval.run_eval --arm base_zero --backend openai --base-url http://127.0.0.1:8080/v1 \
      --subset eval_sets/cpu_subset.json --concurrency 4 --backend-note "llama.cpp b13304, Q8_0"
  # frontier reference arm through the Adaption chat API (same prompts, same verifier)
  python -m tetrascribe.eval.run_eval --arm frontier_fewshot --backend adaption --api-model qwen3.5-397b-a17b --out-tag qwen3.5-4b
  # iteration 3: tuned_v3 is the 4B base with the iteration-3 LoRA; tuned_mini is a LoRA on Qwen3.5-2B, stored next to
  # the 4B arms (--out-tag qwen3.5-4b) so that one report compares them; its meta file records the 2B base
  python -m tetrascribe.eval.run_eval --arm tuned_mini --model Qwen/Qwen3.5-2B --out-tag qwen3.5-4b --backend openai
Writes are per item to <set>.partial.jsonl, so an interrupted run resumes where it stopped.
Outputs: outputs/<model_tag>/<arm>/<set>.jsonl with {"id", "prompt", "output", "gen_seconds"}.
model_tag is derived from the base model id, so numbers from different base models never mix.
The gold arm is model independent and goes to outputs/_reference/gold/.
T8 and T9 (iteration 3) are part of ALL_SETS only once their files exist in eval_sets/.
"""
from __future__ import annotations

import argparse
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from ..build import EVAL, ROOT, read_jsonl
from .prompts import build_prompt

OUT = ROOT / "outputs"
FROZEN_SETS = ("t1", "t2", "t3", "t4", "t5", "t6", "t7")
# iteration 3: T8 (blind, parts expressible, refusal, injection, hard) and T9 (eight new languages, T6's schema)
V3_SETS = ("t8", "t9")
ARMS = ("base_zero", "base_fewshot", "tuned", "tuned_v0", "tuned_v2", "tuned_v3", "tuned_v3b", "tuned_mini", "tuned_mini_b", "tuned_9b", "gold",
        "frontier_zero", "frontier_fewshot")


def available_sets(eval_dir: Path = EVAL) -> list[str]:
    """T1 to T7, then each iteration-3 set whose file exists, so nothing asks for a set before it is frozen."""
    return list(FROZEN_SETS) + [s for s in V3_SETS if (eval_dir / f"{s}.jsonl").exists()]


ALL_SETS = available_sets()


def model_tag(model: str) -> str:
    return model.split("/")[-1].lower()


def load_set(name: str, limit: int | None = None) -> list[dict]:
    p = EVAL / f"{name}.jsonl"
    if not p.exists():
        print(f"[skip] {p} not found")
        return []
    items = read_jsonl(p)
    return items[:limit] if limit else items


class HFGenerator:
    def __init__(self, model: str, adapter: str | None, dtype: str = "auto", load_4bit: bool = False):
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer

        tok_src = adapter if adapter and (Path(adapter) / "tokenizer_config.json").exists() else model
        self.tok = AutoTokenizer.from_pretrained(tok_src)
        self.tok.padding_side = "left"
        if self.tok.pad_token is None:
            self.tok.pad_token = self.tok.eos_token
        kw = {"torch_dtype": torch.bfloat16 if dtype == "bf16" else "auto", "device_map": "auto"}
        if load_4bit:
            from transformers import BitsAndBytesConfig

            kw["quantization_config"] = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_compute_dtype=torch.bfloat16)
        # Qwen3.5 checkpoints are image-text-to-text. AutoModelForCausalLM loads them as the text-only class, whose
        # module names (model.layers) do not match the adapter's (model.language_model.layers), so PEFT would leave
        # the LoRA weights at their initial values. Load the full class first; fall back for text-only models.
        from transformers import AutoModelForImageTextToText

        try:
            self.model = AutoModelForImageTextToText.from_pretrained(model, **kw)
        except (ValueError, KeyError):
            self.model = AutoModelForCausalLM.from_pretrained(model, **kw)
        if adapter:
            from peft import PeftModel

            self.model = PeftModel.from_pretrained(self.model, adapter)
        self.model.eval()
        self.torch = torch

    def chat(self, text: str) -> str:
        msgs = [{"role": "user", "content": text}]
        return self.tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True, enable_thinking=False)

    def generate(self, prompts: list[str], max_new_tokens: int) -> list[str]:
        enc = self.tok([self.chat(p) for p in prompts], return_tensors="pt", padding=True, add_special_tokens=False).to(self.model.device)
        with self.torch.no_grad():
            out = self.model.generate(**enc, max_new_tokens=max_new_tokens, do_sample=False, temperature=None, top_p=None,
                                      pad_token_id=self.tok.pad_token_id)
        gen = out[:, enc["input_ids"].shape[1]:]
        return [self.tok.decode(g, skip_special_tokens=True).strip() for g in gen]


class VLLMGenerator:
    def __init__(self, model: str, adapter: str | None):
        from vllm import LLM, SamplingParams
        from vllm.lora.request import LoRARequest

        self.llm = LLM(model=model, enable_lora=bool(adapter), max_lora_rank=64, max_model_len=4096)
        self.lora = LoRARequest("tuned", 1, adapter) if adapter else None
        self.sp = SamplingParams(temperature=0.0, max_tokens=700)

    def generate(self, prompts: list[str], max_new_tokens: int) -> list[str]:
        self.sp.max_tokens = max_new_tokens
        msgs = [[{"role": "user", "content": p}] for p in prompts]
        res = self.llm.chat(msgs, self.sp, lora_request=self.lora, chat_template_kwargs={"enable_thinking": False})
        return [r.outputs[0].text.strip() for r in res]


class OpenAIGenerator:
    """Any OpenAI-compatible /chat/completions server (llama-server, vLLM serve). Greedy, thinking off."""

    def __init__(self, base_url: str, api_model: str, api_key_env: str | None = None, timeout: float = 1800.0):
        import httpx

        key = os.environ.get(api_key_env, "") if api_key_env else ""
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        self.http = httpx.Client(base_url=base_url.rstrip("/"), headers=headers, timeout=timeout)
        self.api_model = api_model

    def one(self, prompt: str, max_new_tokens: int) -> str:
        body = {"model": self.api_model, "messages": [{"role": "user", "content": prompt}], "temperature": 0.0, "top_k": 1,
                "max_tokens": max_new_tokens, "chat_template_kwargs": {"enable_thinking": False}, "cache_prompt": True}
        for attempt in range(5):
            try:
                r = self.http.post("/chat/completions", json=body)
                r.raise_for_status()
                return (r.json()["choices"][0]["message"].get("content") or "").strip()
            except Exception:  # noqa: BLE001 - transient server errors: retry with backoff, then give up loudly
                if attempt == 4:
                    raise
                time.sleep(5 * (attempt + 1))
        return ""


class AdaptionChatGenerator:
    """Platform models served by the Adaption chat API (a frontier reference arm; fine-tunes are not served there)."""

    def __init__(self, api_model: str, reasoning_effort: str | None = None):
        from dotenv import load_dotenv
        from adaption import Adaption

        load_dotenv(ROOT / ".env")
        self.client = Adaption()
        self.api_model = api_model
        self.reasoning_effort = reasoning_effort

    def one(self, prompt: str, max_new_tokens: int) -> str:
        kw = {"reasoning_effort": self.reasoning_effort} if self.reasoning_effort else {}
        last = None
        for attempt in range(6):
            try:
                r = self.client.chat.completions.create(model=self.api_model, messages=[{"role": "user", "content": prompt}],
                                                        temperature=0.0, max_tokens=max_new_tokens, **kw)
                return (r.choices[0].message.content or "").strip()
            except Exception as e:  # noqa: BLE001 - 5xx and 429 from the platform: back off and retry
                last = e
                time.sleep(min(120, 10 * 2 ** attempt))
        # still failing: record it explicitly (scored as a wrong answer for this arm, and counted in the report)
        return f"# API_ERROR: {type(last).__name__}"


def shard_items(items: list[dict], shard: str | None) -> list[dict]:
    """Deterministic split for parallel runners: item i goes to shard i mod N. The union of all N shards is the full list."""
    if not shard:
        return items
    k, n = (int(x) for x in shard.split("/"))
    if not 0 <= k < n:
        raise SystemExit(f"bad --shard {shard}: need 0 <= K < N")
    return [it for i, it in enumerate(items) if i % n == k]


def load_subset(path: str | None) -> dict[str, set[str]] | None:
    if not path:
        return None
    d = json.loads(Path(path).read_text())
    return {k: set(v) for k, v in d["ids"].items()}


def run_set(gen, arm: str, items: list[dict], out_path: Path, batch_size: int, concurrency: int, max_new_tokens: int) -> list[dict]:
    """Generate for every item, appending each result to <set>.partial.jsonl; resume from it if present."""
    part = out_path.with_name(out_path.stem + ".partial.jsonl")
    want = {it["id"] for it in items}
    done: dict[str, dict] = {}
    if out_path.exists():  # a finished set from an earlier session: keep its rows, generate only what is missing
        done.update({r["id"]: r for r in read_jsonl(out_path) if r["id"] in want})
    if part.exists():
        done.update({r["id"]: r for r in read_jsonl(part) if r["id"] in want})
    if len(done) == len(want) and not part.exists():
        return [done[it["id"]] for it in items]
    todo = [it for it in items if it["id"] not in done]
    lock = threading.Lock()
    n_total = len(items)

    def record(fh, it: dict, out: str, secs: float) -> None:
        row = {"id": it["id"], "prompt": it["prompt"], "output": out, "gen_seconds": round(secs, 3)}
        with lock:
            done[it["id"]] = row
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            fh.flush()
            print(f"{arm} {out_path.stem}: {len(done)}/{n_total}", flush=True)

    with part.open("a", encoding="utf-8") as fh:
        if gen is None:
            for it in todo:
                record(fh, it, it["gold_yaml"], 0.0)
        elif hasattr(gen, "one"):
            def work(it: dict) -> tuple[dict, str, float]:
                t0 = time.time()
                out = gen.one(build_prompt(arm, it["prompt"]), max_new_tokens)
                return it, out, time.time() - t0

            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                for fut in as_completed([pool.submit(work, it) for it in todo]):
                    record(fh, *fut.result())
        else:
            for i in range(0, len(todo), batch_size):
                batch = todo[i : i + batch_size]
                t0 = time.time()
                outs = gen.generate([build_prompt(arm, it["prompt"]) for it in batch], max_new_tokens)
                dt = (time.time() - t0) / len(batch)
                for it, o in zip(batch, outs):
                    record(fh, it, o, dt)
    rows = [done[it["id"]] for it in items]
    with out_path.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    part.unlink()
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arm", required=True, choices=list(ARMS))
    ap.add_argument("--model", default="Qwen/Qwen3.5-4B")
    ap.add_argument("--adapter", default=None)
    ap.add_argument("--sets", default=",".join(ALL_SETS))
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--batch-size", type=int, default=8)
    ap.add_argument("--max-new-tokens", type=int, default=700)
    ap.add_argument("--backend", choices=["hf", "vllm", "openai", "adaption"], default="hf")
    ap.add_argument("--base-url", default="http://127.0.0.1:8080/v1", help="openai backend: server URL")
    ap.add_argument("--api-model", default=None, help="openai/adaption backend: model name sent to the server")
    ap.add_argument("--api-key-env", default=None, help="openai backend: env var holding a bearer token, if any")
    ap.add_argument("--reasoning-effort", default=None, help="adaption backend: reasoning level, if the model has one")
    ap.add_argument("--concurrency", type=int, default=4, help="openai/adaption backend: parallel requests")
    ap.add_argument("--subset", default=None, help="JSON with {ids: {set: [id, ...]}}: evaluate only these items")
    ap.add_argument("--out-tag", default=None, help="store under outputs/<out-tag>/ instead of the --model tag")
    ap.add_argument("--backend-note", default=None, help="free text recorded in the meta file (quantization, server build)")
    ap.add_argument("--load-4bit", action="store_true")
    ap.add_argument("--out-dir", default=str(OUT))
    ap.add_argument("--shard", default=None, help="K/N: run only items whose position (after --subset) is K mod N")
    args = ap.parse_args()

    gen = None
    if args.arm != "gold":
        if args.backend == "vllm":
            gen = VLLMGenerator(args.model, args.adapter)
        elif args.backend == "openai":
            gen = OpenAIGenerator(args.base_url, args.api_model or args.model, args.api_key_env)
        elif args.backend == "adaption":
            gen = AdaptionChatGenerator(args.api_model or args.model, args.reasoning_effort)
        else:
            gen = HFGenerator(args.model, args.adapter, load_4bit=args.load_4bit)
    subset = load_subset(args.subset)
    for s in args.sets.split(","):
        items = load_set(s, args.limit)
        if subset is not None:
            items = [it for it in items if it["id"] in subset.get(s, set())]
        items = shard_items(items, args.shard)
        if not items:
            continue
        tag = "_reference" if args.arm == "gold" else (args.out_tag or model_tag(args.model))
        out_path = Path(args.out_dir) / tag / args.arm / f"{s}.jsonl"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        t0 = time.time()
        rows = run_set(gen, args.arm, items, out_path, args.batch_size, args.concurrency, args.max_new_tokens)
        meta = {"arm": args.arm, "model_tag": tag, "model": args.model, "api_model": args.api_model, "adapter": args.adapter,
                "set": s, "n": len(rows), "subset": args.subset, "shard": args.shard, "decoding": {"greedy": True, "max_new_tokens": args.max_new_tokens},
                "thinking": False, "backend": args.backend, "backend_note": args.backend_note,
                "wall_seconds_this_session": round(time.time() - t0, 1)}
        (out_path.parent / f"{s}.meta.json").write_text(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
