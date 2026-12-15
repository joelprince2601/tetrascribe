"""Generate outputs for an arm on the frozen eval sets. Greedy, max_new_tokens 700, same prompts for every arm.

  python -m tetrascribe.eval.run_eval --arm base_zero --model Qwen/Qwen3.5-4B --sets t1,t2,t3,t4,t5,t6
  python -m tetrascribe.eval.run_eval --arm tuned --model Qwen/Qwen3.5-4B --adapter checkpoints/autoscientist
  python -m tetrascribe.eval.run_eval --arm gold --sets t1      # writes gold outputs: sanity check for metrics
Outputs: outputs/<model_tag>/<arm>/<set>.jsonl with {"id", "prompt", "output", "gen_seconds"}.
model_tag is derived from the base model id, so numbers from different base models never mix.
The gold arm is model independent and goes to outputs/_reference/gold/.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from ..build import EVAL, ROOT, read_jsonl
from .prompts import build_prompt

OUT = ROOT / "outputs"
ALL_SETS = ["t1", "t2", "t3", "t4", "t5", "t6"]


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
        try:
            self.model = AutoModelForCausalLM.from_pretrained(model, **kw)
        except (ValueError, KeyError):
            from transformers import AutoModelForImageTextToText

            self.model = AutoModelForImageTextToText.from_pretrained(model, **kw)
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


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arm", required=True, choices=["base_zero", "base_fewshot", "tuned", "tuned_v0", "gold"])
    ap.add_argument("--model", default="Qwen/Qwen3.5-4B")
    ap.add_argument("--adapter", default=None)
    ap.add_argument("--sets", default=",".join(ALL_SETS))
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--batch-size", type=int, default=8)
    ap.add_argument("--max-new-tokens", type=int, default=700)
    ap.add_argument("--backend", choices=["hf", "vllm"], default="hf")
    ap.add_argument("--load-4bit", action="store_true")
    ap.add_argument("--out-dir", default=str(OUT))
    args = ap.parse_args()

    gen = None
    if args.arm != "gold":
        gen = VLLMGenerator(args.model, args.adapter) if args.backend == "vllm" else HFGenerator(args.model, args.adapter, load_4bit=args.load_4bit)
    for s in args.sets.split(","):
        items = load_set(s, args.limit)
        if not items:
            continue
        tag = "_reference" if args.arm == "gold" else model_tag(args.model)
        out_path = Path(args.out_dir) / tag / args.arm / f"{s}.jsonl"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        rows = []
        for i in range(0, len(items), args.batch_size):
            batch = items[i : i + args.batch_size]
            prompts = [build_prompt(args.arm, it["prompt"]) for it in batch]
            t0 = time.time()
            outs = [it["gold_yaml"] for it in batch] if gen is None else gen.generate(prompts, args.max_new_tokens)
            dt = (time.time() - t0) / len(batch)
            rows += [{"id": it["id"], "prompt": it["prompt"], "output": o, "gen_seconds": round(dt, 3)} for it, o in zip(batch, outs)]
            print(f"{args.arm} {s}: {min(i + args.batch_size, len(items))}/{len(items)}", flush=True)
        with out_path.open("w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        meta = {"arm": args.arm, "model_tag": tag, "model": args.model, "adapter": args.adapter, "set": s, "n": len(rows),
                "decoding": {"greedy": True, "max_new_tokens": args.max_new_tokens}, "backend": args.backend}
        (out_path.parent / f"{s}.meta.json").write_text(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
