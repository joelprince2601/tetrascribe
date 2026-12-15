"""Run the model card's transformers + PEFT snippet and check its answer with the verifier.

Used by .github/workflows/snippet.yml so the snippet people copy is known to work. The lines between the markers are the
model card snippet, verbatim apart from the prompt coming from the command line.

  python scripts/snippet_check.py "Alert on reads of /etc/shadow in pods labeled app=web."
"""
import sys
import time

prompt = sys.argv[1] if len(sys.argv) > 1 else "Alert on reads of /etc/shadow in pods labeled app=web."
t0 = time.time()
# --- snippet ---
from transformers import AutoModelForImageTextToText, AutoTokenizer
from peft import PeftModel

tok = AutoTokenizer.from_pretrained("JoelPrince26/tetrascribe-qwen3.5-4b")
base = AutoModelForImageTextToText.from_pretrained("Qwen/Qwen3.5-4B", dtype="auto", device_map="auto")
model = PeftModel.from_pretrained(base, "JoelPrince26/tetrascribe-qwen3.5-4b")
msgs = [{"role": "user", "content": prompt}]
enc = tok.apply_chat_template(msgs, add_generation_prompt=True, enable_thinking=False, return_tensors="pt", return_dict=True).to(model.device)
out = model.generate(**enc, max_new_tokens=700, do_sample=False)
text = tok.decode(out[0, enc["input_ids"].shape[1]:], skip_special_tokens=True)
# --- end snippet ---
print(text, flush=True)

lora = sum(1 for n, _ in model.named_modules() if n.endswith("lora_A.default"))
print(f"\nLoRA modules attached: {lora}; seconds: {time.time() - t0:.0f}")
if lora == 0:
    raise SystemExit("the adapter did not attach to any module")

from tetrascribe.verify import verify_text  # noqa: E402

r = verify_text(text)
print({"refusal": r.refusal, "syntax": r.syntax_ok, "schema": r.schema_ok, "catalog": r.catalog_ok, "lint": r.lint_ok,
       "findings": [e for v in r.errors.values() for e in v] + r.lint_findings})
if not (r.refusal or (r.syntax_ok and r.schema_ok and r.catalog_ok)):
    raise SystemExit("the snippet's answer did not pass the static verifier layers")
