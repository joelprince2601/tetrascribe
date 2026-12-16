"""Build the single GGUF that docs/run.html runs in the browser: a base GGUF with a LoRA merged in, then quantized.

  python scripts/build_browser_model.py \
      --base D:/hackathon/tools/models/Qwen_Qwen3.5-2B-Q8_0.gguf \
      --lora D:/hackathon/tools/models/tetrascribe-2b-pilot-lora-f16.gguf \
      --out  D:/hackathon/tools/models/browser/tetrascribe-mini-q4_0.gguf \
      [--type Q4_0] [--llama-bin D:/hackathon/tools/llama.cpp/bin] [--gguf-py D:/hackathon/tools/llama.cpp/src/gguf-py] \
      [--app-js docs/run/app.js]

Why a merge here and not llama-export-lora: the llama.cpp b13304 Windows release has no llama-export-lora binary (its
source is in tools/export-lora, but this machine has no C++ compiler). merge() below does what export-lora.cpp does,
step for step: every base tensor that has <name>.lora_a and <name>.lora_b in the adapter is dequantized to F32,
gets scale * (B @ A) added (scale = adapter.lora.alpha / rank, or 1 with no alpha), and is written as F16 (F32 and BF16
tensors keep their type); every other tensor is copied byte for byte; all metadata is copied and general.file_type is
set to MOSTLY_F16. It uses gguf-py from the same llama.cpp source tree, so tensor names and layouts are llama.cpp's.

Two departures, both metadata only: the base's quantize.imatrix.* keys are dropped (they describe how the base was
quantized, not this file), and tetrascribe.build records the base and adapter file names and sha256.

Then llama-quantize (with --allow-requantize, because the untouched base tensors are Q8_0) writes the final file. If
Q4_0 fails, Q4_K_M is tried. The script stops if the result is 2 GiB or larger (a browser ArrayBuffer limit), prints
its size and sha256, writes <out>.json next to it, and with --app-js rewrites MODEL_SHA256 and MODEL_BYTES there.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_BIN = Path("D:/hackathon/tools/llama.cpp/bin")
DEFAULT_GGUF_PY = Path("D:/hackathon/tools/llama.cpp/src/gguf-py")
BROWSER_LIMIT = 2**31  # bytes; one ArrayBuffer in Chrome holds less than this
DROP_KEYS = ("quantize.imatrix.",)


def sha256(path: Path, chunk: int = 1 << 24) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(chunk):
            h.update(block)
    return h.hexdigest()


def load_gguf(gguf_py: Path):
    if str(gguf_py) not in sys.path:
        sys.path.insert(0, str(gguf_py))
    import gguf  # noqa: PLC0415 - gguf-py lives in the llama.cpp source tree, not in this project's environment

    return gguf


def merge(base: Path, lora: Path, out: Path, gguf_py: Path, scale: float = 1.0, log=print) -> dict:
    """export-lora.cpp's run_merge(), in numpy. Returns counts for the report."""
    import numpy as np

    gguf = load_gguf(gguf_py)
    GT = gguf.GGMLQuantizationType
    rb, ra = gguf.GGUFReader(base), gguf.GGUFReader(lora)

    def field(reader, key):
        f = reader.fields.get(key)
        return None if f is None else f.contents()

    if field(ra, "general.type") != "adapter" or field(ra, "adapter.type") != "lora":
        raise SystemExit(f"{lora} is not a LoRA adapter GGUF (general.type={field(ra, 'general.type')!r})")
    arch_b, arch_a = field(rb, "general.architecture"), field(ra, "general.architecture")
    if arch_b != arch_a:
        raise SystemExit(f"architecture mismatch: base {arch_b}, adapter {arch_a}")
    alpha = float(field(ra, "adapter.lora.alpha") or 0.0)
    ad = {t.name: t for t in ra.tensors}
    base_names = {t.name for t in rb.tensors}
    stray = sorted({n.rsplit(".lora_", 1)[0] for n in ad} - base_names)
    if stray:
        raise SystemExit(f"adapter tensors with no base tensor: {stray[:5]}")

    w = gguf.GGUFWriter(out, arch_b)
    for f in rb.fields.values():
        if f.name == gguf.Keys.General.ARCHITECTURE or f.name.startswith("GGUF.") or f.name.startswith(DROP_KEYS):
            continue
        if f.name == gguf.Keys.General.FILE_TYPE:
            continue
        vt = f.types[0]
        sub = f.types[-1] if vt == gguf.GGUFValueType.ARRAY else None
        w.add_key_value(f.name, f.contents(), vt, sub_type=sub)
    w.add_file_type(gguf.LlamaFileType.MOSTLY_F16)  # export-lora: "output is forced to f16 for now"
    w.add_string("tetrascribe.build", json.dumps({"base": base.name, "base_sha256": sha256(base), "lora": lora.name,
                                                  "lora_sha256": sha256(lora), "lora_alpha": alpha, "lora_scale": scale,
                                                  "merge": "scripts/build_browser_model.py (export-lora semantics)"}))

    plan = []  # (reader tensor, merged?, out dtype)
    for t in rb.tensors:
        has_a, has_b = f"{t.name}.lora_a" in ad, f"{t.name}.lora_b" in ad
        if has_a != has_b:
            raise SystemExit(f"tensor {t.name} missing either lora_a or lora_b")
        if not has_a:
            plan.append((t, False, None))
            w.add_tensor_info(t.name, t.data.shape, t.data.dtype, t.data.nbytes, t.tensor_type)
            continue
        out_type = t.tensor_type if t.tensor_type in (GT.F32, GT.BF16) else GT.F16
        if out_type == GT.BF16:
            raise SystemExit(f"{t.name}: BF16 base tensors are not handled by this script")
        shape = tuple(int(x) for x in reversed(t.shape))  # numpy order: (rows, cols) = (ne1, ne0)
        dt = np.float32 if out_type == GT.F32 else np.float16
        plan.append((t, True, dt))
        w.add_tensor_info(t.name, shape, np.dtype(dt), int(np.prod(shape)) * np.dtype(dt).itemsize, out_type)

    w.write_header_to_file()
    w.write_kv_data_to_file()
    w.write_ti_data_to_file()
    n_merged, used_scale = 0, None
    t0 = time.time()
    for t, merged, dt in plan:
        if not merged:
            w.write_tensor_data(t.data, tensor_endianess=rb.endianess)
            continue
        a, b = ad[f"{t.name}.lora_a"], ad[f"{t.name}.lora_b"]
        if a.tensor_type not in (GT.F16, GT.F32, GT.BF16) or b.tensor_type not in (GT.F16, GT.F32, GT.BF16):
            raise SystemExit(f"{t.name}: quantized LoRA tensors are not supported (export-lora refuses them too)")
        A = np.asarray(gguf.quants.dequantize(a.data, a.tensor_type), dtype=np.float32)  # (rank, n_in)
        B = np.asarray(gguf.quants.dequantize(b.data, b.tensor_type), dtype=np.float32)  # (n_out, rank)
        W = np.asarray(gguf.quants.dequantize(t.data, t.tensor_type), dtype=np.float32)  # (n_out, n_in)
        rank = B.shape[1]
        if A.shape[0] != rank or W.shape != (B.shape[0], A.shape[1]):
            raise SystemExit(f"{t.name}: shapes do not line up: W {W.shape}, A {A.shape}, B {B.shape}")
        s = scale * alpha / rank if alpha else scale
        used_scale = s
        cur = (B @ A) * np.float32(s) + W  # ggml_add(ggml_scale(delta, s), base), in F32
        w.write_tensor_data(cur.astype(dt))
        n_merged += 1
    w.close()
    if not n_merged:
        raise SystemExit("no base tensor matched the adapter: nothing was merged")
    log(f"merged {n_merged} tensors (alpha {alpha:g}, scale {used_scale:g}) in {time.time() - t0:.0f} s; copied {len(plan) - n_merged}")
    return {"merged_tensors": n_merged, "copied_tensors": len(plan) - n_merged, "alpha": alpha, "applied_scale": used_scale}


def quantize(src: Path, dst: Path, qtype: str, llama_bin: Path, threads: int, log=print) -> None:
    exe = llama_bin / ("llama-quantize.exe" if sys.platform == "win32" else "llama-quantize")
    cmd = [str(exe), "--allow-requantize", str(src), str(dst), qtype, str(threads)]
    log("$ " + " ".join(cmd))
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    tail = "\n".join((r.stdout + r.stderr).strip().splitlines()[-6:])
    if r.returncode != 0 or not dst.exists():
        raise RuntimeError(f"llama-quantize {qtype} failed (exit {r.returncode}):\n{tail}")
    log(tail)


def update_app_js(app_js: Path, digest: str, size: int) -> list[str]:
    text = app_js.read_text(encoding="utf-8")
    changes = []
    for name, value in (("MODEL_SHA256", f'"{digest}"'), ("MODEL_BYTES", str(size))):
        pat = re.compile(rf"^((?:export )?const {name} = )([^;]*)(;.*)$", re.M)
        if not pat.search(text):
            raise SystemExit(f"{app_js}: no line 'const {name} = ...;'")
        text = pat.sub(lambda m, v=value: m.group(1) + v + m.group(3), text, count=1)
        changes.append(f"{name} = {value}")
    app_js.write_text(text, encoding="utf-8", newline="\n")
    return changes


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, type=Path, help="base model GGUF (Q8_0, F16 or BF16)")
    ap.add_argument("--lora", required=True, type=Path, help="LoRA adapter GGUF (convert_lora_to_gguf.py output)")
    ap.add_argument("--out", required=True, type=Path, help="final quantized GGUF")
    ap.add_argument("--type", default="Q4_0", help="llama-quantize type (default Q4_0; Q4_K_M is tried if it fails)")
    ap.add_argument("--scale", type=float, default=1.0, help="LoRA scale, as --lora-scaled in export-lora (default 1)")
    ap.add_argument("--llama-bin", type=Path, default=DEFAULT_BIN)
    ap.add_argument("--gguf-py", type=Path, default=DEFAULT_GGUF_PY)
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--keep-merged", action="store_true", help="keep the intermediate F16 merge next to --out")
    ap.add_argument("--app-js", type=Path, default=None, help="rewrite MODEL_SHA256 and MODEL_BYTES in this file")
    args = ap.parse_args(argv)

    for p in (args.base, args.lora):
        if not p.is_file():
            raise SystemExit(f"not found: {p}")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    merged = args.out.with_name(args.out.stem + ".merged-f16.gguf")
    t0 = time.time()
    info = merge(args.base, args.lora, merged, args.gguf_py, args.scale)
    qtype = args.type
    try:
        quantize(merged, args.out, qtype, args.llama_bin, args.threads)
    except RuntimeError as e:
        if qtype.upper() != "Q4_0":
            raise
        print(f"{e}\nQ4_0 failed after the merge; trying Q4_K_M")
        qtype = "Q4_K_M"
        quantize(merged, args.out, qtype, args.llama_bin, args.threads)
    if not args.keep_merged:
        merged.unlink()
    size = args.out.stat().st_size
    if size >= BROWSER_LIMIT:
        raise SystemExit(f"{args.out} is {size:,} bytes, not under 2 GiB: too big for one browser ArrayBuffer")
    digest = sha256(args.out)
    report = {"file": args.out.name, "bytes": size, "mib": round(size / 2**20, 1), "sha256": digest, "type": qtype,
              "base": str(args.base), "lora": str(args.lora), "lora_sha256": sha256(args.lora), "scale": args.scale,
              "llama_bin": str(args.llama_bin), "seconds": round(time.time() - t0, 1), **info}
    args.out.with_suffix(".json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    if args.app_js:
        for c in update_app_js(args.app_js, digest, size):
            print(f"{args.app_js}: {c}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
