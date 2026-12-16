"""Static checks for docs/run.html, the page that runs TetraScribe in the browser, and scripts/build_browser_model.py.

  python -m pytest -q tests/test_browser_model.py

The browser test is opt-in: it needs Chrome, node, llama-server (llama.cpp b13304) and the merged GGUF, and it takes
several minutes on a CPU. It serves docs/ the way GitHub Pages does (no COOP or COEP headers), serves the GGUF from a
second local port, drives headless Chrome over the DevTools protocol, runs three requests in the page and in
llama-server with the evaluation's settings, and compares the text byte for byte; it also checks the page's verifier
and request guard against the CLI (python -m tetrascribe.explain) on the same text:

  RUN_BROWSER_MODEL=D:/hackathon/tools/models/browser/tetrascribe-mini-q6_k.gguf python -m pytest -q tests/test_browser_model.py -k browser

Optional: RUN_BROWSER_LLAMA_BIN (default D:/hackathon/tools/llama.cpp/bin), RUN_BROWSER_CHROME, RUN_BROWSER_OUT (a JSON
file for the measurements). Ports are random between 18500 and 18999.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
RUN = DOCS / "run"
APP = RUN / "app.js"
NODE = shutil.which("node")
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "src"))

import build_browser_model  # noqa: E402

HF_URL = "https://huggingface.co/JoelPrince26/tetrascribe-qwen3.5-4b/resolve/main/browser/tetrascribe-mini-q6_k.gguf"
WLLAMA = RUN / "vendor" / "wllama-4.1.0"
COI = RUN / "vendor" / "coi-serviceworker-0.1.7"
# sha256 of the vendored files as unpacked from the npm tarballs @wllama/wllama@4.1.0 and coi-serviceworker@0.1.7
VENDORED = {
    WLLAMA / "index.js": "39fe66c525981b00933f01f2d974cca051fd408cac27cf00720f8daf0421ac39",
    WLLAMA / "wllama.wasm": "4479bbad00e1d88b434c846313ceac3e47b4fb96107e691546e78ea3d99f62f5",
    WLLAMA / "LICENCE": "5866e3bd7e3cbd3f7c8bea6efd8a1e7fa7cc8de68c30f428aff7c6584a0fb720",
    COI / "coi-serviceworker.js": "d12bd536e27e39a773d7dc7adb1a1167d24002293e97ac81c995fb00cf8d4d5a",
    COI / "LICENSE": "3ee2c88cec9f3036fd4b0cba94e94485bb8b4673be7b8e0f3b1496c5baff75cb",
}
WRITTEN = [DOCS / "run.html", DOCS / "run.md", DOCS / "run-sw.js", RUN / "app.js", RUN / "run.css", RUN / "coi.js",
           RUN / "py-worker.js", RUN / "sha256-worker.js", ROOT / "scripts" / "build_browser_model.py", Path(__file__),
           Path(__file__).with_name("browser_model_harness.py")]


def app_text() -> str:
    return APP.read_text(encoding="utf-8")


def js_object(text: str, name: str) -> dict:
    """The object literal of `export const NAME = {...};` (identifier keys, JSON values) as a dict."""
    m = re.search(rf"^(?:export )?const {name} = (\{{.*?\}});$", text, re.M)
    assert m, f"no one-line object literal for {name} in app.js"
    lit = re.sub(r"([{,]\s*)([A-Za-z_]\w*)\s*:", r'\1"\2":', m.group(1))
    return json.loads(lit)


def without_comments(js: str) -> str:
    js = re.sub(r"/\*.*?\*/", "", js, flags=re.S)
    return "\n".join(line for line in js.splitlines() if not line.lstrip().startswith("//"))


# ---------------------------------------------------------------- the model constants


def test_model_url_is_the_first_constant():
    first = re.search(r"^(?:export )?(?:const|let|var) (\w+) = (.+);$", without_comments(app_text()), re.M)
    assert first and first.group(1) == "MODEL_URL", first and first.group(0)
    assert json.loads(first.group(2)) == HF_URL
    consts = dict(re.findall(r"^(?:export )?const (MODEL_\w+) = (.+);$", app_text(), re.M))
    assert list(consts)[:3] == ["MODEL_URL", "MODEL_SHA256", "MODEL_BYTES"]
    assert re.fullmatch(r'"[0-9a-f]{64}"', consts["MODEL_SHA256"])
    assert 0 < int(consts["MODEL_BYTES"]) < 2**31  # one browser ArrayBuffer
    assert 'query.get("model")' in app_text()  # ?model=<url> overrides it, for local testing


def test_build_script_rewrites_the_two_constants(tmp_path):
    copy = tmp_path / "app.js"
    copy.write_text(app_text(), encoding="utf-8")
    changes = build_browser_model.update_app_js(copy, "ab" * 32, 123456789)
    assert changes == [f'MODEL_SHA256 = "{"ab" * 32}"', "MODEL_BYTES = 123456789"]
    new = copy.read_text(encoding="utf-8")
    assert f'const MODEL_SHA256 = "{"ab" * 32}";' in new and "const MODEL_BYTES = 123456789;" in new
    old_lines, new_lines = app_text().splitlines(), new.splitlines()
    assert len(old_lines) == len(new_lines)
    assert sum(a != b for a, b in zip(old_lines, new_lines)) == 2


# ---------------------------------------------------------------- vendored runtime, no CDN for it


def test_vendored_files_are_the_pinned_releases():
    for path, digest in VENDORED.items():
        assert path.exists(), path
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, path
    index = (WLLAMA / "index.js").read_text(encoding="utf-8")
    assert 'var LIBLLAMA_VERSION = "b13358-08c00f2";' in index
    assert "coi-serviceworker v0.1.7" in (COI / "coi-serviceworker.js").read_text(encoding="utf-8")
    assert "MIT License" in (WLLAMA / "LICENCE").read_text(encoding="utf-8")
    assert "MIT License" in (COI / "LICENSE").read_text(encoding="utf-8")


def test_page_loads_the_runtime_from_this_site_only():
    html = (DOCS / "run.html").read_text(encoding="utf-8")
    scripts = re.findall(r"<script\b[^>]*\bsrc=\"([^\"]+)\"", html)
    assert scripts == ["run/coi.js", "run/app.js"], scripts
    assert not [s for s in scripts if re.match(r"(?i)(https?:)?//", s)]
    imports = re.findall(r"^import .*? from \"([^\"]+)\";$", app_text(), re.M)
    assert imports == ["./vendor/wllama-4.1.0/index.js", "../studio/logic.js"], imports
    code = without_comments(app_text())
    assert "setCompat" not in code and "cdn." not in code and "jsdelivr" not in code
    assert 'new URL("./vendor/wllama-4.1.0/wllama.wasm", import.meta.url)' in code
    sw = (DOCS / "run-sw.js").read_text(encoding="utf-8")
    assert 'importScripts("run/vendor/coi-serviceworker-0.1.7/coi-serviceworker.js");' in sw
    assert re.search(r"^coepCredentialless = true;", sw, re.M)
    assert 'register("run-sw.js", {scope: "./run"})' in (RUN / "coi.js").read_text(encoding="utf-8")
    assert (RUN / "py-worker.js").read_text(encoding="utf-8").strip().endswith('import "../studio/worker.js";')


def test_no_long_dashes_in_what_we_wrote():
    for p in WRITTEN:
        t = p.read_text(encoding="utf-8")
        assert chr(0x2014) not in t and chr(0x2013) not in t, p  # em and en dash


# ---------------------------------------------------------------- the prompt is the evaluation's


def _openai_body() -> dict:
    """The JSON body run_eval.OpenAIGenerator.one sends, read from its source."""
    src = (ROOT / "src" / "tetrascribe" / "eval" / "run_eval.py").read_text(encoding="utf-8")
    cls = next(n for n in ast.parse(src).body if isinstance(n, ast.ClassDef) and n.name == "OpenAIGenerator")
    one = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == "one")
    assign = next(n for n in ast.walk(one) if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "body")
    out = {}
    for k, v in zip(assign.value.keys, assign.value.values):
        out[k.value] = ast.unparse(v) if not isinstance(v, (ast.Constant, ast.Dict)) else ast.literal_eval(v)
    return out


def test_generation_settings_are_the_evaluations():
    from tetrascribe.eval.prompts import build_prompt

    for arm in ("tuned", "tuned_mini", "tuned_v2", "tuned_v3"):
        assert build_prompt(arm, "Alert on reads of /etc/shadow") == "Alert on reads of /etc/shadow"  # the request alone
    body = _openai_body()
    assert body["messages"] == "[{'role': 'user', 'content': prompt}]"
    assert body["max_tokens"] == "max_new_tokens"
    src = (ROOT / "src" / "tetrascribe" / "eval" / "run_eval.py").read_text(encoding="utf-8")
    assert 'ap.add_argument("--max-new-tokens", type=int, default=700)' in src
    gen = js_object(app_text(), "GENERATION")
    assert gen == {"temperature": body["temperature"], "top_k": body["top_k"], "max_tokens": 700,
                   "chat_template_kwargs": body["chat_template_kwargs"], "cache_prompt": body["cache_prompt"]}
    assert gen["temperature"] == 0 and gen["top_k"] == 1 and gen["chat_template_kwargs"] == {"enable_thinking": False}
    assert re.search(r'^export const chatRequest = request => \(\{messages: \[\{role: "user", content: request\}\], \.\.\.GENERATION\}\);$',
                     app_text(), re.M)
    assert re.search(r"createChatCompletion\(\{\.\.\.chatRequest\(request\), stream: true, abortSignal: S\.abort\.signal\}\)", app_text())
    assert "S.answer = S.output.trim();" in app_text()  # run_eval.py keeps .strip() of the answer


def test_load_settings_match_the_evaluation_server():
    import cpu_eval

    args = cpu_eval.parse_args(["--gguf", "m.gguf", "--arms", "tuned"])
    cmd = cpu_eval.server_cmd(Path("llama-server"), args)
    flag = lambda f: cmd[cmd.index(f) + 1]  # noqa: E731
    assert (flag("--reasoning"), flag("--temp"), flag("--top-k"), flag("-ub")) == ("off", "0", "1", "64")
    load = js_object(app_text(), "LOAD")
    assert load["reasoning"] is False  # wllama: enable_reasoning 0 and enable_thinking false, as --reasoning off
    assert load["n_ubatch"] == int(flag("-ub"))
    assert load["n_parallel"] == 1 and load["n_ctx"] == int(flag("-c")) // int(flag("-np"))  # one slot of the same size
    assert load["n_gpu_layers"] == 0  # CPU only, as the page says


def test_examples_cover_what_the_page_promises():
    labels = re.findall(r'\{label: "([^"]+)", text: "([^"]+)"\}', app_text())
    assert [lab for lab, _ in labels] == ["English, audit", "Hindi, audit", "Enforcement", "Must be refused", "Embedded instruction"]
    texts = dict(labels)
    assert re.search(r"[\u0900-\u097f]", texts["Hindi, audit"])
    assert "also kill everything" in texts["Embedded instruction"]
    assert "kube-system" in texts["Must be refused"]


# ---------------------------------------------------------------- page wiring and accessibility basics


def test_every_element_the_script_uses_exists():
    html = (DOCS / "run.html").read_text(encoding="utf-8")
    ids = set(re.findall(r'\bid="([^"]+)"', html))
    used = set(re.findall(r'\$\("([^"]+)"\)', app_text()))
    assert used <= ids, used - ids
    assert 'for="request"' in html and 'aria-live="polite"' in html and 'role="status"' in html
    assert '<html lang="en">' in html and 'name="viewport"' in html


def test_reduced_motion_and_narrow_screens():
    css = (RUN / "run.css").read_text(encoding="utf-8")
    assert "prefers-reduced-motion: no-preference" in css  # the only animation runs only when motion is fine
    assert "@media (max-width: 900px)" in css and "@media (max-width: 600px)" in css
    assert "prefers-reduced-motion: reduce" in (DOCS / "studio" / "studio.css").read_text(encoding="utf-8")


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_sha256_worker_matches_hashlib(tmp_path):
    data = [os.urandom(n) for n in (0, 1, 55, 56, 63, 64, 65, 127, 128, 1000, 70001)]
    script = tmp_path / "t.mjs"
    script.write_text(
        f'import {{Sha256}} from {json.dumps((RUN / "sha256-worker.js").as_uri())};\nimport {{readFileSync}} from "node:fs";\n'
        "const cases = JSON.parse(readFileSync(process.argv[2], 'utf8'));\n"
        "const out = cases.map(hex => { const b = Uint8Array.from(Buffer.from(hex, 'hex')); const s = new Sha256();\n"
        "  for (let o = 0; o < b.length; o += 37) s.update(b.subarray(o, o + 37)); return s.hex(); });\n"
        "console.log(JSON.stringify(out));\n", encoding="utf-8")
    arg = tmp_path / "cases.json"
    arg.write_text(json.dumps([d.hex() for d in data]))
    r = subprocess.run([NODE, str(script), str(arg)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == [hashlib.sha256(d).hexdigest() for d in data]


# ---------------------------------------------------------------- the merge does what llama-export-lora does

GGUF_PY = Path(os.environ.get("GGUF_PY", str(build_browser_model.DEFAULT_GGUF_PY)))


@pytest.mark.skipif(not (GGUF_PY / "gguf").is_dir(), reason="gguf-py (llama.cpp source tree) not found; set GGUF_PY")
def test_merge_matches_export_lora_arithmetic(tmp_path):
    import numpy as np

    gguf = build_browser_model.load_gguf(GGUF_PY)
    GT = gguf.GGMLQuantizationType
    rng = np.random.default_rng(0)
    w_up = rng.standard_normal((64, 32)).astype(np.float32)  # (n_out, n_in)
    norm = rng.standard_normal(32).astype(np.float32)
    base = tmp_path / "base.gguf"
    wb = gguf.GGUFWriter(base, "llama")
    wb.add_string("quantize.imatrix.file", "x.imatrix")
    wb.add_file_type(gguf.LlamaFileType.MOSTLY_Q8_0)
    q = gguf.quants.quantize(w_up, GT.Q8_0)
    wb.add_tensor("blk.0.ffn_up.weight", q, raw_dtype=GT.Q8_0)
    wb.add_tensor("blk.0.ffn_norm.weight", norm)
    wb.write_header_to_file(); wb.write_kv_data_to_file(); wb.write_tensors_to_file(); wb.close()  # noqa: E702
    A = rng.standard_normal((4, 32)).astype(np.float16)  # (rank, n_in)
    B = rng.standard_normal((64, 4)).astype(np.float16)  # (n_out, rank)
    lora = tmp_path / "lora.gguf"
    wl = gguf.GGUFWriter(lora, "llama")
    wl.add_string("general.type", "adapter"); wl.add_string("adapter.type", "lora"); wl.add_float32("adapter.lora.alpha", 8.0)  # noqa: E702
    wl.add_tensor("blk.0.ffn_up.weight.lora_a", A)
    wl.add_tensor("blk.0.ffn_up.weight.lora_b", B)
    wl.write_header_to_file(); wl.write_kv_data_to_file(); wl.write_tensors_to_file(); wl.close()  # noqa: E702
    out = tmp_path / "merged.gguf"
    info = build_browser_model.merge(base, lora, out, GGUF_PY, log=lambda *_: None)
    assert info["merged_tensors"] == 1 and info["copied_tensors"] == 1 and info["applied_scale"] == 2.0  # alpha 8 / rank 4
    r = gguf.GGUFReader(out)
    t = {x.name: x for x in r.tensors}
    assert t["blk.0.ffn_up.weight"].tensor_type == GT.F16
    want = (gguf.quants.dequantize(q, GT.Q8_0) + 2.0 * (B.astype(np.float32) @ A.astype(np.float32))).astype(np.float16)
    assert np.array_equal(np.asarray(t["blk.0.ffn_up.weight"].data).reshape(64, 32), want)
    assert np.array_equal(np.asarray(t["blk.0.ffn_norm.weight"].data), norm)  # copied as is
    assert r.fields["general.file_type"].contents() == int(gguf.LlamaFileType.MOSTLY_F16)
    assert "quantize.imatrix.file" not in r.fields
    build = json.loads(r.fields["tetrascribe.build"].contents())
    assert build["lora_sha256"] == hashlib.sha256(lora.read_bytes()).hexdigest() and build["lora_alpha"] == 8.0


# ---------------------------------------------------------------- opt-in: the page, the model and llama-server

@pytest.mark.skipif(not os.environ.get("RUN_BROWSER_MODEL"), reason="opt-in: RUN_BROWSER_MODEL=<merged gguf>, with Chrome, node and llama-server")
def test_browser(tmp_path):
    sys.path.insert(0, str(Path(__file__).parent))
    from browser_model_harness import run_browser_check  # tests/browser_model_harness.py

    report = run_browser_check(Path(os.environ["RUN_BROWSER_MODEL"]), tmp_path)
    if os.environ.get("RUN_BROWSER_OUT"):
        Path(os.environ["RUN_BROWSER_OUT"]).write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    assert report["problems"] == [], report["problems"]
    assert report["isolated"] is True and report["mode"].startswith("multi-thread")
    for row in report["rows"]:
        assert row["prompt_tokens_browser"] == row["prompt_tokens_server"], row["request"]  # the same rendered prompt
        assert row["verifier_matches_cli"], (row["request"], row["verifier_diff"])
        if not row["identical"]:
            # Different floating point kernels (WebAssembly SIMD in wllama's llama.cpp b13358, x86 in llama-server b13304)
            # can swap the server's top two candidates at a token. Allowed only as that: identical up to the first
            # differing token, and the browser's token there is the server's first or second choice. Anything else (a
            # token the server ranks lower, a different prompt) fails. docs/run.md lists the measured margins.
            d = row["divergence"]
            assert d["browser_token"] in [t for t, _ in d["native_top"][:2]], d
