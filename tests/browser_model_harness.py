"""End-to-end check of docs/run.html for tests/test_browser_model.py::test_browser (opt-in, minutes on a CPU).

run_browser_check(gguf, tmp) does what a visitor does and compares it with the evaluation's route:
1. serves docs/ under /tetrascribe/ with no COOP or COEP headers (as GitHub Pages does) and the GGUF from a second port
   with CORS and Range (as Hugging Face does), and opens run.html?model=<that url> in a fresh headless Chrome profile;
2. presses the start button, then generates the first three example requests, as a visitor would, and reads back the
   answer, the timings, the verifier's analysis and the request guard from the page;
3. sends the same requests to llama-server (b13304) on the same GGUF, started with scripts/cpu_eval.py's own flags, with
   the body tetrascribe.eval.run_eval sends, and compares the text byte for byte. Where they differ it finds the first
   token that differs and asks llama-server for its top two log probabilities there (a near tie means the two
   floating point implementations, x86 and WebAssembly, rounded differently);
4. runs python -m tetrascribe.explain --format json on the browser's answer and compares its layers, lint findings,
   read-back, replay counts and request guard with what the page showed.
"""
from __future__ import annotations

import functools
import http.server
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
sys.path.insert(0, str(ROOT / "scripts"))


def free_port(taken=()) -> int:
    for _ in range(500):
        p = random.randint(18500, 18999)
        if p in taken:
            continue
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", p))
            except OSError:
                continue
            return p
    raise RuntimeError("no free port in 18500-18999")


def chrome_path() -> str | None:
    for c in (os.environ.get("RUN_BROWSER_CHROME"), "C:/Program Files/Google/Chrome/Application/chrome.exe",
              shutil.which("google-chrome"), shutil.which("chromium"), shutil.which("chrome")):
        if c and Path(c).exists():
            return c
    return None


class Files(http.server.SimpleHTTPRequestHandler):
    """Static files with CORS and byte ranges; a prefix maps /tetrascribe/... to the directory, as GitHub Pages does."""

    prefix = ""
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".wasm": "application/wasm",
                      ".js": "text/javascript", ".gguf": "application/octet-stream"}

    def translate_path(self, path):
        p = urllib.parse.urlsplit(path).path
        if self.prefix:
            if not p.startswith(self.prefix + "/"):
                return str(Path(self.directory) / "__missing__")
            p = p[len(self.prefix):]
        return super().translate_path(p)

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Expose-Headers", "Content-Length, Content-Range, ETag, Accept-Ranges")
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", "no-cache")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.end_headers()

    def send_head(self):
        path = self.translate_path(self.path)
        rng = self.headers.get("Range")
        if not rng or not os.path.isfile(path):
            return super().send_head()
        size = os.path.getsize(path)
        m = re.match(r"bytes=(\d*)-(\d*)", rng)
        start = int(m.group(1)) if m.group(1) else size - int(m.group(2))
        end = min(int(m.group(2)) if m.group(1) and m.group(2) else size - 1, size - 1)
        f = open(path, "rb")  # noqa: SIM115 - closed by the base class after copyfile
        f.seek(start)
        self.send_response(206)
        self.send_header("Content-Type", self.guess_type(path))
        self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.send_header("Content-Length", str(end - start + 1))
        self.send_header("ETag", f'"{int(os.path.getmtime(path))}-{size}"')
        self.end_headers()
        self.remaining = end - start + 1
        return f

    def copyfile(self, source, outputfile):
        left = getattr(self, "remaining", None)
        if left is None:
            return super().copyfile(source, outputfile)
        while left > 0:
            buf = source.read(min(1 << 20, left))
            if not buf:
                break
            outputfile.write(buf)
            left -= len(buf)

    def log_message(self, *a):
        pass


def serve(directory: Path, port: int, prefix: str = "") -> http.server.ThreadingHTTPServer:
    handler = type("H", (Files,), {"prefix": prefix})
    s = http.server.ThreadingHTTPServer(("127.0.0.1", port), functools.partial(handler, directory=str(directory)))
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def examples(n: int = 3) -> list[str]:
    app = (DOCS / "run" / "app.js").read_text(encoding="utf-8")
    return [t for _, t in re.findall(r'\{label: "([^"]+)", text: "([^"]+)"\}', app)][:n]


def wait_http(url: str, timeout: float) -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            urllib.request.urlopen(url, timeout=2).read()
            return
        except OSError:
            time.sleep(0.5)
    raise RuntimeError(f"{url} did not answer within {timeout} s")


def server_answers(base: str, requests: list[str]) -> list[dict]:
    """What tetrascribe.eval.run_eval.OpenAIGenerator.one sends, one request at a time, raw content kept."""
    http = httpx.Client(base_url=base, timeout=3600)
    rows = []
    for r in requests:
        msgs = [{"role": "user", "content": r}]
        body = {"model": "tetrascribe", "messages": msgs, "temperature": 0.0, "top_k": 1, "max_tokens": 700,
                "chat_template_kwargs": {"enable_thinking": False}, "cache_prompt": True}
        j = http.post("/v1/chat/completions", json=body).json()
        prompt = http.post("/apply-template", json={"messages": msgs, "chat_template_kwargs": {"enable_thinking": False}}).json()["prompt"]
        rows.append({"content": j["choices"][0]["message"].get("content") or "", "usage": j.get("usage", {}),
                     "timings": j.get("timings", {}), "prompt": prompt})
    return rows


def divergence(base: str, prompt: str, native: str, browser: str) -> dict:
    """The first token where the two answers part, and llama-server's top log probabilities there."""
    http = httpx.Client(base_url=base, timeout=600)
    tok = lambda s: http.post("/tokenize", json={"content": s}).json()["tokens"]  # noqa: E731
    a, b = tok(native), tok(browser)
    i = next((k for k, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    prefix = http.post("/detokenize", json={"tokens": a[:i]}).json()["content"]
    j = http.post("/v1/completions", json={"prompt": prompt + prefix, "max_tokens": 1, "temperature": 0, "top_k": 1,
                                           "logprobs": 5, "cache_prompt": False}).json()
    top = j["choices"][0]["logprobs"]["content"][0]["top_logprobs"]
    piece = lambda ids: http.post("/detokenize", json={"tokens": ids}).json()["content"]  # noqa: E731
    return {"token_index": i, "prefix_tail": prefix[-60:], "native_token": piece(a[i:i + 1]), "browser_token": piece(b[i:i + 1]),
            "native_top": [(t["token"], round(t["logprob"], 4)) for t in top[:3]],
            "native_margin": round(top[0]["logprob"] - top[1]["logprob"], 4)}


def cli_report(text: str, request: str, tmp: Path) -> dict:
    f = tmp / "answer.yaml"
    f.write_text(text + "\n", encoding="utf-8")
    r = subprocess.run([sys.executable, "-m", "tetrascribe.explain", str(f), "--request", request, "--format", "json"],
                       capture_output=True, text=True, encoding="utf-8", cwd=ROOT, env={**os.environ, "PYTHONIOENCODING": "utf-8",
                                                                                         "PYTHONPATH": str(ROOT / "src")})
    return json.loads(r.stdout)["policies"][0]


def compare_with_cli(page_a: dict, page_g: dict, cli: dict) -> list[str]:
    diffs = []
    if bool(page_a.get("refusal")) != bool(cli["refusal"]):
        return [f"refusal: page {page_a.get('refusal')}, cli {cli['refusal']}"]
    if cli["refusal"]:
        return diffs
    layers = {x["id"]: x for x in page_a["layers"]}
    for k in ("syntax", "schema", "catalog", "lint"):
        if layers[k]["ok"] != cli["layers"][k]["ok"]:
            diffs.append(f"{k}: page {layers[k]['ok']}, cli {cli['layers'][k]['ok']}")
    page_lint = sorted(d["message"] for d in page_a["diagnostics"] if d["layer"] == "lint")
    if page_lint != sorted(cli["layers"]["lint"]["findings"]):
        diffs.append(f"lint findings: page {page_lint}, cli {cli['layers']['lint']['findings']}")
    if (page_a.get("readback") or None) != cli.get("readback"):
        diffs.append(f"readback: page {page_a.get('readback')!r}, cli {cli.get('readback')!r}")
    rep = cli["layers"].get("replay", {})
    page_counts = next((x.get("counts") for x in page_a["layers"] if x["id"] == "replay"), None)
    if rep.get("ran") and page_counts is not None and {k: page_counts.get(k, 0) for k in rep["counts"]} != rep["counts"]:
        diffs.append(f"replay counts: page {page_counts}, cli {rep['counts']}")
    g = cli.get("guard") or {}
    if page_g.get("status") != g.get("status"):
        diffs.append(f"guard status: page {page_g.get('status')}, cli {g.get('status')}")
    pf = sorted((f["code"], f["severity"]) for f in page_g.get("findings", []))
    cf = sorted((f["code"], f["severity"]) for f in g.get("findings", []))
    if pf != cf:
        diffs.append(f"guard findings: page {pf}, cli {cf}")
    return diffs


def run_browser_check(gguf: Path, tmp: Path, requests: list[str] | None = None, threads: int | None = None) -> dict:
    import cpu_eval

    requests = requests or examples(3)
    node, chrome = shutil.which("node"), chrome_path()
    if not (node and chrome and gguf.is_file()):
        raise RuntimeError("needs node, Chrome and the GGUF")
    llama_bin = Path(os.environ.get("RUN_BROWSER_LLAMA_BIN", "D:/hackathon/tools/llama.cpp/bin"))
    exe = llama_bin / ("llama-server.exe" if sys.platform == "win32" else "llama-server")
    web, files = free_port(), None
    files = free_port({web})
    lport = free_port({web, files})
    dbg = free_port({web, files, lport})
    servers = [serve(DOCS, web, "/tetrascribe"), serve(gguf.parent, files)]
    args = cpu_eval.parse_args(["--gguf", str(gguf), "--arms", "tuned", "--port", str(lport)])
    llama = subprocess.Popen(cpu_eval.server_cmd(exe, args) + ["--host", "127.0.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    profile = tmp / "chrome"
    browser = subprocess.Popen([chrome, "--headless=new", f"--remote-debugging-port={dbg}", f"--user-data-dir={profile}",
                                "--no-first-run", "--no-default-browser-check", "--disable-gpu", "about:blank"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_http(f"http://127.0.0.1:{dbg}/json/version", 60)
        model_url = f"http://127.0.0.1:{files}/{gguf.name}"
        page = f"http://127.0.0.1:{web}/tetrascribe/run.html?model={urllib.parse.quote(model_url, safe=':/')}"
        if threads:
            page += f"&threads={threads}"
        driver, reqs, out = tmp / "drive.mjs", tmp / "requests.json", tmp / "page.json"
        driver.write_text(DRIVER, encoding="utf-8")
        reqs.write_text(json.dumps(requests, ensure_ascii=False), encoding="utf-8")
        r = subprocess.run([node, str(driver), str(dbg), page, str(reqs), str(out)], capture_output=True, text=True,
                           encoding="utf-8", timeout=7200)
        if not out.exists():
            raise RuntimeError("the page driver failed: " + r.stderr[-3000:])
        page_out = json.loads(out.read_text(encoding="utf-8"))
    finally:
        browser.terminate()
        try:
            browser.wait(15)
        except subprocess.TimeoutExpired:
            browser.kill()
        for s in servers:
            s.shutdown()
            s.server_close()
    try:
        wait_http(f"http://127.0.0.1:{lport}/health", 600)
        base = f"http://127.0.0.1:{lport}"
        native = server_answers(base, requests)
        rows = []
        for req, p, n in zip(requests, page_out["rows"], native):
            same = p["output"] == n["content"]
            cli = cli_report(p["answer"], req, tmp)
            diffs = compare_with_cli(p["analysis"], p["guard"], cli)
            rows.append({"request": req, "identical": same, "identical_after_strip": p["answer"] == n["content"].strip(),
                         "browser": p["output"], "native": n["content"],
                         "divergence": None if same else divergence(base, n["prompt"], n["content"], p["output"]),
                         "prompt_tokens_browser": (p.get("last") or {}).get("prompt_tokens"),
                         "prompt_tokens_server": n["usage"].get("prompt_tokens"),
                         "browser_tokens": p["tokens"], "browser_seconds": round((p.get("last") or {}).get("ms", 0) / 1000, 1),
                         "browser_tokens_per_second": (p.get("last") or {}).get("predicted_per_second"),
                         "browser_prompt_tokens_per_second": (p.get("last") or {}).get("prompt_per_second"),
                         "native_tokens_per_second": n["timings"].get("predicted_per_second"),
                         "verifier_matches_cli": not diffs, "verifier_diff": diffs,
                         "page_verdict": p.get("verdict"), "page_guard": p.get("guardHead"), "studio_link": bool(p.get("studio"))})
    finally:
        llama.terminate()
        try:
            llama.wait(15)
        except subprocess.TimeoutExpired:
            llama.kill()
    return {"page": page, "isolated": page_out["coi"]["isolated"], "coi": page_out["coi"], "mode": page_out["load"]["mode"],
            "load": page_out["load"], "steps": page_out["steps"], "python": page_out.get("python"), "bytes": page_out["bytes"],
            "problems": page_out["problems"], "layout": page_out.get("layout"), "rows": rows}


# The page driver: Chrome DevTools protocol over Node 22's built-in WebSocket, no npm packages. It follows the workers
# the page starts (auto-attach), so the bytes it counts include Pyodide's downloads.
DRIVER = r'''
// node drive.mjs <debug port> <page url> <requests json file> <out json>
import {readFileSync, writeFileSync} from "node:fs";
const [port, url, reqFile, outFile] = process.argv.slice(2);
const requests = JSON.parse(readFileSync(reqFile, "utf8"));
const ver = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
const ws = new WebSocket(ver.webSocketDebuggerUrl);
await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
let seq = 0;
const pending = new Map(), listeners = [];
ws.onmessage = e => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) { const p = pending.get(m.id); pending.delete(m.id); m.error ? p.reject(new Error(m.error.message)) : p.resolve(m.result); }
  else for (const f of listeners) f(m);
};
const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  const id = ++seq; pending.set(id, {resolve, reject}); ws.send(JSON.stringify({id, method, params, sessionId}));
});
const {targetId} = await send("Target.createTarget", {url: "about:blank"});
const {sessionId} = await send("Target.attachToTarget", {targetId, flatten: true});
const S = (m, p) => send(m, p, sessionId);
const problems = [], bytes = {}, sessions = new Set([sessionId]), reqUrl = new Map();
listeners.push(m => {
  if (m.method === "Target.attachedToTarget") {
    const sid = m.params.sessionId; sessions.add(sid);
    for (const [k, p] of [["Network.enable", {}], ["Runtime.enable", {}], ["Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: false, flatten: true}], ["Runtime.runIfWaitingForDebugger", {}]])
      send(k, p, sid).catch(() => {});
    return;
  }
  if (!sessions.has(m.sessionId)) return;
  if (m.method === "Network.responseReceived") reqUrl.set(m.params.requestId, m.params.response.url);
  if (m.method === "Network.loadingFinished") {
    let host; try { host = new URL(reqUrl.get(m.params.requestId)).host; } catch { host = "other"; }
    bytes[host] = (bytes[host] || 0) + m.params.encodedDataLength;
  }
  if (m.method === "Runtime.exceptionThrown") problems.push("exception: " + (m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text));
  if (m.method === "Runtime.consoleAPICalled" && (m.params.type === "error" || m.params.type === "warning"))
    problems.push(`console.${m.params.type}: ` + m.params.args.map(a => a.value ?? a.description).join(" ").slice(0, 400));
  if (m.method === "Log.entryAdded" && (m.params.entry.level === "error" || m.params.entry.level === "warning")) problems.push("log: " + m.params.entry.text + " " + (m.params.entry.url || ""));
});
await S("Runtime.enable"); await S("Page.enable"); await S("Log.enable"); await S("Network.enable");
await S("Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: false, flatten: true});
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function ev(body) {
  const r = await S("Runtime.evaluate", {expression: `(async () => { ${body} })()`, awaitPromise: true, returnByValue: true, userGesture: true});
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  return r.result.value;
}
async function waitFor(cond, ms, what) {
  const t0 = Date.now();
  for (;;) {
    let ok = false; try { ok = await ev(`return !!(${cond});`); } catch { ok = false; }
    if (ok) return Date.now() - t0;
    if (Date.now() - t0 > ms) throw new Error("timed out waiting for " + what);
    await sleep(250);
  }
}
const out = {url, steps: [], rows: []};
const tNav = Date.now();
await S("Page.navigate", {url});
await sleep(500);
await waitFor(`window.__run && window.__coi && window.__coi.state !== "pending" && window.__coi.state !== "reloading" && document.readyState === "complete"`, 60000, "page");
out.steps.push({name: "page ready, after the one reload that turns on isolation", ms: Date.now() - tNav});
out.coi = await ev("return {coi: window.__coi, isolated: window.crossOriginIsolated, plan: document.getElementById('plan').textContent}");
const tStart = Date.now();
await ev(`document.getElementById("start-btn").click(); return 1;`);
await waitFor(`window.__run.phase === "ready" || window.__run.phase === "failed"`, 3600000, "model");
out.steps.push({name: "start pressed to model ready", ms: Date.now() - tStart});
out.load = await ev("return {phase: window.__run.phase, timings: window.__run.timings, mode: window.__run.mode, note: document.getElementById('cache-note').textContent, error: document.getElementById('out-note').textContent}");
await waitFor(`window.__run.py === "ready" || window.__run.py === "failed"`, 600000, "python");
out.python = await ev("return {state: window.__run.py, ready_ms: window.__run.timings.python_ready_ms}");
for (const r of requests) {
  await ev(`document.getElementById("request").value = ${JSON.stringify(r)}; document.getElementById("gen-btn").click(); return 1;`);
  await sleep(300);
  await waitFor(`window.__run.phase !== "generating" && (window.__run.analysis || window.__run.phase === "failed")`, 3600000, "generation and check");
  await sleep(500);
  out.rows.push(await ev(`return {output: window.__run.output, answer: window.__run.answer, tokens: window.__run.tokens, finish: window.__run.finish,
    last: window.__run.timings.last, analysis: window.__run.analysis, guard: window.__run.guard, studio: window.__run.studioHref,
    verdict: document.querySelector("#check-out .verdict") && document.querySelector("#check-out .verdict").textContent,
    guardHead: document.querySelector("#guard-out .verdict") && document.querySelector("#guard-out .verdict").textContent}`));
}
out.layout = await ev(`return {scrollW: document.documentElement.scrollWidth, clientW: document.documentElement.clientWidth}`);
out.bytes = bytes;
out.problems = problems;
writeFileSync(outFile, JSON.stringify(out));
process.exit(0);
'''
