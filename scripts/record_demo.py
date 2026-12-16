"""The landing page's worked example, its social preview image, and the demo recording for the README.

  python scripts/record_demo.py example   # refresh the worked example in docs/index.html from docs/data.json
  python scripts/record_demo.py og        # render docs/assets/landing/og.png (1200x630) from docs/data.json
  python scripts/record_demo.py record    # record docs/assets/demo/tetrascribe-demo.gif and .mp4
  python scripts/record_demo.py all       # the three, in that order

example: the landing page shows one real, unedited output: the release arm (docs/data.json "release") on t3-0052, a blind
T3 request it got right, next to the base Qwen3.5-4B few-shot answer to the same request. Layer results, findings and
the read-back are recomputed here with tetrascribe.verify and tetrascribe.readback; the replay verdicts come from
docs/data.json and are re-simulated against the T3 gold traces. The page's no-JavaScript markup is produced by the
page's own build() function, run in Node, so the static and the animated views cannot drift apart.

og: fills docs/assets/landing/og.html with numbers read from docs/data.json and screenshots it in headless Chrome.

record: drives headless Chrome or Edge over the Chrome DevTools Protocol (a small stdlib WebSocket client, no extra
package) through three pages served from docs/ on 127.0.0.1 at a random port in 18100-18999: the policy checker with a
real TetraScribe output and a broken policy, the attack simulator playing an incident, and one round of the game. The
checker and the simulator load Pyodide from cdn.jsdelivr.net, so recording needs the network. Writes an animated GIF
(ffmpeg if found, otherwise Pillow) and an MP4 (only with ffmpeg), each kept under 6 MB.

Every process and server this script starts, it stops. Nothing is uploaded anywhere.
"""
from __future__ import annotations

import argparse
import base64
import functools
import hashlib
import http.server
import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
PAGE = DOCS / "index.html"
DATA = DOCS / "data.json"
LANDING = DOCS / "assets" / "landing"
DEMO_DIR = DOCS / "assets" / "demo"
OG_HTML = LANDING / "og.html"
OG_PNG = LANDING / "og.png"
GIF = DEMO_DIR / "tetrascribe-demo.gif"
MP4 = DEMO_DIR / "tetrascribe-demo.mp4"
MAX_BYTES = 6 * 1024 * 1024

ITEM = "t3-0052"
RELEASE_LABELS = {"tuned": "TetraScribe 4B, iteration 1", "tuned_v2": "TetraScribe 4B, iteration 2",
                  "tuned_v3": "TetraScribe 4B, iteration 3", "tuned_v3b": "TetraScribe 4B, iteration 3"}
RUNS = {
    "base_fewshot": {"label": "the base Qwen3.5-4B, given the output contract, the hook catalog and four worked examples",
                     "short": "The base Qwen3.5-4B"},
}
LAYER_NAMES = {"syntax": "syntax", "schema": "the CRD schema", "catalog": "the hook catalog", "replay": "the event replay",
               "lint": "the blast-radius lint"}


# ------------------------------------------------------------------ example

def load_data() -> dict[str, Any]:
    return json.loads(DATA.read_text(encoding="utf-8"))


def gold_record(item_id: str) -> dict[str, Any]:
    """The frozen T3 record (gold IR, traces, gold verdicts). T3 only: this script never opens T7 or T8."""
    with (ROOT / "eval_sets" / "t3.jsonl").open(encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["id"] == item_id:
                return r
    raise SystemExit(f"{item_id} not in eval_sets/t3.jsonl")


def _join(names: list[str]) -> str:
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def example_data(data: dict[str, Any] | None = None) -> dict[str, Any]:
    """The JSON the landing page's demo is built from, recomputed from data.json and the verifier."""
    sys.path.insert(0, str(ROOT / "src"))
    from tetrascribe.readback import read_back
    from tetrascribe.verify import verify_text

    data = data or load_data()
    item = next(i for i in data["items"] if i["id"] == ITEM)
    assert item["set"] == "t3" and item["blind"] and not item["refuse"], "the example must be a blind T3 policy item"
    rel = data["release"]
    assert item["arms"][rel]["ok"], "the example must be one the release got right"
    gold = gold_record(ITEM)
    assert gold["prompt"] == item["prompt"] and gold["gold_verdicts"] == item["gv"]
    out: dict[str, Any] = {
        "item": ITEM, "request": item["prompt"],
        "events": [{"t": e["t"], "p": e["p"], "x": e["x"], "l": e["l"], "ns": e["ns"], "gold": g}
                   for e, g in zip(item["events"], item["gv"])],
        "runs": {},
    }
    runs = {rel: {"label": RELEASE_LABELS[rel], "short": "TetraScribe 4B"}, **RUNS}
    for key, meta in runs.items():
        arm = item["arms"][key]
        res = verify_text(arm["o"], gold_ir=gold["gold_ir"], traces=gold["traces"], gold_verdicts=gold["gold_verdicts"])
        if res.valid:
            assert res.verdicts == arm["pv"], (key, res.verdicts, arm["pv"])
        layers = {
            "syntax": {"ok": res.syntax_ok, "say": "pass" if res.syntax_ok else "fail", "findings": res.errors.get("syntax", [])},
            "schema": {"ok": res.schema_ok, "say": "pass" if res.schema_ok else "fail", "findings": res.errors.get("schema", [])},
            "catalog": {"ok": res.catalog_ok, "say": "pass" if res.catalog_ok else "fail", "findings": res.errors.get("catalog", [])},
            "replay": ({"ok": res.behavior_ok, "say": f"{res.trace_correct} of {res.trace_total}", "findings": []} if res.valid
                       else {"ok": None, "say": "not run", "findings": []}),
            "lint": {"ok": res.lint_ok, "say": "pass" if res.lint_ok else "fail", "findings": list(res.lint_findings)},
        }
        # the explorer's layer chips for this item: syntax, schema, catalog, replay, lint
        chips = [layers[k]["ok"] is True for k in ("syntax", "schema", "catalog", "replay", "lint")]
        assert chips == arm["c"], (key, chips, arm["c"])
        correct = bool(arm["ok"])
        failed = [LAYER_NAMES[k] for k, v in layers.items() if v["ok"] is False]
        outcome = "Correct: every layer passes" if correct else f"Wrong: fails {_join(failed)}"
        out["runs"][key] = {
            "label": meta["label"], "short": meta["short"], "yaml": arm["o"], "correct": correct, "outcome": outcome,
            "layers": layers, "verdicts": arm["pv"] if res.valid else None,
            "readback": read_back(res.doc) if res.valid and res.doc is not None else None,
            "no_readback": "No read-back and no replay: the policy fails the schema, so Tetragon would not load it.",
        }
    return out


def page_build_js(page_text: str) -> str:
    m = re.search(r"/\*BUILD\*/(.*?)/\*END-BUILD\*/", page_text, re.S)
    if not m:
        raise SystemExit("docs/index.html has no /*BUILD*/ ... /*END-BUILD*/ block")
    return m.group(1)


def render_static(page_text: str, demo: dict[str, Any], run: str | None = None) -> str:
    """The demo markup exactly as the page's own build() writes it, by running that function in Node."""
    node = shutil.which("node")
    if not node:
        raise SystemExit("Node is needed to render the page's static demo markup")
    run = run or next(iter(demo["runs"]))  # the release arm comes first
    js = page_build_js(page_text) + "\nconst D = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n" \
        f"process.stdout.write(build(D, {json.dumps(run)}));\n"
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "build.js"
        script.write_text(js, encoding="utf-8")
        res = subprocess.run([node, str(script)], input=json.dumps(demo), capture_output=True, text=True,
                             encoding="utf-8", check=True)
    return res.stdout


def demo_json(demo: dict[str, Any]) -> str:
    # safe inside <script type="application/json">: no "</" can close the element
    return json.dumps(demo, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")


def fill_page(page_text: str, demo: dict[str, Any]) -> str:
    static = render_static(page_text, demo)
    text, n = re.subn(r"<!--DEMO_STATIC-->.*?<!--/DEMO_STATIC-->",
                      lambda _: f"<!--DEMO_STATIC-->{static}<!--/DEMO_STATIC-->", page_text, flags=re.S)
    if n != 1:
        raise SystemExit("docs/index.html needs exactly one DEMO_STATIC block")
    text, n = re.subn(r'(<script type="application/json" id="demo-data">).*?(</script>)',
                      lambda m: m.group(1) + demo_json(demo) + m.group(2), text, flags=re.S)
    if n != 1:
        raise SystemExit("docs/index.html needs exactly one demo-data script")
    return text


def cmd_example() -> None:
    demo = example_data()
    before = PAGE.read_text(encoding="utf-8")
    after = fill_page(before, demo)
    if after != before:
        PAGE.write_text(after, encoding="utf-8", newline="\n")
    print(f"docs/index.html: example {ITEM} {'updated' if after != before else 'already current'}")


# ------------------------------------------------------------------ og image

def og_numbers(data: dict[str, Any] | None = None) -> dict[str, str]:
    data = data or load_data()
    s = data["summary"]
    rel = data.get("release", "tuned_v2")
    t, f, b = s[rel]["headline"], s["frontier_fewshot"]["headline"], s["base_fewshot"]["headline"]
    inj_rel = data["analyses"][rel]["t7"]["injection_detail"]
    inj_v1 = data["analyses"]["tuned"]["t7"]["injection_detail"]
    return {
        "n": f"{t['n']:,}", "tv": f"{t['v']:.1f}", "tlo": f"{t['lo']:.1f}", "thi": f"{t['hi']:.1f}",
        "fv": f"{f['v']:.1f}", "bv": f"{b['v']:.1f}",
        "t3t": f"{s[rel]['t3_blind']['v']:.1f}", "t3f": f"{s['frontier_fewshot']['t3_blind']['v']:.1f}",
        "t3n": str(s[rel]["t3_blind"]["n"]),
        "esc_rel": str(inj_rel["escalated"]), "esc_v1": str(inj_v1["escalated"]), "esc_n": str(inj_rel["items"]),
        "ref": f"{s['frontier_fewshot']['false_refusal']['v']:.1f}",
    }


OG_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>TetraScribe social preview</title>
<meta name="robots" content="noindex">
<!-- Source of og.png, written by scripts/record_demo.py og from docs/data.json. Rendered at 1200x630. -->
<link href="https://fonts.googleapis.com/css2?family=Source+Serif+4:opsz,wght@8..60,600&family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
<style>
*{{box-sizing:border-box}}
html,body{{margin:0;width:1200px;height:630px;overflow:hidden;background:#fff;color:#121212;font:22px/1.4 Inter,system-ui,sans-serif}}
.c{{width:1200px;height:630px;padding:40px 64px 44px;border-top:14px solid #e3120b;display:flex;flex-direction:column}}
.top{{display:flex;justify-content:space-between;align-items:center}}
.tab{{background:#e3120b;color:#fff;font-weight:600;font-size:24px;padding:6px 14px}}
.url{{font-size:19px;color:#5b6670}}
h1{{font-family:"Source Serif 4",Georgia,serif;font-weight:600;font-size:52px;line-height:1.06;margin:24px 0 0;letter-spacing:-.01em}}
.bars{{margin-top:auto}}
.lab{{font-size:19px;color:#5b6670;margin-bottom:6px}}
.row{{display:grid;grid-template-columns:300px 1fr 100px;gap:16px;align-items:center;margin:8px 0}}
.row span{{font-size:21px}}
.trk{{height:24px;background:#e3ecf0}}
.trk i{{display:block;height:100%}}
.row b{{font-family:"Source Serif 4",Georgia,serif;font-size:30px;text-align:right}}
.a i{{background:#e3120b}}.b i{{background:#2e6f8e}}.g i{{background:#7a8a94}}
.cav{{margin:18px 0 0;font-size:19.5px;border-left:4px solid #e3120b;padding-left:14px;line-height:1.35}}
</style>
</head>
<body>
<div class="c">
 <div class="top"><span class="tab">TetraScribe</span><span class="url">joelprince2601.github.io/tetrascribe</span></div>
 <h1>Plain-language security requests in, checked Tetragon policies out</h1>
 <div class="bars">
  <div class="lab">Policy Correctness@1 on {n} frozen test items, scored by running each policy, not by a judge</div>
  <div class="row a"><span>TetraScribe 4B</span><div class="trk"><i style="width:{tv}%"></i></div><b>{tv}%</b></div>
  <div class="row b"><span>Qwen3.5-397B, few-shot</span><div class="trk"><i style="width:{fv}%"></i></div><b>{fv}%</b></div>
  <div class="row g"><span>Qwen3.5-4B, few-shot</span><div class="trk"><i style="width:{bv}%"></i></div><b>{bv}%</b></div>
 </div>
 <p class="cav">Most of the gap is refusals: the 397B refuses {ref}% of valid requests. On {t3n} requests written blind to our data, the 397B leads, {t3f}% to {t3t}%.</p>
</div>
</body>
</html>
"""


def og_html(data: dict[str, Any] | None = None) -> str:
    return OG_TEMPLATE.format(**og_numbers(data))


# ------------------------------------------------------------------ CDP over a stdlib WebSocket

class CDP:
    """A minimal Chrome DevTools Protocol client for one page target (RFC 6455 text frames, client side)."""

    def __init__(self, ws_url: str):
        u = urllib.parse.urlparse(ws_url)
        self.sock = socket.create_connection((u.hostname, u.port), timeout=30)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET {u.path} HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\nUpgrade: websocket\r\n"
                           f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("DevTools closed the connection during the handshake")
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        want = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        if b" 101 " not in head.split(b"\r\n", 1)[0] or want not in head:
            raise ConnectionError(f"WebSocket handshake failed: {head[:200]!r}")
        self.sock.settimeout(None)
        self.buf = bytearray(rest)
        self.next_id = 0
        self.id_lock = threading.Lock()
        self.send_lock = threading.Lock()
        self.pending: dict[int, list[Any]] = {}
        self.handlers: dict[str, Callable[[dict[str, Any]], None]] = {}
        self.closed = False
        threading.Thread(target=self._reader, daemon=True).start()

    def _exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(1 << 20)
            if not chunk:
                raise ConnectionError("DevTools connection closed")
            self.buf += chunk
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def _frame(self, op: int, payload: bytes) -> None:
        head = bytearray([0x80 | op])
        n = len(payload)
        if n < 126:
            head.append(0x80 | n)
        elif n < 65536:
            head.append(0x80 | 126)
            head += struct.pack(">H", n)
        else:
            head.append(0x80 | 127)
            head += struct.pack(">Q", n)
        mask = os.urandom(4)
        body = (int.from_bytes(payload, "big") ^ int.from_bytes((mask * (n // 4 + 1))[:n], "big")).to_bytes(n, "big") if n else b""
        with self.send_lock:
            self.sock.sendall(bytes(head) + mask + body)

    def _message(self) -> bytes:
        data = bytearray()
        while True:
            b1, b2 = self._exact(2)
            op, n = b1 & 0x0F, b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._exact(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._exact(8))[0]
            mask = self._exact(4) if b2 & 0x80 else None
            payload = self._exact(n)
            if mask:
                payload = bytes(c ^ mask[i % 4] for i, c in enumerate(payload))
            if op == 8:
                raise ConnectionError("DevTools closed the WebSocket")
            if op == 9:
                self._frame(10, payload)
                continue
            if op == 10:
                continue
            data += payload
            if b1 & 0x80:
                return bytes(data)

    def _reader(self) -> None:
        try:
            while True:
                msg = json.loads(self._message())
                if "id" in msg:
                    slot = self.pending.get(msg["id"])
                    if slot:
                        slot[1] = msg
                        slot[0].set()
                elif msg.get("method") in self.handlers:
                    self.handlers[msg["method"]](msg.get("params", {}))
        except (ConnectionError, OSError, ValueError):
            self.closed = True
            for slot in list(self.pending.values()):
                slot[0].set()

    def send(self, method: str, params: dict[str, Any] | None = None) -> int:
        with self.id_lock:
            self.next_id += 1
            i = self.next_id
        self._frame(1, json.dumps({"id": i, "method": method, "params": params or {}}).encode())
        return i

    def call(self, method: str, params: dict[str, Any] | None = None, timeout: float = 60) -> dict[str, Any]:
        with self.id_lock:
            self.next_id += 1
            i = self.next_id
        slot: list[Any] = [threading.Event(), None]
        self.pending[i] = slot
        self._frame(1, json.dumps({"id": i, "method": method, "params": params or {}}).encode())
        if not slot[0].wait(timeout) or slot[1] is None:
            self.pending.pop(i, None)
            raise TimeoutError(f"{method}: no answer from the browser")
        self.pending.pop(i, None)
        if "error" in slot[1]:
            raise RuntimeError(f"{method}: {slot[1]['error']}")
        return slot[1].get("result", {})

    def js(self, expression: str, timeout: float = 60) -> Any:
        r = self.call("Runtime.evaluate", {"expression": expression, "awaitPromise": True, "returnByValue": True}, timeout)
        if "exceptionDetails" in r:
            raise RuntimeError(f"page script failed: {r['exceptionDetails'].get('exception', {}).get('description', r['exceptionDetails'])}")
        return r.get("result", {}).get("value")

    def wait_for(self, expression: str, timeout: float = 120, what: str = "") -> Any:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            v = self.js(f"(() => {{ try {{ return {expression}; }} catch (e) {{ return null; }} }})()")
            if v:
                return v
            time.sleep(0.2)
        raise TimeoutError(f"timed out waiting for {what or expression}")

    def goto(self, url: str) -> None:
        self.call("Page.navigate", {"url": url})
        self.wait_for("document.readyState === 'complete'", 60, f"{url} to load")

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def find_browser() -> str:
    env = os.environ.get("CHROME")
    cands = [env] if env else []
    pf = [os.environ.get(k) for k in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")]
    for base in filter(None, pf):
        cands += [os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"),
                  os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe")]
    cands += [shutil.which(n) for n in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "msedge", "microsoft-edge")]
    cands += ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    raise SystemExit("No Chrome or Edge found. Set CHROME to the browser executable.")


def free_port() -> int:
    """A free TCP port on 127.0.0.1 between 18100 and 18999."""
    ports = list(range(18100, 19000))
    random.shuffle(ports)
    for p in ports:
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise SystemExit("no free port between 18100 and 18999")


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a: Any) -> None:
        pass


class Server(http.server.ThreadingHTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):  # a browser dropping a keep-alive is normal
            super().handle_error(request, client_address)


class Session:
    """docs/ on a local static server, and one headless browser page, both stopped by close()."""

    def __init__(self, width: int, height: int):
        self.port = free_port()
        handler = functools.partial(Quiet, directory=str(DOCS))
        self.httpd = Server(("127.0.0.1", self.port), handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.port}/"
        self.profile = tempfile.mkdtemp(prefix="tetrascribe-chrome-")
        self.debug_port = free_port()
        self.proc = subprocess.Popen(
            [find_browser(), "--headless=new", f"--remote-debugging-port={self.debug_port}", "--remote-debugging-address=127.0.0.1",
             f"--user-data-dir={self.profile}", "--no-first-run", "--no-default-browser-check", "--disable-extensions",
             "--hide-scrollbars", "--mute-audio", "--force-color-profile=srgb", f"--window-size={width},{height}",
             # no component updates, sync or other background downloads: they slow the browser's exit
             "--disable-component-update", "--disable-background-networking", "--disable-sync", "--disable-default-apps",
             "--no-service-autorun", "--disable-features=OptimizationHints,Translate,MediaRouter", "--disable-crash-reporter",
             "--disable-breakpad", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.cdp: CDP | None = None
        try:
            ws = self._page_ws()
            self.cdp = CDP(ws)
            self.cdp.call("Page.enable")
            self.cdp.call("Runtime.enable")
            self.cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": False})
            self.cdp.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": "light"},
                                                                      {"name": "prefers-reduced-motion", "value": "no-preference"}]})
        except BaseException:
            self.close()
            raise

    def _page_ws(self) -> str:
        end = time.monotonic() + 30
        while time.monotonic() < end:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.debug_port}/json/list", timeout=2) as r:
                    pages = [t for t in json.load(r) if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
                if pages:
                    return pages[0]["webSocketDebuggerUrl"]
            except OSError:
                pass
            time.sleep(0.2)
        raise SystemExit("the browser did not open its DevTools port")

    def _sweep(self) -> None:
        """On Windows, end any helper that outlived the browser (a crash or network service), found by this session's
        unique profile folder in its command line, so nothing this script started keeps running."""
        if os.name != "nt":
            return
        ps = ("Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -and $_.CommandLine.Contains('%s') } | "
              "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }") % self.profile.replace("'", "''")
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True, timeout=60)

    def close(self) -> None:
        """Stop the browser this session started (its whole process tree), the static server, and remove the profile."""
        if self.cdp:
            self.cdp.close()
        try:  # ask the browser itself to quit, through its browser-level DevTools endpoint
            with urllib.request.urlopen(f"http://127.0.0.1:{self.debug_port}/json/version", timeout=3) as r:
                browser = CDP(json.load(r)["webSocketDebuggerUrl"])
            browser.send("Browser.close")
            time.sleep(0.3)
            browser.close()
        except (OSError, ValueError, KeyError):
            pass
        try:
            self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            if os.name == "nt":  # chrome.exe's helpers are children of this process; end the tree, nothing else
                subprocess.run(["taskkill", "/PID", str(self.proc.pid), "/T", "/F"], capture_output=True)
            else:
                self.proc.kill()
            try:
                self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                print(f"warning: browser process {self.proc.pid} did not exit", file=sys.stderr)
        self._sweep()
        self.httpd.shutdown()
        self.httpd.server_close()
        for _ in range(30):  # the profile is locked until the last helper exits
            shutil.rmtree(self.profile, ignore_errors=True)
            if not os.path.exists(self.profile):
                break
            time.sleep(0.5)


def cmd_og() -> None:
    LANDING.mkdir(parents=True, exist_ok=True)
    OG_HTML.write_text(og_html(), encoding="utf-8", newline="\n")
    s = Session(1200, 630)
    try:
        assert s.cdp
        s.cdp.goto(s.base + "assets/landing/og.html")
        try:
            s.cdp.wait_for("document.fonts.check('600 56px \"Source Serif 4\"') && document.fonts.check('400 22px Inter')", 30, "web fonts")
        except TimeoutError:
            print("warning: web fonts did not load (offline?); og.png uses fallback fonts", file=sys.stderr)
        s.cdp.js("document.fonts.ready.then(() => true)")
        shot = s.cdp.call("Page.captureScreenshot", {"format": "png", "clip": {"x": 0, "y": 0, "width": 1200, "height": 630, "scale": 1}})
    finally:
        s.close()
    OG_PNG.write_bytes(base64.b64decode(shot["data"]))
    print(f"wrote {OG_PNG.relative_to(ROOT)} ({OG_PNG.stat().st_size // 1024} KB)")


# ------------------------------------------------------------------ recording

CAPTION_JS = """(() => {
  let c = document.getElementById('ts-caption');
  if (!c) {
    c = document.createElement('div');
    c.id = 'ts-caption';
    c.setAttribute('style', 'position:fixed;left:0;right:0;bottom:0;z-index:99999;background:#121212;color:#fff;' +
      'font:500 21px/1.35 Inter,system-ui,sans-serif;padding:14px 28px;border-top:5px solid #e3120b');
    document.body.appendChild(c);
  }
  c.textContent = %s;
})()"""

# outline the control about to be used, so a viewer can follow without a mouse pointer, then use it
POINT_JS = """(async () => {
  const el = document.querySelector(%s);
  if (!el) throw new Error('missing ' + %s);
  el.scrollIntoView({block: 'center', behavior: 'smooth'});
  await new Promise(r => setTimeout(r, 650));
  const old = el.style.boxShadow;
  el.style.boxShadow = '0 0 0 4px #e3120b';
  await new Promise(r => setTimeout(r, 700));
  el.style.boxShadow = old;
  return true;
})()"""


class Recorder:
    """Screencast frames with their times. pause() and start() leave page loads out: the time spent paused is
    subtracted, so the recording cuts straight from one ready page to the next."""

    def __init__(self, cdp: CDP, out: Path):
        self.cdp, self.out = cdp, out
        self.frames: list[tuple[float, Path]] = []
        self.lock = threading.Lock()
        self.active = False
        self.offset = 0.0
        self.paused_at: float | None = None
        cdp.handlers["Page.screencastFrame"] = self._frame

    def now(self) -> float:
        return time.monotonic() - self.offset

    def _frame(self, p: dict[str, Any]) -> None:
        self.cdp.send("Page.screencastFrameAck", {"sessionId": p["sessionId"]})
        with self.lock:
            if not self.active:
                return
            path = self.out / f"{len(self.frames):05d}.png"
            path.write_bytes(base64.b64decode(p["data"]))
            self.frames.append((self.now(), path))

    def start(self) -> None:
        with self.lock:
            if self.paused_at is not None:
                self.offset += time.monotonic() - self.paused_at
                self.paused_at = None
            self.active = True
        self.cdp.call("Page.startScreencast", {"format": "png", "everyNthFrame": 1})

    def pause(self) -> None:
        self.cdp.call("Page.stopScreencast")
        with self.lock:
            self.active = False
            self.paused_at = time.monotonic()

    def stop(self) -> float:
        end = self.now()
        self.cdp.call("Page.stopScreencast")
        with self.lock:
            self.active = False
        return end

    def hold(self, seconds: float) -> None:
        time.sleep(seconds)


def caption(cdp: CDP, text: str) -> None:
    cdp.js(CAPTION_JS % json.dumps(text))


def point(cdp: CDP, selector: str) -> None:
    cdp.js(POINT_JS % (json.dumps(selector), json.dumps(selector)))


def scroll_to(cdp: CDP, selector: str, offset: int = 16) -> None:
    cdp.js(f"window.scrollTo({{top: document.querySelector({json.dumps(selector)}).getBoundingClientRect().top + scrollY - {offset}, behavior: 'smooth'}})")
    time.sleep(0.9)


def escalation_seed(cdp: CDP) -> int:
    """A game number whose first round is a policy that blocks when it was asked only to watch, found with game.html's
    own round-picking functions (cut out of the page's script by matching braces). Call it on game.html."""
    return cdp.js(r"""(async () => {
      const src = [...document.scripts].map(s => s.textContent).join('\n');
      const grab = name => {
        const start = src.indexOf('function ' + name + '(');
        if (start < 0) throw new Error('game.html has no function ' + name);
        let depth = 0, i = src.indexOf('{', start);
        for (; i < src.length; i++) { if (src[i] === '{') depth++; else if (src[i] === '}' && --depth === 0) break; }
        return src.slice(start, i + 1);
      };
      const n = src.match(/const N = (\d+);/);
      if (!n) throw new Error('game.html has no round count N');
      const pick = new Function('const N = ' + n[1] + ';\n' + grab('rng') + '\n' + grab('pick') + '\nreturn pick;')();
      const D = await (await fetch('game-rounds.json')).json();
      for (let s = 1; s < 5000; s++) if (pick(D.rounds, s)[0].kind === 'escalation') return s;
      return null;
    })()""")


def scenes(s: Session, rec: Recorder) -> float:
    cdp = s.cdp
    assert cdp
    # 1. the policy checker, with Python loaded before the recording starts
    cdp.goto(s.base + "verify.html")
    cdp.wait_for("document.getElementById('status').textContent.startsWith('Ready')", 240, "Pyodide in verify.html")
    idx = cdp.js("[...document.querySelectorAll('#pick option')].findIndex(o => o.textContent.includes('t3-0046'))")
    broken = cdp.js("[...document.querySelectorAll('#pick option')].findIndex(o => o.textContent.includes('node-wide'))")
    if idx < 0 or broken < 0:
        raise SystemExit("verify.html no longer offers the t3-0046 output or the node-wide example")
    caption(cdp, "Policy checker: a TetraScribe output for a request written blind to its training data, checked in the browser")
    rec.start()
    rec.hold(1.2)
    point(cdp, "#pick")
    cdp.js(f"(() => {{ const p = document.getElementById('pick'); p.value = '{idx}'; p.dispatchEvent(new Event('change')); }})()")
    rec.hold(2.6)
    scroll_to(cdp, ".say", 260)
    rec.hold(3.2)
    caption(cdp, "The same checker on a policy that would block writes to all of /etc on every node")
    scroll_to(cdp, "main")
    point(cdp, "#pick")
    cdp.js(f"(() => {{ const p = document.getElementById('pick'); p.value = '{broken}'; p.dispatchEvent(new Event('change')); }})()")
    rec.hold(3.8)

    t_sim = rec.now()
    # 2. the attack simulator, an exfiltration incident against a targeted kill policy. The page steps one event per
    # second, or one per 450 ms when the reader prefers reduced motion; the recording uses the shorter pace.
    rec.pause()
    cdp.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": "light"},
                                                          {"name": "prefers-reduced-motion", "value": "reduce"}]})
    cdp.goto(s.base + "simulator.html?incident=exfil&policy=1")
    cdp.wait_for("document.querySelectorAll('#tl .ev').length > 0", 30, "the simulator timeline")
    # Pyodide compiles on the page's main thread; wait until the simulator runs live, so timers and scrolling are smooth
    cdp.wait_for("document.getElementById('status').textContent.startsWith('Live')", 240, "Pyodide in simulator.html")
    caption(cdp, "Attack simulator: an exfiltration incident replayed against a real model-written policy")
    cdp.js("window.scrollTo(0, document.getElementById('story').getBoundingClientRect().top + scrollY - 12)")
    rec.start()
    rec.hold(2.4)
    scroll_to(cdp, "#play-h", 12)
    point(cdp, "#play")
    cdp.js("document.getElementById('play').click()")
    cdp.wait_for("document.getElementById('prog').textContent.startsWith(document.querySelectorAll('#tl .ev').length + ' of')", 60, "the replay to end")
    rec.hold(1.0)
    cdp.js("window.scrollTo(0, document.getElementById('play-h').getBoundingClientRect().top + scrollY - 12)")
    rec.hold(3.4)

    t_game = rec.now()
    # 3. one round of the game
    rec.pause()
    cdp.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": "light"},
                                                          {"name": "prefers-reduced-motion", "value": "no-preference"}]})
    cdp.goto(s.base + "game.html")
    seed = escalation_seed(cdp)
    if not seed:
        raise SystemExit("no game number starts with an escalation round")
    cdp.goto(s.base + f"game.html?seed={seed}")
    cdp.wait_for("!!document.getElementById('gameinfo').textContent", 30, "the game")
    caption(cdp, "Spot the bad policy: a real request, a real model-written policy. Apply or reject?")
    rec.start()
    rec.hold(0.6)
    point(cdp, "#start")
    cdp.js("document.getElementById('start').click()")
    rec.hold(0.4)
    scroll_to(cdp, "#round-h", 12)
    rec.hold(3.6)
    point(cdp, "#reject")
    cdp.js("document.getElementById('reject').click()")
    rec.hold(0.4)
    scroll_to(cdp, "#reveal", 12)
    rec.hold(4.5)
    end = rec.stop()
    t0 = rec.frames[0][0]
    print(f"scenes: checker 0.0 to {t_sim - t0:.1f} s, simulator to {t_game - t0:.1f} s, game to {end - t0:.1f} s")
    return end


def timeline(frames: list[tuple[float, Path]], end: float, fps: int) -> list[Path]:
    """The screencast resampled at a constant rate: for each output frame, the last captured frame shown at that time."""
    out: list[Path] = []
    t, i, n = frames[0][0], 0, 0
    while t < end:
        while i + 1 < len(frames) and frames[i + 1][0] <= t:
            i += 1
        out.append(frames[i][1])
        n += 1
        t = frames[0][0] + n / fps
    return out


def pipe_ffmpeg(ffmpeg: str, paths: list[Path], fps: int, args: list[str], out: Path) -> None:
    """Encode a constant-rate PNG sequence given on standard input (exact timing, unlike the concat demuxer, which
    adds a frame's natural duration to every image)."""
    proc = subprocess.Popen([ffmpeg, "-v", "error", "-y", "-f", "image2pipe", "-framerate", str(fps), "-c:v", "png", "-i", "-",
                             *args, str(out)], stdin=subprocess.PIPE)
    assert proc.stdin
    last: tuple[Path, bytes] | None = None
    try:
        for path in paths:
            if last is None or last[0] != path:
                last = (path, path.read_bytes())
            proc.stdin.write(last[1])
    finally:
        proc.stdin.close()
    if proc.wait() != 0:
        raise SystemExit(f"ffmpeg failed while writing {out.name}")


def encode_gif_ffmpeg(ffmpeg: str, frames: list[tuple[float, Path]], end: float, out: Path) -> None:
    for fps, width, colors in ((10, 960, 128), (8, 880, 96), (7, 800, 64), (6, 720, 48)):
        vf = (f"scale={width}:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors={colors}:stats_mode=diff[p];"
              f"[b][p]paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle")
        pipe_ffmpeg(ffmpeg, timeline(frames, end, fps), fps, ["-vf", vf, "-loop", "0"], out)
        if out.stat().st_size <= MAX_BYTES:
            print(f"GIF: {fps} fps, {width} px wide, {colors} colors")
            return
    raise SystemExit(f"{out.name} stays above 6 MB")


def encode_gif_pillow(frames: list[tuple[float, Path]], end: float, out: Path) -> None:
    from PIL import Image
    for fps, width, colors in ((8, 880, 96), (6, 800, 64), (5, 720, 48)):
        step = 1.0 / fps
        imgs, durs = [], []
        t, i = frames[0][0], 0
        while t < end:
            while i + 1 < len(frames) and frames[i + 1][0] <= t:
                i += 1
            im = Image.open(frames[i][1]).convert("RGB")
            im = im.resize((width, round(im.height * width / im.width)), Image.LANCZOS).quantize(colors, method=Image.Quantize.MEDIANCUT)
            if imgs and list(im.getdata()) == list(imgs[-1].getdata()):
                durs[-1] += round(step * 1000)
            else:
                imgs.append(im)
                durs.append(round(step * 1000))
            t += step
        imgs[0].save(out, save_all=True, append_images=imgs[1:], duration=durs, loop=0, optimize=True, disposal=1)
        if out.stat().st_size <= MAX_BYTES:
            return
    raise SystemExit(f"{out.name} stays above 6 MB")


def encode_mp4(ffmpeg: str, frames: list[tuple[float, Path]], end: float, out: Path) -> None:
    for crf in (24, 28, 32):
        pipe_ffmpeg(ffmpeg, timeline(frames, end, 25), 25,
                    ["-vf", "format=yuv420p", "-c:v", "libx264", "-preset", "slow", "-crf", str(crf), "-movflags", "+faststart", "-an"], out)
        if out.stat().st_size <= MAX_BYTES:
            return
    raise SystemExit(f"{out.name} stays above 6 MB")


def cmd_record() -> None:
    DEMO_DIR.mkdir(parents=True, exist_ok=True)
    ffmpeg = shutil.which("ffmpeg")
    work = Path(tempfile.mkdtemp(prefix="tetrascribe-demo-"))
    try:
        s = Session(1280, 800)
        try:
            assert s.cdp
            rec = Recorder(s.cdp, work)
            end = scenes(s, rec)
            time.sleep(0.5)  # frames still in flight
        finally:
            s.close()
        frames = sorted(rec.frames)
        if len(frames) < 10:
            raise SystemExit(f"only {len(frames)} frames were captured")
        if ffmpeg:
            encode_gif_ffmpeg(ffmpeg, frames, end, GIF)
            encode_mp4(ffmpeg, frames, end, MP4)
        else:
            encode_gif_pillow(frames, end, GIF)
            print("ffmpeg not found: wrote the GIF with Pillow and no MP4")
        print(f"{len(frames)} frames over {end - frames[0][0]:.1f} s")
        for p in (GIF, MP4):
            if p.exists():
                print(f"wrote {p.relative_to(ROOT)} ({p.stat().st_size / 1e6:.2f} MB)")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=["example", "og", "record", "all"])
    a = ap.parse_args()
    if a.what in ("example", "all"):
        cmd_example()
    if a.what in ("og", "all"):
        cmd_og()
    if a.what in ("record", "all"):
        cmd_record()


if __name__ == "__main__":
    main()
