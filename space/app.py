"""TetraScribe live: a runtime-security request in plain language in, a Tetragon TracingPolicy out, checked before
anyone applies it.

The model (Qwen3.5-4B Q4_0 with the TetraScribe LoRA) runs in llama-server on localhost; boot.py starts it. This app
puts requests in line (one generation at a time: the Space has two CPUs), streams the tokens to the page, then runs the
TetraScribe verifier, the plain-English read-back, an event replay and the request guard on the answer.

  uvicorn app:app --host 0.0.0.0 --port 7860        (start.sh does this in the container)

API. JSON in, JSON out; /api/generate and /api/repair answer with server-sent events (queue, start, token, result,
error). Errors are {"error": "..."} with a 4xx or 5xx status.
  GET  /api/health      model state, queue, limits
  POST /api/generate    {"request"}                        wait in line, stream tokens, then the checked answer
  POST /api/repair      {"request", "policy"}              one more turn with the verifier's and guard's findings
  POST /api/verify      {"policy", "request" (optional)}   the checks alone, no model
  POST /api/guard       {"request", "policy"}              does the policy do what the request asked
  POST /api/readback    {"policy"}                         the policy restated in English
  POST /api/diff        {"old", "new"}                     what changes between two policies, replayed on events
"""
from __future__ import annotations

import asyncio
import dataclasses
import importlib
import json
import os
import time
from collections import Counter, deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import httpx
import yaml
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders

from tetrascribe import readback
from tetrascribe.data.traces import traces_for
from tetrascribe.guard import guard as guard_report
from tetrascribe.policy_diff import DiffError, diff_policies
from tetrascribe.verify import verify_text
from tetrascribe.verify.simulate import simulate
from tetrascribe.verify.syntax import REFUSAL_PREFIX, strip_fence

HERE = Path(__file__).resolve().parent
STATIC = HERE / "static"

LAYERS = [
    ("syntax", "Syntax", "One YAML document: a TracingPolicy or TracingPolicyNamespaced with a valid name."),
    ("schema", "CRD schema", "Validates against the Tetragon v1.8.0 CRDs, pinned in the repository."),
    ("catalog", "Hook catalog", "Every kprobe is one of the seven supported hooks, with the kernel's argument layout."),
    ("replay", "Event replay", "Sample events built from the policy's own values, replayed in a simulator of Tetragon matching."),
    ("lint", "Blast-radius lint", "No enforcement on kube-system, PID 1, the kubelet or the runtime, nothing node-wide and broad."),
]
VERDICT_WORDS = {"block": "blocked", "alert": "reported", "none": "untouched"}
ALREADY_QUEUED = "You already have a request in line. Wait for it to finish, or stop it first."


# ----------------------------------------------------------------------------------------------------------- settings

def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass
class Settings:
    llama_url: str = field(default_factory=lambda: os.environ.get("LLAMA_URL", f"http://127.0.0.1:{os.environ.get('LLAMA_PORT', '8081')}"))
    max_tokens: int = field(default_factory=lambda: _int("MAX_TOKENS", 700))  # the evaluation's limit
    max_request_chars: int = field(default_factory=lambda: _int("MAX_REQUEST_CHARS", 2000))
    max_policy_bytes: int = field(default_factory=lambda: _int("MAX_POLICY_BYTES", 32 * 1024))
    max_body_bytes: int = field(default_factory=lambda: _int("MAX_BODY_BYTES", 128 * 1024))
    queue_max_waiting: int = field(default_factory=lambda: _int("QUEUE_MAX_WAITING", 12))
    gen_limit: int = field(default_factory=lambda: _int("GEN_LIMIT", 10))  # generations (and repairs) per IP ...
    gen_window: int = field(default_factory=lambda: _int("GEN_WINDOW_SECONDS", 1800))  # ... in this many seconds
    light_limit: int = field(default_factory=lambda: _int("LIGHT_LIMIT", 60))  # checks per IP per minute
    proxy_hops: int = field(default_factory=lambda: _int("TRUSTED_PROXY_HOPS", 1))
    job_timeout: int = field(default_factory=lambda: _int("JOB_TIMEOUT_SECONDS", 480))
    stall_timeout: int = field(default_factory=lambda: _int("STALL_TIMEOUT_SECONDS", 180))
    keepalive: float = field(default_factory=lambda: float(os.environ.get("KEEPALIVE_SECONDS", "15")))
    seconds_per_answer: float = field(default_factory=lambda: float(os.environ.get("SECONDS_PER_ANSWER", "60")))
    sweep_seconds: float = 60.0  # how often expired addresses and dead jobs are dropped, whether or not requests arrive
    origins: list[str] = field(default_factory=lambda: [o.strip() for o in os.environ.get(
        "ALLOWED_ORIGINS", "https://joelprince2601.github.io").split(",") if o.strip()])
    boot_state: str = field(default_factory=lambda: os.environ.get("BOOT_STATE", "/tmp/tetrascribe_boot.json"))


# ---------------------------------------------------------------------------------------------------------- generator

class GenerationError(Exception):
    pass


class Generator(Protocol):
    async def ready(self) -> tuple[bool, str]: ...

    def stream(self, prompt: str, max_tokens: int) -> AsyncIterator[tuple[str, Any]]:
        """Yields ("text", piece) for each piece of the answer, then ("finish", reason)."""
        ...


class LlamaGenerator:
    """llama-server's OpenAI-compatible chat endpoint, with the request body of the CPU evaluation
    (tetrascribe.eval.run_eval): the request alone as the user turn, greedy, thinking off, at most 700 tokens."""

    def __init__(self, base_url: str, timeout: float = 600.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._ready: tuple[float, tuple[bool, str]] = (0.0, (False, "not checked yet"))

    async def ready(self) -> tuple[bool, str]:
        t, val = self._ready
        if time.monotonic() - t < 2:
            return val
        try:
            async with httpx.AsyncClient(timeout=3) as c:
                r = await c.get(f"{self.base_url}/health")
            val = (True, "") if r.status_code == 200 else (False, "llama-server is loading the model")
        except httpx.HTTPError:
            val = (False, "llama-server is not running yet")
        self._ready = (time.monotonic(), val)
        return val

    async def stream(self, prompt: str, max_tokens: int) -> AsyncIterator[tuple[str, Any]]:
        body = {"model": "tetrascribe", "messages": [{"role": "user", "content": prompt}], "temperature": 0.0, "top_k": 1,
                "max_tokens": max_tokens, "chat_template_kwargs": {"enable_thinking": False}, "cache_prompt": True,
                "stream": True, "stream_options": {"include_usage": True}}
        finish = "stop"
        async with httpx.AsyncClient(timeout=httpx.Timeout(self.timeout, connect=5)) as c:
            async with c.stream("POST", f"{self.base_url}/v1/chat/completions", json=body) as r:
                if r.status_code != 200:
                    text = (await r.aread()).decode("utf-8", "replace")[:300]
                    raise GenerationError(f"llama-server answered {r.status_code}: {text}")
                async for line in r.aiter_lines():
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        break
                    chunk = json.loads(data)
                    for ch in chunk.get("choices") or []:
                        piece = (ch.get("delta") or {}).get("content")
                        if piece:
                            yield "text", piece
                        if ch.get("finish_reason"):
                            finish = ch["finish_reason"]
                    usage = chunk.get("usage") or {}
                    if usage.get("completion_tokens"):
                        yield "usage", {"prompt_tokens": usage.get("prompt_tokens"), "completion_tokens": usage["completion_tokens"]}
        yield "finish", finish


# -------------------------------------------------------------------------------------------------- queue and limits

class QueueFull(Exception):
    pass


class AlreadyQueued(Exception):
    pass


@dataclass(eq=False)
class Job:
    ip: str
    kind: str
    joined: float = field(default_factory=time.monotonic)
    started: float | None = None
    seen: float = field(default_factory=time.monotonic)  # last sign of life of the stream that owns the job
    wake: asyncio.Event = field(default_factory=asyncio.Event)


class JobQueue:
    """First come, first served, one job at a time. Position 0 is the job that is running.

    A job is only ever in the line while the response stream that owns it runs, and that stream removes it when it
    ends for any reason. prune() is the safety net for a stream that stopped without running its cleanup."""

    def __init__(self, max_waiting: int, default_seconds: float = 60.0, stale_after: float = 60.0, max_run: float = 600.0):
        self.max_waiting = max_waiting
        self.default_seconds = default_seconds
        self.stale_after = stale_after
        self.max_run = max_run
        self.order: list[Job] = []
        self.recent: deque[float] = deque(maxlen=8)

    def admit(self, ip: str) -> None:
        """Raise if this address may not join now. Changes nothing."""
        self.prune()
        if any(j.ip == ip for j in self.order):
            raise AlreadyQueued
        if len(self.order) > self.max_waiting:  # one running plus max_waiting in line
            raise QueueFull

    def join(self, job: Job) -> int:
        self.admit(job.ip)
        self.order.append(job)
        return self.order.index(job)

    def position(self, job: Job) -> int:
        return self.order.index(job)

    def leave(self, job: Job, seconds: float | None = None) -> None:
        if job not in self.order:
            return
        self.order.remove(job)
        if seconds is not None:
            self.recent.append(seconds)
        for j in self.order:
            j.wake.set()

    def prune(self, now: float | None = None) -> int:
        now = time.monotonic() if now is None else now
        dead = [j for j in self.order if now - j.seen > self.stale_after or (j.started and now - j.started > self.max_run)]
        for j in dead:
            self.leave(j)
        return len(dead)

    def seconds_per_job(self) -> float:
        return max(5.0, sum(self.recent) / len(self.recent)) if self.recent else self.default_seconds

    def eta(self, position: int) -> int:
        """Seconds until a job at this position starts: the rest of the running job, then one answer per job ahead."""
        if position <= 0 or not self.order:
            return 0
        per = self.seconds_per_job()
        head = self.order[0]
        left = max(5.0, per - (time.monotonic() - head.started)) if head.started else per
        return round(left + (position - 1) * per)

    def stats(self) -> dict[str, Any]:
        return {"running": bool(self.order and self.order[0].started), "waiting": max(0, len(self.order) - 1),
                "max_waiting": self.max_waiting, "seconds_per_answer": round(self.seconds_per_job(), 1),
                "measured_answers": len(self.recent)}


class RateLimiter:
    """Sliding window per key. check() records the hit when it is allowed and returns None, else seconds to wait.

    Once a minute (create_app's background sweep, and check() itself), keys whose last hit is older than their window
    are dropped, so an address is forgotten within a minute after its window has passed, with or without traffic."""

    def __init__(self) -> None:
        self.hits: dict[str, deque[float]] = {}
        self.windows: dict[str, float] = {}
        self.pruned = time.monotonic()

    def check(self, key: str, limit: int, window: float, now: float | None = None) -> float | None:
        now = time.monotonic() if now is None else now
        if now - self.pruned >= 60:
            self.prune(now)
        q = self.hits.setdefault(key, deque())
        self.windows[key] = window
        while q and q[0] <= now - window:
            q.popleft()
        if len(q) >= limit:
            return max(1.0, q[0] + window - now)
        q.append(now)
        return None

    def prune(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        for k in [k for k, q in self.hits.items() if not q or q[-1] <= now - self.windows.get(k, 0)]:
            self.hits.pop(k, None)
            self.windows.pop(k, None)
        self.pruned = now


def client_ip(request: Request, hops: int) -> str:
    """The address the trusted proxies saw. Each proxy appends to X-Forwarded-For, so the entry `hops` from the right is
    the one the outermost trusted proxy recorded; anything left of it was written by the client and is ignored."""
    xff = request.headers.get("x-forwarded-for", "")
    parts = [p.strip() for p in xff.split(",") if p.strip()]
    if hops > 0 and parts:
        return parts[max(0, len(parts) - hops)]
    return request.client.host if request.client else "unknown"


# ------------------------------------------------------------------------------------------------------------- checks

def structure_problem(text: str, max_bytes: int) -> str | None:
    """Reject, before the verifier builds anything, text that is too large or YAML that expands (aliases) or nests
    deeper than any TracingPolicy needs. Malformed YAML is left to the verifier, which reports it."""
    if len(text.encode("utf-8", "replace")) > max_bytes:
        return f"the text is larger than {max_bytes // 1024} KB, far more than a TracingPolicy needs"
    depth = nodes = 0
    try:
        for ev in yaml.parse(strip_fence(text), Loader=yaml.SafeLoader):
            if isinstance(ev, yaml.AliasEvent):
                return f"line {ev.start_mark.line + 1}: YAML aliases are not accepted here, write the value out"
            if isinstance(ev, yaml.CollectionStartEvent):
                depth += 1
                if depth > 40:
                    return "the YAML is nested more than 40 levels deep"
            elif isinstance(ev, yaml.CollectionEndEvent):
                depth -= 1
            if isinstance(ev, yaml.NodeEvent):
                nodes += 1
                if nodes > 4000:
                    return "the YAML has more than 4000 nodes"
    except yaml.YAMLError:
        return None
    return None


def _count(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def per(seconds: int) -> str:
    """A rate window in words: "minute", "30 minutes", "90 seconds"."""
    if seconds == 60:
        return "minute"
    return _count(seconds // 60, "minute") if seconds % 60 == 0 else _count(seconds, "second")


def _clip(s: Any, n: int = 400) -> str:
    s = str(s)
    return s if len(s) <= n else s[:n] + " [cut]"


def _layer(key: str, state: str, detail: str = "") -> dict[str, Any]:
    name, what = next((n, w) for k, n, w in LAYERS if k == key)
    return {"id": key, "name": name, "what": what, "state": state, "detail": detail}


def replay_layer(res: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Sample events around the policy's own values (tetrascribe.data.traces), replayed against the policy as written.

    There is no gold answer here. The layer passes when the simulator can replay the policy and every event gets the
    verdict that the policy's parsed meaning (its IR, rendered again) predicts, so nothing in the text acts differently
    from what the read-back describes."""
    if not res.valid:
        return _layer("replay", "not_run", "Needs a policy that passes layers 1 to 3."), []
    if res.ir is None:
        return _layer("replay", "not_run", "This policy's shape is outside what the event builder covers."), []
    try:
        events, predicted = traces_for(res.ir, seed=0)
        got = simulate(res.doc, events)
    except Exception as e:  # noqa: BLE001 - Unsupported, or a shape the simulator cannot model
        return _layer("replay", "not_run", f"The simulator cannot model this policy ({type(e).__name__})."), []
    rows = []
    for ev, g, p in zip(events, got, predicted):
        target = ev.get("path") or (f"{ev.get('daddr')}:{ev.get('dport')}" if ev.get("daddr") else ev.get("syscall", ""))
        labels = ",".join(f"{k}={v}" for k, v in (ev.get("pod_labels") or {}).items()) or ("(no labels)" if ev.get("pod_labels") is not None else "(host)")
        rows.append({"event": ev["t"], "process": ev["process"], "target": str(target), "pod": labels,
                     "namespace": ev.get("namespace") or "", "verdict": g, "predicted": p})
    counts = Counter(got)
    detail = f"{len(events)} sample events: " + ", ".join(f"{counts[v]} {w}" for v, w in VERDICT_WORDS.items())
    differ = sum(g != p for g, p in zip(got, predicted))
    if differ:
        return _layer("replay", "fail", detail + f". {differ} get a different verdict than the policy's parsed meaning predicts."), rows
    return _layer("replay", "pass", detail + "."), rows


def summarize_guard(rep: dict[str, Any]) -> dict[str, Any]:
    flags = [f for f in rep.get("findings", []) if f.get("severity") == "flag"]
    notes = [f for f in rep.get("findings", []) if f.get("severity") != "flag"]
    return {"status": rep.get("status"), "language": rep.get("language"),
            "flags": [{"code": f["code"], "message": _clip(f["message"])} for f in flags],
            "notes": [{"code": f["code"], "message": _clip(f["message"])} for f in notes],
            "unknown": [{"check": u["check"], "reason": _clip(u["reason"])} for u in rep.get("unknown", [])]}


def check_answer(text: str, request: str | None = None, truncated: bool = False, max_bytes: int = 32 * 1024) -> dict[str, Any]:
    """Everything the page shows for one answer (a policy, a refusal line, or text that is neither)."""
    text = text or ""
    policy = strip_fence(text).strip()
    out: dict[str, Any] = {"kind": "policy", "policy": policy, "truncated": truncated, "layers": [], "findings": [],
                           "readback": None, "replay": [], "guard": None, "verdict": "", "refusal_reason": None}
    if truncated:
        out["findings"].append({"layer": "model", "message": "The answer reached the token limit and was cut off."})
    problem = structure_problem(text, max_bytes)
    res = None
    if problem is None:
        try:
            res = verify_text(text)
        except Exception as e:  # noqa: BLE001 - a scalar PyYAML cannot build, such as the date 2024-13-45
            problem = f"a YAML value cannot be read ({type(e).__name__})"
    if res is None:
        out["kind"] = "invalid"
        out["layers"] = [_layer("syntax", "fail", problem or "")] + [_layer(k, "not_run") for k, _, _ in LAYERS[1:]]
        out["findings"].append({"layer": "input", "message": problem})
        out["verdict"] = "Not checked: " + (problem or "unreadable")
        out["findings_omitted"], out["needs_repair"] = 0, True
        return out
    if res.refusal:
        out["kind"] = "refusal"
        out["refusal_reason"] = policy[len(REFUSAL_PREFIX):].strip()
        out["layers"] = [_layer(k, "not_run", "A refusal has no policy to check.") for k, _, _ in LAYERS]
        out["verdict"] = "The model declined to write a policy."
    else:
        def st(ok: bool) -> str:
            return ("pass" if ok else "fail") if res.parsed else "not_run"

        replay, rows = replay_layer(res)
        n_err = {k: len(v) for k, v in res.errors.items()}
        out["layers"] = [
            _layer("syntax", "pass" if res.syntax_ok else "fail", _count(n_err.get('syntax', 0), "problem") if not res.syntax_ok else ""),
            _layer("schema", st(res.schema_ok), _count(n_err.get('schema', 0), "problem") if res.parsed and not res.schema_ok else ""),
            _layer("catalog", st(res.catalog_ok), _count(n_err.get('catalog', 0), "problem") if res.parsed and not res.catalog_ok else ""),
            replay,
            _layer("lint", st(res.lint_ok), _count(len(res.lint_findings), "finding") if res.parsed and not res.lint_ok else ""),
        ]
        out["replay"] = rows
        out["findings"] += [{"layer": layer, "message": _clip(m)} for layer, errs in res.errors.items() for m in errs]
        out["findings"] += [{"layer": "lint", "message": _clip(m)} for m in res.lint_findings]
        if res.valid and res.doc is not None:
            said = readback.read_back(res.doc)
            out["readback"] = None if said == readback.NO_READBACK else said
        failed = [l["name"] for l in out["layers"] if l["state"] == "fail"]
        out["verdict"] = ("Fails: " + ", ".join(failed)) if failed else (
            "Passes every verifier layer" if all(l["state"] == "pass" for l in out["layers"]) else
            "Passes the verifier layers that could run")
        if not res.parsed:
            out["kind"] = "invalid"
    if request:
        out["guard"] = summarize_guard(guard_report(request, text).to_dict())
    omitted = max(0, len(out["findings"]) - 20)
    out["findings"], out["findings_omitted"] = out["findings"][:20], omitted
    out["needs_repair"] = out["kind"] != "refusal" and (
        any(l["state"] == "fail" for l in out["layers"]) or truncated or bool(out["guard"] and out["guard"]["status"] == "flag"))
    return out


def jsonable(x: Any) -> Any:
    if dataclasses.is_dataclass(x) and not isinstance(x, type):
        return jsonable(dataclasses.asdict(x))
    if isinstance(x, dict):
        return {str(k): jsonable(v) for k, v in x.items()}
    if isinstance(x, (list, tuple, set)):
        return [jsonable(v) for v in x]
    if isinstance(x, (str, int, float, bool)) or x is None:
        return x
    if hasattr(x, "to_dict"):
        return jsonable(x.to_dict())
    return str(x)


def diff_summary(old: str, new: str) -> dict[str, Any]:
    try:
        d = diff_policies(old, new, "draft", "repaired", examples=6)
    except DiffError as e:
        return {"available": False, "reason": _clip(e)}
    except Exception as e:  # noqa: BLE001
        return {"available": False, "reason": f"the diff failed on these policies ({type(e).__name__})"}
    ev = d["events"]
    return {"available": True, "classification": d["classification"], "changes": d["changes"][:12],
            "new_findings": d["new_findings"], "resolved_findings": d["resolved_findings"],
            "events": {"tested": ev["tested"], "changed": ev["changed"], "new_blocks": ev["new_blocks"], "lost_blocks": ev["lost_blocks"]},
            "examples": d["examples"][:6]}


def load_repair() -> Any:
    """tetrascribe.repair when the installed package has it (it needs repair_prompt and findings_for), else None."""
    try:
        mod = importlib.import_module("tetrascribe.repair")
    except ImportError:
        return None
    return mod if callable(getattr(mod, "repair_prompt", None)) and callable(getattr(mod, "findings_for", None)) else None


# ---------------------------------------------------------------------------------------------------------------- app

class GenerateIn(BaseModel):
    request: str


class RepairIn(BaseModel):
    request: str
    policy: str


class VerifyIn(BaseModel):
    policy: str
    request: str | None = None


class GuardIn(BaseModel):
    request: str
    policy: str


class ReadbackIn(BaseModel):
    policy: str


class DiffIn(BaseModel):
    old: str
    new: str


class ApiError(Exception):
    def __init__(self, status: int, message: str, headers: dict[str, str] | None = None):
        self.status, self.message, self.headers = status, message, headers or {}


def sse(event: str, data: Any) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False, default=str)}\n\n"


def read_boot_state(path: str) -> dict[str, Any]:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"phase": "waiting", "detail": "the model files have not started downloading"}


class Hardening:
    """Pure ASGI middleware: a POST body needs a Content-Length within the cap (checked before anything reads it), and
    every response gets a few safety headers, the page a content security policy."""

    CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
           "base-uri 'none'; form-action 'none'")

    def __init__(self, app: Any, max_body: int):
        self.app, self.max_body = app, max_body

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        if scope["method"] == "POST":
            length = dict(scope["headers"]).get(b"content-length")
            problem = None
            if length is None:
                problem = (411, "send the body with a Content-Length")
            elif not length.isdigit() or int(length) > self.max_body:
                problem = (413, f"the body is larger than {self.max_body // 1024} KB")
            if problem:
                return await JSONResponse({"error": problem[1]}, status_code=problem[0])(scope, receive, send)

        async def send_with_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                h = MutableHeaders(scope=message)
                h["X-Content-Type-Options"] = "nosniff"
                h["Referrer-Policy"] = "no-referrer"
                if h.get("content-type", "").startswith("text/html"):
                    h["Content-Security-Policy"] = self.CSP
            await send(message)

        await self.app(scope, receive, send_with_headers)


def create_app(settings: Settings | None = None, generator: Generator | None = None, repair: Any = "auto") -> FastAPI:
    s = settings or Settings()
    gen: Generator = generator or LlamaGenerator(s.llama_url)
    rep_mod = load_repair() if repair == "auto" else repair
    queue = JobQueue(s.queue_max_waiting, s.seconds_per_answer, stale_after=max(60.0, 4 * s.keepalive),
                     max_run=s.job_timeout + 60)
    limiter = RateLimiter()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        async def sweep() -> None:
            while True:
                await asyncio.sleep(s.sweep_seconds)
                limiter.prune()
                queue.prune()

        task = asyncio.create_task(sweep())
        try:
            yield
        finally:
            task.cancel()

    app = FastAPI(title="TetraScribe live", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.queue, app.state.limiter, app.state.settings = queue, limiter, s
    app.add_middleware(Hardening, max_body=s.max_body_bytes)
    # added last, so it is the outermost layer: error answers from the layers inside get CORS headers too
    app.add_middleware(CORSMiddleware, allow_origins=s.origins, allow_methods=["GET", "POST"],
                       allow_headers=["Content-Type"], max_age=600)

    @app.exception_handler(ApiError)
    async def api_error(_: Request, e: ApiError):
        return JSONResponse({"error": e.message}, status_code=e.status, headers=e.headers)

    @app.exception_handler(RequestValidationError)
    async def bad_body(_: Request, e: RequestValidationError):
        where = ", ".join(".".join(str(p) for p in err.get("loc", [])[1:]) or "body" for err in e.errors()[:3])
        return JSONResponse({"error": f"the JSON body is missing or has a wrong field: {where}"}, status_code=422)

    def limit(request: Request, bucket: str) -> str:
        ip = client_ip(request, s.proxy_hops)
        n, window = (s.gen_limit, s.gen_window) if bucket == "gen" else (s.light_limit, 60)
        wait = limiter.check(f"{bucket}:{ip}", n, window)
        if wait is not None:
            what = "answer" if bucket == "gen" else "check"
            raise ApiError(429, f"Limit reached: {_count(n, what)} per {per(window)} from one address. "
                                f"Try again in {int(wait) + 1} seconds.", {"Retry-After": str(int(wait) + 1)})
        return ip

    def text_field(value: str, name: str, max_chars: int | None = None) -> str:
        value = (value or "").strip()
        if not value:
            raise ApiError(422, f"{name} is empty")
        if max_chars is not None and len(value) > max_chars:
            raise ApiError(413, f"{name} is {len(value)} characters; the limit is {max_chars}")
        if len(value.encode("utf-8", "replace")) > s.max_policy_bytes:
            raise ApiError(413, f"{name} is larger than {s.max_policy_bytes // 1024} KB")
        return value

    async def admit(request: Request) -> str:
        """Every check that can refuse a generation, before anything is streamed. Returns the client address."""
        ready, why = await gen.ready()
        if not ready:
            raise ApiError(503, f"The model is not ready yet ({why}). The page shows progress; try again shortly.")
        ip = client_ip(request, s.proxy_hops)
        try:
            queue.admit(ip)
        except AlreadyQueued:
            raise ApiError(429, ALREADY_QUEUED) from None
        except QueueFull:
            raise ApiError(503, f"The line is full ({s.queue_max_waiting} waiting). Try again in a few minutes.",
                           {"Retry-After": "120"}) from None
        limit(request, "gen")
        return ip

    def job_stream(ip: str, kind: str, prompt: str, user_request: str, draft: str | None,
                   extra: dict[str, Any]) -> StreamingResponse:
        async def events() -> AsyncIterator[str]:
            # the job joins here, inside the stream, so whatever ends the stream also takes the job out of the line
            job = Job(ip=ip, kind=kind)
            text, pieces, finish, usage, producer = "", 0, "stop", {}, None
            try:
                try:
                    queue.join(job)
                except AlreadyQueued:  # two requests from one address at once: both passed admit() before either joined
                    yield sse("error", {"message": ALREADY_QUEUED})
                    return
                except QueueFull:
                    yield sse("error", {"message": "The line filled up a moment ago. Try again in a few minutes."})
                    return
                last = None
                while True:
                    job.wake.clear()
                    job.seen = time.monotonic()
                    pos = queue.position(job)
                    if pos == 0:
                        break
                    if pos != last:
                        yield sse("queue", {"position": pos, "eta_seconds": queue.eta(pos)})
                        last = pos
                    try:
                        await asyncio.wait_for(job.wake.wait(), timeout=s.keepalive)
                    except asyncio.TimeoutError:
                        yield ": waiting in line\n\n"
                        if queue.position(job) == last:
                            yield sse("queue", {"position": last, "eta_seconds": queue.eta(last)})
                job.started = time.monotonic()
                waited = job.started - job.joined
                yield sse("start", {"queued_seconds": round(waited, 1), "max_tokens": s.max_tokens})
                pipe: asyncio.Queue[tuple[str, Any]] = asyncio.Queue()

                async def produce() -> None:
                    try:
                        async for item in gen.stream(prompt, s.max_tokens):
                            await pipe.put(item)
                        await pipe.put(("end", None))
                    except Exception as e:  # noqa: BLE001 - handed to the consumer, which reports it
                        await pipe.put(("error", e))

                producer = asyncio.create_task(produce())
                deadline = job.started + s.job_timeout
                last_item = job.started
                while True:
                    # Wake at least every keepalive seconds, token or not. A long request can keep llama-server
                    # reading the prompt for over a minute before the first token: the job must stay marked alive
                    # (or prune() would hand the model to the next job), and the stream must not go quiet.
                    now = time.monotonic()
                    job.seen = now
                    left, stall_left = deadline - now, s.stall_timeout - (now - last_item)
                    if left <= 0 or stall_left <= 0:
                        raise TimeoutError
                    try:
                        kind_, val = await asyncio.wait_for(pipe.get(), timeout=min(left, stall_left, s.keepalive))
                    except asyncio.TimeoutError:
                        yield ": writing\n\n"
                        continue
                    last_item = time.monotonic()
                    if kind_ == "text":
                        text += val
                        pieces += 1
                        yield sse("token", {"text": val})
                    elif kind_ == "usage":
                        usage = val
                    elif kind_ == "finish":
                        finish = val
                    elif kind_ == "error":
                        raise val
                    else:
                        break
                gen_seconds = time.monotonic() - job.started
                queue.leave(job, gen_seconds)  # the next job can start while this answer is checked
                t0 = time.monotonic()
                result = await run_in_threadpool(check_answer, text, user_request, finish == "length", s.max_policy_bytes)
                if draft is not None:
                    result["repair"] = {**extra, "draft": draft,
                                        "diff": await run_in_threadpool(diff_summary, draft, result["policy"])}
                tokens = usage.get("completion_tokens") or pieces
                result["timing"] = {"queued_seconds": round(waited, 1), "generation_seconds": round(gen_seconds, 1),
                                    "tokens": tokens, "tokens_counted_by": "llama-server" if usage else "stream pieces",
                                    "prompt_tokens": usage.get("prompt_tokens"),
                                    "tokens_per_second": round(tokens / gen_seconds, 2) if gen_seconds > 0 else None,
                                    "check_seconds": round(time.monotonic() - t0, 2)}
                print(f"[job] {kind} chars={len(user_request)} queued={waited:.1f}s gen={gen_seconds:.1f}s tokens={tokens} "
                      f"answer={result['kind']} verdict={result['verdict']!r}", flush=True)
                yield sse("result", result)
            except (TimeoutError, asyncio.TimeoutError):
                yield sse("error", {"message": "The model took too long and was stopped. Try a shorter request."})
            except GenerationError as e:
                yield sse("error", {"message": _clip(f"The model server failed: {e}")})
            except httpx.HTTPError as e:
                yield sse("error", {"message": f"Lost the connection to the model server ({type(e).__name__})."})
            except Exception as e:  # noqa: BLE001 - the stream has started: report it in the stream, not as a status
                print(f"[job] {kind} failed: {type(e).__name__}: {_clip(e, 200)}", flush=True)
                yield sse("error", {"message": f"Something went wrong on the server ({type(e).__name__})."})
            finally:
                if producer is not None:
                    producer.cancel()
                queue.leave(job)

        return StreamingResponse(events(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.get("/api/health")
    async def health():
        queue.prune()
        ready, why = await gen.ready()
        boot = read_boot_state(s.boot_state)
        status = "ready" if ready else ("failed" if boot.get("phase") == "failed" else "starting")
        model = {k: boot.get(k) for k in ("base", "lora", "threads", "llama_build", "command") if boot.get(k) is not None}
        for side in ("base", "lora"):
            if isinstance(model.get(side), dict):
                model[side] = {k: v for k, v in model[side].items() if k != "path"}
        return {"status": status, "detail": "" if ready else (boot.get("detail") or why), "phase": boot.get("phase"),
                "queue": queue.stats(), "repair": rep_mod is not None, "model": model,
                "code": {"tetrascribe_ref": os.environ.get("TETRASCRIBE_REF", ""), "llama_build": os.environ.get("LLAMA_BUILD", "")},
                "limits": {"request_chars": s.max_request_chars, "policy_bytes": s.max_policy_bytes, "max_tokens": s.max_tokens,
                           "answers_per_window": s.gen_limit, "window_seconds": s.gen_window, "checks_per_minute": s.light_limit}}

    @app.post("/api/generate")
    async def generate(body: GenerateIn, request: Request):
        req = text_field(body.request, "request", s.max_request_chars)
        ip = await admit(request)
        return job_stream(ip, "generate", req, req, None, {})

    @app.post("/api/repair")
    async def repair(body: RepairIn, request: Request):
        if rep_mod is None:
            raise ApiError(501, "Repair is not available: the installed tetrascribe package has no repair module "
                                "(src/tetrascribe/repair.py with repair_prompt and findings_for).")
        req = text_field(body.request, "request", s.max_request_chars)
        draft = text_field(body.policy, "policy")
        problem = structure_problem(draft, s.max_policy_bytes)
        if problem:
            raise ApiError(422, f"policy: {problem}")
        ip = await admit(request)
        try:
            findings = await run_in_threadpool(rep_mod.findings_for, req, draft)
            prompt = await run_in_threadpool(rep_mod.repair_prompt, req, draft, findings)
        except Exception as e:  # noqa: BLE001
            raise ApiError(500, f"The repair module failed on this input ({type(e).__name__}).") from None
        if not isinstance(prompt, str) or not prompt.strip():
            raise ApiError(500, "The repair module returned no prompt.")
        return job_stream(ip, "repair", prompt, req, draft, {"findings": jsonable(findings)})

    @app.post("/api/verify")
    async def verify(body: VerifyIn, request: Request):
        limit(request, "light")
        pol = text_field(body.policy, "policy")
        req = text_field(body.request, "request", s.max_request_chars) if body.request else None
        return await run_in_threadpool(check_answer, pol, req, False, s.max_policy_bytes)

    @app.post("/api/guard")
    async def guard(body: GuardIn, request: Request):
        limit(request, "light")
        req = text_field(body.request, "request", s.max_request_chars)
        pol = text_field(body.policy, "policy")
        problem = structure_problem(pol, s.max_policy_bytes)
        if problem:
            raise ApiError(422, f"policy: {problem}")
        rep = await run_in_threadpool(lambda: guard_report(req, pol).to_dict())
        return {**summarize_guard(rep), "report": jsonable(rep)}

    @app.post("/api/readback")
    async def read_back(body: ReadbackIn, request: Request):
        limit(request, "light")
        pol = text_field(body.policy, "policy")
        res = await run_in_threadpool(check_answer, pol, None, False, s.max_policy_bytes)
        if res["readback"]:
            return {"available": True, "readback": res["readback"]}
        reason = ("this is a refusal line, not a policy" if res["kind"] == "refusal" else
                  "the policy does not pass layers 1 to 3, so its meaning is not defined" if any(
                      l["state"] != "pass" for l in res["layers"][:3]) else "the read-back does not cover this policy's shape")
        return {"available": False, "readback": None, "reason": reason}

    @app.post("/api/diff")
    async def diff(body: DiffIn, request: Request):
        limit(request, "light")
        old, new = text_field(body.old, "old"), text_field(body.new, "new")
        for name, t in (("old", old), ("new", new)):
            problem = structure_problem(t, s.max_policy_bytes)
            if problem:
                raise ApiError(422, f"{name}: {problem}")
        try:
            return jsonable(await run_in_threadpool(diff_policies, old, new))
        except DiffError as e:
            raise ApiError(422, _clip(e)) from None

    @app.get("/", include_in_schema=False)
    async def index():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


app = create_app()
