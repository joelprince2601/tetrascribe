"""REST API for the TetraScribe toolbox, with OpenAPI docs at /docs.

  pip install -e ".[api]"
  tetrascribe-serve                                       # http://127.0.0.1:8000/docs
  tetrascribe-serve --server http://127.0.0.1:8080/v1     # also enables POST /v1/generate (llama-server with the adapter)

Endpoints (JSON in, JSON out unless noted):
  GET  /healthz            liveness, version, whether generate is configured
  GET  /v1/hooks           the seven hooks the verifier models
  POST /v1/verify          the five verifier layers for one policy
  POST /v1/readback        the plain-English read-back
  POST /v1/guard           the request guard: does the policy match the request
  POST /v1/diff            semantic diff of two policies (replayed events whose verdict changes)
  POST /v1/explain         the full tetrascribe-explain report
  POST /v1/coverage        ATT&CK coverage of a set of policies (JSON, Markdown or an HTML heatmap)
  POST /v1/pack            a policy pack from cookbook recipes (JSON, or a zip archive)
  POST /v1/logs            Tetragon JSON events to the compact event log the model takes
  POST /v1/generate        proxy to the model server, then explain its answer (503 when --server is not set)

Everything here works on text in the request body: no endpoint reads or writes a path taken from a request, runs a
process or talks to a cluster. The only outgoing request is /v1/generate, to the --server URL the operator configured,
without environment proxies and without following redirects. The server binds 127.0.0.1 by default and has no
authentication: put it behind your own proxy and access control before you expose it.

The functions above the FastAPI section (verify_policy, ask_model, generate, ...) are plain Python and need no extra
packages; tetrascribe-from-logs uses ask_model.
"""
# No "from __future__ import annotations": FastAPI reads the request models of the endpoints below from their
# annotations at runtime, and those models are defined inside create_app.
import argparse
import http.client
import io
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from typing import Any

URL_ENV = "TETRASCRIBE_LLAMA_URL"  # the same variable the MCP server reads
MAX_NEW_TOKENS = 700  # the limit used in the evaluation
MAX_REPLY_BYTES = 256 * 1024
MAX_REQUEST_CHARS = 8000
MAX_POLICY_CHARS = 256 * 1024
MAX_BODY_BYTES = 8 * 1024 * 1024


class ModelError(Exception):
    """The model server could not be reached or gave no usable answer."""


def version() -> str:
    try:
        from importlib.metadata import version as v

        return v("tetrascribe")
    except Exception:  # noqa: BLE001 - running from a source tree that is not installed
        return "0.1.0"


# ---------------------------------------------------------------- model server client

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kw: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def chat_url(base: str) -> str:
    """The chat completions endpoint for a base URL such as http://127.0.0.1:8080/v1."""
    bad = ValueError("the model server URL must look like http://127.0.0.1:8080/v1, without credentials, query or fragment")
    try:
        u = urllib.parse.urlsplit(base.strip())
        _ = u.port
    except ValueError:
        raise bad from None
    if u.scheme not in ("http", "https") or not u.hostname or "@" in u.netloc or u.query or u.fragment:
        raise bad
    path = u.path.rstrip("/") or "/v1"
    if path.endswith("/chat/completions"):
        path = path[: -len("/chat/completions")]
    return f"{u.scheme}://{u.netloc}{path}/chat/completions"


def ask_model(base_url: str, request: str, timeout: float = 300.0, max_tokens: int = MAX_NEW_TOKENS) -> tuple[str, bool]:
    """(answer, truncated) for one request, sent the way the evaluation sent it: the bare text, greedy, thinking off."""
    if not request.strip():
        raise ModelError("the request is empty")
    if len(request) > MAX_REQUEST_CHARS:
        raise ModelError(f"the request is {len(request)} characters, the limit is {MAX_REQUEST_CHARS}")
    body = {"model": "tetrascribe", "messages": [{"role": "user", "content": request}], "temperature": 0.0, "top_k": 1,
            "max_tokens": max_tokens, "chat_template_kwargs": {"enable_thinking": False}}
    req = urllib.request.Request(chat_url(base_url), json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            raw = r.read(MAX_REPLY_BYTES + 1)
    except urllib.error.HTTPError as e:
        raise ModelError(f"the model server answered HTTP {e.code}") from None
    except (OSError, http.client.HTTPException) as e:
        cause = getattr(e, "reason", e)
        if isinstance(cause, TimeoutError):
            raise ModelError(f"the model server did not answer within {timeout:g} s") from None
        raise ModelError(f"cannot reach the model server ({type(cause).__name__})") from None
    if len(raw) > MAX_REPLY_BYTES:
        raise ModelError(f"the model server's answer is over {MAX_REPLY_BYTES} bytes")
    try:
        choice = json.loads(raw)["choices"][0]
        content, stopped = choice["message"]["content"], choice.get("finish_reason")
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        content, stopped = None, None
    if not isinstance(content, str) or not content.strip():
        raise ModelError("the model server's answer has no text in it; is this an OpenAI-compatible endpoint?")
    return content.strip(), stopped == "length"


# ---------------------------------------------------------------- services (plain Python)

def verify_policy(text: str) -> dict[str, Any]:
    from .verify import verify_text

    r = verify_text(text)
    d = r.to_dict()
    d["safe_to_review"] = bool(r.valid and r.lint_ok)
    return d


def readback_policy(text: str) -> dict[str, Any]:
    from . import readback
    from .verify import verify_text

    r = verify_text(text)
    if r.refusal:
        return {"refusal": True, "readback": None, "sentences": [], "notes": [], "scope": None}
    if not r.valid or r.doc is None:
        return {"refusal": False, "readback": None, "sentences": [], "notes": [], "scope": None,
                "why": "the policy does not pass syntax, schema and catalog, so it is not read back"}
    try:
        sentences, notes, scope = readback.sentences(r.doc), readback.notes(r.doc), readback.scope(r.doc)
    except Exception:  # noqa: BLE001 - a shape the read-back does not cover
        sentences, notes, scope = [], [], None
    return {"refusal": False, "readback": readback.read_back(r.doc), "sentences": sentences, "notes": notes, "scope": scope}


def guard_policy(request: str, policy: str) -> dict[str, Any]:
    from .guard import guard

    return guard(request, policy).to_dict()


def diff_policies(old: str, new: str, fail_on: list[str], examples: int = 12, max_events: int = 20_000) -> dict[str, Any]:
    """policy_diff, with spec.options disable-kprobe-multi set aside on both sides (it changes how Tetragon attaches the
    hook, not which events match). Raises ValueError for any other option, DiffError when the policies cannot be compared."""
    from . import policy_diff
    from .explain import without_match_neutral_options

    old, old_opts = without_match_neutral_options(old)
    new, new_opts = without_match_neutral_options(new)
    d = policy_diff.diff_policies(old, new, "old", "new", max_events, examples)
    tripped = policy_diff.gate(d, fail_on)
    d["gate"] = {"fail_on": fail_on, "tripped": tripped, "exit_code": 1 if tripped else 0}
    d["options_set_aside"] = {"old": old_opts, "new": new_opts}
    return d


def explain_policy(text: str, request: str | None = None, live: bool = False) -> dict[str, Any]:
    from .explain import explain_text

    return json.loads(json.dumps(explain_text(text, request, live=live, label="policy"), default=str))


def generate(base_url: str, request: str, timeout: float = 300.0) -> dict[str, Any]:
    output, truncated = ask_model(base_url, request, timeout)
    return {"output": output, "truncated": truncated, "explain": explain_policy(output, request)}


# ---------------------------------------------------------------- FastAPI

class _TooLarge(Exception):
    pass


class BodyLimit:
    """ASGI middleware: answer 413 to a request body over `limit` bytes, whether the request declares a Content-Length
    or sends the body in chunks without one. Checking the header alone lets a chunked body through, to be read whole
    into memory before any field limit applies."""

    def __init__(self, app: Any, limit: int = MAX_BODY_BYTES) -> None:
        self.app, self.limit = app, limit

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        for key, value in scope.get("headers") or []:
            if key == b"content-length" and value.strip().isdigit() and int(value) > self.limit:
                await self._refuse(send)
                return
        seen, over, started = 0, False, False

        async def counted() -> dict[str, Any]:
            nonlocal seen, over
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > self.limit:
                    over = True
                    raise _TooLarge
            return message

        async def guarded(message: dict[str, Any]) -> None:
            nonlocal started
            if over:  # the app's own answer to a body it could not read (FastAPI makes it a 400) is replaced below
                return
            started = started or message["type"] == "http.response.start"
            await send(message)

        try:
            await self.app(scope, counted, guarded)
        except _TooLarge:
            pass
        if over and not started:
            await self._refuse(send)

    async def _refuse(self, send: Any) -> None:
        body = json.dumps({"detail": f"request body over {self.limit} bytes"}).encode()
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                                (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})


def create_app(server: str | None = None, timeout: float = 300.0, cookbook: str | None = None):  # noqa: ANN201 - FastAPI is optional
    try:
        from fastapi import FastAPI, HTTPException
        from fastapi.responses import HTMLResponse, PlainTextResponse, Response
        from pydantic import BaseModel, Field
    except ImportError as e:
        raise ImportError('the REST API needs FastAPI: pip install "tetrascribe[api]"') from e

    from . import coverage as cov
    from . import logs as logs_mod
    from . import pack as pack_mod
    from .catalog import HOOKS
    from .policy_diff import GATES, DiffError

    if server:
        chat_url(server)  # fail at start, not at the first request
    Policy = Field(..., max_length=MAX_POLICY_CHARS, description="TracingPolicy YAML as text (one surrounding code fence is fine)")

    class PolicyIn(BaseModel):
        policy: str = Policy

    class GuardIn(BaseModel):
        request: str = Field(..., max_length=20_000, description="the request the policy was written for")
        policy: str = Policy

    class DiffIn(BaseModel):
        old: str = Field(..., max_length=MAX_POLICY_CHARS)
        new: str = Field(..., max_length=MAX_POLICY_CHARS)
        fail_on: list[str] = Field(default=["any"], description=f"gates: {', '.join(GATES)}")
        examples: int = Field(12, ge=0, le=200)
        max_events: int = Field(20_000, ge=100, le=200_000)

    class ExplainIn(BaseModel):
        policy: str = Field(..., max_length=MAX_POLICY_CHARS, description="one or more policies (YAML documents or a List)")
        request: str | None = Field(None, max_length=20_000, description="the request it was written for: runs the guard")
        live: bool = Field(False, description="drop the fields the cluster adds (kubectl get -o yaml output)")

    class CoverageIn(BaseModel):
        policies: dict[str, str] = Field(..., max_length=2000, description="file name to policy YAML text")
        format: str = Field("json", pattern="^(json|markdown|html|text)$")

    class PackIn(BaseModel):
        recipes: list[str] = []
        techniques: list[str] = []
        tactics: list[str] = []
        tags: list[str] = []
        all: bool = False
        variant: str = Field("audit", pattern="^(audit|enforce)$")
        namespace: str | None = None
        labels: dict[str, str] = {}
        name_prefix: str = Field("", max_length=40)
        kprobe_multi_option: bool = True
        archive: bool = Field(False, description="return a zip of the pack folder instead of JSON")

    class LogsIn(BaseModel):
        events: str = Field(..., max_length=4 * 1024 * 1024, description="tetra getevents -o json output (JSON lines or an array)")
        pick: int | None = Field(None, ge=1, description="number of the suspicious event in the distinct-event list")
        match: str | None = Field(None, max_length=500, description="pick the first event that contains this text")
        goal: str | None = Field(None, pattern="^(audit|kill|block)$")
        context: int = Field(3, ge=0, le=logs_mod.MAX_CONTEXT)
        keep_labels: list[str] | None = None
        generate: bool = Field(False, description="send the log to the model server and explain the answer")

    class GenerateIn(BaseModel):
        request: str = Field(..., max_length=MAX_REQUEST_CHARS, description="a request in plain language, or a JSON event log")

    app = FastAPI(title="TetraScribe toolbox", version=version(),
                  description="Verify, explain, diff and guard Tetragon TracingPolicies; map them to MITRE ATT&CK; build "
                              "policy packs from the cookbook; turn Tetragon events into a request for the model. "
                              "No model is needed except for /v1/generate.")

    app.add_middleware(BodyLimit, limit=MAX_BODY_BYTES)

    @app.get("/healthz", tags=["meta"])
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "version": version(), "generate": bool(server)}

    @app.get("/v1/hooks", tags=["meta"])
    def hooks() -> list[dict[str, Any]]:
        return [{"call": h.call, "family": h.family, "syscall": h.syscall, "args": [list(a) for a in h.args],
                 "override_capable": h.override_capable, "upstream_example": h.source} for h in HOOKS.values()]

    @app.post("/v1/verify", tags=["policy"])
    def verify(body: PolicyIn) -> dict[str, Any]:
        return verify_policy(body.policy)

    @app.post("/v1/readback", tags=["policy"])
    def readback_(body: PolicyIn) -> dict[str, Any]:
        return readback_policy(body.policy)

    @app.post("/v1/guard", tags=["policy"])
    def guard_(body: GuardIn) -> dict[str, Any]:
        return guard_policy(body.request, body.policy)

    @app.post("/v1/diff", tags=["policy"])
    def diff(body: DiffIn) -> dict[str, Any]:
        bad = [g for g in body.fail_on if g not in GATES]
        if bad or not body.fail_on:
            raise HTTPException(422, f"fail_on takes {', '.join(GATES)}; got {bad or body.fail_on}")
        try:
            return diff_policies(body.old, body.new, body.fail_on, body.examples, body.max_events)
        except (DiffError, ValueError) as e:
            raise HTTPException(400, f"cannot compare: {e}") from None

    @app.post("/v1/explain", tags=["policy"])
    def explain(body: ExplainIn) -> dict[str, Any]:
        return explain_policy(body.policy, body.request, body.live)

    @app.post("/v1/coverage", tags=["cookbook"], responses={200: {"content": {"text/html": {}, "text/markdown": {}}}})
    def coverage(body: CoverageIn):  # noqa: ANN202 - JSON or text
        try:
            index = cov.load_index(cookbook)
        except cov.CookbookError as e:
            raise HTTPException(503, str(e)) from None
        rep = cov.coverage_from_texts(list(body.policies.items()), index)
        if body.format == "html":
            return HTMLResponse(cov.to_html(rep))
        if body.format in ("markdown", "text"):
            return PlainTextResponse(cov.render(rep, body.format), media_type="text/markdown" if body.format == "markdown" else "text/plain")
        return rep

    @app.post("/v1/pack", tags=["cookbook"], responses={200: {"content": {"application/zip": {}}}})
    def pack(body: PackIn):  # noqa: ANN202 - JSON or a zip
        try:
            index = cov.load_index(cookbook)
            chosen = index["recipes"] if body.all else pack_mod.select(index, body.recipes, body.techniques, body.tactics, body.tags)
            if not chosen:
                raise pack_mod.PackError("no recipe matches that selection")
            labels = pack_mod.parse_labels([f"{k}={v}" for k, v in body.labels.items()])
            p = pack_mod.build_pack(index, chosen, body.variant, body.namespace, labels, body.name_prefix, body.kprobe_multi_option)
        except cov.CookbookError as e:
            raise HTTPException(503, str(e)) from None
        except pack_mod.PackError as e:
            raise HTTPException(400, str(e)) from None
        selection = "Selection: " + ("every recipe" if body.all else "; ".join(
            f"{k} {', '.join(v)}" for k, v in (("recipe", body.recipes), ("technique", body.techniques),
                                               ("tactic", body.tactics), ("tag", body.tags)) if v)) + "."
        if not p["ok"]:
            raise HTTPException(422, {"message": "a policy failed its checks; nothing was built",
                                      "problems": {e["file"]: e["problems"] for e in p["policies"] if e["problems"]}})
        files = {e["file"]: e["text"] for e in p["policies"]}
        files["kustomization.yaml"] = pack_mod.kustomization(p, selection)
        files["README.md"] = pack_mod.readme(p, selection)
        if body.archive:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                for name, text in files.items():
                    z.writestr(f"pack/{name}", text)
            return Response(buf.getvalue(), media_type="application/zip",
                            headers={"Content-Disposition": 'attachment; filename="tetrascribe-pack.zip"'})
        return {"files": files, "skipped": p["skipped"], "selection": selection,
                "policies": [{k: v for k, v in e.items() if k != "text"} for e in p["policies"]]}

    @app.post("/v1/logs", tags=["model"])
    def logs(body: LogsIn) -> dict[str, Any]:
        try:
            rep = logs_mod.summarize_text(body.events, pick=body.pick, match=body.match, goal=body.goal,
                                          context=body.context, keep_labels=body.keep_labels, cookbook=cookbook)
        except logs_mod.LogError as e:
            raise HTTPException(400, str(e)) from None
        if body.generate and rep.get("request"):
            if not server:
                raise HTTPException(503, "generate is off: start tetrascribe-serve with --server URL")
            try:
                rep["generated"] = generate(server, rep["request"], timeout)
            except ModelError as e:
                raise HTTPException(502, str(e)) from None
        return rep

    @app.post("/v1/generate", tags=["model"])
    def generate_(body: GenerateIn) -> dict[str, Any]:
        if not server:
            raise HTTPException(503, "generate is off: start tetrascribe-serve with --server URL (an OpenAI-compatible "
                                     "server such as llama-server with the TetraScribe adapter)")
        try:
            return generate(server, body.request, timeout)
        except ModelError as e:
            raise HTTPException(502, str(e)) from None

    return app


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="tetrascribe-serve", description="REST API for the TetraScribe toolbox (OpenAPI docs at /docs).")
    p.add_argument("--host", default="127.0.0.1", help="address to bind (default 127.0.0.1; there is no authentication)")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--server", default=os.environ.get(URL_ENV), help=f"OpenAI-compatible model server for /v1/generate (default ${URL_ENV})")
    p.add_argument("--timeout", type=float, default=300.0, help="seconds to wait for the model server")
    p.add_argument("--cookbook", help="cookbook folder with index.json (coverage and pack)")
    a = p.parse_args(argv)
    try:
        import uvicorn
    except ImportError:
        print('tetrascribe-serve needs FastAPI and uvicorn: pip install "tetrascribe[api]"', file=sys.stderr)
        return 2
    try:
        app = create_app(a.server, a.timeout, a.cookbook)
    except (ValueError, ImportError) as e:
        print(f"tetrascribe-serve: {e}", file=sys.stderr)
        return 2
    uvicorn.run(app, host=a.host, port=a.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
