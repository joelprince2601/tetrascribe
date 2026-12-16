"""The live Space (space/): API, queue, limits, checks and the boot script, with a fake model in place of llama-server."""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest

pytest.importorskip("fastapi", reason="the live Space tests need the api extra: pip install -e .[api]")
from fastapi.testclient import TestClient  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SPACE = ROOT / "space"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


live = _load("tetrascribe_live_app", SPACE / "app.py")
boot = _load("tetrascribe_live_boot", SPACE / "boot.py")
builder = _load("tetrascribe_build_live_space", ROOT / "scripts" / "build_live_space.py")

REQUEST = "Kill anything in app=web that connects to 10.20.0.0/16 on port 5432."
POLICY = """apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "kill-egress-10-20-0-0-port-5432-web"
spec:
  podSelector:
    matchLabels:
      app: "web"
  kprobes:
  - call: "tcp_connect"
    syscall: false
    args:
    - index: 0
      type: "sock"
    selectors:
    - matchArgs:
      - index: 0
        operator: "DAddr"
        values:
        - "10.20.0.0/16"
      - index: 0
        operator: "DPort"
        values:
        - "5432"
      matchActions:
      - action: Sigkill
"""
ALERT_POLICY = POLICY.replace("      matchActions:\n      - action: Sigkill\n", "")
BAD_SCHEMA = POLICY.replace('operator: "DPort"', 'operator: "Bogus"')
REFUSAL = "# CANNOT_GENERATE: host names are resolved by DNS; Tetragon kprobes match IP addresses only"


class FakeGenerator:
    """Stands in for llama-server: yields the answer in small pieces, then the finish reason."""

    def __init__(self, answer: str = POLICY, ready: bool = True, finish: str = "stop", fail: Exception | None = None,
                 gate: asyncio.Event | None = None):
        self.answer, self._ready, self.finish, self.fail, self.gate = answer, ready, finish, fail, gate
        self.prompts: list[str] = []

    async def ready(self):
        return (True, "") if self._ready else (False, "llama-server is loading the model")

    async def stream(self, prompt, max_tokens):
        self.prompts.append(prompt)
        if self.gate is not None:
            await self.gate.wait()
        if self.fail:
            raise self.fail
        for i in range(0, len(self.answer), 9):
            yield "text", self.answer[i:i + 9]
        yield "usage", {"prompt_tokens": 30, "completion_tokens": 123}
        yield "finish", self.finish


def settings(**kw) -> "live.Settings":
    s = live.Settings()
    s.boot_state = kw.pop("boot_state", str(ROOT / "nonexistent_boot_state.json"))
    s.keepalive = 0.05
    for k, v in kw.items():
        setattr(s, k, v)
    return s


def client(gen: FakeGenerator | None = None, repair=None, **kw) -> TestClient:
    return TestClient(live.create_app(settings(**kw), gen or FakeGenerator(), repair=repair))


def events(resp) -> list[tuple[str, dict]]:
    out, ev = [], None
    for line in resp.iter_lines():
        if line.startswith("event:"):
            ev = line[6:].strip()
        elif line.startswith("data:"):
            out.append((ev, json.loads(line[5:])))
    return out


# ------------------------------------------------------------------------------------------------------- generate

def test_generate_streams_tokens_then_the_checked_answer():
    gen = FakeGenerator()
    with client(gen) as c, c.stream("POST", "/api/generate", json={"request": REQUEST}) as r:
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")
        evs = events(r)
    kinds = [e for e, _ in evs]
    assert kinds[0] == "start" and kinds[-1] == "result"
    assert "".join(d["text"] for e, d in evs if e == "token") == POLICY
    res = evs[-1][1]
    assert res["kind"] == "policy"
    assert [(l["id"], l["state"]) for l in res["layers"]] == [
        ("syntax", "pass"), ("schema", "pass"), ("catalog", "pass"), ("replay", "pass"), ("lint", "pass")]
    assert res["verdict"] == "Passes every verifier layer"
    assert "10.20.0.0/16" in res["readback"] and "port 5432" in res["readback"]
    assert res["guard"]["status"] == "clear"
    assert res["replay"] and {r["verdict"] for r in res["replay"]} <= {"block", "alert", "none"}
    assert res["timing"]["tokens"] == 123 and res["timing"]["tokens_counted_by"] == "llama-server"
    assert res["needs_repair"] is False
    assert gen.prompts == [REQUEST]  # the request alone, as in the evaluation


def test_generate_reports_a_refusal():
    with client(FakeGenerator(REFUSAL)) as c, c.stream("POST", "/api/generate", json={"request": "Block DNS lookups to evil.example.com."}) as r:
        res = events(r)[-1][1]
    assert res["kind"] == "refusal"
    assert res["refusal_reason"].startswith("host names")
    assert {l["state"] for l in res["layers"]} == {"not_run"}
    assert res["needs_repair"] is False


def test_guard_flags_a_policy_that_enforces_when_asked_to_alert():
    req = "Alert when anything in app=web connects to 10.20.0.0/16 on port 5432."
    with client(FakeGenerator(POLICY)) as c, c.stream("POST", "/api/generate", json={"request": req}) as r:
        res = events(r)[-1][1]
    assert res["guard"]["status"] == "flag"
    assert res["guard"]["flags"]
    assert res["needs_repair"] is True


def test_truncated_answer_is_reported():
    with client(FakeGenerator(POLICY[:200], finish="length")) as c, c.stream("POST", "/api/generate", json={"request": REQUEST}) as r:
        res = events(r)[-1][1]
    assert res["truncated"] is True
    assert res["kind"] != "refusal" and any(l["state"] == "fail" for l in res["layers"])
    assert any("token limit" in f["message"] for f in res["findings"])
    assert res["needs_repair"] is True


def test_model_failure_becomes_an_error_event_and_frees_the_line():
    c = client(FakeGenerator(fail=live.GenerationError("boom")))
    with c, c.stream("POST", "/api/generate", json={"request": REQUEST}) as r:
        evs = events(r)
        assert evs[-1][0] == "error" and "boom" in evs[-1][1]["message"]
        assert c.app.state.queue.order == []


def test_not_ready_model_answers_503_and_health_says_starting(tmp_path):
    state = tmp_path / "boot.json"
    state.write_text(json.dumps({"phase": "downloading", "detail": "bartowski/Qwen_Qwen3.5-4B-GGUF/Qwen_Qwen3.5-4B-Q4_0.gguf"}))
    with client(FakeGenerator(ready=False), boot_state=str(state)) as c:
        r = c.post("/api/generate", json={"request": REQUEST})
        assert r.status_code == 503 and "not ready" in r.json()["error"]
        h = c.get("/api/health").json()
    assert h["status"] == "starting" and h["phase"] == "downloading" and "Q4_0" in h["detail"]


def test_health_reports_failure_and_model_provenance_without_paths(tmp_path):
    state = tmp_path / "boot.json"
    state.write_text(json.dumps({"phase": "failed", "detail": "ChecksumError: mismatch",
                                 "base": {"path": "/home/user/models/x.gguf", "source": "repo/x.gguf@abc", "sha256": "ab" * 32, "checked": True}}))
    with client(FakeGenerator(ready=False), boot_state=str(state)) as c:
        h = c.get("/api/health").json()
    assert h["status"] == "failed" and "mismatch" in h["detail"]
    assert h["model"]["base"] == {"source": "repo/x.gguf@abc", "sha256": "ab" * 32, "checked": True}


# ------------------------------------------------------------------------------------------------- limits and input

def test_request_size_cap_and_empty_request():
    with client(max_request_chars=50) as c:
        r = c.post("/api/generate", json={"request": "x" * 51})
        assert r.status_code == 413 and "limit is 50" in r.json()["error"]
        assert c.post("/api/generate", json={"request": "   "}).status_code == 422
        assert c.post("/api/generate", json={"wrong": "field"}).status_code == 422


def test_body_cap_is_checked_before_reading():
    with client(max_body_bytes=1000) as c:
        r = c.post("/api/verify", content=json.dumps({"policy": "a" * 2000}), headers={"Content-Type": "application/json"})
        assert r.status_code == 413


def test_generation_rate_limit_per_address():
    with client(gen_limit=2, gen_window=600) as c:
        for _ in range(2):
            with c.stream("POST", "/api/generate", json={"request": REQUEST}, headers={"X-Forwarded-For": "203.0.113.5"}) as r:
                assert r.status_code == 200
                events(r)
        r = c.post("/api/generate", json={"request": REQUEST}, headers={"X-Forwarded-For": "203.0.113.5"})
        assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0
        # another address still gets in; a spoofed left-hand entry does not change the address
        with c.stream("POST", "/api/generate", json={"request": REQUEST}, headers={"X-Forwarded-For": "203.0.113.5, 198.51.100.7"}) as r:
            assert r.status_code == 200
            events(r)
        r = c.post("/api/generate", json={"request": REQUEST}, headers={"X-Forwarded-For": "198.51.100.7, 203.0.113.5"})
        assert r.status_code == 429


def test_without_a_proxy_the_forwarded_header_is_ignored():
    """README: run directly with TRUSTED_PROXY_HOPS=0, or a client picks its own address and escapes the limits."""
    with client(light_limit=1, proxy_hops=1) as c:  # no proxy in front, but hops=1: the header is believed
        codes = [c.post("/api/readback", json={"policy": POLICY}, headers={"X-Forwarded-For": f"192.0.2.{i}"}).status_code for i in range(3)]
    assert codes == [200, 200, 200]
    with client(light_limit=1, proxy_hops=0) as c:
        codes = [c.post("/api/readback", json={"policy": POLICY}, headers={"X-Forwarded-For": f"192.0.2.{i}"}).status_code for i in range(3)]
    assert codes == [200, 429, 429]


def test_light_rate_limit():
    with client(light_limit=3) as c:
        codes = [c.post("/api/readback", json={"policy": POLICY}).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]


def test_rate_limiter_forgets_expired_addresses():
    rl = live.RateLimiter()
    assert rl.check("gen:a", 1, 100, now=0) is None
    assert rl.check("gen:a", 1, 100, now=50) == 50  # refused, and not recorded
    assert rl.check("light:b", 5, 60, now=10) is None
    rl.prune(now=50)
    assert set(rl.hits) == {"gen:a", "light:b"}
    rl.prune(now=101)
    assert set(rl.hits) == set() and rl.windows == {}


def test_yaml_alias_bomb_is_rejected_before_the_verifier():
    bomb = "a: &a [x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: [*b, *b, *b, *b, *b, *b, *b, *b, *b]\n"
    with client() as c:
        res = c.post("/api/verify", json={"policy": bomb}).json()
    assert res["kind"] == "invalid" and "aliases" in res["findings"][0]["message"] and res["needs_repair"] is True
    assert live.structure_problem("[" * 50 + "]" * 50, 10_000).startswith("the YAML is nested")


# ------------------------------------------------------------------------------------------------------------ queue

def test_queue_positions_eta_and_one_job_per_address():
    q = live.JobQueue(max_waiting=2, default_seconds=60)

    async def go():
        a, b, c, d = (live.Job(ip=f"10.0.0.{i}", kind="generate") for i in range(4))
        assert q.join(a) == 0
        assert q.join(b) == 1 and q.join(c) == 2
        with pytest.raises(live.QueueFull):
            q.join(d)
        with pytest.raises(live.AlreadyQueued):
            q.join(live.Job(ip="10.0.0.1", kind="generate"))
        assert q.eta(2) == 120  # nobody started yet: one answer per job ahead
        q.leave(a, seconds=40)
        assert q.position(b) == 0 and q.position(c) == 1 and b.wake.is_set() and c.wake.is_set()
        assert q.seconds_per_job() == 40
        assert q.stats()["waiting"] == 1

    asyncio.run(go())


def test_queue_prunes_a_job_whose_stream_went_silent():
    q = live.JobQueue(max_waiting=5, stale_after=30, max_run=100)

    async def go():
        a, b = live.Job(ip="a", kind="g"), live.Job(ip="b", kind="g")
        q.join(a), q.join(b)
        a.seen -= 31
        assert q.prune() == 1 and q.order == [b]

    asyncio.run(go())


def test_second_request_waits_in_line_and_sees_its_position():
    """Two users at once: the second is told it is number 1 in line, then runs after the first."""
    async def go():
        gate = asyncio.Event()
        gen = FakeGenerator(gate=gate)
        app = live.create_app(settings(), gen, repair=None)
        import httpx

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            async def one(ip):
                async with c.stream("POST", "/api/generate", json={"request": REQUEST}, headers={"X-Forwarded-For": ip}) as r:
                    seen, ev = [], None
                    async for line in r.aiter_lines():
                        if line.startswith("event:"):
                            ev = line[6:].strip()
                        elif line.startswith("data:"):
                            seen.append((ev, json.loads(line[5:])))
                    return seen

            first = asyncio.create_task(one("192.0.2.1"))
            await asyncio.sleep(0.2)
            second = asyncio.create_task(one("192.0.2.2"))
            await asyncio.sleep(0.2)
            assert app.state.queue.stats()["waiting"] == 1
            gate.set()
            a, b = await first, await second
        assert [e for e, _ in a][0] == "start"
        queue_events = [d for e, d in b if e == "queue"]
        assert queue_events and queue_events[0]["position"] == 1 and queue_events[0]["eta_seconds"] > 0
        assert b[-1][0] == "result" and app.state.queue.order == []

    asyncio.run(go())


class SlowPrefill(FakeGenerator):
    """No token until the gate opens, like llama-server reading a long prompt. Counts generations running at once."""

    def __init__(self):
        super().__init__(REFUSAL, gate=asyncio.Event())
        self.running = self.max_running = 0

    async def stream(self, prompt, max_tokens):
        self.running += 1
        self.max_running = max(self.max_running, self.running)
        try:
            async for item in super().stream(prompt, max_tokens):
                yield item
        finally:
            self.running -= 1


async def _collect(c, ip: str) -> tuple[list[tuple[str, dict]], list[str]]:
    """POST /api/generate from `ip`; returns the events and the raw lines (comments included)."""
    seen, raw, ev = [], [], None
    async with c.stream("POST", "/api/generate", json={"request": REQUEST}, headers={"X-Forwarded-For": ip}) as r:
        async for line in r.aiter_lines():
            raw.append(line)
            if line.startswith("event:"):
                ev = line[6:].strip()
            elif line.startswith("data:"):
                seen.append((ev, json.loads(line[5:])))
    return seen, raw


def test_running_job_stays_in_line_while_the_model_reads_a_long_prompt():
    """Regression: liveness was refreshed only when a token arrived, so a prompt that took over a minute to read let the
    health poll prune the running job, and the next job started while the model was still busy with the first."""
    async def go():
        import httpx

        gen = SlowPrefill()
        app = live.create_app(settings(), gen, repair=None)
        q = app.state.queue
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            first = asyncio.create_task(_collect(c, "192.0.2.1"))
            await asyncio.sleep(0.3)
            running = q.order[0]
            second = asyncio.create_task(_collect(c, "192.0.2.2"))
            await asyncio.sleep(0.3)
            running.seen -= 3600  # an hour without a token: only the stream's own liveness can keep it in line
            await asyncio.sleep(0.3)
            await c.get("/api/health")  # prunes; every open page polls this
            assert running in q.order and q.position(running) == 0
            assert gen.max_running == 1
            gen.gate.set()
            (a, raw_a), (b, _) = await first, await second
        assert a[-1][0] == "result" and b[-1][0] == "result" and gen.max_running == 1
        before_first_token = raw_a[:next(i for i, line in enumerate(raw_a) if line == "event: token")]
        assert any(line.startswith(":") for line in before_first_token)  # bytes keep flowing while the prompt is read

    asyncio.run(go())


def test_two_requests_from_one_address_at_once_get_the_already_in_line_message():
    """Both pass admit() before either joins the line; the loser must be told why, not that the line is full."""
    class SlowReady(FakeGenerator):
        async def ready(self):
            await asyncio.sleep(0.05)
            return True, ""

    async def go():
        import httpx

        app = live.create_app(settings(), SlowReady(), repair=None)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            (a, _), (b, _) = await asyncio.gather(_collect(c, "192.0.2.9"), _collect(c, "192.0.2.9"))
        outcomes = sorted([a[-1][0], b[-1][0]])
        assert outcomes == ["error", "result"]
        err = (a if a[-1][0] == "error" else b)[-1][1]["message"]
        assert err == live.ALREADY_QUEUED

    asyncio.run(go())


def test_sweep_drops_expired_addresses_without_new_requests():
    """The README promises addresses are dropped within a minute after their window; that must not wait for traffic."""
    import time

    with client(sweep_seconds=0.05) as c:
        lim = c.app.state.limiter
        lim.hits["gen:198.51.100.1"] = live.deque([time.monotonic() - 10_000])
        lim.windows["gen:198.51.100.1"] = 1800
        lim.hits["gen:198.51.100.2"] = live.deque([time.monotonic()])
        lim.windows["gen:198.51.100.2"] = 1800
        for _ in range(100):
            if "gen:198.51.100.1" not in lim.hits:
                break
            time.sleep(0.02)
        assert set(lim.hits) == {"gen:198.51.100.2"}


def test_limit_messages_read_naturally():
    assert (live.per(60), live.per(1800), live.per(90), live.per(120)) == ("minute", "30 minutes", "90 seconds", "2 minutes")
    with client(light_limit=1) as c:
        c.post("/api/readback", json={"policy": POLICY})
        msg = c.post("/api/readback", json={"policy": POLICY}).json()["error"]
    assert "Limit reached: 1 check per minute from one address." in msg


# ------------------------------------------------------------------------------------------------- other endpoints

def test_verify_reports_each_layer():
    with client() as c:
        good = c.post("/api/verify", json={"policy": POLICY}).json()
        bad = c.post("/api/verify", json={"policy": BAD_SCHEMA}).json()
        junk = c.post("/api/verify", json={"policy": "this is not yaml: [unclosed"}).json()
    assert good["guard"] is None and good["verdict"] == "Passes every verifier layer"
    states = {l["id"]: l["state"] for l in bad["layers"]}
    assert states["syntax"] == "pass" and "fail" in (states["schema"], states["catalog"])
    assert states["replay"] == "not_run" and bad["verdict"].startswith("Fails")
    assert bad["findings"]
    assert junk["kind"] == "invalid" and junk["layers"][0]["state"] == "fail"


def test_guard_readback_and_diff_endpoints():
    with client() as c:
        g = c.post("/api/guard", json={"request": "Alert when app=web connects to 10.20.0.0/16 port 5432", "policy": POLICY}).json()
        rb = c.post("/api/readback", json={"policy": POLICY}).json()
        no_rb = c.post("/api/readback", json={"policy": REFUSAL}).json()
        d = c.post("/api/diff", json={"old": ALERT_POLICY, "new": POLICY}).json()
        bad = c.post("/api/diff", json={"old": "x: 1", "new": POLICY})
    assert g["status"] == "flag" and g["flags"] and g["report"]["codes"]
    assert rb["available"] and rb["readback"].startswith("Kill")
    assert no_rb == {"available": False, "readback": None, "reason": "this is a refusal line, not a policy"}
    assert d["classification"] == "escalated" and d["events"]["new_blocks"] > 0
    assert bad.status_code == 422 and "error" in bad.json()


def test_repair_is_501_without_the_module():
    with client(repair=None) as c:
        r = c.post("/api/repair", json={"request": REQUEST, "policy": ALERT_POLICY})
        assert r.status_code == 501 and "repair" in r.json()["error"].lower()
        assert c.get("/api/health").json()["repair"] is False


def test_repair_round_uses_the_module_and_diffs_the_draft():
    calls = {}

    def findings_for(request, policy):
        calls["findings_for"] = (request, policy)
        return ["guard: the request asks to kill, the policy only reports"]

    def repair_prompt(request, policy, findings):
        calls["repair_prompt"] = findings
        return f"REPAIR\n{request}\n{policy}\n{findings}"

    mod = types.SimpleNamespace(findings_for=findings_for, repair_prompt=repair_prompt)
    gen = FakeGenerator(POLICY)
    with client(gen, repair=mod) as c:
        assert c.get("/api/health").json()["repair"] is True
        with c.stream("POST", "/api/repair", json={"request": REQUEST, "policy": ALERT_POLICY}) as r:
            res = events(r)[-1][1]
    assert calls["findings_for"] == (REQUEST, ALERT_POLICY.strip())
    assert gen.prompts[0].startswith("REPAIR")
    assert res["repair"]["findings"] == ["guard: the request asks to kill, the policy only reports"]
    assert res["repair"]["diff"]["available"] and res["repair"]["diff"]["classification"] == "escalated"
    assert res["verdict"] == "Passes every verifier layer"


def test_load_repair_matches_the_installed_package():
    has = importlib.util.find_spec("tetrascribe.repair") is not None
    mod = live.load_repair()
    if not has:
        assert mod is None
    else:
        assert mod is None or (callable(mod.repair_prompt) and callable(mod.findings_for))


# ------------------------------------------------------------------------------------------------------ web surface

def test_cors_allows_the_project_pages_only():
    with client() as c:
        ok = c.options("/api/verify", headers={"Origin": "https://joelprince2601.github.io", "Access-Control-Request-Method": "POST",
                                               "Access-Control-Request-Headers": "content-type"})
        other = c.options("/api/verify", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
        err = c.post("/api/generate", json={"request": ""}, headers={"Origin": "https://joelprince2601.github.io"})
    assert ok.headers["access-control-allow-origin"] == "https://joelprince2601.github.io"
    assert "access-control-allow-origin" not in other.headers
    assert err.headers["access-control-allow-origin"] == "https://joelprince2601.github.io"  # errors are readable too


def test_page_is_served_with_a_strict_policy():
    with client() as c:
        page = c.get("/")
        js = c.get("/static/app.js")
        css = c.get("/static/app.css")
    assert page.status_code == js.status_code == css.status_code == 200
    csp = page.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp
    html = page.text
    assert "<script>" not in html and " style=" not in html and "onclick" not in html
    assert "/api/generate" in js.text and "studio.html" in js.text and "/api/repair" in js.text


STUDIO_ROUNDTRIP = r'''
// node roundtrip.mjs <space/static/app.js> <docs/studio/logic.js as a file URL> <cases.json>
// Runs the live page's studioLink() and decodes its fragment with the Studio's own decodeShare().
import vm from "node:vm";
import {readFileSync} from "node:fs";
const [appJs, logicUrl, casesFile] = process.argv.slice(2);
const ctx = vm.createContext({document: {addEventListener() {}}, TextEncoder, btoa, URLSearchParams});
vm.runInContext(readFileSync(appJs, "utf8"), ctx);
const {decodeShare} = await import(logicUrl);
const out = [];
for (const c of JSON.parse(readFileSync(casesFile, "utf8"))) {
  const link = ctx.studioLink(c.request, c.policy);
  const at = link.indexOf("#");
  out.push({page: link.slice(0, at), decoded: await decodeShare(link.slice(at))});
}
process.stdout.write(JSON.stringify(out));
'''


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_open_in_studio_link_is_read_by_the_studio(tmp_path):
    """Regression: the link put "#request=...&policy=..." in the fragment, which the Studio ignores (it reads only
    "#s=z." or "#s=u."), so Open in Studio showed the Studio's starting example instead of the answer."""
    cases = [{"request": REQUEST, "policy": POLICY},
             {"request": "app=api पॉड्स में /etc/passwd पढ़ने पर अलर्ट करें। & # ? = +/", "policy": REFUSAL},
             {"request": "", "policy": POLICY * 20}]
    (tmp_path / "cases.json").write_text(json.dumps(cases, ensure_ascii=False), encoding="utf-8")
    script = tmp_path / "roundtrip.mjs"
    script.write_text(STUDIO_ROUNDTRIP, encoding="utf-8")
    r = subprocess.run([shutil.which("node"), str(script), str(SPACE / "static" / "app.js"),
                        (ROOT / "docs" / "studio" / "logic.js").as_uri(), str(tmp_path / "cases.json")],
                       capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert r.returncode == 0, r.stderr
    got = json.loads(r.stdout)
    assert [g["page"] for g in got] == ["https://joelprince2601.github.io/tetrascribe/studio.html"] * 3
    assert [g["decoded"] for g in got] == [{"text": c["policy"], "request": c["request"]} for c in cases]


def test_result_panel_is_not_a_live_region():
    """The status line announces the verdict; the result panel (policy YAML, replay table) is read on demand."""
    html = (SPACE / "static" / "index.html").read_text(encoding="utf-8")
    out = re.search(r'<div id="out"[^>]*>', html).group(0)
    assert "aria-live" not in out
    assert re.search(r'id="status" role="status"', html)
    assert "Done: ${String(d.verdict" in (SPACE / "static" / "app.js").read_text(encoding="utf-8")


def test_space_texts_have_no_long_dashes():
    for p in [*SPACE.rglob("*"), ROOT / "scripts" / "build_live_space.py", Path(__file__)]:
        if p.is_file() and p.suffix in (".py", ".md", ".html", ".js", ".css", ".sh", ".txt", "") and "__pycache__" not in p.parts:
            text = p.read_text(encoding="utf-8")
            assert "\u2014" not in text and "\u2013" not in text, p


# ------------------------------------------------------------------------------------------------------------- boot

def test_llama_command_matches_the_evaluation_flags():
    cmd = boot.llama_command("/opt/llama/llama-server", "base.gguf", "lora.gguf", 8081, 2, 8192)
    s = " ".join(cmd)
    for flag in ("-ub 64", "-cms 32", "--reasoning off", "--temp 0", "--top-k 1", "--seed 0", "--lora lora.gguf",
                 "--host 127.0.0.1", "-np 1", "-t 2", "--no-webui"):
        assert flag in s, flag
    # the same server flags scripts/cpu_eval.py uses
    ev = (ROOT / "scripts" / "cpu_eval.py").read_text(encoding="utf-8")
    for flag in ('"--reasoning", "off"', '"--temp", "0"', '"--top-k", "1"', '"-cms", "32"'):
        assert flag in ev


def test_pins_match_the_evaluation_workflow():
    wf = (ROOT / ".github" / "workflows" / "eval.yml").read_text(encoding="utf-8")
    pins = {k: v for k, v in re.findall(r"^\s+(LLAMA_BUILD|BASE_REPO|BASE_FILE|BASE_SHA256|LORA_REPO|LORA_FILE): (\S+)", wf, re.M)}
    for k in ("BASE_REPO", "BASE_FILE", "BASE_SHA256", "LORA_REPO", "LORA_FILE"):
        assert boot.DEFAULTS[k] == pins[k], k
    docker = (SPACE / "Dockerfile").read_text(encoding="utf-8")
    assert f"ARG LLAMA_BUILD={pins['LLAMA_BUILD']}" in docker
    assert "sha256sum -c" in docker and "ARG TETRASCRIBE_REF=main" in docker


def test_fetch_checks_the_sha256(tmp_path, monkeypatch):
    f = tmp_path / "m.gguf"
    f.write_bytes(b"weights")
    good = hashlib.sha256(b"weights").hexdigest()
    monkeypatch.setenv("BOOT_STATE", str(tmp_path / "state.json"))
    monkeypatch.setenv("MODEL_DIR", str(tmp_path))
    monkeypatch.setenv("BASE_SHA256", good)
    got = boot.fetch("BASE", download=lambda **kw: str(f))
    assert got["sha256"] == good and got["checked"] and got["source"].startswith("bartowski/")
    monkeypatch.setenv("BASE_SHA256", "0" * 64)
    with pytest.raises(boot.ChecksumError):
        boot.fetch("BASE", download=lambda **kw: str(f))
    assert not f.exists()  # a bad download is removed so the next start fetches it again
    local = tmp_path / "local.gguf"
    local.write_bytes(b"weights")
    monkeypatch.setenv("BASE_PATH", str(local))
    with pytest.raises(boot.ChecksumError):
        boot.fetch("BASE")
    assert local.exists()  # a local file is never deleted


def test_cpu_threads_reads_the_cgroup_quota(tmp_path, monkeypatch):
    monkeypatch.delenv("LLAMA_THREADS", raising=False)
    (tmp_path / "cpu.max").write_text("200000 100000\n")
    monkeypatch.setattr(boot.os, "sched_getaffinity", lambda pid: set(range(16)), raising=False)
    assert boot.cpu_threads(str(tmp_path)) == 2
    (tmp_path / "cpu.max").write_text("max 100000\n")
    assert boot.cpu_threads(str(tmp_path)) == 16
    monkeypatch.setenv("LLAMA_THREADS", "3")
    assert boot.cpu_threads(str(tmp_path)) == 3


# ------------------------------------------------------------------------------------------------------------ build

def test_build_stages_the_space_folder(tmp_path):
    out = builder.stage(tmp_path / "live", ref="0123456789abcdef0123456789abcdef01234567")
    names = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
    assert names == sorted(["Dockerfile", "README.md", "app.py", "boot.py", "requirements.txt", "start.sh",
                            "static/app.css", "static/app.js", "static/index.html"])
    front = (out / "README.md").read_text(encoding="utf-8").split("---")[1]
    assert "sdk: docker" in front and "app_port: 7860" in front
    assert "ARG TETRASCRIBE_REF=0123456789abcdef0123456789abcdef01234567" in (out / "Dockerfile").read_text(encoding="utf-8")
    assert (out / "start.sh").read_bytes().count(b"\r") == 0


def test_build_without_push_does_not_touch_the_hub(tmp_path):
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_live_space.py"), "--out", str(tmp_path / "s")],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    assert "staged" in r.stdout and "huggingface.co/spaces" not in r.stdout
