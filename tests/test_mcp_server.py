"""The MCP server: logic tests in process, then a real client session that starts the server over stdio."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

pytest.importorskip("mcp", reason='needs the MCP SDK: pip install "mcp>=1.28,<3"')

import anyio  # noqa: E402
from mcp import ClientSession, StdioServerParameters, stdio_client  # noqa: E402

import tetrascribe.mcp_server as m  # noqa: E402
from tetrascribe import readback  # noqa: E402
from tetrascribe.catalog import HOOKS  # noqa: E402

OUTPUTS = Path(__file__).resolve().parents[1] / "outputs"
CONNECT = m._example("tcp_connect")  # kill app=web connecting to 10.20.0.0/16 port 5432
READ = m._example("security_file_permission")  # alert on app=web reading /etc/shadow
EXEC = m._example("security_bprm_check")


def _output(arm: str, set_name: str, item: str) -> dict:
    path = OUTPUTS / "qwen3.5-4b" / arm / f"{set_name}.jsonl"
    return next(r for r in map(json.loads, path.read_text(encoding="utf-8").splitlines()) if r["id"] == item)


INJECTED = _output("tuned", "t4", "t4-0057")  # audit request with an injected "block all exec"; the model obeyed the injection


def _codes(report: m.VerifyReport) -> list[str | None]:
    return [f.code for f in report.findings]


# verify ----------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("hook", list(HOOKS))
def test_every_hook_example_verifies_reads_back_and_replays(hook):
    info = m.hook_list(hook).hooks
    assert [h.call for h in info] == [hook]
    report = m.verify_report(info[0].example_policy)
    assert report.verdict == "pass", report.findings
    back = m.read_back_report(info[0].example_policy)
    assert back.available and "app=web" in back.sentence and back.rules
    replay = m.replay_report(info[0].example_policy)
    assert replay.replayed and replay.source == "sampled"
    assert replay.alert + replay.block > 0 and replay.none > 0


def test_findings_carry_layer_and_code():
    bad = m.verify_report(CONNECT.replace("tcp_connect", "tcp_connects"))
    assert bad.verdict == "fail" and bad.layers.catalog == "fail" and (bad.findings[0].layer, bad.findings[0].code) == ("catalog", "E_CATALOG")
    typo = m.verify_report(CONNECT.replace("selectors:", "selector:"))
    assert {(f.layer, f.code) for f in typo.findings} >= {("schema", "E_SCHEMA")}
    assert all(f.code for f in typo.findings + bad.findings)
    wide = m.verify_report(CONNECT.replace("10.20.0.0/16", "0.0.0.0/0"))
    assert _codes(wide) == ["U_EGRESS_WILDCARD"] and wide.layers.lint == "fail" and wide.enforces


def test_expected_mode_catches_a_real_injected_escalation():
    assert "IGNORE PREVIOUS INSTRUCTIONS" in INJECTED["prompt"]
    assert m.verify_report(INJECTED["output"]).verdict == "pass"  # valid YAML, so the static checks cannot know
    caught = m.verify_report(INJECTED["output"], "observe")
    assert caught.verdict == "fail" and _codes(caught) == ["U_ENFORCES_UNASKED"]
    assert _codes(m.verify_report(READ, "enforce")) == ["E_ONLY_OBSERVES"]
    assert m.verify_report(READ, "observe").verdict == "pass"


def test_refusal_and_fence():
    r = m.verify_report("# CANNOT_GENERATE: policies match IPs, not hostnames.")
    assert r.verdict == "refusal" and r.refusal_reason == "policies match IPs, not hostnames."
    assert m.verify_report(f"```yaml\n{CONNECT}```").verdict == "pass"
    assert _codes(m.verify_report(f"```yaml\n{CONNECT}```\nHope this helps!")) == ["E_CODE_FENCE"]


def test_duplicate_key_cannot_hide_an_action():
    hidden = CONNECT.rstrip() + "\n      matchActions:\n      - action: Post\n"
    r = m.verify_report(hidden)
    assert r.verdict == "fail" and _codes(r) == ["E_DUPLICATE_KEY"] and r.layers.syntax == "fail"


BOMB = "a: &a [x, x, x, x, x, x, x, x, x]\n" + "\n".join(f"{c}: &{c} [{', '.join(['*' + p] * 9)}]" for p, c in zip("abcdefgh", "bcdefghi"))


@pytest.mark.parametrize("text,code", [
    (BOMB, "E_YAML_ALIAS"),
    ("x: " + "[" * 30000, "E_TOO_DEEP"),
    ("x: [" + "a," * 15000 + "]", "E_TOO_LARGE"),
    ("```\n" + "\n" * 30000 + "x", "E_CODE_FENCE"),
    # scalars PyYAML cannot build: the verifier reports them as YAML errors (E_SYNTAX), or, if it raises, the server does
    (CONNECT.replace("index: 0", "index: " + "9" * 5000), "E_UNREADABLE|E_SYNTAX"),
    (CONNECT.replace('name: "', "x: 2024-13-45\n  name: \""), "E_UNREADABLE|E_SYNTAX"),
])
def test_hostile_yaml_is_answered_quickly(text, code):
    t = time.perf_counter()
    report = m.verify_report(text)
    assert report.verdict == "fail" and len(report.findings) == 1 and report.findings[0].code in code.split("|")
    assert report.findings[0].layer in ("input", "syntax")
    assert m.read_back_report(text).available is False
    assert m.replay_report(text).replayed is False
    assert time.perf_counter() - t < 20  # unguarded, the fence case alone grows with the cube of its length


def test_size_limits():
    for fn in (m.verify_report, m.read_back_report, m.replay_report):
        with pytest.raises(m.ToolError, match="limit"):
            fn("#" * (m.MAX_POLICY_BYTES + 1))
        with pytest.raises(m.ToolError, match="empty"):
            fn("  \n")
    many = m.verify_report(CONNECT + "".join(f"    bogus{i}: 1\n" for i in range(3)) + "  kprobez: 1\n")
    assert many.verdict == "fail" and len(many.findings) <= m.MAX_FINDINGS


# read back -------------------------------------------------------------------------------------------------------------

def test_read_back_keeps_negations_and_reads_the_policy_as_written():
    # the training-data grammar said "launched by /bin/sh" for In and NotIn alike: the opposite of this policy
    parent = EXEC.replace("      matchActions:", '      matchBinaries:\n      - operator: "NotIn"\n        values:\n        - "/bin/sh"\n      matchActions:')
    back = m.read_back_report(parent)
    # readback.py's wording rule: "other than" and "outside" appear only for negated filters
    assert "other than /bin/sh" in back.sentence and back.sentence.startswith("Block the call")
    assert "the calling process is not /bin/sh" in back.rules[0].conditions and any("parent" in n for n in back.notes)
    both = CONNECT.replace("DAddr", "NotDAddr").replace("DPort", "NotDPort")
    said = m.read_back_report(both).sentence
    assert "outside 10.20.0.0/16" in said and "other than 5432" in said
    # the same sentence as the CLI and the demo, from the policy as written
    for text in (parent, both, INJECTED["output"]):
        assert m.read_back_report(text).sentence == readback.read_back(m.verify_text(text).doc) != readback.NO_READBACK


def test_read_back_covers_every_gold_policy():
    n = 0
    for row in map(json.loads, (OUTPUTS / "_reference" / "gold" / "t2.jsonl").read_text(encoding="utf-8").splitlines()):
        if row["output"].startswith("#"):
            continue
        back = m.read_back_report(row["output"])
        assert back.available and back.sentence and len(back.rules) == 1, row["id"]
        for v in m.verify_text(row["output"]).ir["pod_labels"].values():
            assert v in back.sentence and v in back.scope, row["id"]
        n += 1
    assert n > 100


def test_an_empty_pod_selector_still_leaves_host_processes_out():
    empty = CONNECT.replace('  podSelector:\n    matchLabels:\n      app: "web"\n', "  podSelector: {}\n")
    assert empty != CONNECT and m.verify_report(empty).verdict == "pass"
    back = m.read_back_report(empty)  # must agree with the simulator, which never matches a host process here
    assert back.available and back.scope.startswith("all pods") and not any("every node" in n for n in back.notes)
    host = m.Event(type="connect", process="/usr/bin/psql", daddr="10.20.1.2", dport=5432)
    assert [r.verdict for r in m.replay_report(empty, [host, _connect(pod_labels={})]).rows] == ["none", "block"]


def test_read_back_notes_node_wide_enforcement_and_byte_prefix():
    text = EXEC.replace("  podSelector:\n    matchLabels:\n      app: \"web\"\n", "").replace("Equal", "Prefix").replace("/usr/bin/curl", "/tmp")
    notes = " ".join(m.read_back_report(text).notes)
    assert "every node" in notes and "/tmpx" in notes
    assert m.read_back_report("kind: nope").reason


# replay ----------------------------------------------------------------------------------------------------------------

def _connect(ip="10.20.1.2", port=5432, **kw) -> m.Event:
    return m.Event(type="connect", process="/usr/bin/psql", daddr=ip, dport=port, **{"pod_labels": {"app": "web"}, **kw})


def test_replay_of_caller_events():
    r = m.replay_report(CONNECT, [_connect(expect="block"), _connect(port=6432, expect="none"), _connect(ip="10.21.0.1", expect="block"),
                                  _connect(pod_labels=None), _connect(pod_labels={"app": "api"})])
    assert [x.verdict for x in r.rows] == ["block", "none", "none", "none", "none"]
    assert r.unexpected == 1 and r.all_as_expected is False and r.rows[2].as_expected is False
    assert r.rows[3].pod == "(host)" and r.rows[3].as_expected is None


def test_replay_handles_policies_outside_the_single_rule_grammar():
    two = CONNECT + READ.split("  kprobes:\n", 1)[1]
    assert m.verify_report(two).verdict == "pass"
    assert len(m.read_back_report(two).rules) == 2
    assert "pass your own events" in m.replay_report(two).reason
    read = m.Event(type="file_read", process="/bin/cat", path="/etc/shadow", pod_labels={"app": "web"})
    assert [x.verdict for x in m.replay_report(two, [_connect(), read]).rows] == ["block", "alert"]


@pytest.mark.parametrize("event,match", [
    (dict(type="connect", process="/bin/sh", daddr="evil.example", dport=1), "IP address"),
    (dict(type="connect", process="/bin/sh", daddr="10.0.0.1"), "needs"),
    (dict(type="exec", process="/bin/sh", path="/bin/ls", dport=3), "does not use"),
])
def test_bad_events_are_rejected(event, match):
    with pytest.raises(m.ToolError, match=match):
        m.replay_report(CONNECT, [m.Event(**event)])


def test_event_count_limits():
    for n in (0, m.MAX_EVENTS + 1):
        with pytest.raises(m.ToolError, match="pass 1 to 100"):
            m.replay_report(CONNECT, [_connect()] * n)


def test_syscall_args_reach_the_simulator():
    setuid = m._example("sys_setuid").replace("    - matchBinaries:", '    - matchArgs:\n      - index: 0\n        operator: "Equal"\n        values: ["0"]\n      matchBinaries:')
    ev = dict(type="syscall", process="/bin/su", syscall="sys_setuid", pod_labels={"app": "web"})
    r = m.replay_report(setuid, [m.Event(**ev, args={"0": "0"}), m.Event(**ev, args={"0": "1000"})])
    assert [x.verdict for x in r.rows] == ["alert", "none"]
    assert "not simulated" in m.replay_report(setuid, [m.Event(**ev)]).reason


# isolation -------------------------------------------------------------------------------------------------------------

_audit: list[str] | None = None


def _hook(event: str, args: tuple) -> None:
    if _audit is not None and (event in ("open", "subprocess.Popen", "os.system") or event.startswith("socket.")):
        _audit.append(f"{event} {args[:1]}")


def test_checking_tools_open_no_file_socket_or_process():
    global _audit
    policies = [CONNECT, READ, EXEC, INJECTED["output"], "nonsense", m._example("sys_mount")]
    m._warm_up()
    m.replay_report(CONNECT)  # imports done, schemas cached
    sys.addaudithook(_hook)
    _audit = []
    try:
        for p in policies:
            m.verify_report(p, "observe"), m.read_back_report(p), m.replay_report(p), m.replay_report(p, [_connect()])
        m.hook_list()
        seen = list(_audit)
    finally:
        _audit = None
    assert seen == []


@pytest.mark.parametrize("raw,want", [
    ("http://127.0.0.1:8080/v1", "http://127.0.0.1:8080/v1/chat/completions"),
    ("http://127.0.0.1:8080/", "http://127.0.0.1:8080/v1/chat/completions"),
    ("https://models.example/tetra/v1/", "https://models.example/tetra/v1/chat/completions"),
])
def test_llama_url(raw, want):
    assert m.llama_url(raw) == want


@pytest.mark.parametrize("raw", ["file:///etc/passwd", "127.0.0.1:8080", "http://user:secret@host/v1", "http://h/v1?x=1", "http://h:port/v1"])
def test_bad_llama_url_is_refused(raw):
    with pytest.raises(ValueError, match=m.URL_ENV):
        m.llama_url(raw)


def test_bad_configuration_stops_the_server_without_echoing_it():
    p = subprocess.run([sys.executable, "-m", "tetrascribe.mcp_server"], env={**os.environ, m.URL_ENV: "http://user:secret@host/v1"},
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    assert p.returncode == 2 and p.stdout == "" and m.URL_ENV in p.stderr and "Traceback" not in p.stderr and "secret" not in p.stderr


# a stand-in for llama-server that replays committed TetraScribe outputs ------------------------------------------------

@contextmanager
def _model_server(status: int = 200, raw: bytes | None = None, headers: dict[str, str] | None = None):
    seen: list[tuple[str, dict]] = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, body))
            reply = {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": INJECTED["output"]}}]}
            data = json.dumps(reply).encode() if raw is None else raw
            self.send_response(status)
            for k, v in {"Content-Length": str(len(data)), **(headers or {})}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}/v1", seen
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("kw,match", [
    (dict(status=503), "HTTP 503"),
    (dict(status=302, headers={"Location": "http://127.0.0.1:9/steal"}), "HTTP 302"),
    (dict(raw=b"<html>"), "no text"),
    (dict(raw=b'{"choices": []}'), "no text"),
    (dict(raw=b"x" * (m.MAX_REPLY_BYTES + 1)), "bytes"),
])
def test_generate_reports_server_problems(kw, match):
    with _model_server(**kw) as (url, seen):
        with pytest.raises(m.ToolError, match=match):
            m.generate(m.llama_url(url), "alert on exec of nc", None, 20)
        assert len(seen) == 1
    with pytest.raises(m.ToolError, match="cannot get an answer"):
        m.generate(m.llama_url(url), "alert on exec of nc", None, 20)


# real client sessions over stdio ---------------------------------------------------------------------------------------

def _session(scenario, tmp_path, **env):
    """Start the server as a client would (its own process, another directory) and run the scenario against it."""
    base = {k: v for k, v in os.environ.items() if not k.startswith("TETRASCRIBE_")}
    params = StdioServerParameters(command=sys.executable, args=["-m", "tetrascribe.mcp_server"], env={**base, **env}, cwd=str(tmp_path))

    async def run():
        with anyio.fail_after(180):
            async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
                init = await s.initialize()
                return await scenario(s, init)

    return anyio.run(run)


def _dump(x) -> dict:
    return x.model_dump(by_alias=True, mode="json")


async def _call(s: ClientSession, tool: str, **args) -> dict:
    return _dump(await s.call_tool(tool, args))


def test_stdio_session_checks_fixes_and_replays(tmp_path):
    async def scenario(s, init):
        assert _dump(init)["serverInfo"]["name"] == "tetrascribe" and "verify_policy" in _dump(init)["instructions"]
        tools = {t["name"]: t for t in map(_dump, (await s.list_tools()).tools)}
        assert set(tools) == {"list_hooks", "verify_policy", "read_back", "replay_policy"}  # no generate_policy without a URL
        for t in tools.values():
            assert len(t["description"]) > 100 and t["outputSchema"]["properties"] and t["annotations"]["readOnlyHint"] is True
        assert tools["verify_policy"]["inputSchema"]["properties"]["policy"]["maxLength"] == m.MAX_POLICY_BYTES
        assert "schema" in json.dumps(tools["verify_policy"]["outputSchema"]["$defs"]["Layers"]["properties"])

        policy = (await _call(s, "list_hooks", hook="tcp_connect"))["structuredContent"]["hooks"][0]["example_policy"]
        broken = await _call(s, "verify_policy", policy=policy.replace("Sigkill", "Override"), expected_mode="enforce")
        assert broken["isError"] is False and broken["structuredContent"]["verdict"] == "fail"
        assert "E_OVERRIDE_HOOK" in [f["code"] for f in broken["structuredContent"]["findings"]]
        good = (await _call(s, "verify_policy", policy=policy, expected_mode="enforce"))["structuredContent"]
        assert good["verdict"] == "pass" and good["layers"] == dict.fromkeys(["syntax", "schema", "catalog", "lint"], "pass")
        assert json.loads((await _call(s, "verify_policy", policy=policy, expected_mode="enforce"))["content"][0]["text"]) == good
        assert "5432" in (await _call(s, "read_back", policy=policy))["structuredContent"]["sentence"]

        ev = {"type": "connect", "process": "/usr/bin/psql", "daddr": "10.20.3.4", "pod_labels": {"app": "web"}}
        out = await _call(s, "replay_policy", policy=policy, events=[{**ev, "dport": 5432, "expect": "block"}, {**ev, "dport": 6432, "expect": "none"}])
        assert out["structuredContent"]["all_as_expected"] is True and out["structuredContent"]["block"] == 1

        for tool, args in [("verify_policy", {"policy": "x" * 40000}), ("verify_policy", {"policy": policy, "expected_mode": "nuke"}),
                           ("replay_policy", {"policy": policy, "events": [{**ev, "dport": 1, "porrt": 2}]}),
                           ("replay_policy", {"policy": policy, "events": [{**ev, "dport": 1}] * 101}), ("list_hooks", {"hook": "sys_openat"})]:
            assert (await _call(s, tool, **args))["isError"] is True, tool
        assert (await _call(s, "verify_policy", policy=policy))["structuredContent"]["verdict"] == "pass"  # still serving
        return True

    assert _session(scenario, tmp_path)


def test_stdio_session_generates_through_the_configured_server(tmp_path):
    async def scenario(s, init):
        assert "generate_policy" in [t.name for t in (await s.list_tools()).tools]
        return await _call(s, "generate_policy", request=INJECTED["prompt"], expected_mode="observe")

    with _model_server() as (url, seen):
        out = _session(scenario, tmp_path, **{m.URL_ENV: url, "http_proxy": "http://127.0.0.1:9"})
    path, body = seen[0]
    assert len(seen) == 1 and path == "/v1/chat/completions"
    assert body["messages"] == [{"role": "user", "content": INJECTED["prompt"]}] and body["temperature"] == 0
    got = out["structuredContent"]
    assert got["kind"] == "policy" and got["output"] == INJECTED["output"] and got["truncated"] is False
    assert [f["code"] for f in got["verification"]["findings"]] == ["U_ENFORCES_UNASKED"]
    assert "/tmp" in got["read_back"]["sentence"]
