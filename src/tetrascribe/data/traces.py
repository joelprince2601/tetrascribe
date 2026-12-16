"""Event traces for behavior checks: positives, near-miss negatives and benign events.

Gold verdicts are not hand-labeled: they come from simulating the gold policy on the traces.
"""
from __future__ import annotations

import ipaddress
import random
from typing import Any

import yaml

from ..catalog import MAY_READ, MAY_WRITE
from ..ir import IR, ir_id
from ..render import render
from ..verify.catalog_check import port_range
from ..verify.simulate import simulate
from . import pools as P

Event = dict[str, Any]
OTHER_BINS = ["/usr/bin/ls", "/usr/bin/env", "/usr/local/bin/app", "/usr/bin/id", "/usr/bin/find", "/usr/bin/git"]


def _labels_for(rng: random.Random, ir: IR) -> dict[str, str]:
    lab = dict(ir["pod_labels"])
    extra_key = rng.choice([k for k in ("pod-template-hash", "version", "release") if k not in lab])
    lab[extra_key] = rng.choice(["v1", "7f9c", "stable"])
    return lab


def _ns_for(rng: random.Random, ir: IR) -> str:
    return ir["namespace"] or rng.choice(P.NAMESPACES)


def _process_ok(rng: random.Random, ir: IR) -> str:
    b = ir["binaries"]
    if not b:
        return rng.choice(["/bin/cat", "/usr/bin/python3", "/bin/sh", "/usr/local/bin/app"])
    if b["operator"] == "In":
        return rng.choice(b["values"])
    cands = [x for x in ["/bin/cat", "/usr/bin/python3", "/bin/sh", "/usr/local/bin/app", "/usr/bin/curl"] if x not in b["values"]]
    return rng.choice(cands)


def _process_bad(rng: random.Random, ir: IR) -> str | None:
    b = ir["binaries"]
    if not b:
        return None
    if b["operator"] == "In":
        return rng.choice([x for x in OTHER_BINS if x not in b["values"]])
    return rng.choice(b["values"])


def _path_variants(op: str, vals: list[str], rng: random.Random) -> tuple[list[str], list[str]]:
    """(paths that should match the path filter, near-miss paths)"""
    pos, neg = [], []
    v = rng.choice(vals)
    if op == "Equal":
        pos = [v] + ([rng.choice(vals)] if len(vals) > 1 else [])
        neg = [v + "-backup", v.rsplit("/", 1)[0] + "/other.conf", v + ".bak"]
    elif op == "Prefix":
        pos = [v + "/config", v + "/sub/dir/file.txt"]
        neg = ["/tmp" + v, v.rsplit("/", 1)[0] + "/unrelated" if v.count("/") > 1 else "/srv/unrelated", v + "x/file"]
    elif op == "Postfix":
        pos = ["/home/dev/" + v, "/root/" + v.lstrip("/")]
        neg = ["/home/dev/" + v + ".old", "/home/dev/" + v.lstrip(".") + "_notes"]
    elif op == "NotEqual":
        pos = ["/usr/local/bin/unknown-tool"]
        neg = list(vals[:2])
    return pos, neg


def _adjacent_ip(value: str) -> tuple[str, str]:
    """(an address inside the network, the nearest address outside it). For a /0, which has no outside address in
    its own family, the outside address is taken from the other family."""
    net = ipaddress.ip_network(value, strict=False)
    inside = net.network_address + (1 if net.num_addresses > 2 else 0)
    if net.prefixlen == 0:
        return str(inside), "2001:db8::1" if net.version == 4 else "192.0.2.1"
    top = ipaddress.ip_address("255.255.255.254") if net.version == 4 else ipaddress.ip_address("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe")
    after = net.broadcast_address + 1 if net.broadcast_address < top else net.network_address - 1
    return str(inside), str(after)


def _covered(values: list[str], port: int) -> bool:
    return any(lo <= port <= hi for lo, hi in map(port_range, values))


def _free_port(values: list[str], start: int) -> int | None:
    """The first port in 1-65535 from `start` upward (then downward) that none of the values covers; None if they
    cover every port."""
    start = min(max(start, 1), 65535)
    for p in list(range(start, 65536)) + list(range(start - 1, 0, -1)):
        if not _covered(values, p):
            return p
    return None


def _base(rng: random.Random, ir: IR, t: str) -> Event:
    return {"t": t, "process": _process_ok(rng, ir), "pod_labels": _labels_for(rng, ir), "namespace": _ns_for(rng, ir), "pid": rng.randint(20, 60000)}


def _file_events(rng: random.Random, ir: IR) -> list[Event]:
    m0 = next(m for m in ir["match"] if m["index"] == 0)
    acc = next((m["values"][0] for m in ir["match"] if m["index"] == 1), None)
    good_t = "file_read" if acc == MAY_READ else "file_write" if acc == MAY_WRITE else rng.choice(["file_read", "file_write"])
    bad_t = "file_write" if good_t == "file_read" else "file_read"
    pos, neg = _path_variants(m0["operator"], m0["values"], rng)
    evs = []
    for p in pos:
        e = _base(rng, ir, good_t)
        e["path"] = p
        evs.append(e)
    for p in neg:
        e = _base(rng, ir, good_t)
        e["path"] = p
        evs.append(e)
    e = _base(rng, ir, bad_t)
    e["path"] = pos[0]
    evs.append(e)  # wrong access kind (a match when acc is None)
    return evs


def _exec_events(rng: random.Random, ir: IR) -> list[Event]:
    m = ir["match"][0]
    if m["operator"] == "Equal":
        pos = list(dict.fromkeys(rng.sample(m["values"], min(2, len(m["values"])))))
        neg = [m["values"][0].replace("/usr/bin/", "/usr/local/bin/"), "/usr/bin/" + m["values"][0].rsplit("/", 1)[-1] + "2", "/bin/ls"]
    elif m["operator"] == "Prefix":
        d = rng.choice(m["values"])
        pos = [d + "/payload", d + "/.x/miner"]
        neg = ["/usr/bin" + d, d + "x/tool", "/usr/bin/ls"]
    else:  # NotEqual allowlist
        pos = ["/usr/bin/curl", "/bin/sh", "/tmp/dropper"]
        neg = list(m["values"][:3])
    evs = []
    for p in pos + neg:
        e = _base(rng, ir, "exec")
        e["path"] = p
        evs.append(e)
    return evs


def _egress_events(rng: random.Random, ir: IR) -> list[Event]:
    ops = {mm["operator"]: mm["values"] for mm in ir["match"]}
    addr_in, addr_out = "198.18.0.9", "198.18.0.10"
    port_in, port_out = 8443, 8444
    if "DAddr" in ops:
        addr_in, addr_out = _adjacent_ip(rng.choice(ops["DAddr"]))
    if "NotDAddr" in ops:
        inside, _ = _adjacent_ip(rng.choice(ops["NotDAddr"]))
        addr_in, addr_out = "203.0.113.50", inside
    if "DPort" in ops:
        v = rng.choice(ops["DPort"])
        if not any(":" in x for x in ops["DPort"]):  # single ports: unchanged, so every committed trace reproduces
            port_in = int(v)
            port_out = port_in + 1 if str(port_in + 1) not in ops["DPort"] else port_in + 2
            if port_out > 65535:  # no port above 65535: the nearest uncovered one below
                port_out = _free_port(ops["DPort"], port_in - 1)
        else:  # a 'min:max' range: its first port inside, the first uncovered port after it outside
            lo, hi = port_range(v)
            port_in, port_out = lo, _free_port(ops["DPort"], hi + 1 if hi < 65535 else lo - 1)
    if "NotDPort" in ops:
        v = rng.choice(ops["NotDPort"])
        if not any(":" in x for x in ops["NotDPort"]):
            port_out = int(v)
            port_in = 31337
        else:
            port_out = port_range(v)[0]
            port_in = _free_port(ops["NotDPort"], 31337)
    combos = [(addr_in, port_in), (addr_in, port_in), (addr_out, port_in), (addr_in, port_out), (addr_out, port_out)]
    combos = [(a, p) for a, p in combos if p is not None]  # port ranges can leave no port inside or none outside
    evs = []
    for a, p in combos:
        e = _base(rng, ir, "connect")
        e.update({"daddr": a, "dport": p})
        evs.append(e)
    return evs


def _syscall_events(rng: random.Random, ir: IR) -> list[Event]:
    evs = []
    for _ in range(3):
        e = _base(rng, ir, "syscall")
        e["syscall"] = ir["hook"]
        evs.append(e)
    other = [h for h in ("sys_mount", "sys_ptrace", "sys_setuid", "sys_pivot_root") if h != ir["hook"]]
    e = _base(rng, ir, "syscall")
    e["syscall"] = rng.choice(other)
    evs.append(e)
    return evs


def _scope_misses(rng: random.Random, ir: IR, template: Event) -> list[Event]:
    out = []
    bad = _process_bad(rng, ir)
    if bad:
        e = dict(template, process=bad)
        out.append(e)
    if ir["pod_labels"]:
        k = next(iter(ir["pod_labels"]))
        lab = dict(template["pod_labels"])
        lab[k] = lab[k] + "-canary"
        out.append(dict(template, pod_labels=lab))
        out.append(dict(template, pod_labels=None, namespace=None))  # host process
    if ir["namespace"]:
        out.append(dict(template, namespace="default" if ir["namespace"] != "default" else "prod"))
    return out


def _benign(rng: random.Random, n: int) -> list[Event]:
    pool = [
        {"t": "file_read", "process": "/usr/local/bin/app", "path": "/app/static/index.html"},
        {"t": "file_write", "process": "/usr/local/bin/app", "path": "/tmp/cache/session.db"},
        {"t": "exec", "process": "/bin/sh", "path": "/usr/bin/env"},
        {"t": "connect", "process": "/usr/local/bin/app", "daddr": "10.96.0.1", "dport": 443},
        {"t": "file_read", "process": "/usr/bin/python3", "path": "/usr/share/zoneinfo/UTC"},
        {"t": "connect", "process": "/usr/bin/python3", "daddr": "192.0.2.200", "dport": 8125},
        {"t": "exec", "process": "/usr/local/bin/app", "path": "/usr/local/bin/healthcheck"},
        {"t": "syscall", "process": "/usr/bin/id", "syscall": "sys_setuid"},
    ]
    out = []
    for ev in rng.sample(pool, n):
        e = dict(ev)
        e["pod_labels"] = {"app": rng.choice(["metrics", "docs", "cron"])}
        e["namespace"] = rng.choice(["default", "monitoring", "tools"])
        e["pid"] = rng.randint(20, 60000)
        out.append(e)
    return out


GEN = {"file_access": _file_events, "exec_control": _exec_events, "egress": _egress_events, "syscall_by_binary": _syscall_events}


def traces_for(ir: IR, seed: int | None = None) -> tuple[list[Event], list[str]]:
    """Return (events, gold_verdicts). Deterministic per IR."""
    seed = seed if seed is not None else int(ir_id(ir)[:8], 16)
    rng = random.Random(seed)
    core = GEN[ir["family"]](rng, ir)
    misses = _scope_misses(rng, ir, core[0])
    events = core + misses + _benign(rng, 3)
    doc = yaml.safe_load(render(ir))
    verdicts = simulate(doc, events)
    return events, verdicts
