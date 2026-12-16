"""tetrascribe.ci: findings with the right file and line, honest levels, safe output, valid SARIF."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest
import yaml

from tetrascribe import ci
from tetrascribe.catalog import ENFORCE_ACTIONS, HOOKS
from tetrascribe.verify import verify_text

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = ROOT / "third_party" / "upstream_examples"
EXAMPLES = ROOT / "examples" / "ci" / "policies"

HEAD = "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: {name}\nspec:\n"
CONNECT = """\
  kprobes:
  - call: tcp_connect
    syscall: false
    args:
    - index: 0
      type: sock
    selectors:
    - matchArgs:
      - index: 0
        operator: DPort
        values: ["25"]
"""
GOOD = HEAD.format(name="good") + CONNECT


def policies(text):
    return ci.check_text(text, "p.yaml")[0]


def found(text):
    """{rule: line} over every finding in one file."""
    ps, loose = ci.check_text(text, "p.yaml")
    return {f.rule: f.line for f in [*loose, *(f for p in ps for f in p.findings)]}


def line_of(text, needle):
    return text[: text.index(needle)].count("\n") + 1


def repo(tmp_path, **files):
    for name, text in files.items():
        (tmp_path / f"{name}.yaml").write_text(text, encoding="utf-8")
    return tmp_path


# ------------------------------------------------------------ policies people already have

def test_upstream_examples_are_never_called_broken():
    r = ci.scan(UPSTREAM)
    assert len(r.policies) == 11 and not r.file_findings
    assert r.count("error") == 0
    assert {p.name: p.status for p in r.policies if p.status not in ("ok", "partly checked")} == {"security-override": "risky"}
    partly = {Path(p.file).stem for p in r.policies if any(f.rule == "not-modeled" for f in p.findings)}
    # hooks and sections the verifier has no model of; the verifier may also stop modeling a field, which only adds names
    assert partly >= {"quickstart_file_monitoring", "quickstart_file_monitoring_enforce", "tracingpolicy_lsm_bprm_check",
                      "tracingpolicy_override-security", "tracingpolicy_tcp-connect-with-selectors"}
    assert all(p.status == "ok" or p.findings for p in r.policies)  # never "partly checked" without saying why
    assert all(len(p.readback) >= 2 for p in r.policies)


@pytest.mark.skipif(not (ROOT / "third_party/tetragon/examples").is_dir(), reason="full Tetragon clone not present")
def test_no_policy_in_the_full_tetragon_tree_is_called_broken():
    r = ci.scan(ROOT / "third_party/tetragon/examples")
    assert len(r.policies) > 80
    assert [(p.file, [f.message for f in p.findings]) for p in r.policies if p.status == "broken"] == []
    assert r.file_findings == []


def test_unmodeled_notice_names_the_hooks_and_is_not_an_error():
    text = (UPSTREAM / "tracingpolicy_tcp-connect-with-selectors.yaml").read_text(encoding="utf-8")
    (f,) = policies(text)[0].findings
    assert (f.rule, f.level) == ("not-modeled", "notice")
    assert "tcp_close" in f.message and "tcp_sendmsg" in f.message
    assert f.line == line_of(text, '- call: "tcp_close"')


@pytest.mark.parametrize("old, new, words", [
    ("10.20.0.0/16", "10.20.0.300/16", "10.20.0.300/16"),   # Tetragon cannot parse the address
    ('"5432"', '"99999"', "99999"),                          # nor the port
])
def test_what_the_catalog_rejects_in_a_modeled_hook_is_a_warning(old, new, words):
    text = (EXAMPLES / "ok.yaml").read_text(encoding="utf-8").replace(old, new)
    (p,) = policies(text)
    assert [(f.rule, f.level) for f in p.findings] == [("verifier-reject", "warning")] and words in p.findings[0].message
    assert p.findings[0].line == line_of(text, "- matchArgs:") and p.status == "risky"


def test_an_unfilled_placeholder_is_a_notice_not_a_bad_address():
    text = (EXAMPLES / "ok.yaml").read_text(encoding="utf-8").replace("10.20.0.0/16", "${DB_CIDR}")
    (p,) = policies(text)
    assert [(f.rule, f.level) for f in p.findings] == [("placeholder", "notice")] and p.status == "partly checked"


def test_kubernetes_names_and_omitted_namespace_are_accepted():
    assert found(GOOD.replace("good", "audit.egress.mail")) == {}
    assert found(GOOD.replace("kind: TracingPolicy", "kind: TracingPolicyNamespaced")) == {"namespace-unset": 2}
    assert found(GOOD.replace("good", "Not_A_Name")) == {"policy-metadata": 4}
    assert found(GOOD.replace("  name: good", "  name: good\n  finalizers: [a/b]")) == {}
    assert found(GOOD.replace("  name: good", "  name: good\n  nmespace: x")) == {"policy-metadata": 5}


# ------------------------------------------------------------ findings and their lines

def test_example_policies():
    r = ci.scan(EXAMPLES)
    assert {p.name: (p.status, [(f.rule, f.line) for f in p.findings]) for p in r.policies} == {
        "build-node-egress": ("ok", [("U_EGRESS_ALLOWLIST_UNSCOPED", 21)]),
        "misspelled-field": ("broken", [("crd-schema", 13)]),
        "override-a-connect": ("broken", [("load-error", 38)]),
        "kill-direct-postgres": ("ok", []),
        "protect-etc": ("risky", [("U_BROAD_PREFIX", 29)]),
        "payments-no-shell": ("risky", [("dropped-namespace", 36)]),
        "duplicate-key": ("risky", [("duplicate-key", 73)]),
    }
    for p in r.policies:  # every line points at the text the finding is about
        lines = (EXAMPLES / p.file).read_text(encoding="utf-8").splitlines()
        for f in p.findings:
            want = {"crd-schema": "selector:", "duplicate-key": "matchArgs:", "load-error": "- action: Override",
                    "dropped-namespace": "namespace: payments"}.get(f.rule, "matchActions:")
            assert want in lines[f.line - 1]


def test_unknown_field_suggests_the_real_one():
    (f,) = policies(GOOD.replace("selectors:", "selector:"))[0].findings
    assert "Did you mean 'selectors'?" in f.message and f.line == line_of(GOOD, "selectors:")


@pytest.mark.parametrize("key, words", [
    ("on", "has no field True"),                  # YAML 1.1 reads an unquoted on as a boolean, which jsonschema writes bare
    ("1", "has no field 1"),
    ('"matchAction\'s"', "Did you mean 'matchActions'?"),  # an apostrophe makes repr() use double quotes
    ("'2020-01-01'", "has no field '2020-01-01'"),
])
def test_every_unknown_field_is_reported_whatever_its_type(key, words):
    text = (EXAMPLES / "ok.yaml").read_text(encoding="utf-8").replace("      matchActions:", f"      {key}: x\n      matchActions:")
    assert verify_text(text.split("---\n")[1]).errors["schema"]  # the verifier rejects the policy, so the check must not pass it
    (p,) = policies(text)
    assert [(f.rule, f.line) for f in p.findings] == [("crd-schema", line_of(text, f"{key}: x"))] and words in p.findings[0].message
    # an unknown key the message cannot name exactly (a date) still yields the schema's own message
    dated = text.replace(f"{key}: x", "2020-01-01: x")
    assert [f.rule for f in policies(dated)[0].findings] == ["crd-schema"]


def test_one_finding_per_selector_at_that_selector():
    two = GOOD.replace('values: ["25"]', """values: ["25"]
      matchActions: [{action: Sigkill}]
    - matchArgs:
      - index: 0
        operator: NotDAddr
        values: ["10.0.0.0/8"]
      matchActions: # here
      - action: Sigkill""")
    assert found(two) == {"U_EGRESS_ALLOWLIST_UNSCOPED": line_of(two, "# here")}


@pytest.mark.parametrize("old, new, at", [
    ("    syscall: false\n", "", "- call: tcp_connect"),                              # syscall defaults to true in the CRD
    ("operator: DPort", "operator: DPort\n        index: 1", None),                    # duplicate key, handled below
    ("      - index: 0\n        operator", "      - index: 3\n        operator", "- index: 3"),
])
def test_load_errors(old, new, at):
    text = GOOD.replace(old, new)
    if at is None:
        assert "duplicate-key" in found(text)
    else:
        assert found(text) == {"load-error": line_of(text, at)}


def test_host_selector_in_a_namespaced_policy_is_a_load_error():
    text = GOOD.replace("kind: TracingPolicy", "kind: TracingPolicyNamespaced").replace(
        "  name: good", "  name: good\n  namespace: a").replace("spec:\n", "spec:\n  hostSelector: {}\n")
    assert found(text) == {"load-error": line_of(text, "hostSelector")}


def test_every_lint_code_has_a_rule():
    src = (ROOT / "src/tetrascribe/verify/lint.py").read_text(encoding="utf-8")
    codes = set(re.findall(r'"([UE]_[A-Z_]+): ', src))
    assert codes - {"E_OVERRIDE_HOOK"} <= set(ci.RULES)


def test_filters_the_lint_cannot_read_are_not_called_dangerous():
    kill = GOOD.replace('values: ["25"]', 'values: ["25"]\n      matchActions: [{action: Sigkill}]').replace("DPort", "NotDPort")
    assert found(kill) == {"U_EGRESS_ALLOWLIST_UNSCOPED": line_of(kill, "matchActions")}
    for old, new in [("spec:\n", "spec:\n  containerSelector:\n    matchLabels: {name: web}\n"),
                     ("    - matchArgs:", "    - matchNamespaces:\n      - {namespace: Pid, operator: NotIn, values: [host_ns]}\n      matchArgs:"),
                     ("spec:\n", "spec:\n  options:\n  - {name: policy-mode, value: monitor}\n")]:
        assert set(found(kill.replace(old, new))) == {"not-modeled"}
    # pod labels do not limit a policy that also selects every host process
    pods = kill.replace("spec:\n", "spec:\n  podSelector:\n    matchLabels: {app: web}\n")
    assert found(pods) == {}
    assert "U_EGRESS_ALLOWLIST_UNSCOPED" in found(pods.replace("spec:\n", "spec:\n  hostSelector: {}\n"))


@pytest.mark.parametrize("old, cannot, can", [
    # an empty label selector matches every node; NotIn also matches every node without the label
    ("spec:\n", "  nodeSelector:\n    matchLabels: {}\n", "  nodeSelector:\n    matchLabels: {role: db}\n"),
    ("spec:\n", "  nodeSelector:\n    matchExpressions: [{key: role, operator: NotIn, values: [db]}]\n",
     "  nodeSelector:\n    matchExpressions: [{key: role, operator: In, values: [db]}]\n"),
    ("spec:\n", "  containerSelector: {}\n", "  containerSelector:\n    matchLabels: {name: web}\n"),
    # an empty filter, or one whose value list is empty, leaves nothing out
    ("    - matchArgs:", "      matchNamespaces: []\n", "      matchNamespaces: [{namespace: Pid, operator: NotIn, values: [host_ns]}]\n"),
    ("    - matchArgs:", "      matchNamespaces: [{namespace: Pid, operator: NotIn, values: []}]\n",
     "      matchNamespaces: [{namespace: Pid, operator: In, values: ['4026531836']}]\n"),
])
def test_filters_that_cannot_narrow_do_not_hide_a_warning(old, cannot, can):
    protect = (EXAMPLES / "risky.yaml").read_text(encoding="utf-8").split("---\n")[0]
    assert "name: protect-etc" in protect and set(found(protect)) == {"U_BROAD_PREFIX"}

    def add(lines):  # under spec, or as the first field of the selector
        return protect.replace(old, old + lines) if old == "spec:\n" else protect.replace(old, "    - " + lines[6:] + "      matchArgs:")

    assert "U_BROAD_PREFIX" in found(add(cannot))
    assert set(found(add(can))) == {"not-modeled"}


def test_what_only_adds_up_across_selectors_is_still_found():
    def two(first, second, extra=""):
        return GOOD.replace('    - matchArgs:\n      - index: 0\n        operator: DPort\n        values: ["25"]\n', f"""\
    - matchArgs: [{{index: 0, {first}}}]
      matchActions: [{{action: Sigkill}}]
    - matchArgs: [{{index: 0, {second}}}]
{extra}      matchActions: [{{action: Sigkill}}]
""")
    halves = two('operator: DAddr, values: ["0.0.0.0/1"]', 'operator: DAddr, values: ["128.0.0.0/1"]')
    assert found(halves) == {"U_EGRESS_WILDCARD": line_of(halves, "kprobes:")}  # neither selector alone is a wildcard
    ports = two('operator: DPort, values: ["1:32767"]', 'operator: DPort, values: ["32768:65535"]')
    assert found(ports) == {"U_EGRESS_ALL": line_of(ports, "kprobes:")}
    assert found(ports.replace("spec:\n", "spec:\n  podSelector:\n    matchLabels: {app: web}\n")) == {}
    narrowed = two('operator: DPort, values: ["1:32767"]', 'operator: DPort, values: ["32768:65535"]',
                   "      matchNamespaces: [{namespace: Pid, operator: NotIn, values: [host_ns]}]\n")
    assert set(found(narrowed)) == {"not-modeled"}


SECTIONS = {
    "lsmhooks": "  - hook: bprm_check_security\n",
    "tracepoints": "  - subsystem: syscalls\n    event: sys_enter_openat\n",
    "uprobes": "  - path: /usr/bin/bash\n    symbols: [readline]\n",
    "usdts": "  - path: /usr/bin/python3\n    provider: python\n    name: function__entry\n",
    "fentries": "  - call: security_file_open\n",
    "kprobes": "  - call: security_inode_mkdir\n    syscall: false\n",
}


@pytest.mark.parametrize("section", list(SECTIONS))
@pytest.mark.parametrize("action", ["Sigkill", "Signal, argSig: 9", "NotifyEnforcer, argError: -1"])
def test_enforcement_in_every_hook_section_gets_a_reach_check(section, action):
    text = HEAD.format(name="x") + f"  {section}:\n" + SECTIONS[section] + f"    selectors:\n    - matchActions: [{{action: {action}}}]\n"
    assert found(text)["U_UNSCOPED"] == line_of(text, "- matchActions")
    scoped = text.replace("spec:\n", "spec:\n  podSelector:\n    matchLabels: {app: web}\n")
    assert "U_UNSCOPED" not in found(scoped)
    assert "U_UNSCOPED" not in found(text.replace(f"action: {action}", "action: Post"))
    on_return = text.replace("matchActions", "matchReturnActions")
    assert "U_UNSCOPED" in found(on_return)


def test_empty_fields_are_dropped_as_kubernetes_does():
    text = GOOD.replace("spec:\n", "spec:\n  podSelector:\n")
    assert found(text) == {"null-field": 6}


# ------------------------------------------------------------ finding documents

def test_multi_document_files_keep_lines_and_skip_other_kinds():
    other = "apiVersion: v1\nkind: ConfigMap\ndata:\n  a: |\n    kind: TracingPolicy\n"
    text = "# top\n---\n" + other + "---\n" + GOOD + "...\n--- # next\n" + GOOD.replace("good", "Bad_Name")
    ps, loose = ci.check_text(text, "p.yaml")
    assert loose == [] and [p.name for p in ps] == ["good", "Bad_Name"]
    assert [f.line for f in ps[1].findings] == [line_of(text, "Bad_Name")]


def test_a_broken_document_does_not_hide_its_neighbours():
    text = GOOD + "---\napiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: [}\n---\nfoo: [\n---\n" + GOOD.replace("good", "B")
    ps, loose = ci.check_text(text, "p.yaml")
    assert [p.name for p in ps] == ["good", "B"]
    assert [(f.rule, f.line) for f in loose] == [("yaml-parse", line_of(text, "[}"))]  # broken files of other kinds are not ours


def test_list_objects_crlf_and_bom(tmp_path):
    body = "\n".join("  " + x for x in GOOD.replace("good", "Bad_Name").splitlines())
    text = "apiVersion: v1\nkind: List\nitems:\n- " + body.lstrip() + "\n"
    (tmp_path / "a.yaml").write_bytes(b"\xef\xbb\xbf" + text.replace("\n", "\r\n").encode())
    (p,) = ci.scan(tmp_path).policies
    assert [(f.rule, f.line) for f in p.findings] == [("policy-metadata", line_of(text, "Bad_Name"))]


def test_unusual_line_separators_do_not_shift_lines():
    text = GOOD.replace("spec:", '  annotations: {a: "x\u2028y\u0085z"}\nspec:').replace("selectors:", "selector:")
    assert found(text)["crd-schema"] == line_of(text, "selector:")


def test_templates_and_placeholders_are_notices():
    ps, (f,) = ci.check_text("{{- if .Values.on }}\n" + GOOD + "{{- end }}\n", "t.yaml")
    assert (ps, f.rule, f.level) == ([], "templated", "notice")
    (p,) = policies(GOOD.replace('"25"', '"${PORT}"'))
    assert [f.rule for f in p.findings] == ["placeholder"] and p.status == "partly checked"


def test_many_document_markers_take_linear_time():
    import time
    text = "---\n" * 200_000 + GOOD + "---\n" + GOOD.replace("good", "Bad_Name")
    ps, _ = ci.check_text(text, "p.yaml")
    assert [f.line for f in ps[1].findings] == [line_of(text, "Bad_Name")]

    # Four times the markers must take about four times as long, not sixteen. A ratio of the fastest of three runs,
    # taken in turns, holds on a busy machine where a fixed time limit does not.
    def fastest(n):
        markers = "---\n" * n
        t = time.perf_counter()
        ci.check_text(markers, "p.yaml")
        return time.perf_counter() - t

    small, large = zip(*((fastest(20_000), fastest(80_000)) for _ in range(3)))
    assert min(large) < 8 * min(small)  # counting lines from the start for each document made this ratio about 16


def test_yaml_bombs_and_odd_shapes_are_reported_not_raised():
    bomb = GOOD + "x0: &x0 [a,a,a,a,a,a,a,a,a,a]\n" + "".join(f"x{i}: &x{i} [{','.join([f'*x{i - 1}'] * 10)}]\n" for i in range(1, 9))
    for text in (bomb, GOOD + "loop: &l [*l]\n", GOOD + "d: " + "[" * 3000 + "]" * 3000 + "\n", GOOD + "d: 2020-99-99\n"):
        ps, loose = ci.check_text(text, "p.yaml")
        assert ps == [] and [f.rule for f in loose] == ["yaml-parse"]
    doc = yaml.safe_load(GOOD.replace('["25"]', '["25"]\n      matchActions: [{action: Sigkill}]'))

    def paths(v, p=()):
        yield p
        for k, x in (v.items() if isinstance(v, dict) else enumerate(v) if isinstance(v, list) else ()):
            yield from paths(x, p + (k,))

    for p in list(paths(doc))[1:]:
        for wrong in (None, "x", [], [{"a": []}]):
            d = json.loads(json.dumps(doc))
            cur = d
            for k in p[:-1]:
                cur = cur[k]
            cur[p[-1]] = wrong
            ps, loose = ci.check_text(yaml.safe_dump(d), "p.yaml")
            assert not any("could not interpret" in f.message for q in ps for f in q.findings), (p, wrong)


def test_globs(tmp_path):
    for f in ("a.yaml", "b.yml", "p/c.yaml", "p/q/d.yaml", "p/q/e.txt", ".github/f.yaml", ".git/g.yaml", "node_modules/h.yaml"):
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text("a: 1\n")

    def files(*patterns):
        return ci.find_files(tmp_path, list(patterns))

    assert files() == ([".github/f.yaml", "a.yaml", "b.yml", "p/c.yaml", "p/q/d.yaml"], [])
    assert files("p") == files("./p/") == files("p/**/*.yaml") == (["p/c.yaml", "p/q/d.yaml"], [])
    assert files("*.yaml") == (["a.yaml"], [])
    assert files("p/*.yaml", "!p/q") == (["p/c.yaml"], [])
    assert files("p", "!p/q") == (["p/c.yaml"], [])
    assert files("!p")[0] == [".github/f.yaml", "a.yaml", "b.yml"]
    assert files("a.yaml", "gone/*.yaml") == (["a.yaml"], ["gone/*.yaml"])
    assert files(*ci.DEFAULT_PATHS, "p/*.yml") == (files()[0], ["p/*.yml"])  # the defaults are never "matched nothing"
    for bad in ("/etc/*", "../x", "a/../../b", "C:/x", "..\\x"):
        with pytest.raises(ValueError):
            files(bad)


def test_links_out_of_the_repository_are_not_read(tmp_path):
    (tmp_path / "secret").write_text(GOOD.replace("good", "Secret_Name"))
    inside = tmp_path / "repo"
    inside.mkdir()
    try:
        (inside / "p.yaml").symlink_to(tmp_path / "secret")
    except OSError:
        pytest.skip("symbolic links are not available")
    r = ci.scan(inside)
    assert r.policies == [] and [f.rule for f in r.file_findings] == ["file-skipped"]


def test_oversized_and_undecodable_policies_are_not_passed_silently(tmp_path):
    padding = "#" * ci.MAX_BYTES + "\n"
    (tmp_path / "big.yaml").write_text(GOOD + padding)
    (tmp_path / "big16.yaml").write_text(GOOD + padding, encoding="utf-16")  # with a byte order mark, as Windows tools write it
    (tmp_path / "big16be.yaml").write_bytes(b"\xfe\xff" + (GOOD + padding).encode("utf-16-be"))
    escaped = GOOD.replace("kind: TracingPolicy", 'kind: "Tracing\\x50olicy"').replace("cilium.io/v1alpha1", '"cilium\\x2eio/v1alpha1"')
    (tmp_path / "bigescaped.yaml").write_text(escaped + padding)
    (tmp_path / "bigother.yaml").write_text("a: 1\n" + padding)
    (tmp_path / "latin.yaml").write_bytes(GOOD.encode() + b"# caf\xe9\n")
    (tmp_path / "other.yaml").write_bytes(b"a: caf\xe9\n")
    (tmp_path / "small16.yaml").write_text(GOOD.replace("good", "Bad_Name"), encoding="utf-16")
    r = ci.scan(tmp_path)
    assert [(f.file, f.level) for f in r.file_findings] == [
        ("big.yaml", "error"), ("big16.yaml", "error"), ("big16be.yaml", "error"), ("bigescaped.yaml", "error"), ("latin.yaml", "error")]
    assert [(p.file, p.status) for p in r.policies] == [("small16.yaml", "broken")]


def test_a_kind_spelled_with_escapes_is_still_a_policy():
    text = (EXAMPLES / "risky.yaml").read_text(encoding="utf-8").split("---\n")[0]
    for old, new in [("kind: TracingPolicy", 'kind: "Tracing\\x50olicy"'), ("kind: TracingPolicy", 'kind: "Tracing\\u0050olicy"'),
                     ("kind: TracingPolicy", 'kind: "Tracing\\\n  Policy"'), ("kind: TracingPolicy", 'kind: "\\U00000054racingPolicy"')]:
        hidden = text.replace(old, new).replace("cilium.io/v1alpha1", '"cilium\\x2eio/v1alpha1"')
        doc = yaml.safe_load(hidden)
        assert "TracingPolic" not in hidden and "cilium.io" not in hidden and doc["kind"] == "TracingPolicy"
        assert doc["apiVersion"] == "cilium.io/v1alpha1"
        (p,) = policies(hidden)
        assert [f.rule for f in p.findings] == ["U_BROAD_PREFIX"]


# ------------------------------------------------------------ read-back

def test_read_back_says_what_the_policy_does():
    r = ci.scan(UPSTREAM)
    said = {Path(p.file).stem: p.readback for p in r.policies}
    assert said["tracingpolicy_override-security"] == [
        "Applies to every process on every node, host processes included.",
        "When the kernel function security_inode_mkdir is called and the calling program is /usr/bin/bash: report an event.",
        "Otherwise, when the kernel function security_inode_mkdir is called: make the call fail with -1."]
    assert said["quickstart_network_egress_cluster_enforce"][1] == (
        "When a TCP connection is opened and the destination address is not in 127.0.0.1, ${PODCIDR}, ${SERVICECIDR}: kill the process.")


def test_read_back_keeps_negation_and_every_filter():
    def said(hook, kind, op, value, extra=""):
        return policies(HEAD.format(name="x") + f"""  kprobes:
  - call: {hook}
    syscall: false
    args: [{{index: 0, type: {kind}}}]
    selectors:
    - matchArgs: [{{index: 0, operator: {op}, values: ["{value}"]}}]
{extra}      matchActions: [{{action: Sigkill}}]
""")[0].readback[1]

    curl = "      matchBinaries: [{{operator: {}, values: [/usr/bin/curl]}}]\n"
    assert said("security_bprm_check", "linux_binprm", "Postfix", "/nc") == (
        "When a program is executed and the program path ends with /nc: kill the process.")
    assert "the calling program is not /usr/bin/curl" in said("tcp_connect", "sock", "DPort", "443", curl.format("NotIn"))
    assert "the calling program is /usr/bin/curl" in said("security_bprm_check", "linux_binprm", "Prefix", "/tmp/", curl.format("In"))
    assert "its matchStates filter matches" in said(
        "tcp_connect", "sock", "DPort", "443", '      matchStates: [{name: a, operator: Equal, value: "1"}]\n')


# ------------------------------------------------------------ allow comments and fail levels

def test_allow_needs_the_rule_and_a_reason():
    text = (EXAMPLES / "allowed.yaml").read_text(encoding="utf-8")
    assert policies(text)[0].status == "ok"
    assert policies(text.replace(": build nodes run no other workloads, agreed with the platform team", ""))[0].status == "risky"
    assert policies(text.replace("allow U_EGRESS_ALLOWLIST_UNSCOPED", "allow U_PROTECTED"))[0].status == "risky"
    assert policies("# tetrascribe: allow crd-schema: please\n---\n" + GOOD.replace("selectors:", "selector:"))[0].status == "broken"
    assert policies(text.replace("apiVersion", "---\napiVersion"))[0].status == "ok"  # comment above the first marker


@pytest.mark.parametrize("text, codes", [  # exit codes for error, warning, notice, never
    (GOOD, (0, 0, 0, 0)),
    (GOOD.replace("DPort", "SPort"), (0, 0, 1, 0)),
    (GOOD.replace("  name: good", "  name: good\n  namespace: a"), (0, 1, 1, 0)),
    (GOOD.replace("selectors:", "selector:"), (1, 1, 1, 0)),
    ("a: 1\n", (0, 0, 0, 0)),
])
def test_fail_levels(tmp_path, text, codes, capsys):
    repo(tmp_path, p=text)
    assert tuple(ci.main(["--root", str(tmp_path), "--fail-on", lv]) for lv in ci.FAIL_ON) == codes


def test_a_path_pattern_that_matches_nothing_is_a_warning(tmp_path, monkeypatch, capsys):
    repo(tmp_path, p=GOOD)
    out = tmp_path / "out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    codes = tuple(ci.main(["--root", str(tmp_path), "p.yaml", "polices/", "--fail-on", lv, "--annotations"]) for lv in ci.FAIL_ON)
    assert codes == (0, 1, 1, 0)
    assert "warnings=1" in out.read_text().splitlines()
    assert [name for name, _ in commands(capsys.readouterr().out)] == ["warning"] * 4
    assert ci.main(["--root", str(tmp_path)]) == 0  # the default patterns on a repository without .yml files


def test_usage_errors_exit_2(tmp_path, capsys):
    assert ci.main(["--root", str(tmp_path), "--fail-on", "warn\n::error::x"]) == 2
    assert ci.main(["--root", str(tmp_path), "../x"]) == 2
    assert not commands(capsys.readouterr().err)


def test_a_crash_exits_3_without_a_verdict_and_without_commands(tmp_path, capsys, monkeypatch):
    repo(tmp_path, p=GOOD)

    def boom(*a):
        raise KeyError("x\n::error file=p.yaml::forged\r##[set-output name=a]b")

    monkeypatch.setattr(ci, "check_text", boom)
    for lv in ci.FAIL_ON:  # "never" too: no check ran, so nothing passed
        assert ci.main(["--root", str(tmp_path), "--fail-on", lv, "--sarif", str(tmp_path / "o.sarif")]) == 3
    io = capsys.readouterr()
    assert "nothing was decided" in io.err and commands(io.out + io.err) == []
    assert not (tmp_path / "o.sarif").exists()


# ------------------------------------------------------------ untrusted input in the output

def commands(out):
    """What the Actions runner would execute: a port of ActionCommand.TryParseV2 and TryParse (actions/runner)."""
    got = []
    for line in re.split(r"\r\n|\r|\n", out):
        s = line.lstrip()
        if s.startswith("::") and s.find("::", 2) > 0:
            got.append((s[2:s.index("::", 2)].split(" ")[0], s))
        elif m := re.search(r"##\[([^\]]*)\]", line):
            got.append((m[1].split(" ")[0], line))
    return got


EVIL = "x\n::error::pwned\n ::add-mask::a\r##[add-path]/tmp/evil](https://evil.example) <img src=x> `| @org {0} %0A::stop-commands::t \u202e\u0000"


def test_policy_text_cannot_inject_commands_markdown_or_links(tmp_path, capsys, monkeypatch):
    doc = yaml.safe_load(GOOD)
    doc["metadata"]["name"] = EVIL
    doc["metadata"][EVIL] = "x"
    doc["spec"]["kprobes"][0]["call"] = "::set-env name=A::b " + EVIL
    doc["spec"]["kprobes"][0][EVIL] = 1
    repo(tmp_path, evil="# tetrascribe: allow U_UNSCOPED: ::error::x\n" + yaml.safe_dump(doc, allow_unicode=False),
         broken='kind: TracingPolicy\nmetadata: {name: "::error::a\\u2028"\n')
    out, summary, sarif_file = tmp_path / "out", tmp_path / "s.md", tmp_path / "o.sarif"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("P", "**/*.yaml\n ::warning::glob*\n##[error]x")
    ci.main(["--root", str(tmp_path), "--paths-from-env", "P", "--annotations", "--summary", str(summary), "--sarif", str(sarif_file)])
    got = commands(capsys.readouterr().out)
    report = ci.scan(tmp_path)
    assert len(report.findings) >= 4
    assert len(got) == len(report.findings) + 2  # one command per finding and per glob that matched nothing, no other
    assert {name for name, _ in got} <= {"error", "warning", "notice"}
    assert all(re.match(r"policies=\d+$|(error|warning|notice)s=\d+$", x) for x in out.read_text().splitlines())
    md = summary.read_text(encoding="utf-8")
    assert "<img" not in md and "](https://evil" not in md and "@org" not in md and "\u202e" not in md
    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    texts = [r["message"]["text"] for r in sarif["runs"][0]["results"]]
    assert texts and not any("](" in t or "\n" in t or re.search(r"(?<!\{)\{0\}", t) for t in texts)


def test_file_names_cannot_inject():
    name = "p/a,line=1::b%0A\n::error::x ##[error]y](z)<b>.yaml"
    f = ci.Finding("crd-schema", "m", name, 7, 3)
    ((cmd, line),) = commands(ci.annotation(f))
    assert cmd == "error"
    props, _, data = line[len("::error "):].partition("::")
    parsed = dict(x.split("=", 1) for x in props.split(","))
    assert set(parsed) == {"file", "line", "col", "title"} and parsed["line"] == "7" and data == "m"
    unescape = parsed["file"].replace("%3A", ":").replace("%2C", ",").replace("%0A", "\n").replace("%25", "%")
    assert unescape == name  # the annotation still lands on the real file
    r = ci.Report([ci.Policy(name, 1, "n", "TracingPolicy", findings=[f])], [], 1)
    uri = ci.sarif(r)["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert re.fullmatch(r"[\w./%~-]+", uri)
    assert "<b>" not in ci.summary_markdown(r, "error")
    assert commands(ci.log_line(name)) == [] and commands(ci.log_line("  ::error::x")) == []


@pytest.mark.parametrize("name", ["p%0A,line=9 ##[error]x](y) {0}.yaml", "p\n::error::x\r::warning::y %0A.yaml", "\u202e::lmay.yaml"])
def test_real_file_names_cannot_inject(tmp_path, capsys, name):
    try:
        (tmp_path / name).write_text(GOOD.replace("selectors:", "selector:"), encoding="utf-8")
    except OSError:
        pytest.skip("this file system does not allow that name")
    assert ci.main(["--root", str(tmp_path), "--annotations", "--sarif", str(tmp_path / "o.sarif")]) == 1
    got = commands(capsys.readouterr().out)
    assert [c for c, _ in got] == ["error"]
    props = got[0][1].split("::")[1][len("error "):]
    file = dict(x.split("=", 1) for x in props.split(","))["file"]
    assert file.replace("%3A", ":").replace("%2C", ",").replace("%0D", "\r").replace("%0A", "\n").replace("%25", "%") == name
    uri = json.loads((tmp_path / "o.sarif").read_text(encoding="utf-8"))["runs"][0]["results"][0]["locations"][0]
    assert re.fullmatch(r"[\w./%~-]+", uri["physicalLocation"]["artifactLocation"]["uri"])


def test_summary_stays_under_the_github_limit(tmp_path):
    many = [ci.Policy("a.yaml", 1, f"p{i}", "TracingPolicy", readback=["x" * 1400]) for i in range(1500)]
    unreadable = [ci.Finding("yaml-parse", "y" * 600, f"f{i}.yaml") for i in range(3000)]
    for r in (ci.Report(many, [], 1), ci.Report([], unreadable, 3000), ci.Report(many, unreadable, 3001, ["x"] * 500)):
        text = ci.summary_markdown(r, "error")
        assert len(text.encode()) <= ci.MAX_SUMMARY_BYTES and "more entries do not fit" in text and text.endswith(")\n")


def test_annotations_stop_at_the_github_limit(capsys):
    fs = [ci.Finding("crd-schema", str(i), "a.yaml", i + 1) for i in range(25)]
    report = ci.Report([ci.Policy("a.yaml", 1, "n", "TracingPolicy", findings=fs)], [], 1)
    ci._write_annotations(report)
    out = capsys.readouterr().out
    assert len(commands(out)) == 10 and "The log above lists all 25." in out and "summary" not in out
    ci._write_annotations(report, summary=True)
    assert "The log above and the job summary list all 25." in capsys.readouterr().out


def test_summary_links_only_to_a_wellformed_repository(monkeypatch):
    r = ci.Report([ci.Policy("a b.yaml", 3, "n", "TracingPolicy")], [], 1)
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://github.com")
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("GITHUB_SHA", "a" * 40)
    assert f'href="https://github.com/o/r/blob/{"a" * 40}/a%20b.yaml#L3"' in ci.summary_markdown(r, "error")
    monkeypatch.setenv("GITHUB_REPOSITORY", 'o/r"><script>')
    assert "<a " not in ci.summary_markdown(r, "error")


# ------------------------------------------------------------ SARIF

def _obj(required=(), **props):
    return {"type": "object", "additionalProperties": False, "required": list(required), "properties": props}


_TEXT = {"type": "string", "minLength": 1}
_MESSAGE = _obj(["text"], text=_TEXT)
_LEVEL = {"enum": ["none", "note", "warning", "error"]}
_REGION = _obj(["startLine"], startLine={"type": "integer", "minimum": 1}, startColumn={"type": "integer", "minimum": 1})
# The part of the OASIS sarif-schema-2.1.0.json that this file uses: the same names, types, enums and required fields, and
# additionalProperties: false as in the original, so a field SARIF does not have fails. Fields GitHub needs are required too.
SARIF_SCHEMA = _obj(
    ["version", "runs"],
    **{"$schema": {"type": "string", "format": "uri"}, "version": {"const": "2.1.0"}, "runs": {"type": "array", "minItems": 1, "items": _obj(
        ["tool", "results"],
        columnKind={"enum": ["utf16CodeUnits", "unicodeCodePoints"]},
        tool=_obj(["driver"], driver=_obj(
            ["name", "rules"], name=_TEXT, informationUri={"type": "string", "pattern": "^https://"},
            rules={"type": "array", "uniqueItems": True, "items": _obj(
                ["id", "shortDescription"], id=_TEXT, shortDescription=_MESSAGE, fullDescription=_MESSAGE, help=_MESSAGE,
                helpUri={"type": "string", "pattern": "^https://"}, defaultConfiguration=_obj(level=_LEVEL))})),
        results={"type": "array", "items": _obj(
            ["message", "ruleId", "locations"], ruleId=_TEXT, ruleIndex={"type": "integer", "minimum": 0}, level=_LEVEL, message=_MESSAGE,
            locations={"type": "array", "minItems": 1, "items": _obj(
                ["physicalLocation"],
                physicalLocation=_obj(["artifactLocation"], region=_REGION, artifactLocation=_obj(
                    ["uri"], uri={"type": "string", "pattern": r"^(?!/)[\w.~%/-]+$"}, uriBaseId=_TEXT)),
                logicalLocations={"type": "array", "items": _obj(name=_TEXT, kind=_TEXT)})},
            suppressions={"type": "array", "items": _obj(["kind"], kind={"enum": ["inSource", "external"]}, justification=_TEXT)})})}})


def test_sarif_matches_the_schema(tmp_path):
    repo(tmp_path, a=GOOD.replace("selectors:", "selector:"), b="kind: TracingPolicy\nx: [\n",
         c=(EXAMPLES / "allowed.yaml").read_text(encoding="utf-8"), d=GOOD.replace("DPort", "SPort"))
    logs = [ci.sarif(r) for r in (ci.scan(tmp_path), ci.scan(UPSTREAM), ci.scan(EXAMPLES), ci.Report())]
    jsonschema.Draft7Validator.check_schema(SARIF_SCHEMA)
    for log in logs:
        jsonschema.Draft7Validator(SARIF_SCHEMA).validate(log)
        rules = log["runs"][0]["tool"]["driver"]["rules"]
        assert all(rules[x["ruleIndex"]]["id"] == x["ruleId"] for x in log["runs"][0]["results"])
    results = logs[0]["runs"][0]["results"]
    assert {x["level"] for x in results} == {"error", "warning", "note"}
    assert [x["suppressions"][0]["kind"] for x in results if "suppressions" in x] == ["inSource"]
    official = os.environ.get("SARIF_SCHEMA")  # optional: a local copy of the full OASIS schema
    if official:
        schema = json.loads(Path(official).read_text(encoding="utf-8"))
        for log in logs:
            jsonschema.validators.validator_for(schema)(schema).validate(log)


# ------------------------------------------------------------ the action itself

ACTION = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))


def test_action_scripts_take_inputs_from_the_environment_only():
    steps = ACTION["runs"]["steps"]
    for s in steps:
        assert "${{" not in s.get("run", "")
        if "run" in s:
            assert s["shell"] == "bash" and "-P -m" in s["run"]
        else:
            assert re.search(r"@[0-9a-f]{40}$", s["uses"])
    used = set(re.findall(r"inputs\.([\w-]+)", json.dumps(steps)))
    assert used == set(ACTION["inputs"])
    assert ACTION["inputs"]["fail-on"]["default"] in ci.FAIL_ON
    assert tuple(ACTION["inputs"]["paths"]["default"].split()) == ci.DEFAULT_PATHS


BASH = shutil.which("bash")  # a full path: on Windows, a bare "bash" can start WSL instead of Git Bash


def _check_step(tmp_path, work, **inputs):
    """The action's check step, run as the runner runs it: bash -eo pipefail, inputs only through the environment, and
    the verifier in its own folder (a copy of src/tetrascribe, as the install step makes)."""
    lib = tmp_path / "lib"
    if not lib.exists():
        shutil.copytree(ROOT / "src" / "tetrascribe", lib / "tetrascribe", ignore=shutil.ignore_patterns("__pycache__"))
    step = next(s for s in ACTION["runs"]["steps"] if s.get("id") == "check")
    script = tmp_path / "check.sh"
    script.write_text(step["run"], encoding="utf-8", newline="\n")
    out, summary = tmp_path / "out", tmp_path / "sum.md"
    out.write_text("")
    defaults = {k: v["default"] for k, v in ACTION["inputs"].items()}
    env = {**{k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "TS_"))}, "PY": sys.executable,
           "LIB": str(lib), "GITHUB_WORKSPACE": str(work), "GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary),
           **{f"TS_{k.upper().replace('-', '_')}": v for k, v in {**defaults, **inputs}.items()}}
    p = subprocess.run([BASH, "--noprofile", "--norc", "-eo", "pipefail", str(script)], cwd=work, env=env, capture_output=True,
                       text=True, encoding="utf-8")
    got = dict(x.split("=", 1) for x in out.read_text(encoding="utf-8").splitlines())
    return p, got, summary


@pytest.mark.skipif(not BASH, reason="needs bash")
def test_action_check_step_ignores_python_files_in_the_repository(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    repo(work, p=GOOD.replace("selectors:", "selector:"))
    for trap in ("yaml.py", "json.py", "tetrascribe.py", "jsonschema.py"):
        (work / trap).write_text("raise SystemExit('pull request code was run')\n")
    p, out, summary = _check_step(tmp_path, work)
    assert p.returncode == 1, p.stderr
    assert "::error file=p.yaml,line=12," in p.stdout
    assert out["errors"] == "1" and out["policies"] == "1" and Path(out["sarif-file"]).is_file()
    assert Path(out["sarif-file"]).parent == tmp_path / "lib"
    assert "Broken" in summary.read_text(encoding="utf-8")


@pytest.mark.skipif(not BASH, reason="needs bash")
@pytest.mark.parametrize("inputs, status", [
    ({"fail-on": "never"}, 0),
    ({"fail-on": "warn"}, 2),               # the checker refuses it: no SARIF, so no sarif-file output
    ({"annotations": "yes"}, 2),            # only true or false
    ({"summary": "False"}, 2),
    ({"paths": "../outside"}, 2),
])
def test_action_check_step_exit_status_and_outputs(tmp_path, inputs, status):
    work = tmp_path / "work"
    work.mkdir()
    repo(work, p=GOOD.replace("selectors:", "selector:"))
    p, out, summary = _check_step(tmp_path, work, **inputs)
    assert p.returncode == status, p.stderr
    assert ("sarif-file" in out) == (status == 0) and ("errors" in out) == (status == 0)
    assert [name for name, _ in commands(p.stdout + p.stderr)] == (["error"] if status == 0 else [])  # stderr says why, as text


def test_action_pins_every_package_and_action():
    install = next(s for s in ACTION["runs"]["steps"] if s.get("id") == "install")["run"]
    pins = re.findall(r'"([A-Za-z][\w.-]*)==([\w.]+)"', install)
    assert {n.lower() for n, _ in pins} >= {"pyyaml", "jsonschema", "referencing", "rpds-py", "attrs", "jsonschema-specifications"}
    assert "--no-deps" in install and "--only-binary :all:" in install


def test_example_workflows_use_inputs_that_exist():
    for f in (ROOT / "examples" / "ci").glob("*.yml"):
        wf = yaml.safe_load(f.read_text(encoding="utf-8"))
        assert wf["permissions"] == {"contents": "read"} and "pull_request_target" not in wf[True]
        for s in wf["jobs"]["check"]["steps"]:
            if "joelprince2601/tetrascribe" in s.get("uses", ""):
                assert set(s["with"]) <= set(ACTION["inputs"])


def test_clean_verdict_implies_the_verifier_agrees():
    """"ok" with no findings is never kinder than the verifier itself."""
    for f in sorted(UPSTREAM.glob("*.yaml")):
        text = f.read_text(encoding="utf-8")
        (p,) = policies(text)
        if not p.findings:
            r = verify_text(text)
            assert r.valid and r.lint_ok, f.name
    assert set(ENFORCE_ACTIONS) <= set(ci._CAN_ENFORCE) and "tcp_connect" in HOOKS
