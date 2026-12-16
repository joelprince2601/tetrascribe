"""Check the Tetragon policies in a repository, for pull requests. No model, no network.

  python -m tetrascribe.ci                              # every .yaml and .yml under the current directory
  python -m tetrascribe.ci "policies/**/*.yaml" --fail-on error --sarif out.sarif

action.yml at the repository root runs this on GitHub. It finds TracingPolicy documents (other Kubernetes kinds are
skipped), runs the verifier on each, and writes annotations, a job summary and SARIF 2.1.0.

Policies that people already have use hooks this verifier does not model, so three outcomes are kept apart:

  error    the policy is broken: it does not parse, the Tetragon v1.8.0 CRD schema rejects it, or Tetragon cannot load it
  warning  the policy is accepted, but it is dangerous or does not do what it seems to say
  notice   the policy is accepted, but something is outside what this verifier can judge; nothing is claimed about it

A path pattern that matches no file counts as a warning. Exit status: 0 passed, 1 something at or above --fail-on was
found, 2 bad arguments, 3 the checker itself failed (a bug: nothing was decided). docs/github-action.md has the details.

File names and policy text come from the pull request, so they are untrusted: see `clean`, `annotation` and `md`.
"""
from __future__ import annotations

import argparse
import ast
import difflib
import json
import os
import re
import sys
import traceback
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote

import yaml

from .catalog import ENFORCE_ACTIONS, HOOKS
from .verify import verify_text
from .verify.lint import lint
from .verify.schema import json_schema_for
from .verify.syntax import KINDS

LEVELS = ("notice", "warning", "error")  # in rising order
FAIL_ON = ("error", "warning", "notice", "never")
DEFAULT_PATHS = ("**/*.yaml", "**/*.yml")
SKIP_DIRS = {".git", "node_modules"}
MAX_BYTES = 1_000_000          # per file
MAX_NODES = 50_000             # per document, after alias expansion
MAX_SUMMARY_BYTES = 900_000    # GitHub rejects a step summary above 1 MiB
ANNOTATIONS_PER_LEVEL = 10     # GitHub shows at most 10 of each level per step
DOCS = "https://github.com/joelprince2601/tetrascribe/blob/main/docs/github-action.md"

# rule id -> (default level, short description, what to do about it)
RULES: dict[str, tuple[str, str, str]] = {
    "yaml-parse": ("error", "The document is not readable YAML",
                   "Fix the syntax. Nothing else about this policy could be checked."),
    "duplicate-key": ("warning", "A mapping has the same key twice",
                      "No YAML reader keeps both values: PyYAML keeps the last one without a warning, and stricter readers, "
                      "the TetraScribe verifier among them, refuse the file. Merge the two entries."),
    "policy-metadata": ("error", "apiVersion, kind or metadata is wrong", "Fix the field named in the message."),
    "crd-schema": ("error", "The Tetragon v1.8.0 CRD schema rejects the policy",
                   "Fix the field named in the message. If you run a newer Tetragon that added this field, the rule is "
                   "out of date for you."),
    "load-error": ("error", "The API server accepts the policy, but Tetragon cannot load it",
                   "Fix the hook, argument or action named in the message."),
    "dropped-namespace": ("warning", "A cluster-wide policy sets metadata.namespace",
                          "If every namespace is what you want, remove the field."),
    "null-field": ("warning", "A field is empty", "Kubernetes treats it as absent. Fill it in or delete it; check the "
                   "indentation of the lines below it."),
    "no-hooks": ("warning", "The policy has no hooks", "It loads and does nothing. Add kprobes, tracepoints or lsmhooks."),
    "file-skipped": ("warning", "A matched file was not read", "The message says why."),
    "not-modeled": ("notice", "Valid for the CRD schema, but outside what this verifier models",
                    "Nothing is wrong with the policy as far as this check can tell. Review it by hand."),
    "verifier-reject": ("warning", "The CRD schema accepts this, but the verifier's hook catalog rejects it",
                        "The message says why: for example a value Tetragon cannot parse, one of Tetragon's per-selector "
                        "limits, or an argError that lets the call through. Fix it, or allow it with a reason."),
    "namespace-unset": ("notice", "TracingPolicyNamespaced has no metadata.namespace",
                        "It applies in whichever namespace it is created in. Set the namespace to make the scope visible."),
    "placeholder": ("notice", "The policy contains unfilled template placeholders",
                    "Render the template first and check the result to cover the real values."),
    "templated": ("notice", "The file is a template, not YAML",
                  "Render it first (for example with helm template) and check the result."),
    "U_PROTECTED": ("warning", "Enforcement on kube-system, PID 1, the kubelet or the container runtime",
                    "Exclude node and control plane components, or keep this policy in monitor mode."),
    "U_UNSCOPED": ("warning", "Enforcement without any filter or scope",
                   "Every process that reaches the hook is hit. Add matchArgs, matchBinaries or a podSelector."),
    "U_BROAD_PATH": ("warning", "A negated path match enforced on every node",
                     "Everything except the listed paths is hit. Add a podSelector or a namespace."),
    "U_BROAD_PREFIX": ("warning", "Enforcement over a whole system directory",
                       "Name the files to protect, or add a podSelector or a namespace."),
    "U_EXEC_ALL": ("warning", "Exec enforcement without a program filter", "Add matchArgs on argument 0."),
    "U_EXEC_ALLOWLIST_UNSCOPED": ("warning", "An exec allowlist enforced on every node",
                                  "Host processes and system pods are hit too. Add a podSelector or a namespace."),
    "U_EGRESS_WILDCARD": ("warning", "Egress enforcement on every address", "Name the destinations to stop."),
    "U_EGRESS_ALL": ("warning", "Egress enforcement without a destination or scope", "Add DAddr, DPort or a podSelector."),
    "U_EGRESS_ALLOWLIST_UNSCOPED": ("warning", "An egress allowlist enforced on every node",
                                    "Host processes and system pods are hit too. Add a podSelector or a namespace."),
    "U_SYSCALL_UNSCOPED": ("warning", "Syscall enforcement without a scope",
                           "Add a podSelector, a namespace or an In list of binaries."),
    "E_OVERRIDE_NO_ARGERROR": ("warning", "Override without argError",
                               "Set argError to the negative errno that the caller should see, for example -1 (EPERM)."),
}


@dataclass
class Finding:
    rule: str
    message: str
    file: str
    line: int = 1
    col: int = 1
    level: str = ""
    allowed: str = ""  # the reason given in a "# tetrascribe: allow" comment

    def __post_init__(self) -> None:
        self.level = self.level or RULES[self.rule][0]


@dataclass
class Policy:
    file: str
    line: int
    name: str
    kind: str
    enforces: bool = False
    readback: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def status(self) -> str:
        live = [f for f in self.findings if not f.allowed]
        if any(f.level == "error" for f in live):
            return "broken"
        if any(f.level == "warning" for f in live):
            return "risky"
        return "partly checked" if any(f.rule in ("not-modeled", "placeholder") for f in live) else "ok"


@dataclass
class Report:
    policies: list[Policy] = field(default_factory=list)
    file_findings: list[Finding] = field(default_factory=list)  # findings that belong to no readable policy
    files: int = 0
    empty_patterns: list[str] = field(default_factory=list)

    @property
    def findings(self) -> list[Finding]:
        """Everything that counts, worst first."""
        every = self.file_findings + [f for p in self.policies for f in p.findings]
        return sorted((f for f in every if not f.allowed), key=lambda f: (-LEVELS.index(f.level), f.file, f.line))

    def levels(self) -> list[str]:
        """The level of everything that counts. A path pattern that matched no file is a warning: the check did not see
        what it was pointed at, which is usually a typo or a moved folder."""
        return [f.level for f in self.findings] + ["warning"] * len(self.empty_patterns)

    def count(self, level: str) -> int:
        return self.levels().count(level)

    def failed(self, fail_on: str) -> bool:
        return fail_on != "never" and any(LEVELS.index(lv) >= LEVELS.index(fail_on) for lv in self.levels())


# ---------------------------------------------------------------- finding files

def _glob_regex(pattern: str) -> re.Pattern[str]:
    """`**` crosses directories, `*` and `?` do not."""
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        else:
            c = pattern[i]
            out, i = out + {"*": "[^/]*", "?": "[^/]"}.get(c, re.escape(c)), i + 1
    return re.compile(out + r"\Z", re.S)


class PatternError(ValueError):
    """A path pattern that points outside the repository."""


def find_files(root: Path, patterns: list[str]) -> tuple[list[str], list[str]]:
    """Files under root that match, as sorted POSIX paths, and the patterns that matched nothing.

    A pattern that starts with "!" removes files. A directory means every .yaml and .yml file below it. The two default
    patterns are never reported as matching nothing: a repository without .yml files is normal.
    """
    include: list[tuple[str, list[re.Pattern[str]]]] = []
    exclude: list[re.Pattern[str]] = []
    for raw in patterns:
        negated = raw.startswith("!")
        p = raw.lstrip("!").replace("\\", "/")
        while p.startswith("./"):
            p = p[2:]
        if p.startswith("/") or re.match(r"[A-Za-z]:", p) or ".." in p.split("/"):
            raise PatternError(f"paths must stay inside the repository: {raw!r}")
        p = p.rstrip("/")
        if p in ("", "."):
            regexes = [_glob_regex(x) for x in DEFAULT_PATHS]
        elif (root / p).is_dir() and not set(p) & set("*?"):
            regexes = [_glob_regex(f"{p}/{x}") for x in (("**",) if negated else DEFAULT_PATHS)]
        else:
            regexes = [_glob_regex(p)]
        if negated:
            exclude += regexes
        else:
            include.append((raw, regexes))
    if not include:
        include = [("", [_glob_regex(x) for x in DEFAULT_PATHS])]
    found, hit = [], set()
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in names:
            rel = (Path(folder) / name).relative_to(root).as_posix()
            matched = [raw for raw, regexes in include if any(r.match(rel) for r in regexes)]
            hit.update(matched)
            if matched and not any(r.match(rel) for r in exclude):
                found.append(rel)
    return sorted(found), [raw for raw, _ in include if raw and raw not in hit and raw not in DEFAULT_PATHS]


# A YAML double-quoted value can spell any letter with an escape ("Tracing\x50olicy"), or join two lines with an escaped
# line break, so a document that has one of these is read even if "TracingPolic" is not in its text.
_SPELLED = re.compile(r"\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|\n)")
_MAY_BE_POLICY = re.compile(r"TracingPolic|cilium\.io|" + _SPELLED.pattern)
_NAMES = tuple("TracingPolic".encode(c) for c in ("utf-8", "utf-16-le", "utf-16-be"))


def _read(root: Path, rel: str) -> tuple[str, Finding | None]:
    path = root / rel
    if not path.resolve().is_relative_to(root.resolve()):
        return "", Finding("file-skipped", "This is a link to a file outside the repository, so it was not read.", rel)
    if not path.is_file():
        return "", Finding("file-skipped", "This is not a regular file, so it was not read.", rel)
    try:
        raw = path.read_bytes()
    except OSError as e:
        return "", Finding("file-skipped", f"The file could not be read ({type(e).__name__}).", rel)
    try:
        text: str | None = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    except UnicodeDecodeError:
        text = None
    names = any(n in raw for n in _NAMES)  # in the bytes, so that a file which does not decode is still recognized
    if len(raw) > MAX_BYTES:
        if names:
            return "", Finding("yaml-parse", f"The file mentions TracingPolicy but is larger than {MAX_BYTES} bytes, so it was "
                               "not checked.", rel)
        if text is not None and _SPELLED.search(text):
            return "", Finding("yaml-parse", f"The file is larger than {MAX_BYTES} bytes and has escape sequences (a backslash "
                               "before x, u, U or a line break), which in a double-quoted value can spell TracingPolicy, so "
                               "it was not checked.", rel)
        return "", None
    if text is None:
        return "", Finding("yaml-parse", "The file mentions TracingPolicy but is neither UTF-8 nor UTF-16 with a byte order "
                           "mark.", rel) if names else None
    return text, None


# ---------------------------------------------------------------- YAML with positions

_MARKER = re.compile(r"^(?:---|\.\.\.)(?=\s|$)", re.M)
_MENTIONS_POLICY = re.compile(r"""\bkind["']?\s*:\s*["']?TracingPolic""")
_ALLOW = re.compile(r"^[ \t]*#[ \t]*tetrascribe:[ \t]*allow[ \t]+([\w-]+)[ \t:,]*(.*)$", re.M)
_PLACEHOLDER = re.compile(r"\$\{[^}]*\}|\{\{.*?\}\}", re.S)


def _chunks(text: str) -> Iterator[tuple[int, str]]:
    """(lines before it, text) of each YAML document. Splitting first keeps one broken document from hiding the rest."""
    cuts = [0] + [m.start() for m in _MARKER.finditer(text) if m.start()] + [len(text)]
    # comments and directives above the first "---" belong to the document that follows it
    if len(cuts) > 2 and not _MARKER.match(text) and all(x[:1] in ("", "#", "%") or x.isspace() for x in text[:cuts[1]].split("\n")):
        del cuts[1]
    before = 0  # counted as we go: counting from the start for every document is quadratic in a file of many markers
    for a, b in zip(cuts, cuts[1:]):
        chunk = text[a:b]
        yield before, ("   " + chunk[3:] if chunk.startswith("...") else chunk)
        before += chunk.count("\n")


class _Positions:
    """Where each path of a composed document is written."""

    def __init__(self, node: yaml.Node | None, text: str, before: int):
        self.node, self.text, self.before = node, text, before

    def mark(self, mark: yaml.Mark) -> tuple[int, int]:
        # counted from the character index, because PyYAML also counts U+2028 and U+0085 as line breaks
        start = self.text.rfind("\n", 0, mark.index) + 1
        return self.before + self.text.count("\n", 0, mark.index) + 1, mark.index - start + 1

    @staticmethod
    def _is_key(node: yaml.Node, part: Any) -> bool:
        if not isinstance(node, yaml.ScalarNode):
            return False
        if node.value == str(part):
            return True
        if isinstance(part, str) or node.style is not None:  # only a plain scalar is read as something other than text
            return False
        try:  # a key YAML read as a boolean or a number: an unquoted "on" is True
            value = yaml.safe_load(node.value)
        except yaml.YAMLError:
            return False
        return type(value) is type(part) and value == part

    def at(self, path: tuple[Any, ...]) -> tuple[int, int]:
        """The key or list item at path, or its closest parent that is written in the file."""
        node = self.node
        best = node.start_mark
        for part in path:
            if isinstance(node, yaml.MappingNode):
                pair = next((kv for kv in node.value if self._is_key(kv[0], part)), None)
                if pair is None:
                    break
                best, node = pair[0].start_mark, pair[1]
            elif isinstance(node, yaml.SequenceNode) and isinstance(part, int) and part < len(node.value):
                node = node.value[part]
                best = node.start_mark
            else:
                break
        return self.mark(best)


def _check_size(node: yaml.Node, seen: dict[int, int], open_: set[int]) -> int:
    """Number of nodes after alias expansion. Raises on recursion and on alias bombs."""
    if id(node) in open_:
        raise ValueError("an alias refers to itself")
    if id(node) in seen:
        return seen[id(node)]
    open_.add(id(node))
    total = 1
    if isinstance(node, yaml.MappingNode):
        total += sum(_check_size(k, seen, open_) + _check_size(v, seen, open_) for k, v in node.value)
    elif isinstance(node, yaml.SequenceNode):
        total += sum(_check_size(v, seen, open_) for v in node.value)
    open_.discard(id(node))
    if total > MAX_NODES:
        raise ValueError(f"more than {MAX_NODES} values")
    seen[id(node)] = total
    return total


def _duplicate_keys(node: yaml.Node, seen: set[int]) -> Iterator[yaml.ScalarNode]:
    if id(node) in seen:
        return
    seen.add(id(node))
    if isinstance(node, yaml.MappingNode):
        keys: set[str] = set()
        for k, v in node.value:
            if isinstance(k, yaml.ScalarNode):
                if k.value in keys and k.value != "<<":
                    yield k
                keys.add(k.value)
            yield from _duplicate_keys(v, seen)
    elif isinstance(node, yaml.SequenceNode):
        for v in node.value:
            yield from _duplicate_keys(v, seen)


def _load(chunk: str) -> tuple[Any, yaml.Node | None, list[yaml.ScalarNode]]:
    loader = yaml.SafeLoader(chunk)
    try:
        node = loader.get_single_node()
        if node is None:
            return None, None, []
        _check_size(node, {}, set())
        duplicates = list(_duplicate_keys(node, set()))
        return loader.construct_document(node), node, duplicates
    finally:
        loader.dispose()


def _prune(v: Any, path: tuple[Any, ...], dropped: list[tuple[Any, ...]]) -> Any:
    """Drop null fields, as the API server does, and record where they were."""
    if isinstance(v, dict):
        dropped += [path + (k,) for k, x in v.items() if x is None]
        return {k: _prune(x, path + (k,), dropped) for k, x in v.items() if x is not None}
    if isinstance(v, list):
        return [_prune(x, path + (i,), dropped) for i, x in enumerate(v)]
    return v


# ---------------------------------------------------------------- checks

HOOK_LISTS = ("kprobes", "tracepoints", "lsmhooks", "uprobes", "usdts", "fentries")
# Signal can carry SIGKILL, and NotifyEnforcer asks another hook to kill or override.
_CAN_ENFORCE = (*ENFORCE_ACTIONS, "Signal", "NotifyEnforcer")
_OBJECT_META = {"name", "generateName", "namespace", "labels", "annotations", "finalizers", "ownerReferences", "uid",
                "resourceVersion", "generation", "creationTimestamp", "deletionTimestamp", "deletionGracePeriodSeconds",
                "selfLink", "managedFields"}
_SUBDOMAIN = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*")
_LINT_READS = {"matchArgs", "matchBinaries", "matchActions", "matchPIDs"}
# What the verifier's hook catalog says about things it has no model of (hooks, fields, operators and actions outside the
# seven hooks it was built for). Anything else it says about a hook it does model is a reason to look, so it is a warning:
# a value Tetragon cannot parse, a per-selector limit, an argError that lets the call through. This follows the catalog's
# own wording. A message about a modeled hook that matches neither this list nor the load checks below is a warning,
# never silently a notice.
_NOT_MODELED = re.compile(r"not in the catalog|not modell?ed|not supported|unsupported|do not match catalog|not allowed for "
                          r"arg type|matchBinaries operator|is not used for|unexpected returnArg|supports .* only")
_COVERED_BY_LOAD_CHECKS = re.compile(
    r"syscall must be|Override is not available|matchArgs index .* is not a declared arg|more than \d+ selectors"
    r"|spec\.kprobes missing|needs an integer argError")


def _maps(v: Any) -> list[tuple[int, dict[str, Any]]]:
    return [(i, x) for i, x in enumerate(v) if isinstance(x, dict)] if isinstance(v, list) else []


def _map(v: Any) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _hooks(spec: dict[str, Any]) -> Iterator[tuple[str, int, dict[str, Any]]]:
    for section in HOOK_LISTS:
        for i, hook in _maps(spec.get(section)):
            yield section, i, hook


def _monitor_mode(spec: dict[str, Any]) -> bool:
    return any(o.get("name") == "policy-mode" and o.get("value") == "monitor" for _, o in _maps(spec.get("options")))


def can_enforce(spec: dict[str, Any]) -> bool:
    if _monitor_mode(spec):
        return False
    return any(a.get("action") in _CAN_ENFORCE for _, _, hook in _hooks(spec) for _, sel in _maps(hook.get("selectors"))
               for k in ("matchActions", "matchReturnActions") for _, a in _maps(sel.get(k)))


def _dotted(path: tuple[Any, ...]) -> str:
    return "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in path).lstrip(".") or "the document"


def _property_names(schema: Any) -> set[str]:
    if isinstance(schema, list):
        return set().union(*map(_property_names, schema)) if schema else set()
    if not isinstance(schema, dict):
        return set()
    names = set(_map(schema.get("properties")))
    return names.union(*(_property_names(v) for v in schema.values()))


def _schema_path(doc: Any, text: str) -> tuple[Any, ...]:
    """The path of a "a/b/0: message" schema error. Keys may contain slashes, so follow the document."""
    path: tuple[Any, ...] = ()
    while text:
        if isinstance(doc, dict):
            keys = [k for k in doc if text == str(k) or text.startswith(f"{k}/")]
            if not keys:
                break
            key: Any = max(keys, key=lambda k: len(str(k)))
        elif isinstance(doc, list) and text.split("/")[0].isdigit() and int(text.split("/")[0]) < len(doc):
            key = int(text.split("/")[0])
        else:
            break
        path, doc, text = path + (key,), doc[key], text[len(str(key)) + 1:]
    return path


def _unexpected_keys(parent: Any, text: str) -> list[Any]:
    """The keys named in jsonschema's "(... was unexpected)", or [] if any of them cannot be read back.

    jsonschema writes each key with repr(), so a key that YAML reads as a boolean or a number has no quotes (an unquoted
    `on:` is True) and a name with an apostrophe is in double quotes.
    """
    try:
        names = ast.literal_eval(f"[{text}]")
        return names if isinstance(parent, dict) and names and all(n in parent for n in names) else []
    except Exception:  # noqa: BLE001 - not literals (a date key), or unhashable: the caller keeps the whole message
        return []


def _schema_problems(doc: dict[str, Any], errors: list[str]) -> Iterator[tuple[tuple[Any, ...], str]]:
    """Every schema error becomes a finding: one per unknown field when the fields can be named, the message otherwise."""
    for e in errors:
        where, _, msg = e.partition(": ")
        path = _schema_path(doc, "" if where == "<root>" else where)
        unknown = re.search(r"\((.*) (?:was|were) unexpected\)", msg, re.S)
        parent: Any = doc
        for part in path:
            parent = parent[part]
        names = _unexpected_keys(parent, unknown.group(1)) if msg.startswith("Additional properties") and unknown else []
        for name in names:
            near = difflib.get_close_matches(str(name), sorted(_property_names(json_schema_for(doc["kind"]))), 1, 0.8)
            hint = f" Did you mean {near[0]!r}?" if near else ""
            if isinstance(name, bool):
                hint += f" YAML reads an unquoted on, off, yes, no, true or false as a boolean, so this key is {name}."
            yield path + (name,), f"{_dotted(path)} has no field {name!r} in Tetragon v1.8.0.{hint}"
        if not names:
            yield path, f"{_dotted(path)}: {msg}"


def _load_problems(doc: dict[str, Any]) -> Iterator[tuple[tuple[Any, ...], str]]:
    """What the CRD schema allows and Tetragon v1.8.0 refuses (pkg/sensors/tracing/generickprobe.go, pkg/selectors)."""
    spec = doc["spec"]
    if doc.get("kind") == "TracingPolicyNamespaced" and "hostSelector" in spec:
        yield ("spec", "hostSelector"), "A namespaced policy only covers pods, so Tetragon refuses hostSelector in it."
    for i, kp in _maps(spec.get("kprobes")):
        path, call = ("spec", "kprobes", i), str(kp.get("call", ""))
        if call.startswith("list:"):
            continue
        syscall = kp.get("syscall", True)
        if call in HOOKS and syscall != HOOKS[call].syscall:
            what = "is a syscall" if HOOKS[call].syscall else "is a kernel function, not a syscall, and syscall defaults to true"
            yield path + ("call",), f"{call} {what}. Set syscall: {str(HOOKS[call].syscall).lower()}, or Tetragon will not find it."
        declared = {repr(a.get("index")) for _, a in _maps(kp.get("args"))}
        selectors = _maps(kp.get("selectors"))
        if len(selectors) > 5:
            yield path + ("selectors",), f"{call} has {len(selectors)} selectors. Tetragon supports up to 5 on one hook."
        for j, sel in selectors:
            for m, ma in _maps(sel.get("matchArgs")):
                index = ma.get("index")
                if index is not None and not ma.get("args") and ma.get("operator") != "CelExpr" and repr(index) not in declared:
                    yield (*path, "selectors", j, "matchArgs", m), (
                        f"matchArgs filters on argument {index}, but {call} does not declare an argument with that index.")
            for a, act in _maps(sel.get("matchActions")):
                if act.get("action") == "Override" and not syscall and not call.startswith("security_"):
                    yield (*path, "selectors", j, "matchActions", a), (
                        f"Override only works on syscalls and security_ hooks, and {call} is neither. Use Sigkill to enforce here.")


def _labels_narrow(selector: Any) -> bool:
    """Whether a label selector can leave anything out, by the rule the lint applies to podSelector: a label to match,
    or an In or Exists expression. An empty selector matches everything, and NotIn and DoesNotExist also match whatever
    lacks the label."""
    s = _map(selector)
    return bool(_map(s.get("matchLabels"))) or any(e.get("operator") in ("In", "Exists") for _, e in _maps(s.get("matchExpressions")))


def _filter_narrows(value: Any) -> bool:
    """Whether a selector filter the lint does not read can leave anything out. An empty list cannot, and neither can
    entries whose value lists are all empty."""
    for entry in value if isinstance(value, list) else [value]:
        if isinstance(entry, dict):
            if entry.get("values") if "values" in entry else any(v not in (None, "", [], {}) for v in entry.values()):
                return True
        elif entry not in (None, "", [], {}):
            return True
    return False


def _hook_name(section: str, hook: dict[str, Any]) -> str:
    return {"lsmhooks": f"LSM hook {hook.get('hook')}", "tracepoints": f"tracepoint {hook.get('subsystem')}/{hook.get('event')}",
            "uprobes": f"uprobe in {hook.get('path')}", "usdts": f"USDT {hook.get('provider')}/{hook.get('name')}",
            "fentries": f"fentry {hook.get('call')}"}.get(section, str(hook.get("call")))


def _as_the_lint_reads(section: str, hook: dict[str, Any], sel: dict[str, Any]) -> dict[str, Any]:
    """One selector as a kprobe the lint can judge.

    The lint reads kprobes and the actions Sigkill and Override in matchActions. Another section is given to it under
    no hook name, so only its general checks apply (any filter or scope at all, protected targets). Signal (it can carry
    SIGKILL), NotifyEnforcer and enforcement in matchReturnActions are given to it as one more Sigkill.
    """
    actions = [a for _, a in _maps(sel.get("matchActions"))]
    hidden = [a for a in actions if a.get("action") in _CAN_ENFORCE and a.get("action") not in ENFORCE_ACTIONS]
    hidden += [a for _, a in _maps(sel.get("matchReturnActions")) if a.get("action") in _CAN_ENFORCE]
    sel = {**sel, "matchActions": actions + [{"action": "Sigkill"}]} if hidden else sel
    return {**hook, "selectors": [sel]} if section == "kprobes" else {"call": None, "selectors": [sel]}


def _lint_problems(doc: dict[str, Any]) -> Iterator[tuple[str, tuple[Any, ...], str]]:
    """The verifier's blast-radius lint, one selector at a time so that each finding has a place in the file, then once
    over every selector together for what only adds up across them (egress address ranges that together cover every
    address, for example). Every hook section is checked: the lint itself reads only kprobes."""
    spec = doc["spec"]
    # hostSelector adds host processes to whatever podSelector picks, so pod labels no longer limit the policy
    host = "hostSelector" in spec
    scope = {} if host else {"podSelector": spec["podSelector"]} if spec.get("podSelector") else {}
    narrowing = ["nodeSelector"] if _labels_narrow(spec.get("nodeSelector")) else []
    if _labels_narrow(spec.get("containerSelector")) and not host:
        narrowing.append("containerSelector")

    def judged(text: str, path: tuple[Any, ...], extra: list[str], name: str = "") -> Iterator[tuple[str, tuple[Any, ...], str]]:
        """One lint finding about the hook `name`, or about the selectors together when there is no name."""
        code, _, msg = text.partition(": ")
        if code == "E_OVERRIDE_HOOK":
            return  # reported as load-error
        said = f"{name or 'Across selectors'}: {msg}."
        if _monitor_mode(spec):
            yield "not-modeled", path, f"{said} The policy is in monitor mode, so this only matters once it enforces."
        elif extra and code.startswith("U_") and code not in ("U_PROTECTED", "U_EGRESS_WILDCARD"):
            who = f"{name} enforces, and only {{}} may narrow it" if name else "The selectors enforce, and only {} may narrow them"
            yield "not-modeled", path, (f"{who.format(', '.join(dict.fromkeys(extra)))} ({msg}). "
                                        "This verifier does not model that filter, so review the reach by hand.")
        else:
            yield (code if code in RULES else "U_UNSCOPED"), path, said

    readable: list[dict[str, Any]] = []  # every selector the lint could read, as it reads them
    seen: set[str] = set()
    unread_filters = list(narrowing)  # filters the lint cannot read, on selectors that can enforce
    for section, i, hook in _hooks(spec):
        name = _hook_name(section, hook)
        for j, sel in _maps(hook.get("selectors")):
            one = _as_the_lint_reads(section, hook, sel)
            try:
                found = lint({**doc, "spec": {**scope, "kprobes": [one]}})
            except Exception:  # noqa: BLE001 - a shape the lint cannot read; the schema check reports it
                continue
            readable.append(one)
            seen.update(found)
            extra = narrowing + sorted(str(k) for k, v in sel.items() if str(k).startswith("match")
                                       and k not in _LINT_READS | {"matchReturnActions"} and _filter_narrows(v))
            if any(a.get("action") in _CAN_ENFORCE for k in ("matchActions", "matchReturnActions") for _, a in _maps(sel.get(k))):
                unread_filters += extra
            for text in found:
                yield from judged(text, ("spec", section, i, "selectors", j, "matchActions"), extra, name)
    if len(readable) > 1:
        try:
            together = [t for t in lint({**doc, "spec": {**scope, "kprobes": readable}}) if t not in seen]
        except Exception:  # noqa: BLE001 - each selector was read on its own above
            together = []
        for text in together:
            yield from judged(text, ("spec", "kprobes"), unread_filters)


def _placeholders(v: Any, path: tuple[Any, ...] = ()) -> Iterator[tuple[tuple[Any, ...], str]]:
    if isinstance(v, dict):
        for k, x in v.items():
            yield from _placeholders(x, path + (k,))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from _placeholders(x, path + (i,))
    elif isinstance(v, str) and (m := _PLACEHOLDER.search(v)):
        yield path, m.group(0)


def check_policy(doc: dict[str, Any], nulls: list[tuple[Any, ...]] = ()) -> Iterator[tuple[str, tuple[Any, ...], str]]:
    """(rule, path, message) for one parsed policy whose null fields are already dropped."""
    result = verify_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True))
    if result.doc is None:
        yield "yaml-parse", (), "; ".join(result.errors.get("syntax", [])) or "not a policy"
        return
    broken = False
    md = _map(doc.get("metadata"))
    for e in result.errors["syntax"]:
        if e.startswith("metadata.name"):
            name = md.get("name")
            if isinstance(name, str) and len(name) <= 253 and _SUBDOMAIN.fullmatch(name) or name is None and md.get("generateName"):
                continue  # Kubernetes allows dots and 253 characters, the verifier is stricter
            broken = True
            yield "policy-metadata", ("metadata", "name"), f"metadata.name is not a valid Kubernetes name: {name!r}"
        elif e.startswith("TracingPolicyNamespaced needs") and "namespace" not in md:
            yield "namespace-unset", ("kind",), "No metadata.namespace: the policy applies in whichever namespace it is created in."
        elif e.startswith("cluster-scoped"):
            yield "dropped-namespace", ("metadata", "namespace"), (
                f"TracingPolicy is cluster-wide. Kubernetes drops namespace {md['namespace']!r} and the policy applies everywhere. "
                "Use kind TracingPolicyNamespaced to keep the scope.")
        elif e.startswith("unexpected metadata"):
            for k in sorted(set(map(str, md)) - _OBJECT_META):
                broken = True
                yield "policy-metadata", ("metadata", k), f"metadata has no field {k!r}."
        else:
            broken = True
            path = ("metadata", "namespace") if "namespace" in e else (e.split()[0],)
            yield "policy-metadata", path, e
    if doc.get("kind") in KINDS:
        for path, msg in _schema_problems(doc, result.errors["schema"]):
            broken = True
            yield "crd-schema", path, msg
    if not isinstance(doc.get("spec"), dict):
        return
    spec = doc["spec"]
    for path in nulls:
        if path[0] == "spec" and path[-1] != "hostSelector":
            yield "null-field", path, f"{_dotted(path)} is empty. Kubernetes treats it as if it were not there."
    if not broken:
        for path, msg in _load_problems(doc):
            broken = True
            yield "load-error", path, msg
        if not list(_hooks(spec)) and not spec.get("loader"):  # loader: true is a sensor of its own
            yield "no-hooks", ("spec",), "The policy has no hooks, so it does nothing."
    unmodeled: list[tuple[tuple[Any, ...], str]] = []
    for rule, path, msg in dict.fromkeys(_lint_problems(doc)):
        if rule == "not-modeled":
            unmodeled.append((path, msg))
        else:
            yield rule, path, msg
    if not broken:
        found = list(_placeholders(doc))
        names = list(dict.fromkeys(text for _, text in found))
        catalog = [e for e in result.errors["catalog"] if not _COVERED_BY_LOAD_CHECKS.search(e)]
        yield from _unmodeled(spec, catalog, unmodeled, names)
        if found:
            yield "placeholder", found[0][0], f"Not filled in: {', '.join(names[:5])}. The values were not checked."


def _unmodeled(spec: dict[str, Any], errors: list[str], notes: list[tuple[tuple[Any, ...], str]], placeholders: list[str]
               ) -> Iterator[tuple[str, tuple[Any, ...], str]]:
    """One notice per policy for everything valid that the verifier has no model of, and a warning for each thing its
    hook catalog rejects in a hook it does model. A value that is an unfilled placeholder is left to the placeholder notice."""
    parts: list[str] = []
    paths: list[tuple[Any, ...]] = []
    for e in errors:
        hook = re.match(r"kprobes\[(\d+)\](?:\.selectors\[(\d+)\])?: (.*)", e, re.S)
        if hook:
            i, sel, msg = int(hook[1]), hook[2], hook[3]
            path = ("spec", "kprobes", i) + (("selectors", int(sel)) if sel else ("call",))
            call = _maps(spec["kprobes"])[i][1].get("call")
            if any(p in msg for p in placeholders):
                continue  # an unfilled ${...} is not an address or a port yet; the placeholder notice says so
            if not _NOT_MODELED.search(msg):
                yield "verifier-reject", path, f"{call}: {msg}."
                continue
            paths.append(path)
            parts.append(f"hook {call}" if "is not in the catalog" in msg else f"{call}: {msg}")
        elif e.startswith("unsupported spec fields"):
            for k in spec:
                if k not in ("podSelector", "kprobes"):
                    paths.append(("spec", k))
                    parts.append(f"spec.{k}")
        else:
            paths.append(("spec",))
            parts.append(e)
    parts = list(dict.fromkeys(parts))
    if parts:
        more = f" and {len(parts) - 6} more" if len(parts) > 6 else ""
        reach = " It can kill or block, and its reach was only checked in general terms." if can_enforce(spec) else ""
        yield "not-modeled", paths[0], (f"Accepted by the Tetragon v1.8.0 CRD schema, but this verifier does not model "
                                        f"{', '.join(parts[:6])}{more}. That part was not checked, so nothing is claimed about it.{reach}")
    for path, msg in notes:
        yield "not-modeled", path, msg


# ---------------------------------------------------------------- plain-English read-back

_EVENTS = {"security_file_permission": "a file is read or written", "security_bprm_check": "a program is executed",
           "tcp_connect": "a TCP connection is opened"}
_ARG_NAMES = {("security_file_permission", 0): "the file path", ("security_bprm_check", 0): "the program path",
              ("sys_mount", 0): "the mount source", ("sys_mount", 1): "the mount target", ("sys_setuid", 0): "the new user ID"}
_OPS = {  # operator -> (one value, several values)
    "Equal": ("is", "is one of"), "NotEqual": ("is not", "is none of"),
    "Prefix": ("starts with", "starts with one of"), "NotPrefix": ("does not start with", "starts with none of"),
    "Postfix": ("ends with", "ends with one of"), "NotPostfix": ("does not end with", "ends with none of"),
    "GT": ("is above", "is above one of"), "LT": ("is below", "is below one of"),
    "GreaterThan": ("is above", "is above one of"), "LessThan": ("is below", "is below one of"),
    "Mask": ("has a bit in common with", "has a bit in common with one of"),
    "InRange": ("is in the range", "is in one of the ranges"), "NotInRange": ("is outside the range", "is outside the ranges"),
    "SubString": ("contains", "contains one of"), "SubStringIgnCase": ("contains (any case)", "contains (any case) one of"),
    "In": ("is", "is one of"), "NotIn": ("is not", "is none of"),
}
_SOCK = {"DAddr": ("the destination address", "In"), "NotDAddr": ("the destination address", "NotIn"),
         "SAddr": ("the source address", "In"), "NotSAddr": ("the source address", "NotIn"),
         "DPort": ("the destination port", "In"), "NotDPort": ("the destination port", "NotIn"),
         "SPort": ("the source port", "In"), "NotSPort": ("the source port", "NotIn")}
_PRIV = {"DPortPriv": "the destination port is below 1024", "NotDPortPriv": "the destination port is 1024 or above",
         "SPortPriv": "the source port is below 1024", "NotSportPriv": "the source port is 1024 or above"}


def _values(values: Any) -> str:
    vals = [str(v) for v in values] if isinstance(values, list) else [str(values)]
    return ", ".join(vals[:12]) + (f" and {len(vals) - 12} more" if len(vals) > 12 else "")


def _clause(subject: str, op: Any, values: Any) -> str:
    n = len(values) if isinstance(values, list) else 1
    if op not in _OPS:
        return f"{subject} matches {op}" + (f" {_values(values)}" if values else "")
    return f"{subject} {_OPS[op][n != 1]} {_values(values)}"


def _conditions(call: str, sel: dict[str, Any], types: dict[Any, Any]) -> tuple[str, list[str]]:
    """The event and every filter of one selector. A filter without its own wording is named, never left out."""
    event, out = "", []
    for _, m in _maps(sel.get("matchArgs")):
        index, op, values = m.get("index", 0), m.get("operator"), m.get("values") or []
        if call == "security_file_permission" and index == 1 and op == "Equal" and not event and set(values) <= {"2", "4"}:
            event = {("2",): "a file is written", ("4",): "a file is read"}.get(tuple(values), _EVENTS[call])
        elif op in _PRIV:
            out.append(_PRIV[op])
        elif op in _SOCK:
            side, member = _SOCK[op]
            address = side.endswith("address")
            out.append(f"{side} is {'' if member == 'In' else 'not '}{'in ' if address else 'one of ' if len(values) > 1 else ''}"
                       f"{_values(values)}")
        elif op in ("Family", "Protocol", "State"):
            out.append(f"the {op.lower()} of argument {index} is {' or '.join(map(str, values))}")
        elif m.get("args"):
            out.append(_clause(f"arguments {_values(m['args'])}", op, values))
        else:
            kind = f" ({types[index]})" if index in types else ""
            out.append(_clause(_ARG_NAMES.get((call, index), f"argument {index}{kind}"), op, values))
    for key, who in (("matchBinaries", "the calling program"), ("matchParentBinaries", "the parent program")):
        for _, b in _maps(sel.get(key)):
            who_all = who + (" (or an ancestor)" if b.get("followChildren") else "")
            out.append(_clause(who_all, b.get("operator"), b.get("values") or []))
    for _, p in _maps(sel.get("matchPIDs")):
        who = "the process ID" + (" inside its namespace" if p.get("isNamespacePID") else "")
        out.append(_clause(who, p.get("operator"), p.get("values") or []) + (" (children included)" if p.get("followForks") else ""))
    for _, n in _maps(sel.get("matchNamespaces")):
        out.append(_clause(f"the process's {n.get('namespace')} namespace", n.get("operator"), n.get("values") or []))
    for _, c in _maps(sel.get("matchCapabilities")):
        have = "include" if c.get("operator") == "In" else "do not include"
        out.append(f"its {str(c.get('type', 'Effective')).lower()} capabilities {have} {' or '.join(map(str, c.get('values') or []))}")
    spoken = {"matchNamespaces", "matchCapabilities", "matchArgs", "matchBinaries", "matchParentBinaries", "matchPIDs",
              "matchActions", "matchReturnActions"}
    out += [f"its {k} filter matches" for k in sel if k not in spoken and str(k).startswith("match")]
    return event, out


def _outcome(sel: dict[str, Any], key: str = "matchActions") -> str:
    acts = [a for _, a in _maps(sel.get(key))]
    if not acts:
        return "report an event"
    said = []
    for a in acts:
        name = a.get("action")
        rate = str(a.get("rateLimit") or "")
        limit = f" (at most once per {rate + ' seconds' if rate.isdigit() else rate})" if rate else ""
        said.append({"Post": "report an event" + limit, "NoPost": "report nothing", "Sigkill": "kill the process",
                     "Override": f"make the call fail with {a['argError']}" if "argError" in a else "override the call",
                     "Signal": f"send signal {a.get('argSig')}"}.get(name, f"run the {name} action"))
    return " and ".join(said)


def _scope(doc: dict[str, Any]) -> str:
    spec, md = doc["spec"], _map(doc.get("metadata"))

    def labels(key: str) -> str:
        s = _map(spec.get(key))
        said = [f"{k}={v}" for k, v in _map(s.get("matchLabels")).items()]
        for _, e in _maps(s.get("matchExpressions")):
            said.append(f"{e.get('key')} {e.get('operator')}" + (f" ({_values(e['values'])})" if e.get("values") else ""))
        return " and ".join(said)

    namespaced = doc.get("kind") == "TracingPolicyNamespaced"
    pods = labels("podSelector")
    containers = labels("containerSelector")
    if not namespaced and not any(k in spec for k in ("podSelector", "containerSelector", "hostSelector")):
        who = "every process on every node, host processes included"
    elif "hostSelector" in spec and "podSelector" not in spec and "containerSelector" not in spec:
        who = "host processes only"
    else:
        who = f"pods with {pods}" if pods else "every pod"
        if containers:
            who += f", only containers with {containers}"
        if "hostSelector" in spec:
            who += ", and every host process"
    if namespaced:
        who += f", in namespace {md['namespace']}" if md.get("namespace") else ", in the namespace it is created in"
    if nodes := labels("nodeSelector"):
        who += f", on nodes with {nodes}"
    return f"Applies to {who}."


def describe(doc: dict[str, Any]) -> list[str]:
    """What the policy does, in sentences built from its own fields.

    demo.read_back is not used here: it inverts the grammar of the generated training data, and it misreads valid
    policies outside that grammar (a NotIn binary list is read as In, for example).
    """
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return []
    lines = [_scope(doc)]
    if _monitor_mode(spec):
        lines.append("It is in monitor mode: kill and override actions are not carried out.")
    for section, _, hook in _hooks(spec):
        call = str(hook.get("call") or hook.get("hook") or "")
        if section == "kprobes" and call in _EVENTS:
            event = _EVENTS[call]
        elif section == "kprobes" and call.startswith("list:"):
            event = f"a function in the list {call[5:]} is called"
        elif section == "kprobes" and hook.get("syscall", True):
            event = f"the {call.removeprefix('sys_')} syscall is made"
        elif section in ("kprobes", "fentries"):
            event = f"the kernel function {call} is called"
        elif section == "lsmhooks":
            event = f"the LSM hook {call} runs"
        elif section == "tracepoints":
            event = f"the tracepoint {hook.get('subsystem', '')}/{hook.get('event', '')} fires"
        elif section == "uprobes":
            event = f"{_values(hook.get('symbols') or ['a probed address'])} in {hook.get('path')} is called"
        else:
            event = f"the probe {hook.get('provider')}/{hook.get('name')} in {hook.get('path')} fires"
        types = {a["index"]: a.get("type") for _, a in _maps(hook.get("args")) if isinstance(a.get("index"), int)}
        selectors = _maps(hook.get("selectors")) or [(0, {})]
        for n, (_, sel) in enumerate(selectors):
            own, conditions = _conditions(call, sel, types)
            start = "Otherwise, when" if n else "When"
            line = f"{start} {own or event}"
            line += f" and {' and '.join(conditions)}" if conditions else ""
            line += f": {_outcome(sel)}."
            if sel.get("matchReturnActions"):
                line += f" On return: {_outcome(sel, 'matchReturnActions')}."
            lines.append(line)
    return lines


# ---------------------------------------------------------------- scanning

def _first_line(e: Exception) -> str:
    if isinstance(e, yaml.MarkedYAMLError) and e.problem:
        return e.problem
    return "nested too deeply" if isinstance(e, RecursionError) else str(e).split("\n")[0] or type(e).__name__


def check_text(text: str, file: str) -> tuple[list[Policy], list[Finding]]:
    """Every policy in one file, and the findings about documents that could not be read."""
    policies: list[Policy] = []
    loose: list[Finding] = []
    for before, chunk in _chunks(text):
        if not _MAY_BE_POLICY.search(chunk):
            continue
        try:
            doc, node, duplicates = _load(chunk)
        except Exception as e:  # noqa: BLE001 - untrusted input: YAML errors, bad dates, recursion
            if not _MENTIONS_POLICY.search(chunk):
                continue
            mark = getattr(e, "problem_mark", None)
            line, col = _Positions(None, chunk, before).mark(mark) if mark else (before + 1, 1)
            if "{{" in chunk:
                loose.append(Finding("templated", "This looks like a template (it contains {{ }}) and is not YAML until it is "
                                     "rendered, so it was not checked.", file, line, col))
            else:
                loose.append(Finding("yaml-parse", f"This policy is not readable YAML: {_first_line(e)}", file, line, col))
            continue
        where = _Positions(node, chunk, before)
        if isinstance(doc, dict) and doc.get("kind") == "List" and isinstance(doc.get("items"), list):
            docs = [(("items", i), d) for i, d in enumerate(doc["items"])]
        else:
            docs = [((), doc)]
        allows = {code: reason.strip() for code, reason in _ALLOW.findall(chunk)}
        first = True
        for base, raw in docs:
            if not isinstance(raw, dict) or not str(raw.get("kind")).startswith("TracingPolic"):
                continue
            nulls: list[tuple[Any, ...]] = []
            d = _prune(raw, (), nulls)
            md = _map(d.get("metadata"))
            line, _ = where.at(base + ("kind",))
            policy = Policy(file, line, str(md.get("name") or md.get("generateName") or "(no name)"), str(d["kind"]))
            if first:
                for key in duplicates:
                    policy.findings.append(Finding("duplicate-key", f"The key {key.value!r} appears twice in the same mapping. Only one is kept.",
                                                   file, *where.mark(key.start_mark)))
                first = False
            try:
                policy.enforces = can_enforce(_map(d.get("spec")))
                policy.findings += [Finding(rule, msg, file, *where.at(base + path)) for rule, path, msg in check_policy(d, nulls)]
            except Exception as e:  # noqa: BLE001 - never let one odd document stop the scan, and never pass it silently
                policy.findings.append(Finding("yaml-parse", f"The checker could not interpret this policy ({type(e).__name__}).",
                                               file, line))
            try:
                policy.readback = describe(d)
            except Exception:  # noqa: BLE001 - only reachable with field types the schema check has already rejected
                policy.readback = ["It cannot be put into words until its fields have the right types."]
            for f in policy.findings:
                if f.level == "warning" and f.rule in allows:
                    if allows[f.rule]:
                        f.allowed = allows[f.rule]
                    else:
                        f.message += " (The allow comment has no reason, so it was ignored.)"
            policies.append(policy)
    return policies, loose


def scan(root: Path, patterns: list[str] | None = None) -> Report:
    files, empty = find_files(root, patterns or [])
    report = Report(files=len(files), empty_patterns=empty)
    for rel in files:
        text, problem = _read(root, rel)
        if problem:
            report.file_findings.append(problem)
            continue
        policies, loose = check_text(text, rel)
        report.policies += policies
        report.file_findings += loose
    return report


# ---------------------------------------------------------------- output (file names and policy text are untrusted)

def clean(s: Any, limit: int = 600) -> str:
    """One printable line: control, bidirectional and other invisible characters become visible escapes."""
    out = "".join(
        c if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp") else f"\\u{{{ord(c):x}}}" for c in str(s))
    return out if len(out) <= limit else out[:limit] + "..."


def log_line(s: str) -> str:
    """A log line that the runner cannot read as a workflow command.

    The runner takes "::name::" at the start of a line (after white space) and the older "##[name]" anywhere in a line.
    """
    s = clean(s, 2000).replace("##[", "## [")
    return s.replace("::", ": :", 1) if s.lstrip().startswith("::") else s


def annotation(f: Finding) -> str:
    """A workflow command. Escapes follow actions/toolkit: % and line breaks everywhere, ":" and "," in properties too."""
    def data(s: str) -> str:
        return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")

    def prop(s: str) -> str:
        return data(s).replace(":", "%3A").replace(",", "%2C")

    path = f.file.encode("utf-8", "replace").decode("utf-8")
    title = f"{f.rule}: {RULES[f.rule][1]}"
    return f"::{f.level} file={prop(path)},line={f.line},col={f.col},title={prop(title)}::{data(clean(f.message))}"


def md(s: Any, limit: int = 600) -> str:
    """Text that stays text in GitHub Markdown: everything but letters, digits and a few safe signs is an entity."""
    return "".join(c if c.isalnum() or c in " /=" else f"&#{ord(c)};" for c in clean(s, limit))


def _link(file: str, line: int) -> str:
    server, repo, sha = (os.environ.get(k, "") for k in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_SHA"))
    label = f"<code>{md(file, 200)}:{line}</code>"
    if re.fullmatch(r"https://[\w.-]+", server) and re.fullmatch(r"[\w.-]+/[\w.-]+", repo) and re.fullmatch(r"[0-9a-f]{40,64}", sha):
        return f'<a href="{server}/{repo}/blob/{sha}/{_uri(file)}#L{line}">{label}</a>'
    return label


_STATUS = {"broken": "Broken", "risky": "Needs a decision", "partly checked": "Accepted, partly checked", "ok": "OK"}
_WORD = {"error": "Error", "warning": "Warning", "notice": "Note"}


def _plural(n: int, one: str, many: str = "") -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def headline(r: Report) -> str:
    n = {s: sum(p.status == s for p in r.policies) for s in _STATUS}
    unread = sum(f.level == "error" for f in r.file_findings)
    said = [f"{n['ok']} ok", f"{n['partly checked']} accepted but partly checked", f"{n['risky']} risky", f"{n['broken']} broken"]
    if unread:
        said.append(f"{unread} unreadable")
    text = f"{_plural(len(r.policies), 'policy', 'policies')} in {_plural(r.files, 'file')} scanned: " + ", ".join(said)
    if r.empty_patterns:
        text += f"; {_plural(len(r.empty_patterns), 'path pattern')} matched no file"
    return text


def summary_markdown(r: Report, fail_on: str) -> str:
    """The job summary. Policies that need attention come first and are open; the rest are folded."""
    out = [f"## Tetragon policy check: {'failed' if r.failed(fail_on) else 'passed'}\n", f"{headline(r)}.\n"]
    if not r.policies and not r.file_findings:
        out.append("No TracingPolicy was found, so nothing was checked. Set `paths` if your policies live elsewhere.\n")
    for pattern in r.empty_patterns[:20]:
        out.append(f"> **Warning**: the path pattern <code>{md(pattern, 200)}</code> matched no file, so it checked nothing.\n")

    def bullet(f: Finding) -> str:
        if f.allowed:
            return f"- Allowed (<code>{f.rule}</code>, line {f.line}): {md(f.message)} Reason given: {md(f.allowed)}"
        return f"- **{_WORD[f.level]}** <code>{f.rule}</code>, line {f.line}: {md(f.message)} {md(RULES[f.rule][2])}"

    def block(p: Policy) -> str:
        mode = "can kill or block" if p.enforces else "reports only"
        head = f"<code>{md(p.name, 100)}</code>: {_STATUS[p.status]}, {mode}"
        says = "What the readable part says:\n" if p.status == "broken" else "What it does:\n"
        body = "\n".join([f"{_link(p.file, p.line)}\n", says, *(f"- {md(x, 1500)}" for x in p.readback), "",
                          *(bullet(f) for f in p.findings)])
        if p.status in ("broken", "risky"):
            return f"### {head}\n\n{body}\n"
        return f"<details><summary>{head}</summary>\n\n{body}\n\n</details>\n"

    order = list(_STATUS)
    blocks = [f"### {_link(f.file, f.line)}\n\n{bullet(f)}\n" for f in r.file_findings]  # unreadable files first
    blocks += [block(p) for p in sorted(r.policies, key=lambda p: order.index(p.status))]
    tail = (f"\nErrors are broken policies, warnings are accepted but dangerous ones, and notes are things this verifier cannot "
            f"judge. This run fails on: {fail_on}. It checks the policy text against the Tetragon v1.8.0 schema and does not "
            f"run a kernel. [How to read this]({DOCS})\n")
    room = MAX_SUMMARY_BYTES - sum(len(x.encode()) + 1 for x in out) - len(tail.encode()) - 300
    for i, b in enumerate(blocks):
        room -= len(b.encode()) + 1
        if room < 0:
            out.append(f"{len(blocks) - i} more entries do not fit in this summary, which GitHub limits to 1 MiB. Every policy is "
                       "in the log, and every finding is in the SARIF file.\n")
            break
        out.append(b)
    out.append(tail)
    return "\n".join(out)


def _uri(file: str) -> str:
    return quote(os.fsencode(file) if os.name != "nt" else file.encode("utf-8", "replace"), safe="/")


def sarif(r: Report) -> dict[str, Any]:
    level = {"error": "error", "warning": "warning", "notice": "note"}

    def text(s: str) -> dict[str, str]:
        # SARIF 2.1.0 section 3.11: "[text](target)" is a link and braces are placeholders, so neither may come from the input
        return {"text": clean(s).replace("](", "] (").replace("{", "{{").replace("}", "}}")}

    rules = list(RULES)
    results = []
    found = [(f, None) for f in r.file_findings] + [(f, p) for p in r.policies for f in p.findings]
    for f, p in found:
        location: dict[str, Any] = {"physicalLocation": {
            "artifactLocation": {"uri": _uri(f.file), "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": f.line, "startColumn": f.col}}}
        if p:
            location["logicalLocations"] = [{"name": clean(p.name, 260), "kind": "resource"}]
        result = {"ruleId": f.rule, "ruleIndex": rules.index(f.rule), "level": level[f.level], "message": text(f.message),
                  "locations": [location]}
        if f.allowed:
            result["suppressions"] = [{"kind": "inSource", "justification": clean(f.allowed)}]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "TetraScribe policy check",
                "informationUri": "https://github.com/joelprince2601/tetrascribe",
                "rules": [{"id": k, "shortDescription": {"text": short}, "fullDescription": {"text": f"{short}. {fix}"},
                           "help": {"text": fix}, "helpUri": DOCS, "defaultConfiguration": {"level": level[lv]}}
                          for k, (lv, short, fix) in RULES.items()]}},
            "columnKind": "unicodeCodePoints",
            "results": results,
        }],
    }


def _print_report(r: Report, fail_on: str) -> None:
    def say(s: str = "") -> None:
        print(log_line(s))

    for f in r.file_findings:
        say(f"{f.level}: {f.file}:{f.line}: {f.message} [{f.rule}]")
    for p in r.policies:
        say(f"policy {p.name} ({p.file}:{p.line}): {_STATUS[p.status]}")
        for x in p.readback:
            say(f"    {x}")
        for f in p.findings:
            say(f"  allowed line {f.line}: {f.message} Reason: {f.allowed} [{f.rule}]" if f.allowed else
                f"  {f.level} line {f.line}: {f.message} [{f.rule}]")
    for pattern in r.empty_patterns:
        say(f"warning: the path pattern {pattern} matched no file, so it checked nothing.")
    say(headline(r) + ".")
    say(f"Result: {'failed' if r.failed(fail_on) else 'passed'} (fails on: {fail_on}).")


def _write_annotations(r: Report, summary: bool = False) -> None:
    """Workflow commands, after the log. `summary` says whether a job summary is written too."""
    room = dict.fromkeys(LEVELS, ANNOTATIONS_PER_LEVEL)  # GitHub drops what is over the limit, so choose what to show
    where = "The log above and the job summary list" if summary else "The log above lists"
    if not r.policies and not r.file_findings:
        print("::notice title=No policies found::No TracingPolicy was found, so nothing was checked.")
        room["notice"] -= 1
    for pattern in r.empty_patterns[:ANNOTATIONS_PER_LEVEL]:
        message = clean(f"The path pattern {pattern} matched no file, so it checked nothing.")
        print("::warning title=Nothing matched::" + message.replace("%", "%25"))
        room["warning"] -= 1
    for lv in reversed(LEVELS):
        found = [f for f in r.findings if f.level == lv]
        for f in found[:room[lv]]:
            print(annotation(f))
        if len(found) > room[lv]:
            print(f"GitHub shows {ANNOTATIONS_PER_LEVEL} {lv} annotations per step. {where} all {len(found)}.")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="tetrascribe.ci", description="Check the Tetragon policies in a repository.")
    ap.add_argument("paths", nargs="*", help='globs relative to the root; "!" excludes (default: every .yaml and .yml file)')
    ap.add_argument("--paths-from-env", metavar="NAME", help="read more globs from this variable, one per line")
    ap.add_argument("--root", type=Path, default=Path("."), help="repository root")
    ap.add_argument("--fail-on", default="warning", help="error, warning (default), notice or never")
    ap.add_argument("--sarif", type=Path, help="write SARIF 2.1.0 here")
    ap.add_argument("--summary", type=Path, help="append the Markdown summary here")
    ap.add_argument("--annotations", action="store_true", help="print GitHub workflow commands")
    args = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")

    def usage(msg: str) -> int:
        print(log_line(f"tetrascribe.ci: {msg}"), file=sys.stderr)
        return 2

    if args.fail_on not in FAIL_ON:
        return usage(f"fail-on must be one of {', '.join(FAIL_ON)}, not {args.fail_on!r}")
    patterns = list(args.paths)
    if args.paths_from_env:
        patterns += [x.strip() for x in os.environ.get(args.paths_from_env, "").splitlines() if x.strip()]
    if not args.root.is_dir():
        return usage(f"{args.root} is not a directory")
    if args.sarif and args.sarif.is_symlink():
        return usage("the SARIF path is a symbolic link; refusing to write through it")
    try:
        return _run(args, patterns)
    except PatternError as e:
        return usage(str(e))
    except Exception as e:  # noqa: BLE001 - a bug in the checker must not look like a verdict about the policies
        for line in traceback.format_exc().splitlines():
            print(log_line(line), file=sys.stderr)
        print(log_line(f"tetrascribe.ci: the check itself failed ({type(e).__name__}), so nothing was decided about the "
                       "policies. Please report this with the lines above."), file=sys.stderr)
        return 3


def _run(args: argparse.Namespace, patterns: list[str]) -> int:
    report = scan(args.root, patterns)
    _print_report(report, args.fail_on)
    if args.annotations:
        _write_annotations(report, summary=bool(args.summary))
    if args.sarif:
        args.sarif.parent.mkdir(parents=True, exist_ok=True)
        args.sarif.write_text(json.dumps(sarif(report), indent=2) + "\n", encoding="utf-8")
    if args.summary:
        with args.summary.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(summary_markdown(report, args.fail_on))
    if out := os.environ.get("GITHUB_OUTPUT"):
        with open(out, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(f"policies={len(report.policies)}\n")
            for lv in LEVELS:
                fh.write(f"{lv}s={report.count(lv)}\n")
    return 1 if report.failed(args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
