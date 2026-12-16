"""The VS Code extension in editors/vscode: generated files are current, the schema agrees with the verifier's layer 2,
the snippets resolve to valid policies (recipes to the cookbook files byte for byte), the hover helper's positions and
read-backs are right, package.json matches the code, and the node tests pass."""
from __future__ import annotations

import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build_vscode as bv  # noqa: E402

from tetrascribe import readback  # noqa: E402
from tetrascribe.catalog import HOOKS  # noqa: E402
from tetrascribe.ci import check_text  # noqa: E402
from tetrascribe.verify import verify_text  # noqa: E402
from tetrascribe.verify.schema import check_schema  # noqa: E402

EXT = bv.EXT
PKG = json.loads((EXT / "package.json").read_text(encoding="utf-8"))
SCHEMA = json.loads(bv.SCHEMA_OUT.read_text(encoding="utf-8"))
SNIPPETS = json.loads(bv.SNIPPETS_OUT.read_text(encoding="utf-8"))
INDEX = json.loads((ROOT / "cookbook" / "index.json").read_text(encoding="utf-8"))
HELPER = EXT / "python" / "tetrascribe_vscode.py"
VALIDATOR = jsonschema.Draft7Validator(SCHEMA)


def test_generated_files_are_current():
    for path, data in bv.outputs().items():
        assert path.read_bytes() == data, f"{path.relative_to(ROOT)} is out of date: run python scripts/build_vscode.py"
    assert subprocess.run([sys.executable, str(ROOT / "scripts" / "build_vscode.py"), "--check"], capture_output=True).returncode == 0


def test_icon_is_a_128_px_png():
    data = bv.ICON_OUT.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR"
    assert struct.unpack(">II", data[16:24]) == (128, 128)
    assert PKG["icon"] == "media/icon.png"


# ---------------------------------------------------------------- schema

def _corpus() -> list[tuple[str, dict]]:
    """Every TracingPolicy document in the cookbook, the vendored upstream examples and examples/."""
    out = []
    for folder in ("cookbook", "third_party/upstream_examples", "examples"):
        for f in sorted((ROOT / folder).rglob("*.y*ml")):
            try:
                docs = list(yaml.safe_load_all(f.read_text(encoding="utf-8")))
            except yaml.YAMLError:
                continue
            out += [(f"{f.relative_to(ROOT).as_posix()}#{i}", d) for i, d in enumerate(docs)
                    if isinstance(d, dict) and d.get("kind") in bv.KINDS]
    return out


CORPUS = _corpus()


def test_corpus_is_not_trivial():
    assert len(CORPUS) >= 66 + 11


@pytest.mark.parametrize("name,doc", CORPUS, ids=[n for n, _ in CORPUS])
def test_schema_agrees_with_the_verifier_on_real_policies(name, doc):
    mine = sorted(e.message for e in VALIDATOR.iter_errors(doc))
    verifier = check_schema(doc)
    assert bool(mine) == bool(verifier), (mine, verifier)


BASE = {"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicy", "metadata": {"name": "x"},
        "spec": {"kprobes": [{"call": "tcp_connect", "syscall": False, "args": [{"index": 0, "type": "sock"}],
                              "selectors": [{"matchActions": [{"action": "Post"}]}]}]}}


def _with(path: str, value) -> dict:
    doc = json.loads(json.dumps(BASE))
    *parents, last = path.split(".")
    node = doc
    for p in parents:
        node = node[int(p)] if p.isdigit() else node[p]
    node[last] = value
    return doc


@pytest.mark.parametrize("doc", [
    _with("spec.kprobe", []),                                            # unknown field
    _with("spec.kprobes.0.selectors.0.matchActions.0.action", "Kill"),  # not in the enum
    _with("spec.kprobes.0.syscall", "no"),                               # wrong type
    _with("spec.kprobes.0.args.0.index", "zero"),                        # wrong type
    _with("apiVersion", "cilium.io/v1"),
    _with("kind", "TracingPolicyNamespaced") | {"spec": "x"},
])
def test_schema_rejects_what_the_verifier_rejects(doc):
    assert list(VALIDATOR.iter_errors(doc))
    if doc["apiVersion"] == BASE["apiVersion"]:  # the verifier's layer 1 checks apiVersion, not layer 2
        assert check_schema(doc)


def test_schema_scope_other_kinds_and_new_documents():
    assert not list(VALIDATOR.iter_errors(BASE))
    assert not list(VALIDATOR.iter_errors({"apiVersion": "apps/v1", "kind": "Deployment", "spec": {"replicas": 1}}))
    # no kind yet, or a kind being typed: the policy schema applies, so completion works
    assert list(VALIDATOR.iter_errors({"apiVersion": "cilium.io/v1alpha1"}))
    assert list(VALIDATOR.iter_errors({"kind": "Tracing", "metadata": {"name": "x"}}))
    # metadata keys follow tetrascribe.ci's list
    assert list(VALIDATOR.iter_errors(_with("metadata.nmae", "x")))
    assert not list(VALIDATOR.iter_errors(_with("metadata.labels", {"app": "web"})))


def test_schema_keeps_descriptions_and_drops_kubernetes_extensions():
    text = bv.SCHEMA_OUT.read_text(encoding="utf-8")
    assert "x-kubernetes" not in text
    kprobes = SCHEMA["definitions"]["spec"]["properties"]["kprobes"]
    assert kprobes["description"] == "A list of kprobe specs."
    assert re.fullmatch(bv.KIND_PREFIX, "") and re.fullmatch(bv.KIND_PREFIX, "TracingPolicyN")
    assert not re.fullmatch(bv.KIND_PREFIX, "Deployment") and not re.fullmatch(bv.KIND_PREFIX, "TracingPolicyX")


# ---------------------------------------------------------------- snippets

def resolve(body: str, pick: dict[int, int] | None = None) -> tuple[str, list[int]]:
    """A VS Code snippet with every placeholder at its default (or choice pick[n]), and the tab stop numbers seen."""
    pick = pick or {}
    out, stops, i = [], [], 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body) and body[i + 1] in "\\$}":
            out.append(body[i + 1])
            i += 2
        elif body.startswith("${", i):
            m = re.match(r"\$\{(\d+)(?::((?:\\.|[^\\}])*)|\|((?:\\.|[^\\|])*)\|)\}", body[i:])
            assert m, f"bad placeholder at {body[i:i + 30]!r}"
            n = int(m.group(1))
            stops.append(n)
            if m.group(3) is not None:
                options = [re.sub(r"\\(.)", r"\1", o) for o in re.split(r"(?<!\\),", m.group(3))]
                out.append(options[pick.get(n, 0)])
            else:
                out.append(re.sub(r"\\(.)", r"\1", m.group(2) or ""))
            i += m.end()
        elif re.match(r"\$\d+", body[i:]):
            m = re.match(r"\$(\d+)", body[i:])
            stops.append(int(m.group(1)))
            i += m.end()
        else:
            assert c != "$", f"unescaped $ at {body[i:i + 30]!r}"
            out.append(c)
            i += 1
    return "".join(out), stops


def _snippet(prefix: str) -> dict:
    (s,) = [s for s in SNIPPETS.values() if s["prefix"] == prefix]
    return s


def test_snippet_inventory():
    prefixes = [s["prefix"] for s in SNIPPETS.values()]
    assert len(prefixes) == len(set(prefixes)) == 2 * len(HOOKS) + sum(len(r["variants"]) for r in INDEX["recipes"]) == 80
    for s in SNIPPETS.values():
        text, stops = resolve("\n".join(s["body"]))
        numbered = [n for n in stops if n]
        assert stops[-1] == 0 and numbered == list(range(1, len(numbered) + 1)), s["prefix"]
        assert s["description"]


@pytest.mark.parametrize("recipe", INDEX["recipes"], ids=[r["id"] for r in INDEX["recipes"]])
def test_recipe_snippets_are_the_cookbook_files(recipe):
    for variant, v in recipe["variants"].items():
        s = _snippet(f"tetragon-{recipe['id']}" + ("-enforce" if variant == "enforce" else ""))
        text, stops = resolve("\n".join(s["body"]))
        assert text == (ROOT / "cookbook" / v["file"]).read_text(encoding="utf-8").replace("\r\n", "\n")
        assert len(stops) >= 2  # the name, and $0
        assert recipe["tune"] in s["description"]


@pytest.mark.parametrize("call", list(HOOKS))
def test_hook_snippets_pass_the_verifier(call):
    s = _snippet(f"tetragon-hook-{call}")
    body = "\n".join(s["body"])
    text, _ = resolve(body)
    r = verify_text(text)
    assert r.valid and r.lint_ok and not r.lint_findings, (r.errors, r.lint_findings)
    assert r.doc["spec"]["kprobes"][0]["call"] == call
    policies, loose = check_text(text, "p.yaml")
    assert not loose and [p.status for p in policies] == ["ok"], [f.message for p in policies for f in p.findings]
    # every choice gives a policy that the schema and the hook catalog accept
    choices = {int(n): len(re.split(r"(?<!\\),", opts)) for n, opts in re.findall(r"\$\{(\d+)\|((?:\\.|[^\\|])*)\|\}", body)}
    for n, count in choices.items():
        for k in range(1, count):
            alt, _ = resolve(body, {n: k})
            ra = verify_text(alt)
            assert ra.syntax_ok and ra.schema_ok and ra.catalog_ok, (n, k, ra.errors)
    # the kprobes entry snippet is the same entry
    entry, _ = resolve("\n".join(_snippet(f"tetragon-kprobe-{call}")["body"]))
    lines = text.split("\n")
    start = lines.index("  kprobes:") + 1
    assert entry == "\n".join(line[2:] for line in lines[start:])


def test_snippet_bodies_use_no_tabs_and_end_with_the_final_stop():
    for s in SNIPPETS.values():
        assert not any("\t" in line for line in s["body"])
        assert s["body"][-1] == "$0"


# ---------------------------------------------------------------- hover helper

def outline(text: str) -> dict:
    r = subprocess.run([sys.executable, str(HELPER), "outline"], input=text.encode("utf-8"), capture_output=True, timeout=120)
    assert r.returncode == 0, r.stderr.decode()
    return json.loads(r.stdout.decode("utf-8"))


def _at(text: str, rng: dict) -> str:
    lines = text.split("\n")
    s, e = rng["start"], rng["end"]
    assert s["line"] == e["line"]
    return lines[s["line"]][s["character"]:e["character"]]


@pytest.mark.parametrize("recipe", INDEX["recipes"][:12], ids=[r["id"] for r in INDEX["recipes"][:12]])
def test_helper_read_back_matches_the_cookbook(recipe):
    for v in recipe["variants"].values():
        text = (ROOT / "cookbook" / v["file"]).read_text(encoding="utf-8")
        (p,) = outline(text)["policies"]
        assert p["readback"] == v["readback"]
        assert _at(text, p["name_range"]).startswith("name: ")
        (h,) = p["hooks"]
        assert h["call"] == recipe["hook"] and h["readback"] == v["readback"]  # one hook: the same sentence
        assert _at(text, h["call_range"]) == f'call: "{recipe["hook"]}"'
        assert p["described"][0].startswith("Applies to ")


def test_helper_positions_in_a_file_with_several_documents():
    text = ("# comment\r\nkind: TracingPolicy\r\napiVersion: cilium.io/v1alpha1\r\nmetadata:\r\n  name: \"é\U0001F600-x\"\r\n"
            "spec:\r\n  kprobes:\r\n  - syscall: true\r\n    call: sys_setuid\r\n  tracepoints:\r\n  - subsystem: raw_syscalls\r\n"
            "    event: sys_enter\r\n---\r\nkind: Deployment\r\n---\r\nbroken: [\r\n---\r\n"
            "kind: List\r\nitems:\r\n- kind: TracingPolicyNamespaced\r\n  metadata: {name: inner, namespace: prod}\r\n"
            "  spec:\r\n    lsmhooks:\r\n    - hook: file_open\r\n")
    lf = text.replace("\r\n", "\n")
    a, b = outline(text)["policies"]
    assert a["name"] == "é\U0001F600-x" and b["name"] == "inner" and b["namespace"] == "prod"
    # UTF-16 columns: the emoji counts as two
    assert a["name_range"]["start"] == {"line": 4, "character": 2} and a["name_range"]["end"] == {"line": 4, "character": 15}  # 14 code points
    assert [(h["section"], h["call"], h["range"]["start"]["line"]) for h in a["hooks"]] == \
        [("kprobes", "sys_setuid", 7), ("tracepoints", "raw_syscalls/sys_enter", 10)]
    assert _at(lf, a["hooks"][0]["call_range"]) == "call: sys_setuid"
    assert a["readback"] is None  # the strict read-back would leave the tracepoint out
    assert a["hooks"][0]["readback"] == readback.read_back(
        {"kind": "TracingPolicy", "metadata": {"name": "x"}, "spec": {"kprobes": [{"syscall": True, "call": "sys_setuid"}]}})
    assert a["hooks"][1]["readback"] is None and "raw_syscalls/sys_enter" in a["hooks"][1]["described"][-1]
    assert [h["call"] for h in b["hooks"]] == ["file_open"] and b["range"]["start"]["line"] == 19


def test_helper_refuses_bad_input():
    r = subprocess.run([sys.executable, str(HELPER), "outline"], input=b"\xff\xfe\x00bad", capture_output=True)
    assert r.returncode == 2
    assert subprocess.run([sys.executable, str(HELPER)], capture_output=True).returncode == 2
    bomb = "a: &a [x, x, x, x, x, x, x, x, x, x]\n" + "".join(
        f"{c}: &{c} [*{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}]\n" for p, c in zip("abcdefg", "bcdefgh"))
    assert outline("kind: TracingPolicy\nspec:\n" + bomb.replace("\n", "\n  ").rstrip() + "\n")["policies"] == []


# ---------------------------------------------------------------- package.json and the code

JS = (EXT / "extension.js").read_text(encoding="utf-8")


def test_package_json_matches_the_code():
    assert (EXT / PKG["main"]).is_file()
    registered = set(re.findall(r'registerCommand\("([\w.]+)"', JS))
    declared = {c["command"] for c in PKG["contributes"]["commands"]}
    assert registered == declared
    menu = {m["command"] for m in PKG["contributes"]["menus"]["commandPalette"]}
    assert menu == declared
    used = set(re.findall(r'\.get\("([\w.]+)"', JS))
    settings = {k.removeprefix("tetrascribe.") for k in PKG["contributes"]["configuration"]["properties"]}
    assert used == settings
    (snip,) = PKG["contributes"]["snippets"]
    assert (EXT / snip["path"]).resolve() == bv.SNIPPETS_OUT.resolve()
    (val,) = PKG["contributes"]["yamlValidation"]
    assert (EXT / val["url"]).resolve() == bv.SCHEMA_OUT.resolve()
    assert PKG["capabilities"]["untrustedWorkspaces"]["restrictedConfigurations"] == ["tetrascribe.pythonPath"]
    assert PKG["contributes"]["configuration"]["properties"]["tetrascribe.studio.url"]["default"] == \
        "https://joelprince2601.github.io/tetrascribe/studio.html"


def test_no_telemetry_and_no_network_in_the_extension():
    code = JS + "".join(p.read_text(encoding="utf-8") for p in (EXT / "lib").glob("*.js"))
    for word in ("telemetry", "fetch(", "http.request", "https.request", "XMLHttpRequest", "applicationinsights"):
        assert word not in code.replace("No telemetry", "")
    assert "dependencies" not in PKG


# the extension's own files: not installed packages, nor the VS Code that test/electron/run.js may download
TEXT_FILES = [p for p in EXT.rglob("*") if p.is_file() and not {"node_modules", ".vscode-test"} & set(p.parts)
              and p.suffix in {".js", ".json", ".md", ".py", ".yaml", ""} and p.name != "LICENSE"] + [Path(bv.__file__), Path(__file__)]


@pytest.mark.parametrize("path", TEXT_FILES, ids=[p.name for p in TEXT_FILES])
def test_no_dashes_or_stubs(path):
    text = path.read_text(encoding="utf-8")
    assert chr(0x2014) not in text and chr(0x2013) not in text  # em and en dash
    assert "TO" "DO" not in text and "FIX" "ME" not in text


# ---------------------------------------------------------------- node tests

NODE = shutil.which("node")


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_node_tests():
    files = sorted(str(p.relative_to(EXT)) for p in (EXT / "test").glob("*.test.js"))
    assert len(files) == 3
    env = {**os.environ, "TETRASCRIBE_TEST_PYTHON": sys.executable}
    r = subprocess.run([NODE, "--test", "--test-reporter=tap", "--test-concurrency=1", *files], cwd=EXT, capture_output=True, text=True,
                       encoding="utf-8", env=env, timeout=600)
    summary = "\n".join(line for line in r.stdout.splitlines() if line.startswith(("# ", "not ok")))
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    assert "# fail 0" in summary and "# skipped 0" in summary, summary


@pytest.mark.skipif(not os.environ.get("TETRASCRIBE_YLS_DIR") or NODE is None,
                    reason="set TETRASCRIBE_YLS_DIR to a folder with node_modules/yaml-language-server")
def test_yaml_language_server():
    r = subprocess.run([NODE, "test/yaml-language-server.check.js", os.environ["TETRASCRIBE_YLS_DIR"]], cwd=EXT,
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout + r.stderr


def test_vsix_contents_if_packaged():
    vsix = sorted(EXT.glob("*.vsix"))
    if not vsix:
        pytest.skip("no .vsix in editors/vscode (npx @vscode/vsce package --no-dependencies)")
    names = set(zipfile.ZipFile(vsix[-1]).namelist())
    for f in ("extension.js", "lib/core.js", "lib/lzstring.js", "lib/run.js", "python/tetrascribe_vscode.py", "package.json",
              "schemas/tracingpolicy.schema.json", "snippets/tetragon.json", "media/icon.png",
              "readme.md", "changelog.md", "LICENSE.txt"):  # vsce renames these three
        assert f"extension/{f}" in names, f
    assert not any(n.startswith("extension/test/") or n.endswith(".vsix") for n in names)
    with zipfile.ZipFile(vsix[-1]) as z:
        assert json.loads(z.read("extension/package.json"))["version"] == PKG["version"]
        renamed = {"readme.md": "README.md", "changelog.md": "CHANGELOG.md", "LICENSE.txt": "LICENSE"}
        for n in names:
            if n.startswith("extension/") and not n.endswith("/") and n != "extension/package.json":
                rel = n.removeprefix("extension/")
                source = EXT / renamed.get(rel, rel)
                assert z.read(n).replace(b"\r\n", b"\n") == source.read_bytes().replace(b"\r\n", b"\n"), \
                    f"{rel} in the .vsix differs from the source: package again"
