// TetraScribe Studio worker: loads Pyodide, the project's Python (docs/py/tetrascribe.zip) and studio.py, then answers
// {id, fn, args} messages with {id, result} or {id, error}. Running here keeps typing smooth while Python works.

export const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/pyodide.mjs";

const say = (step, text) => self.postMessage({type: "status", step, text});

async function boot() {
  say(1, "Loading the Python runtime (Pyodide)");
  const { loadPyodide } = await import(PYODIDE);
  const py = await loadPyodide();
  say(2, "Loading PyYAML and jsonschema");
  await py.loadPackage(["pyyaml", "jsonschema"]);
  say(3, "Loading the TetraScribe verifier");
  const [zip, src, cookbook] = await Promise.all([
    fetch(new URL("../py/tetrascribe.zip", import.meta.url)).then(r => { if (!r.ok) throw new Error(`tetrascribe.zip: HTTP ${r.status}`); return r.arrayBuffer(); }),
    fetch(new URL("studio.py", import.meta.url)).then(r => { if (!r.ok) throw new Error(`studio.py: HTTP ${r.status}`); return r.text(); }),
    fetch(new URL("cookbook.json", import.meta.url)).then(r => { if (!r.ok) throw new Error(`cookbook.json: HTTP ${r.status}`); return r.text(); }),
  ]);
  py.unpackArchive(new Uint8Array(zip), "zip", {extractDir: "/lib/tsb"});
  py.FS.writeFile("/lib/tsb/tetrascribe_studio.py", src);
  py.runPython("import sys\nsys.path.insert(0, '/lib/tsb')\nimport tetrascribe_studio");
  const dispatch = py.pyimport("tetrascribe_studio").dispatch;
  const loaded = JSON.parse(dispatch("set_cookbook", JSON.stringify({data: JSON.parse(cookbook)})));
  if (loaded.error) throw new Error(loaded.error);
  return dispatch;
}

const ready = boot();
ready.then(() => self.postMessage({type: "ready"}), err => self.postMessage({type: "failed", error: String((err && err.message) || err)}));

self.onmessage = async ({data}) => {
  const {id, fn, args} = data || {};
  try {
    const dispatch = await ready;
    const t0 = performance.now();
    const out = JSON.parse(dispatch(fn, JSON.stringify(args || {})));
    self.postMessage({id, result: out, ms: performance.now() - t0});
  } catch (err) {
    self.postMessage({id, error: String((err && err.message) || err).split("\n").slice(-6).join("\n")});
  }
};
