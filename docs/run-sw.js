// Service worker for run.html (registered by run/coi.js with scope "./run", so it serves run.html and run/* only).
// GitHub Pages cannot send the COOP and COEP headers that multi-threaded WebAssembly needs; this adds them. The work is
// done by coi-serviceworker v0.1.7 (MIT, Guido Zuidhof and contributors), vendored unchanged in
// run/vendor/coi-serviceworker-0.1.7/. This file only:
// 1. sets its coepCredentialless switch to true, so the page gets "Cross-Origin-Embedder-Policy: credentialless" and
//    cross-origin downloads (the model file, Pyodide, fonts) still load without CORP headers;
// 2. lets cross-origin CORS requests (the model download above all) go straight to the network instead of through
//    this worker: they pass COEP either way, and 1.2 GB does not need to be copied through a service worker.
// It must sit next to run.html: a service worker can only serve pages under its own folder.

self.addEventListener("fetch", event => {
  const r = event.request;
  if (r.mode === "cors" && new URL(r.url).origin !== self.location.origin) event.stopImmediatePropagation();
});

importScripts("run/vendor/coi-serviceworker-0.1.7/coi-serviceworker.js");
coepCredentialless = true; // the top-level let of the vendored script; it reads this on every request
