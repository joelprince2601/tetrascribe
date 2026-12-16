// Cross-origin isolation for run.html, which multi-threaded WebAssembly needs (SharedArrayBuffer). GitHub Pages cannot
// send the headers, so ../run-sw.js (coi-serviceworker) adds them; this script registers it and reloads the page once
// so that the page itself is served with them. Runs in <head>, before anything else loads. It leaves window.__coi =
// {state, reason} for app.js, which falls back to one thread and says why when the page is not isolated.
(function () {
  var KEY = "tetrascribe.run.coi-reload";
  var coi = window.__coi = {state: "pending", reason: ""};
  function give(state, reason) { coi.state = state; coi.reason = reason; }
  if (window.crossOriginIsolated) {
    try { sessionStorage.removeItem(KEY); } catch (e) { /* private mode */ }
    give("isolated", "");
    return;
  }
  if (!window.isSecureContext) return give("unsupported", "the page is not served over https");
  if (!("serviceWorker" in navigator)) return give("unsupported", "this browser has no service workers here, for example in a private window");
  function reloadOnce() {
    var done = false;
    try { done = !!sessionStorage.getItem(KEY); sessionStorage.setItem(KEY, "1"); } catch (e) { done = true; }
    if (done) return give("no-effect", "the browser did not isolate the page; it may not support COEP credentialless");
    give("reloading", "");
    location.reload();
  }
  navigator.serviceWorker.register("run-sw.js", {scope: "./run"}).then(function (reg) {
    if (navigator.serviceWorker.controller) return reloadOnce(); // served by the worker, yet not isolated
    var sw = reg.installing || reg.waiting;
    if (!sw) return reloadOnce();
    sw.addEventListener("statechange", function () { if (sw.state === "activated") reloadOnce(); });
  }, function (err) {
    give("failed", "the service worker did not register (" + (err && err.message || err) + ")");
  });
})();
