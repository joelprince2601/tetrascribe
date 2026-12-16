// The verifier worker of run.html: the Studio's own worker (Pyodide, docs/py/tetrascribe.zip and docs/studio/studio.py),
// started from inside run/ so that the service worker that makes run.html cross-origin isolated also serves this script
// (a worker script without the isolation headers would not start under an isolated page). It adds nothing of its own.
import "../studio/worker.js";
