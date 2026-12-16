"use strict";
// Runs a program without a shell and collects its output. Used for python and git.

const {spawn} = require("child_process");

const MAX_OUTPUT = 32 * 1024 * 1024;

// Resolves to {code, stdout, stderr, timedOut, aborted, error}; never rejects. input is written to standard input.
function run(command, args, {input = null, cwd, env, timeoutMs = 60000, signal} = {}) {
  return new Promise(resolve => {
    let child;
    const out = [];
    const err = [];
    let outBytes = 0;
    let errBytes = 0;
    let timedOut = false;
    let aborted = false;
    let settled = false;
    let timer = null;
    const finish = (code, error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
      resolve({
        code, error: error || null, timedOut, aborted,
        stdout: Buffer.concat(out).toString("utf8"), stderr: Buffer.concat(err).toString("utf8"),
      });
    };
    const onAbort = () => {
      aborted = true;
      if (child) child.kill();
    };
    try {
      child = spawn(command, args, {cwd, env, shell: false, windowsHide: true, stdio: ["pipe", "pipe", "pipe"]});
    } catch (e) {
      finish(null, e);
      return;
    }
    if (signal) {
      if (signal.aborted) onAbort();
      else signal.addEventListener("abort", onAbort);
    }
    timer = setTimeout(() => { timedOut = true; child.kill(); }, timeoutMs);
    child.stdout.on("data", d => { if (outBytes < MAX_OUTPUT) { out.push(d); outBytes += d.length; } });
    child.stderr.on("data", d => { if (errBytes < MAX_OUTPUT) { err.push(d); errBytes += d.length; } });
    child.on("error", e => finish(null, e));
    child.on("close", code => finish(code, null));
    child.stdin.on("error", () => {}); // the program may exit before reading everything
    if (input !== null) child.stdin.end(input, "utf8");
    else child.stdin.end();
  });
}

// At most `limit` jobs at once; the rest wait in order. Each check starts a Python process that loads the CRD schemas,
// so opening many files at once must not start them all together.
function limiter(limit) {
  let active = 0;
  const waiting = [];
  const next = () => {
    if (active >= limit || !waiting.length) return;
    active++;
    const {job, resolve, reject} = waiting.shift();
    Promise.resolve().then(job).then(resolve, reject).finally(() => { active--; next(); });
  };
  return job => new Promise((resolve, reject) => { waiting.push({job, resolve, reject}); next(); });
}

module.exports = {run, limiter};
