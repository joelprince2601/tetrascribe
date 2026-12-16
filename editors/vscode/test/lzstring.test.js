"use strict";
const test = require("node:test");
const assert = require("node:assert");
const lz = require("../lib/lzstring");

// Produced by lz-string 1.5.0 (npm), compressToEncodedURIComponent
const VECTORS = [
  ["", "Q"],
  ["a", "IZA"],
  ["hello world", "BYUwNmD2AEDukCcwBMg"],
  ["é€😀 \u0000", "JeGoJLwbgAewBAAEA"],
  ["apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\n",
    "IYBwlgagpgTgzmA9gOwFwAIDGYA2YCuAtgHRID0AbgIzA4gAWwVAUANZjIAmGAKjMNmQBzAAqI8mAJ7MgA"],
];

test("matches lz-string 1.5.0 on known values", () => {
  for (const [input, expected] of VECTORS) assert.strictEqual(lz.compressToEncodedURIComponent(input), expected, JSON.stringify(input));
});

test("decompresses the known values", () => {
  for (const [input, compressed] of VECTORS.slice(1)) assert.strictEqual(lz.decompressFromEncodedURIComponent(compressed), input);
});

test("round trips text of every kind", () => {
  let seed = 11;
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
  for (let n = 0; n < 200; n++) {
    const len = Math.floor(rnd() * 2000) + 1;
    const alpha = n % 2 ? 3 : 0xffff;
    let s = "";
    for (let i = 0; i < len; i++) s += String.fromCharCode(Math.floor(rnd() * alpha) + (alpha === 3 ? 97 : 0));
    assert.strictEqual(lz.decompressFromEncodedURIComponent(lz.compressToEncodedURIComponent(s)), s);
  }
});

test("output uses only the URI-safe alphabet", () => {
  const out = lz.compressToEncodedURIComponent("kind: TracingPolicy\n".repeat(50) + "ünïcödé 😀");
  assert.match(out, /^[A-Za-z0-9+$-]+$/);
});

test("a space is read as +, and text outside the alphabet is refused", () => {
  let text = null;
  for (let i = 0; i < 1000 && text === null; i++) {
    const candidate = `name: p-${i} é${String.fromCharCode(200 + (i % 300))}`;
    if (lz.compressToEncodedURIComponent(candidate).includes("+")) text = candidate;
  }
  assert.ok(text, "no test text compresses to a +");
  const c = lz.compressToEncodedURIComponent(text);
  assert.strictEqual(lz.decompressFromEncodedURIComponent(c.replace(/\+/g, " ")), text);
  assert.strictEqual(lz.decompressFromEncodedURIComponent("abc%21"), null);
  assert.strictEqual(lz.decompressFromEncodedURIComponent(""), null);
});
