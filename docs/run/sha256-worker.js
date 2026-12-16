// SHA-256 of a Blob in a module worker: run.html checks the downloaded model file against MODEL_SHA256. It first tries
// WebCrypto on the whole file (fast, but needs the file in one ArrayBuffer); if the browser cannot allocate that, it
// streams the file through the JavaScript SHA-256 below (about 3 times slower, little memory). WebCrypto's digest() has
// no incremental form. Message {blob} in; {type: "progress", done, total} and then {type: "done", hex, how} or
// {type: "error", error} out. The worker is ended after each file, so the big buffer goes with it. Sha256 is exported
// for the node test in tests/test_browser_model.py, which compares it with Python's hashlib.

const K = new Int32Array([ // Int32, not Uint32: keeps every value a small integer for the JIT
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
  0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
  0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
  0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);

export class Sha256 {
  constructor() {
    this.h = new Int32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    this.w = new Int32Array(64);
    this.tail = new Uint8Array(64);
    this.tailLen = 0;
    this.length = 0; // bytes seen
  }

  // Compress the 64-byte blocks of d from offset o to end (end - o is a multiple of 64).
  blocks(d, o, end) {
    const w = this.w, h = this.h;
    let h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4], h5 = h[5], h6 = h[6], h7 = h[7];
    for (; o < end; o += 64) {
      for (let i = 0; i < 16; i++) {
        const j = o + 4 * i;
        w[i] = (d[j] << 24) | (d[j + 1] << 16) | (d[j + 2] << 8) | d[j + 3];
      }
      for (let i = 16; i < 64; i++) {
        const x = w[i - 15], y = w[i - 2];
        const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let a = h0, b = h1, c = h2, e = h4, f = h5, g = h6, dd = h3, hh = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const t1 = (hh + S1 + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        hh = g; g = f; f = e; e = (dd + t1) | 0; dd = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + dd) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + hh) | 0;
    }
    h[0] = h0; h[1] = h1; h[2] = h2; h[3] = h3; h[4] = h4; h[5] = h5; h[6] = h6; h[7] = h7;
  }

  update(bytes) {
    let o = 0;
    const n = bytes.length;
    this.length += n;
    if (this.tailLen) {
      const take = Math.min(64 - this.tailLen, n);
      this.tail.set(bytes.subarray(0, take), this.tailLen);
      this.tailLen += take;
      o = take;
      if (this.tailLen < 64) return this;
      this.blocks(this.tail, 0, 64);
      this.tailLen = 0;
    }
    const end = o + ((n - o) & ~63);
    this.blocks(bytes, o, end);
    if (end < n) { this.tail.set(bytes.subarray(end), 0); this.tailLen = n - end; }
    return this;
  }

  hex() {
    const bits = this.length * 8;
    const pad = new Uint8Array(((this.tailLen + 9 + 63) & ~63) - this.tailLen);
    pad[0] = 0x80;
    const dv = new DataView(pad.buffer);
    dv.setUint32(pad.length - 8, Math.floor(bits / 2 ** 32));
    dv.setUint32(pad.length - 4, bits >>> 0);
    const len = this.length;
    this.update(pad);
    this.length = len;
    return Array.from(this.h, x => (x >>> 0).toString(16).padStart(8, "0")).join("");
  }
}

export async function sha256Blob(blob, onProgress = () => {}) {
  const sha = new Sha256();
  const reader = blob.stream().getReader();
  let done = 0, last = 0;
  for (;;) {
    const {value, done: end} = await reader.read();
    if (end) break;
    sha.update(value);
    done += value.length;
    if (done - last >= 32 * 2 ** 20) { last = done; onProgress(done, blob.size); }
  }
  onProgress(done, blob.size);
  return sha.hex();
}

async function webCryptoHex(blob) {
  if (!(self.crypto && crypto.subtle) || blob.size >= 2 ** 31 - 1) return null;
  try {
    const digest = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
    return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
  } catch {
    return null; // out of memory for one buffer: stream it instead
  }
}

if (typeof WorkerGlobalScope !== "undefined" && self instanceof WorkerGlobalScope) {
  self.onmessage = async ({data}) => {
    try {
      const progress = (d, total) => self.postMessage({type: "progress", done: d, total});
      const fast = await webCryptoHex(data.blob);
      if (fast) { progress(data.blob.size, data.blob.size); self.postMessage({type: "done", hex: fast, how: "webcrypto"}); return; }
      const hex = await sha256Blob(data.blob, progress);
      self.postMessage({type: "done", hex, how: "stream"});
    } catch (err) {
      self.postMessage({type: "error", error: String((err && err.message) || err)});
    }
  };
}
