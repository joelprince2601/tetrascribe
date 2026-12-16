"use strict";
// lz-string's compressToEncodedURIComponent and decompressFromEncodedURIComponent, written again for this extension so
// that it has no dependencies. The output is the same, character for character, as lz-string 1.5.0
// (https://github.com/pieroxy/lz-string, MIT License, Copyright (c) 2013 Pieroxy); test/lzstring.test.js checks this
// against values produced by that library.

const URI_SAFE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-$";
const URI_INDEX = new Map([...URI_SAFE].map((c, i) => [c, i]));

function compressBits(input, bitsPerChar, charFor) {
  const dictionary = new Map();
  const toCreate = new Set();
  const out = [];
  let w = "";
  let enlargeIn = 2;
  let dictSize = 3;
  let numBits = 2;
  let val = 0;
  let position = 0;

  const writeBits = (count, value) => { // least significant bit first
    for (let i = 0; i < count; i++) {
      val = (val << 1) | (value & 1);
      if (position === bitsPerChar - 1) {
        position = 0;
        out.push(charFor(val));
        val = 0;
      } else {
        position++;
      }
      value >>= 1;
    }
  };
  const grow = () => {
    enlargeIn--;
    if (enlargeIn === 0) {
      enlargeIn = Math.pow(2, numBits);
      numBits++;
    }
  };
  const emit = () => {
    if (toCreate.has(w)) {
      const code = w.charCodeAt(0);
      if (code < 256) {
        writeBits(numBits, 0);
        writeBits(8, code);
      } else {
        writeBits(numBits, 1);
        writeBits(16, code);
      }
      grow();
      toCreate.delete(w);
    } else {
      writeBits(numBits, dictionary.get(w));
    }
    grow();
  };

  for (let i = 0; i < input.length; i++) {
    const c = input.charAt(i);
    if (!dictionary.has(c)) {
      dictionary.set(c, dictSize++);
      toCreate.add(c);
    }
    const wc = w + c;
    if (dictionary.has(wc)) {
      w = wc;
    } else {
      emit();
      dictionary.set(wc, dictSize++);
      w = c;
    }
  }
  if (w !== "") emit();
  writeBits(numBits, 2); // end of stream
  for (;;) { // flush the last character
    val <<= 1;
    if (position === bitsPerChar - 1) {
      out.push(charFor(val));
      break;
    }
    position++;
  }
  return out.join("");
}

function decompressBits(length, resetValue, valueAt) {
  const dictionary = [0, 1, 2];
  let enlargeIn = 4;
  let dictSize = 4;
  let numBits = 3;
  const data = {val: valueAt(0), position: resetValue, index: 1};
  const readBits = count => {
    let bits = 0;
    for (let power = 1; power !== 1 << count; power <<= 1) {
      const resb = data.val & data.position;
      data.position >>= 1;
      if (data.position === 0) {
        data.position = resetValue;
        data.val = valueAt(data.index++);
      }
      bits |= (resb > 0 ? 1 : 0) * power;
    }
    return bits;
  };

  let c;
  switch (readBits(2)) {
    case 0: c = String.fromCharCode(readBits(8)); break;
    case 1: c = String.fromCharCode(readBits(16)); break;
    case 2: return "";
    default: return null;
  }
  dictionary[3] = c;
  let w = c;
  const result = [c];
  for (;;) {
    if (data.index > length) return "";
    let code = readBits(numBits);
    if (code === 0 || code === 1) {
      dictionary[dictSize++] = String.fromCharCode(readBits(code === 0 ? 8 : 16));
      code = dictSize - 1;
      enlargeIn--;
    } else if (code === 2) {
      return result.join("");
    }
    if (enlargeIn === 0) {
      enlargeIn = Math.pow(2, numBits);
      numBits++;
    }
    let entry;
    if (dictionary[code]) {
      entry = dictionary[code];
    } else if (code === dictSize) {
      entry = w + w.charAt(0);
    } else {
      return null;
    }
    result.push(entry);
    dictionary[dictSize++] = w + entry.charAt(0);
    enlargeIn--;
    w = entry;
    if (enlargeIn === 0) {
      enlargeIn = Math.pow(2, numBits);
      numBits++;
    }
  }
}

function compressToEncodedURIComponent(input) {
  if (input == null) return "";
  return compressBits(String(input), 6, i => URI_SAFE.charAt(i));
}

// null for text that is not a valid stream. A space is read as "+", which a form decoder may have turned into a space.
function decompressFromEncodedURIComponent(input) {
  if (input == null) return "";
  if (input === "") return null;
  const s = String(input).replace(/ /g, "+");
  if ([...s].some(ch => !URI_INDEX.has(ch))) return null;
  return decompressBits(s.length, 32, i => URI_INDEX.get(s.charAt(i)) ?? 0);
}

module.exports = {compressToEncodedURIComponent, decompressFromEncodedURIComponent, URI_SAFE};
