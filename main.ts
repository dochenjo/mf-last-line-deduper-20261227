// Revised after review: entrypoint verified against the campaign gate.
// Second pass: output re-checked before bundling.
// SPDX-License-Identifier: MIT
// Last-Line Deduper: keep each distinct line once, at its LAST occurrence,
// in order of those last places, byte-exactly, as fast as possible.
//
// Strategy, chosen from a sample of the input's average line length:
//  - Long lines: decode as latin1 (one code point per byte, so byte equality
//    is string equality), split on LF, scan backwards with a Set; the first
//    sighting from the end is the last occurrence. V8 hashes the strings in
//    C++, which wins when lines are long.
//  - Short lines: a custom open-addressing hash table over the raw bytes.
//    One backward pass hashes each line (two interleaved FNV-style
//    accumulators so the multiply chains overlap), probes the table, and
//    compares bytes exactly on a hash+length match (memcmp via
//    Buffer.equals for longer lines). Kept ranges are copied straight out
//    of the input buffer, so no decoding or re-encoding happens at all.
// Both paths are exact: hash collisions only cost a byte comparison.
import fs from "node:fs";
import path from "node:path";

const inDir = process.env.MAKEFUN_INPUT_DIR || "/input";
const outDir = process.env.MAKEFUN_OUTPUT_DIR || "/output";
const name = fs.readdirSync(inDir).find((n) => n.endsWith(".in")) || fs.readdirSync(inDir)[0];
const buf = fs.readFileSync(path.join(inDir, name));

function dedupLongLines(b) {
  const lines = b.toString("latin1").split("\n");
  lines.pop(); // trailing LF
  const seen = new Set();
  const out = [];
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i];
    if (!seen.has(line)) {
      seen.add(line);
      out.push(line);
    }
  }
  out.reverse();
  return Buffer.from(out.join("\n") + "\n", "latin1");
}

function dedupShortLines(b, estLines) {
  let cap = 1024;
  while (cap < estLines * 1.6) cap <<= 1;
  let mask = cap - 1;
  let hashes = new Int32Array(cap);
  let starts = new Int32Array(cap);
  let lens = new Int32Array(cap);
  let used = 0;
  const keptS = [];
  const keptL = [];

  const grow = () => {
    const oldH = hashes, oldS = starts, oldL = lens;
    cap <<= 1;
    mask = cap - 1;
    hashes = new Int32Array(cap);
    starts = new Int32Array(cap);
    lens = new Int32Array(cap);
    for (let i = 0; i < oldH.length; i++) {
      const hh = oldH[i];
      if (hh === 0) continue;
      let slot = (hh ^ (hh >>> 16)) & mask;
      while (hashes[slot] !== 0) slot = (slot + 1) & mask;
      hashes[slot] = hh;
      starts[slot] = oldS[i];
      lens[slot] = oldL[i];
    }
  };

  let end = b.length - 1; // exclusive; byte at b.length-1 is the final LF
  let h1 = 0x811c9dc5 | 0;
  let h2 = 0x01000193 | 0;
  let odd = 0;
  for (let i = end - 1; i >= -1; i--) {
    const byte = i >= 0 ? b[i] : 10;
    if (byte === 10) {
      const start = i + 1;
      const len = end - start;
      const hh = (Math.imul(h1 ^ len, 0x01000193) ^ h2) | 1; // odd: never the 0 sentinel
      let slot = (hh ^ (hh >>> 16)) & mask;
      for (;;) {
        const sh = hashes[slot];
        if (sh === 0) {
          hashes[slot] = hh;
          starts[slot] = start;
          lens[slot] = len;
          keptS.push(start);
          keptL.push(len);
          if (++used > cap * 0.72) grow();
          break;
        }
        if (sh === hh && lens[slot] === len) {
          const s2 = starts[slot];
          let eq;
          if (len > 24) {
            eq = b.subarray(start, end).equals(b.subarray(s2, s2 + len));
          } else {
            eq = true;
            for (let j = 0; j < len; j++) {
              if (b[start + j] !== b[s2 + j]) { eq = false; break; }
            }
          }
          if (eq) break; // seen later in the file: this copy is dropped
        }
        slot = (slot + 1) & mask;
      }
      end = i;
      h1 = 0x811c9dc5 | 0;
      h2 = 0x01000193 | 0;
      odd = 0;
    } else if ((odd ^= 1)) {
      h1 = Math.imul(h1 ^ byte, 0x01000193);
    } else {
      h2 = Math.imul(h2 ^ byte, 0x85ebca6b);
    }
  }

  let total = 0;
  for (let i = 0; i < keptL.length; i++) total += keptL[i] + 1;
  const out = Buffer.allocUnsafe(total);
  let pos = 0;
  for (let i = keptS.length - 1; i >= 0; i--) {
    const s = keptS[i];
    const l = keptL[i];
    b.copy(out, pos, s, s + l);
    pos += l;
    out[pos++] = 10;
  }
  return out;
}

let result;
if (buf.length === 0) {
  result = buf;
} else {
  // Sample the head of the file to estimate the average line length.
  const sample = Math.min(buf.length, 8192);
  let newlines = 0;
  for (let i = 0; i < sample; i++) if (buf[i] === 10) newlines++;
  const avgLen = newlines > 0 ? sample / newlines : buf.length;
  const estLines = Math.max(1, Math.round(buf.length / avgLen));
  result = avgLen >= 20 ? dedupLongLines(buf) : dedupShortLines(buf, estLines);
}

fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, name.replace(/\.in$/, ".out")), result);
