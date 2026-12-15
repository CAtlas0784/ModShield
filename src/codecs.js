// ตัวแตกไฟล์เขียนเองล้วน (ไม่พึ่งไลบรารี): Deflate/Deflate64, bzip2, LZMA
// ทุกตัวรับ Uint8Array คืน Uint8Array และมีเพดานขนาดหลังแตก (cap) กัน zip bomb

const TOO_BIG = 'ขนาดหลังแตกเกินเพดาน';
// ตัวรายงานความคืบหน้า (ตั้งโดย archive.js ตอนรันใน worker): (ไบต์ที่ถอดแล้ว, ไบต์ทั้งหมด)
export const hooks = { progress: null };
const TRUNC = 'ข้อมูลถูกตัดท้ายหรือเสียหาย';

class Sink {
  constructor(cap, hint = 0) { this.cap = cap; this.buf = new Uint8Array(Math.max(1024, Math.min(hint, cap, 1 << 24))); this.n = 0; }
  ensure(k) {
    if (this.n + k > this.cap) throw new Error(TOO_BIG);
    if (this.n + k > this.buf.length) {
      let m = this.buf.length * 2; while (m < this.n + k) m *= 2;
      const b = new Uint8Array(Math.min(m, this.cap)); b.set(this.buf.subarray(0, this.n)); this.buf = b;
    }
  }
  result() { return this.buf.subarray(0, this.n); }
}

// gzip / deflate / deflate-raw ผ่านตัวของเบราว์เซอร์ (เร็ว) คืน Blob
export async function inflateStream(blob, format, cap) {
  const reader = blob.stream().pipeThrough(new DecompressionStream(format)).getReader();
  const chunks = []; let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > cap) { await reader.cancel(); throw new Error(TOO_BIG); }
    chunks.push(value);
  }
  return new Blob(chunks);
}

// ---------- Inflate เอง (ใช้กับ Deflate64) ----------
const LBASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEXT = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153];
const DEXT = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14];
const CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

function huff(lengths) {
  const count = new Uint16Array(16), symbol = new Uint16Array(lengths.length);
  for (const l of lengths) count[l]++;
  count[0] = 0;
  const offs = new Uint16Array(16);
  for (let l = 1; l < 15; l++) offs[l + 1] = offs[l] + count[l];
  lengths.forEach((l, s) => { if (l) symbol[offs[l]++] = s; });
  return { count, symbol };
}
let FIXED;
const fixedTables = () => FIXED ||= {
  lit: huff([...Array(144).fill(8), ...Array(112).fill(9), ...Array(24).fill(7), ...Array(8).fill(8)]),
  dist: huff(Array(32).fill(5)),
};

export function inflate(src, cap, deflate64 = false) {
  const sink = new Sink(cap, src.length * 3);
  let pos = 0, bb = 0, bc = 0;
  const bits = (n) => {
    while (bc < n) { if (pos >= src.length) throw new Error(TRUNC); bb |= src[pos++] << bc; bc += 8; }
    const v = bb & ((1 << n) - 1); bb >>>= n; bc -= n; return v;
  };
  const decode = (h) => {
    let code = 0, first = 0, index = 0;
    for (let len = 1; len < 16; len++) {
      code |= bits(1);
      const c = h.count[len];
      if (code - c < first) return h.symbol[index + (code - first)];
      index += c; first += c; first <<= 1; code <<= 1;
    }
    throw new Error('Huffman code เสียหาย');
  };
  const lbase = LBASE.slice(), lext = LEXT.slice();
  if (deflate64) { lbase[28] = 3; lext[28] = 16; }
  const nd = deflate64 ? 32 : 30;

  for (let last = 0; !last;) {
    last = bits(1);
    const type = bits(2);
    if (type === 0) {
      pos -= bc >> 3; bb = 0; bc = 0; // ทิ้งบิตที่เหลือในไบต์ และคืนไบต์ที่อ่านล่วงหน้า
      if (pos + 4 > src.length) throw new Error(TRUNC);
      const len = src[pos] | (src[pos + 1] << 8); pos += 4;
      if (pos + len > src.length) throw new Error(TRUNC);
      sink.ensure(len); sink.buf.set(src.subarray(pos, pos + len), sink.n); sink.n += len; pos += len;
      continue;
    }
    let lit, dist;
    if (type === 1) ({ lit, dist } = fixedTables());
    else if (type === 2) {
      const nlen = bits(5) + 257, ndist = bits(5) + 1, ncode = bits(4) + 4;
      const cl = new Array(19).fill(0);
      for (let i = 0; i < ncode; i++) cl[CL_ORDER[i]] = bits(3);
      const clh = huff(cl), lens = [];
      while (lens.length < nlen + ndist) {
        const s = decode(clh);
        if (s < 16) lens.push(s);
        else {
          let rep, v = 0;
          if (s === 16) { if (!lens.length) throw new Error('Huffman code เสียหาย'); v = lens[lens.length - 1]; rep = 3 + bits(2); }
          else if (s === 17) rep = 3 + bits(3); else rep = 11 + bits(7);
          while (rep--) lens.push(v);
        }
      }
      lit = huff(lens.slice(0, nlen)); dist = huff(lens.slice(nlen, nlen + ndist));
    } else throw new Error('block type ไม่ถูกต้อง');
    for (;;) {
      const s = decode(lit);
      if (s < 256) { sink.ensure(1); sink.buf[sink.n++] = s; continue; }
      if (s === 256) break;
      const li = s - 257; if (li > 28) throw new Error('length code ไม่ถูกต้อง');
      const len = lbase[li] + bits(lext[li]);
      const di = decode(dist); if (di >= nd) throw new Error('distance code ไม่ถูกต้อง');
      const d = DBASE[di] + bits(DEXT[di]);
      if (d > sink.n) throw new Error('distance เกินตำแหน่งปัจจุบัน');
      sink.ensure(len);
      for (let i = 0; i < len; i++, sink.n++) sink.buf[sink.n] = sink.buf[sink.n - d];
    }
  }
  return sink.result();
}

// ---------- bzip2 ----------
export function bunzip2(src, cap) {
  const sink = new Sink(cap, src.length * 4);
  let pos = 0, bb = 0, bc = 0;
  const bits = (n) => {
    while (bc < n) { if (pos >= src.length) throw new Error(TRUNC); bb = (bb << 8) | src[pos++]; bc += 8; }
    const v = (bb >>> (bc - n)) & ((1 << n) - 1); bc -= n; bb &= (1 << bc) - 1; return v;
  };
  const bit = () => bits(1);
  const align = () => { bc = 0; bb = 0; };

  let streams = 0;
  while (pos + 4 <= src.length && src[pos] === 0x42 && src[pos + 1] === 0x5a && src[pos + 2] === 0x68) {
    pos += 3; const level = src[pos++] - 0x30;
    if (level < 1 || level > 9) throw new Error('bzip2 header ไม่ถูกต้อง');
    streams++;
    const maxBlock = level * 100000, tt = new Uint32Array(maxBlock);
    for (;;) {
      const hi = bits(24), lo = bits(24);
      if (hi === 0x177245 && lo === 0x385090) { bits(16); bits(16); align(); break; } // จบสตรีม
      if (hi !== 0x314159 || lo !== 0x265359) throw new Error('bzip2 block magic ไม่ถูกต้อง');
      bits(16); bits(16); // block CRC
      if (bit()) throw new Error('bzip2 แบบ randomised ไม่รองรับ');
      const origPtr = bits(24);

      const used = bits(16), seqToUnseq = [];
      for (let i = 0; i < 16; i++) if (used & (0x8000 >> i)) { const m = bits(16); for (let j = 0; j < 16; j++) if (m & (0x8000 >> j)) seqToUnseq.push(i * 16 + j); }
      const nInUse = seqToUnseq.length; if (!nInUse) throw new Error('bzip2 ไม่มีสัญลักษณ์');
      const alpha = nInUse + 2, eob = nInUse + 1;
      const nGroups = bits(3); if (nGroups < 2 || nGroups > 6) throw new Error('bzip2 nGroups ไม่ถูกต้อง');
      const nSel = bits(15); if (!nSel) throw new Error('bzip2 ไม่มี selector');
      const order = [...Array(nGroups).keys()], selectors = new Uint8Array(nSel);
      for (let i = 0; i < nSel; i++) {
        let j = 0; while (bit()) { if (++j >= nGroups) throw new Error('bzip2 selector ไม่ถูกต้อง'); }
        const v = order[j]; order.splice(j, 1); order.unshift(v); selectors[i] = v;
      }
      const tables = [];
      for (let t = 0; t < nGroups; t++) {
        let cur = bits(5); const len = new Array(alpha);
        for (let i = 0; i < alpha; i++) {
          for (;;) { if (cur < 1 || cur > 20) throw new Error('bzip2 code length ไม่ถูกต้อง'); if (!bit()) break; cur += bit() ? -1 : 1; }
          len[i] = cur;
        }
        let minL = 32, maxL = 0; for (const l of len) { if (l < minL) minL = l; if (l > maxL) maxL = l; }
        const count = new Uint32Array(maxL + 2), perm = [];
        for (let l = minL; l <= maxL; l++) for (let i = 0; i < alpha; i++) if (len[i] === l) { perm.push(i); count[l]++; }
        const first = new Int32Array(maxL + 2), offset = new Int32Array(maxL + 2);
        let code = 0, idx = 0;
        for (let l = 1; l <= maxL; l++) { first[l] = code; offset[l] = idx; code += count[l]; idx += count[l]; code <<= 1; }
        tables.push({ maxL, count, first, offset, perm });
      }

      const counts = new Uint32Array(256), mtf = Uint8Array.from({ length: nInUse }, (_, i) => i);
      let n = 0, runLen = 0, runPos = 1, gp = 0, gi = 0, tab = null;
      const flush = () => {
        if (!runLen) return;
        const b = seqToUnseq[mtf[0]];
        if (n + runLen > maxBlock) throw new Error('bzip2 block ใหญ่เกินกำหนด');
        counts[b] += runLen; while (runLen--) tt[n++] = b;
        runLen = 0; runPos = 1;
      };
      for (;;) {
        if (gp === 0) { if (gi >= nSel) throw new Error(TRUNC); tab = tables[selectors[gi++]]; gp = 50; }
        gp--;
        let code = 0, sym = -1;
        for (let l = 1; l <= tab.maxL; l++) {
          code = (code << 1) | bit();
          const d = code - tab.first[l];
          if (tab.count[l] && d >= 0 && d < tab.count[l]) { sym = tab.perm[tab.offset[l] + d]; break; }
        }
        if (sym < 0) throw new Error('bzip2 Huffman code เสียหาย');
        if (sym <= 1) { if (runLen > maxBlock) throw new Error('bzip2 run ใหญ่เกินกำหนด'); runLen += (sym + 1) * runPos; runPos <<= 1; continue; }
        flush();
        if (sym === eob) break;
        const k = sym - 1, v = mtf[k]; mtf.copyWithin(1, 0, k); mtf[0] = v;
        if (n >= maxBlock) throw new Error('bzip2 block ใหญ่เกินกำหนด');
        const b = seqToUnseq[v]; tt[n++] = b; counts[b]++;
      }
      if (origPtr >= n) throw new Error('bzip2 origPtr ไม่ถูกต้อง');

      // inverse BWT
      const cf = new Uint32Array(256); let sum = 0;
      for (let i = 0; i < 256; i++) { cf[i] = sum; sum += counts[i]; }
      for (let i = 0; i < n; i++) { const b = tt[i] & 0xff; tt[cf[b]++] |= i << 8; }
      let tp = tt[origPtr] >>> 8, prev = -1, run = 0;
      for (let i = 0; i < n; i++) {
        tp = tt[tp]; const ch = tp & 0xff; tp >>>= 8;
        if (run === 4) { // ไบต์นี้คือจำนวนซ้ำเพิ่ม (RLE ชั้นแรกของ bzip2)
          sink.ensure(ch); sink.buf.fill(prev, sink.n, sink.n + ch); sink.n += ch; run = 0; prev = -1; continue;
        }
        if (ch === prev) run++; else { run = 1; prev = ch; }
        sink.ensure(1); sink.buf[sink.n++] = ch;
      }
    }
  }
  if (!streams) throw new Error('ไม่ใช่ข้อมูล bzip2');
  return sink.result();
}

// ---------- LZMA / LZMA2 ----------
// makeLzma(out): ตัวถอดแบบมีสถานะ เขียนลง out ตรง ๆ (out ทำหน้าที่เป็น dictionary ด้วย)
// LZMA2 เรียก run() หลายรอบโดยคงสถานะ/probs ไว้ตามบิตควบคุมของแต่ละ chunk
export function makeLzma(out) {
  let lc = 0, lp = 0, pb = 0, lit, ip = 0, src, range = 0, code = 0;
  let pos = 0, base = 0, state = 0, rep0 = 0, rep1 = 0, rep2 = 0, rep3 = 0, reported = 0;
  const P = (n) => new Uint16Array(n).fill(1024);
  const isMatch = P(192), isRep = P(12), isRepG0 = P(12), isRepG1 = P(12), isRepG2 = P(12), isRep0Long = P(192);
  const posSlot = P(256), posSpec = P(115), alignP = P(16), lenC = P(130 + 128 + 256), repLenC = P(130 + 128 + 256);
  const nextByte = () => { if (ip >= src.length) throw new Error(TRUNC); return src[ip++]; };
  const norm = () => { if (range < 0x1000000) { range = (range << 8) >>> 0; code = ((code << 8) | nextByte()) >>> 0; } };
  const bit = (probs, i) => {
    const p = probs[i], bound = (range >>> 11) * p;
    let b;
    if (code < bound) { range = bound; probs[i] = p + ((2048 - p) >> 5); b = 0; }
    else { range -= bound; code -= bound; probs[i] = p - (p >> 5); b = 1; }
    norm(); return b;
  };
  const tree = (probs, off, nb) => { let m = 1; for (let i = 0; i < nb; i++) m = (m << 1) | bit(probs, off + m); return m - (1 << nb); };
  const rtree = (probs, off, nb) => { let m = 1, s = 0; for (let i = 0; i < nb; i++) { const b = bit(probs, off + m); m = (m << 1) | b; s |= b << i; } return s; };
  const decLen = (p, ps) => {
    if (!bit(p, 0)) return tree(p, 2 + (ps << 3), 3);
    if (!bit(p, 1)) return 8 + tree(p, 130 + (ps << 3), 3);
    return 16 + tree(p, 258, 8);
  };
  const L = {
    get pos() { return pos; }, set pos(v) { pos = v; },
    setProps(d) {
      if (d >= 225) throw new Error('LZMA props ไม่ถูกต้อง');
      lc = d % 9; d = (d / 9) | 0; lp = d % 5; pb = (d / 5) | 0;
      if (lc + lp > 4 && lc + lp > 12) throw new Error('LZMA props ไม่ถูกต้อง');
      lit = new Uint16Array(0x300 << (lc + lp));
    },
    resetState() {
      for (const a of [isMatch, isRep, isRepG0, isRepG1, isRepG2, isRep0Long, posSlot, posSpec, alignP, lenC, repLenC, lit]) a.fill(1024);
      state = 0; rep0 = rep1 = rep2 = rep3 = 0;
    },
    resetDict() { base = pos; },
    // ถอด chunk หนึ่ง (range coder เริ่มใหม่ทุก chunk) จน pos ถึง outEnd หรือเจอ end marker
    run(data, outEnd) {
      src = data; ip = 0; range = 0xffffffff; code = 0;
      if (outEnd > out.length) throw new Error(TOO_BIG);
      if (nextByte() !== 0) throw new Error('LZMA stream เสียหาย');
      for (let i = 0; i < 4; i++) code = ((code << 8) | nextByte()) >>> 0;
      const pbMask = (1 << pb) - 1, lpMask = (1 << lp) - 1;
      while (pos < outEnd) {
        if (pos - reported > 1048576) { reported = pos; hooks.progress?.(pos, out.length); }
        const rp = pos - base, ps = rp & pbMask;
        if (!bit(isMatch, (state << 4) + ps)) {
          const prevB = rp ? out[pos - 1] : 0;
          const off = 0x300 * (((rp & lpMask) << lc) + (prevB >> (8 - lc)));
          let sym = 1;
          if (state >= 7) {
            let mb = out[pos - rep0 - 1];
            do {
              const m = (mb >> 7) & 1; mb <<= 1;
              const b = bit(lit, off + ((1 + m) << 8) + sym); sym = (sym << 1) | b;
              if (m !== b) break;
            } while (sym < 0x100);
          }
          while (sym < 0x100) sym = (sym << 1) | bit(lit, off + sym);
          out[pos++] = sym & 0xff;
          state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
          continue;
        }
        let len;
        if (!bit(isRep, state)) {
          rep3 = rep2; rep2 = rep1; rep1 = rep0;
          len = decLen(lenC, ps);
          state = state < 7 ? 7 : 10;
          const slot = tree(posSlot, (len < 4 ? len : 3) << 6, 6);
          let dist;
          if (slot < 4) dist = slot;
          else {
            const nd = (slot >> 1) - 1;
            dist = (2 | (slot & 1)) * 2 ** nd;
            if (slot < 14) dist += rtree(posSpec, dist - slot, nd);
            else {
              let direct = 0;
              for (let i = 0; i < nd - 4; i++) {
                range >>>= 1;
                let b = 0; if (code >= range) { code -= range; b = 1; }
                norm(); direct = direct * 2 + b;
              }
              dist += direct * 16 + rtree(alignP, 0, 4);
            }
          }
          if (dist === 0xffffffff) break; // end marker
          rep0 = dist;
        } else {
          if (rp === 0) throw new Error('LZMA stream เสียหาย');
          if (!bit(isRepG0, state)) {
            if (!bit(isRep0Long, (state << 4) + ps)) { state = state < 7 ? 9 : 11; out[pos] = out[pos - rep0 - 1]; pos++; continue; }
          } else {
            let dist;
            if (!bit(isRepG1, state)) dist = rep1;
            else { if (!bit(isRepG2, state)) dist = rep2; else { dist = rep3; rep3 = rep2; } rep2 = rep1; }
            rep1 = rep0; rep0 = dist;
          }
          len = decLen(repLenC, ps);
          state = state < 7 ? 8 : 11;
        }
        len += 2;
        if (rep0 >= rp) throw new Error('LZMA distance เกินตำแหน่งปัจจุบัน');
        const end = Math.min(pos + len, outEnd);
        while (pos < end) { out[pos] = out[pos - rep0 - 1]; pos++; }
      }
    },
  };
  return L;
}

// LZMA เดี่ยว: propsByte = ไบต์ lc/lp/pb ; src เริ่มที่ range coder ; outSize ทราบล่วงหน้า (ZIP/7z ระบุให้)
export function lzmaDecode(src, propsByte, outSize, cap) {
  if (outSize > cap) throw new Error(TOO_BIG);
  const out = new Uint8Array(outSize), L = makeLzma(out);
  L.setProps(propsByte); L.resetState(); L.run(src, outSize);
  return L.pos === outSize ? out : out.subarray(0, L.pos);
}

// LZMA2 (ใช้ใน 7z/xz): chunk ต่อ chunk มีบิตควบคุมว่าจะรีเซ็ต dictionary/state/props หรือไม่
export function lzma2Decode(src, outSize, cap) {
  if (outSize > cap) throw new Error(TOO_BIG);
  const out = new Uint8Array(outSize), L = makeLzma(out);
  let p = 0;
  while (p < src.length) {
    const c = src[p++];
    if (c === 0) break;
    if (c < 0x80) {
      if (c > 2) throw new Error('LZMA2 control ไม่ถูกต้อง');
      if (c === 1) L.resetDict();
      const size = ((src[p] << 8) | src[p + 1]) + 1; p += 2;
      if (p + size > src.length || L.pos + size > outSize) throw new Error(TRUNC);
      out.set(src.subarray(p, p + size), L.pos); L.pos += size; p += size;
    } else {
      const mode = (c >> 5) & 3;
      const unp = (((c & 0x1f) << 16) | (src[p] << 8) | src[p + 1]) + 1, pk = ((src[p + 2] << 8) | src[p + 3]) + 1; p += 4;
      if (mode === 3) L.resetDict();
      if (mode >= 2) L.setProps(src[p++]);
      if (mode >= 1) L.resetState();
      if (p + pk > src.length) throw new Error(TRUNC);
      L.run(src.subarray(p, p + pk), Math.min(L.pos + unp, outSize)); p += pk;
    }
  }
  return L.pos === outSize ? out : out.subarray(0, L.pos);
}
