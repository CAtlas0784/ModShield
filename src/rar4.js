// RAR 2.9/3.x/4.x (UNP_VER 29/36): LZ + Huffman + ตัวกรองมาตรฐานของ VM ที่ผ่านการทดสอบแล้ว (E8, E8E9, Delta)
// ไม่รองรับ: PPMd (บล็อกที่ encoder เลือกใช้กับข้อความ), ไฟล์ใส่รหัสผ่าน, ตัวกรอง RGB/Audio/Itanium และ VM code แบบกำหนดเอง
import { ZIP_LIMITS } from './zip.js';
import { makeTable } from './rar.js';

const TRUNC = 'ข้อมูลถูกตัดท้ายหรือเสียหาย', TOO_BIG = 'ขนาดหลังแตกเกินเพดาน';
const NC = 299, DC = 60, LDC = 17, RC = 28, BC = 20, HT = NC + DC + LDC + RC;
const LBASE = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224];
const LBITS = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5];
const SDBASE = [0, 4, 8, 16, 32, 64, 128, 192], SDBITS = [2, 2, 3, 4, 5, 6, 6, 6];
const DBITS = [], DBASE = [];
{ // บิต 0 x4, แล้วบิต 1..15 อย่างละ 2, 16 x14, 18 x12 (รวม 60 slot)
  const bitsList = [0, 0, 0, 0]; for (let b = 1; b <= 15; b++) bitsList.push(b, b); while (bitsList.length < 48) bitsList.push(16); while (bitsList.length < 60) bitsList.push(18);
  let d = 0; for (const b of bitsList) { DBASE.push(d); DBITS.push(b); d += 2 ** b; } }

const crcT = new Uint32Array(256).map((_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc32 = (u) => { let c = 0xffffffff; for (const b of u) c = crcT[(c ^ b) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
// ลายนิ้วมือ (ความยาว, crc) ของ VM code มาตรฐานที่ WinRAR สร้าง
const STD = { '53:ad576887': 'e8', '57:3cd7e57e': 'e8e9', '120:3769893f': 'itanium', '29:0e06077d': 'delta', '149:1c2c5dc8': 'rgb', '216:bc85e701': 'audio' };

class State {
  constructor() { this.reset(); }
  reset() { this.win = new Uint8Array(0); this.pos = 0; this.oldDist = [0, 0, 0, 0]; this.lastLen = 0; this.old = new Uint8Array(HT); this.tables = null; this.prevLow = 0; this.lowRep = 0; this.defs = []; this.oldLen = []; this.lastFilter = 0; }
  ensure(extra, cap) {
    if (this.pos + extra > cap) throw new Error(TOO_BIG);
    if (this.pos + extra > this.win.length) { const w = new Uint8Array(Math.min(cap, Math.max(this.pos + extra, this.win.length * 2))); w.set(this.win.subarray(0, this.pos)); this.win = w; }
  }
}
export class Unsupported extends Error {}

function unpack(st, src, unpSize, cap, fresh) {
  st.ensure(unpSize, cap);
  const win = st.win, end = st.pos + unpSize, filters = [];
  let bp = 0;
  const peek = (n) => { const b = bp >> 3; return (((((src[b] << 24) | (src[b + 1] << 16) | (src[b + 2] << 8) | src[b + 3]) << (bp & 7)) >>> 0) >>> (32 - n)); };
  const bits = (n) => { if (!n) return 0; const v = peek(n); bp += n; return v; };
  const dec = (t) => {
    const v = peek(15);
    for (let l = 1; l <= 15; l++) { const c = t.count[l]; if (c) { const d = (v >>> (15 - l)) - t.first[l]; if (d >= 0 && d < c) { bp += l; return t.sorted[t.offset[l] + d]; } } }
    throw new Error('RAR Huffman code เสียหาย');
  };
  const readTables = () => {
    bp = (bp + 7) & ~7;
    const f = peek(16);
    if (f & 0x8000) throw new Unsupported('บล็อกบีบอัดแบบ PPMd ยังไม่รองรับ');
    if (!(f & 0x4000)) st.old.fill(0);
    bp += 2; st.prevLow = 0; st.lowRep = 0;
    const bl = new Uint8Array(BC);
    for (let i = 0; i < BC; i++) {
      const len = bits(4);
      if (len === 15) { const z = bits(4); if (z === 0) bl[i] = 15; else { let k = z + 2; while (k-- > 0 && i < BC) bl[i++] = 0; i--; } } else bl[i] = len;
    }
    const bd = makeTable(bl, 0, BC), t = new Uint8Array(HT);
    for (let i = 0; i < HT;) {
      const s = dec(bd);
      if (s < 16) { t[i] = (s + st.old[i]) & 15; i++; }
      else if (s < 18) { let n = s === 16 ? bits(3) + 3 : bits(7) + 11; if (!i) throw new Error('RAR table เสียหาย'); while (n-- > 0 && i < HT) { t[i] = t[i - 1]; i++; } }
      else { let n = s === 18 ? bits(3) + 3 : bits(7) + 11; while (n-- > 0 && i < HT) t[i++] = 0; }
    }
    st.old = t;
    st.tables = { ld: makeTable(t, 0, NC), dd: makeTable(t, NC, DC), ldd: makeTable(t, NC + DC, LDC), rd: makeTable(t, NC + DC + LDC, RC) };
  };
  const copy = (len, dist) => {
    if (dist > st.pos || dist === 0) throw new Error('RAR distance ไม่ถูกต้อง');
    const stop = Math.min(st.pos + len, end);
    for (let p = st.pos; p < stop; p++) win[p] = win[p - dist];
    st.pos = stop;
  };
  const push = (d) => { st.oldDist.unshift(d); st.oldDist.length = 4; };

  // ---- VM code (ตัวกรอง) ----
  const vmRead = (b) => { // ReadData ของ RarVM บนบิตสตรีม b
    const d = b.peek(16);
    switch (d & 0xc000) {
      case 0: b.bp += 6; return (d >> 10) & 15;
      case 0x4000: if ((d & 0x3c00) === 0) { b.bp += 14; return (0xffffff00 | ((d >> 2) & 255)) >>> 0; } b.bp += 10; return (d >> 6) & 255;
      case 0x8000: b.bp += 2; { const v = b.peek(16); b.bp += 16; return v; }
      default: { b.bp += 2; const hi = b.peek(16); b.bp += 16; const lo = b.peek(16); b.bp += 16; return ((hi << 16) | lo) >>> 0; }
    }
  };
  const readVM = () => {
    const first = bits(8); let len = (first & 7) + 1;
    if (len === 7) len = bits(8) + 7; else if (len === 8) len = bits(16);
    if (!len) throw new Error('VM code เสียหาย');
    const code = new Uint8Array(len); for (let i = 0; i < len; i++) code[i] = bits(8);
    const b = { bp: 0, peek(n) { const p = this.bp >> 3; return ((((code[p] << 24) | (code[p + 1] << 16) | (code[p + 2] << 8) | code[p + 3]) << (this.bp & 7)) >>> 0) >>> (32 - n); } };
    let fp;
    if (first & 0x80) { fp = vmRead(b); if (fp === 0) { st.defs = []; st.oldLen = []; } else fp--; } else fp = st.lastFilter;
    if (fp > st.defs.length || fp > st.oldLen.length) throw new Error('VM filter เสียหาย');
    st.lastFilter = fp;
    const isNew = fp === st.defs.length;
    if (isNew) { st.defs.push({ type: null }); st.oldLen.push(0); }
    let bs = vmRead(b); if (first & 0x40) bs += 258;
    const length = first & 0x20 ? vmRead(b) : st.oldLen[fp];
    st.oldLen[fp] = length;
    const r = [0, 0, 0, 0, length, 0, 0];
    if (first & 0x10) { const m = b.peek(7); b.bp += 7; for (let i = 0; i < 7; i++) if (m & (1 << i)) r[i] = vmRead(b); }
    if (isNew) {
      const size = vmRead(b); if (!size || size >= 0x10000) throw new Error('VM code เสียหาย');
      const vm = new Uint8Array(size); for (let i = 0; i < size; i++) { vm[i] = b.peek(8); b.bp += 8; }
      let x = 0; for (const v of vm) x ^= v;
      st.defs[fp].type = x === 0 ? (STD[`${size}:${crc32(vm).toString(16).padStart(8, '0')}`] || 'custom') : 'custom';
    }
    filters.push({ start: st.pos + bs, length, type: st.defs[fp].type, r });
  };

  if (fresh || !st.tables) { bp = 0; readTables(); }
  while (st.pos < end) {
    const T = st.tables, n = dec(T.ld);
    if (n < 256) { win[st.pos++] = n; continue; }
    if (n >= 271) {
      const k = n - 271; let len = LBASE[k] + 3 + bits(LBITS[k]);
      const ds = dec(T.dd); let dist = DBASE[ds] + 1; const nb = DBITS[ds];
      if (nb > 0) {
        if (ds > 9) {
          if (nb > 4) dist += bits(nb - 4) * 16;
          if (st.lowRep > 0) { st.lowRep--; dist += st.prevLow; }
          else { const low = dec(T.ldd); if (low === 16) { st.lowRep = 15; dist += st.prevLow; } else { dist += low; st.prevLow = low; } }
        } else dist += bits(nb);
      }
      if (dist >= 0x2000) { len++; if (dist >= 0x40000) len++; }
      push(dist); st.lastLen = len; copy(len, dist); continue;
    }
    if (n === 256) { // จบบล็อก: 1 = ตารางใหม่ ; 0x = ไฟล์จบ (+ ตารางใหม่ถ้าบิตถัดไปเป็น 1)
      const f = peek(2);
      if (f & 2) { bp += 1; readTables(); continue; }
      bp += 2; if (f & 1) { readTables(); }
      break;
    }
    if (n === 257) { readVM(); continue; }
    if (n === 258) { if (st.lastLen) copy(st.lastLen, st.oldDist[0]); continue; }
    if (n < 263) {
      const k = n - 259, dist = st.oldDist[k]; st.oldDist.splice(k, 1); st.oldDist.unshift(dist);
      const li = dec(T.rd), len = LBASE[li] + 2 + bits(LBITS[li]); st.lastLen = len; copy(len, dist); continue;
    }
    const k = n - 263, dist = SDBASE[k] + 1 + bits(SDBITS[k]); push(dist); st.lastLen = 2; copy(2, dist);
  }
  if (st.pos < end) throw new Error(TRUNC);
  return filters;
}

function applyFilters(data, base, filters) {
  for (const f of filters) {
    const s = f.start - base; if (s < 0 || s + f.length > data.length || f.length < 4) continue;
    const blk = data.subarray(s, s + f.length), n = blk.length, r = f.r;
    if (f.type === 'e8' || f.type === 'e8e9') {
      const cmp = f.type === 'e8e9' ? 0xe9 : 0xe8, FS = 0x1000000;
      for (let i = 0; i < n - 4;) {
        const b = blk[i++];
        if (b === 0xe8 || b === cmp) {
          const off = i + s, addr = (blk[i] | (blk[i + 1] << 8) | (blk[i + 2] << 16) | (blk[i + 3] << 24)) >>> 0; let v = null;
          if (addr & 0x80000000) { if (((addr + off) & 0x80000000) === 0) v = addr + FS; } else if (((addr - FS) & 0x80000000) !== 0) v = addr - off;
          if (v !== null) { v >>>= 0; blk[i] = v & 255; blk[i + 1] = (v >>> 8) & 255; blk[i + 2] = (v >>> 16) & 255; blk[i + 3] = (v >>> 24) & 255; }
          i += 4;
        }
      }
    } else if (f.type === 'delta') {
      const ch = r[0], src = blk.slice(); let sp = 0;
      for (let c = 0; c < ch; c++) { let prev = 0; for (let d = c; d < n; d += ch) { prev = (prev - src[sp++]) & 255; blk[d] = prev; } }
    } else throw new Unsupported(`ตัวกรอง VM แบบ ${f.type} ยังไม่รองรับ`);
  }
}

// ---------- header ----------
function name4(raw, unicode) {
  const z = raw.indexOf(0);
  if (!unicode || z < 0) return new TextDecoder('utf-8').decode(z < 0 ? raw : raw.subarray(0, z));
  const nm = raw.subarray(0, z), enc = raw.subarray(z + 1); const out = []; let ep = 0, dp = 0, hi = enc[ep++], flags = 0, fb = 0;
  while (ep < enc.length) {
    if (!fb) { flags = enc[ep++]; fb = 8; }
    switch (flags >> 6) {
      case 0: out[dp++] = enc[ep++]; break;
      case 1: out[dp++] = enc[ep++] + (hi << 8); break;
      case 2: out[dp++] = enc[ep] + (enc[ep + 1] << 8); ep += 2; break;
      default: { let len = enc[ep++]; if (len & 0x80) { const cor = enc[ep++]; for (len = (len & 0x7f) + 2; len > 0; len--, dp++) out[dp] = ((nm[dp] + cor) & 255) + (hi << 8); } else for (len += 2; len > 0; len--, dp++) out[dp] = nm[dp]; }
    }
    flags = (flags << 2) & 255; fb -= 2;
  }
  return String.fromCharCode(...out);
}

export async function readRar4(blob, limits = ZIP_LIMITS) {
  const files = []; let pos = 7, volume = false;
  while (pos + 7 <= blob.size) {
    const h = new Uint8Array(await blob.slice(pos, pos + 7).arrayBuffer()), dv = new DataView(h.buffer);
    const type = h[2], flags = dv.getUint16(3, true), hsize = dv.getUint16(5, true);
    if (hsize < 7 || pos + hsize > blob.size) throw new Error('RAR ถูกตัดท้าย (ดาวน์โหลดไม่ครบ?)');
    let add = 0;
    if (type === 0x73) { if (flags & 0x80) throw new Error('ไฟล์ RAR เข้ารหัส header (ต้องใช้รหัสผ่าน)'); if (flags & 1) volume = true; }
    else if (type === 0x74) {
      const b = new Uint8Array(await blob.slice(pos, pos + hsize).arrayBuffer()), v = new DataView(b.buffer);
      let pack = v.getUint32(7, true), unp = v.getUint32(11, true), o = 32;
      if (flags & 0x100) { pack += v.getUint32(32, true) * 2 ** 32; unp += v.getUint32(36, true) * 2 ** 32; o = 40; }
      const nl = v.getUint16(26, true), name = name4(b.subarray(o, o + nl), !!(flags & 0x200)).replace(/\\/g, '/');
      files.push({ name, dir: (flags & 0xe0) === 0xe0, unp, pack, solid: !!(flags & 0x10), encrypted: !!(flags & 4), ver: b[24], method: b[25], dataStart: pos + hsize });
      add = pack;
    }
    if (type !== 0x74 && (flags & 0x8000)) { const a = new Uint8Array(await blob.slice(pos + 7, pos + 11).arrayBuffer()); add = new DataView(a.buffer).getUint32(0, true); }
    if (type === 0x7b) break;
    pos += hsize + add;
  }
  if (volume) throw new Error('RAR หลาย volume ยังไม่รองรับ (รวมไฟล์ให้ครบก่อน)');
  const entries = [], skipped = [], filtered = new Map(), st = new State(), list = files.filter((f) => !f.dir);
  const extOf = (p) => (/\.[^./]+$/.exec(p)?.[0] || '(ไม่มีนามสกุล)').toLowerCase();
  let budget = limits.maxTotalBytes;
  for (let i = 0; i < list.length; i++) {
    limits.progress?.(i / list.length);
    const f = list[i], path = f.name, skip = (r) => skipped.push({ path, reason: r });
    const wanted = !limits.select || limits.select(path, f.unp, list.length), nextNeeds = list[i + 1]?.solid && list[i + 1].method !== 0x30;
    if (!wanted && !nextNeeds) { filtered.set(extOf(path), (filtered.get(extOf(path)) || 0) + 1); if (!f.solid) st.reset(); continue; }
    if (wanted && entries.length >= limits.maxEntries) { skip('เกินจำนวนไฟล์ที่ตรวจต่อครั้ง'); continue; }
    if (f.encrypted) { skip('ไฟล์ถูกเข้ารหัส (ต้องใช้รหัสผ่าน)'); continue; }
    if (f.unp > limits.maxEntryBytes) { skip(`ไฟล์ใหญ่เกินเพดาน (${(f.unp / 1048576).toFixed(0)} MB)`); continue; }
    try {
      const packed = new Uint8Array(await blob.slice(f.dataStart, f.dataStart + f.pack).arrayBuffer()); let data;
      if (f.method === 0x30) data = packed.subarray(0, f.unp);
      else {
        if (f.ver !== 29 && f.ver !== 36 && f.ver !== 30) throw new Unsupported(`RAR เวอร์ชันบีบอัด ${f.ver} (เก่ามาก) ยังไม่รองรับ`);
        if (!f.solid) st.reset();
        const base = st.pos, filters = unpack(st, packed, f.unp, limits.maxTotalBytes, !f.solid);
        data = st.win.subarray(base, base + f.unp);
        if (filters.length && wanted) { data = data.slice(); applyFilters(data, base, filters); }
      }
      if (wanted) { if (data.length > budget) { skip('ขนาดรวมเกินเพดาน'); continue; } budget -= data.length; entries.push({ path, file: new File([data.slice()], path.split('/').pop()) }); }
    } catch (e) { skip(e.message); st.reset(); }
  }
  return { entries, skipped, filtered };
}
