// อ่านไฟล์ RAR ในเบราว์เซอร์ (เขียนตัวถอดเอง): RAR5 เต็มรูปแบบ (LZ + Huffman + filters + solid)
// ไม่รองรับ: ไฟล์ใส่รหัสผ่าน, หลาย volume
import { ZIP_LIMITS } from './zip.js';

const TRUNC = 'ข้อมูลถูกตัดท้ายหรือเสียหาย';
const TOO_BIG = 'ขนาดหลังแตกเกินเพดาน';

export const rarVersion = async (blob) => {
  const u = new Uint8Array(await blob.slice(0, 8).arrayBuffer());
  const ok = u[0] === 0x52 && u[1] === 0x61 && u[2] === 0x72 && u[3] === 0x21 && u[4] === 0x1a && u[5] === 0x07;
  return ok ? (u[6] === 1 ? 5 : u[6] === 0 ? 4 : 0) : 0;
};

// ---------- Huffman แบบ canonical (MSB-first, ยาวสุด 15 บิต) ----------
export function makeTable(lens, from, n) {
  const count = new Uint16Array(17), offset = new Uint16Array(17), first = new Int32Array(17), sorted = new Uint16Array(n);
  for (let i = 0; i < n; i++) count[lens[from + i]]++;
  count[0] = 0;
  let code = 0, idx = 0;
  for (let l = 1; l <= 15; l++) { first[l] = code; offset[l] = idx; code = (code + count[l]) << 1; idx += count[l]; }
  const pos = offset.slice();
  for (let i = 0; i < n; i++) if (lens[from + i]) sorted[pos[lens[from + i]]++] = i;
  return { count, first, offset, sorted };
}

// ---------- RAR5 LZ ----------
const NC = 306, DC = 64, LDC = 16, RC = 44, BC = 20;

class Rar5State {
  constructor() { this.reset(); }
  reset() { this.win = new Uint8Array(0); this.pos = 0; this.oldDist = [0, 0, 0, 0]; this.lastLen = 0; this.tables = null; }
  ensure(extra, cap) {
    if (this.pos + extra > cap) throw new Error(TOO_BIG);
    if (this.pos + extra > this.win.length) {
      const w = new Uint8Array(Math.min(cap, Math.max(this.pos + extra, this.win.length * 2)));
      w.set(this.win.subarray(0, this.pos)); this.win = w;
    }
  }
}

// ถอดข้อมูลของไฟล์หนึ่งต่อท้าย st.win ; คืน filters ที่พบ (พิกัดสัมบูรณ์ใน st.win)
function unpack5(st, src, unpSize, cap) {
  st.ensure(unpSize, cap);
  const win = st.win, end = st.pos + unpSize, filters = [];
  let bp = 0, blockEnd = 0, last = false;
  const peek = (n) => { const b = bp >> 3; return (((((src[b] << 24) | (src[b + 1] << 16) | (src[b + 2] << 8) | src[b + 3]) << (bp & 7)) >>> 0) >>> (32 - n)); };
  const bits = (n) => { if (!n) return 0; const v = peek(n); bp += n; return v; };
  const dec = (t) => {
    const v = peek(15);
    for (let l = 1; l <= 15; l++) {
      const c = t.count[l];
      if (c) { const d = (v >>> (15 - l)) - t.first[l]; if (d >= 0 && d < c) { bp += l; return t.sorted[t.offset[l] + d]; } }
    }
    throw new Error('RAR Huffman code เสียหาย');
  };
  const header = () => {
    bp = (bp + 7) & ~7;
    const flags = bits(8), sum = bits(8), nb = ((flags >> 3) & 3) + 1;
    if (nb === 4) throw new Error('RAR block header เสียหาย');
    let size = 0; for (let i = 0; i < nb; i++) size += bits(8) * 2 ** (8 * i);
    if (((0x5a ^ flags ^ size ^ (size >> 8) ^ (size >> 16)) & 255) !== sum) throw new Error('RAR block checksum ไม่ตรง');
    if (!size) throw new Error('RAR block ว่าง');
    blockEnd = bp + (size - 1) * 8 + (flags & 7) + 1; last = !!(flags & 0x40);
    if (blockEnd > src.length * 8) throw new Error(TRUNC);
    if (flags & 0x80) readTables();
    else if (!st.tables) throw new Error('RAR ไม่มี Huffman table');
  };
  const readTables = () => {
    const bl = new Uint8Array(BC);
    for (let i = 0; i < BC; i++) {
      const len = bits(4);
      if (len === 15) { const z = bits(4); if (z === 0) bl[i] = 15; else { let k = z + 2; while (k-- > 0 && i < BC) bl[i++] = 0; i--; } } else bl[i] = len;
    }
    const bd = makeTable(bl, 0, BC), total = NC + DC + LDC + RC, t = new Uint8Array(total);
    for (let i = 0; i < total;) {
      const s = dec(bd);
      if (s < 16) t[i++] = s;
      else if (s < 18) { let n = s === 16 ? bits(3) + 3 : bits(7) + 11; if (!i) throw new Error('RAR table เสียหาย'); while (n-- > 0 && i < total) { t[i] = t[i - 1]; i++; } }
      else { let n = s === 18 ? bits(3) + 3 : bits(7) + 11; while (n-- > 0 && i < total) t[i++] = 0; }
    }
    st.tables = { ld: makeTable(t, 0, NC), dd: makeTable(t, NC, DC), ldd: makeTable(t, NC + DC, LDC), rd: makeTable(t, NC + DC + LDC, RC) };
  };
  const slotLen = (slot) => {
    if (slot < 8) return 2 + slot;
    const lb = (slot >> 2) - 1;
    return 2 + ((4 | (slot & 3)) << lb) + bits(lb);
  };
  const filterData = () => { const n = bits(2) + 1; let v = 0; for (let i = 0; i < n; i++) v += bits(8) * 2 ** (8 * i); return v; };
  const copy = (len, dist) => {
    if (dist > st.pos || dist === 0) throw new Error('RAR distance ไม่ถูกต้อง');
    const stop = Math.min(st.pos + len, end);
    for (let p = st.pos; p < stop; p++) win[p] = win[p - dist];
    st.pos = stop;
  };

  while (st.pos < end) {
    if (bp >= blockEnd) { if (last) break; header(); continue; }
    const T = st.tables, sym = dec(T.ld);
    if (sym < 256) { win[st.pos++] = sym; continue; }
    if (sym >= 262) {
      let len = slotLen(sym - 262), dist = 1;
      const slot = dec(T.dd);
      if (slot < 4) dist += slot;
      else {
        const db = (slot >> 1) - 1; dist += (2 | (slot & 1)) * 2 ** db;
        if (db >= 4) { if (db > 4) dist += bits(db - 4) * 16; dist += dec(T.ldd); } else dist += bits(db);
      }
      if (dist > 0x100) { len++; if (dist > 0x2000) { len++; if (dist > 0x40000) len++; } }
      st.oldDist.unshift(dist); st.oldDist.length = 4; st.lastLen = len; copy(len, dist);
    } else if (sym === 256) {
      const start = filterData(), length = filterData(), type = bits(3); let ch = 0;
      if (type === 0) ch = bits(5) + 1;
      filters.push({ start: st.pos + start, length, type, ch });
    } else if (sym === 257) { if (st.lastLen) copy(st.lastLen, st.oldDist[0]); }
    else {
      const k = sym - 258, dist = st.oldDist[k]; st.oldDist.splice(k, 1); st.oldDist.unshift(dist);
      const len = slotLen(dec(T.rd)); st.lastLen = len; copy(len, dist);
    }
  }
  return filters;
}

// ใช้ filter กับสำเนาข้อมูลของไฟล์ (หน้าต่างเดิมต้องคงสภาพไม่ถูกกรอง เพราะ solid อาจอ้างอิง)
function applyFilters(data, base, filters) {
  for (const f of filters) {
    const s = f.start - base; if (s < 0 || s + f.length > data.length) continue;
    const blk = data.subarray(s, s + f.length), n = blk.length;
    if (f.type === 1 || f.type === 2) { // E8 / E8E9
      const cmp = f.type === 2 ? 0xe9 : 0xe8, FS = 0x1000000;
      for (let i = 0; i + 4 < n;) {
        const b = blk[i++];
        if (b === 0xe8 || b === cmp) {
          const off = (i + s) % FS, addr = (blk[i] | (blk[i + 1] << 8) | (blk[i + 2] << 16) | (blk[i + 3] << 24)) >>> 0;
          let v = null;
          if (addr & 0x80000000) { if (((addr + off) & 0x80000000) === 0) v = addr + FS; }
          else if (((addr - FS) & 0x80000000) !== 0) v = addr - off;
          if (v !== null) { v >>>= 0; blk[i] = v & 255; blk[i + 1] = (v >>> 8) & 255; blk[i + 2] = (v >>> 16) & 255; blk[i + 3] = (v >>> 24) & 255; }
          i += 4;
        }
      }
    } else if (f.type === 3) { // ARM
      for (let i = 0; i + 3 < n; i += 4) if (blk[i + 3] === 0xeb) {
        let o = blk[i] + blk[i + 1] * 256 + blk[i + 2] * 65536; o = (o - Math.floor((s + i) / 4)) >>> 0;
        blk[i] = o & 255; blk[i + 1] = (o >>> 8) & 255; blk[i + 2] = (o >>> 16) & 255;
      }
    } else if (f.type === 0) { // Delta (ตามช่อง)
      const src = blk.slice(); let sp = 0;
      for (let c = 0; c < f.ch; c++) { let prev = 0; for (let d = c; d < n; d += f.ch) { prev = (prev - src[sp++]) & 255; blk[d] = prev; } }
    }
  }
}

// ---------- อ่านโครงสร้างไฟล์ RAR5 ----------
class VReader {
  constructor(u) { this.u = u; this.p = 0; }
  vint() { let v = 0, m = 1, b; do { if (this.p >= this.u.length) throw new Error(TRUNC); b = this.u[this.p++]; v += (b & 0x7f) * m; m *= 128; } while (b & 0x80); return v; }
  u32() { const v = (this.u[this.p] | (this.u[this.p + 1] << 8) | (this.u[this.p + 2] << 16) | (this.u[this.p + 3] << 24)) >>> 0; this.p += 4; return v; }
}

async function listRar5(blob) {
  const files = []; let pos = 8, solidArchive = false;
  while (pos + 7 <= blob.size) {
    const head = new Uint8Array(await blob.slice(pos, pos + 16).arrayBuffer());
    const r0 = new VReader(head); r0.p = 4; const hsize = r0.vint(), hstart = pos + r0.p;
    if (hstart + hsize > blob.size) throw new Error('RAR ถูกตัดท้าย (ดาวน์โหลดไม่ครบ?)');
    const r = new VReader(new Uint8Array(await blob.slice(hstart, hstart + hsize).arrayBuffer()));
    const type = r.vint(), flags = r.vint(), extraSize = flags & 1 ? r.vint() : 0, dataSize = flags & 2 ? r.vint() : 0;
    const dataStart = hstart + hsize;
    if (type === 4) throw new Error('ไฟล์ RAR เข้ารหัส header (ต้องใช้รหัสผ่าน)');
    if (type === 1) { const af = r.vint(); solidArchive = !!(af & 4); if (af & 1) files.volume = true; }
    else if (type === 2) {
      const ff = r.vint(), unp = r.vint(); r.vint();
      if (ff & 2) r.p += 4; let crc = null; if (ff & 4) crc = r.u32();
      const ci = r.vint(); r.vint();
      const nl = r.vint(), name = new TextDecoder().decode(r.u.subarray(r.p, r.p + nl)); r.p += nl;
      let encrypted = false, link = false; // อ่าน extra area (ท้าย header)
      const er = new VReader(r.u); er.p = r.u.length - extraSize;
      while (er.p < r.u.length) { const sz = er.vint(), at = er.p, t = er.vint(); if (t === 1) encrypted = true; if (t === 5) link = true; er.p = at + sz; }
      files.push({ name, dir: !!(ff & 1), unp, unknown: !!(ff & 8), crc, version: ci & 63, solid: !!(ci & 64), method: (ci >> 7) & 7, encrypted, link, dataStart, dataSize });
    } else if (type === 5) break;
    pos = dataStart + dataSize;
  }
  files.solidArchive = solidArchive;
  return files;
}

export async function readRar(blob, limits = ZIP_LIMITS) {
  const ver = await rarVersion(blob);
  if (ver === 4) { const { readRar4 } = await import('./rar4.js'); return readRar4(blob, limits); }
  if (ver !== 5) throw new Error('ไม่ใช่ไฟล์ RAR ที่อ่านได้');
  const list = await listRar5(blob);
  if (list.volume) throw new Error('RAR หลาย volume ยังไม่รองรับ (รวมไฟล์ให้ครบก่อน)');
  const entries = [], skipped = [], filtered = new Map(), st = new Rar5State();
  const extOf = (p) => (/\.[^./]+$/.exec(p)?.[0] || '(ไม่มีนามสกุล)').toLowerCase();
  const files = list.filter((f) => !f.dir);
  let budget = limits.maxTotalBytes, broken = null;
  for (let i = 0; i < files.length; i++) {
    limits.progress?.(i / files.length);
    const f = files[i], path = f.name;
    const wanted = !f.link && (!limits.select || limits.select(path, f.unp, files.length));
    const nextNeeds = files[i + 1]?.solid && files[i + 1].method > 0; // ไฟล์ถัดไปต่อสถานะ solid ต้องถอดไฟล์นี้ด้วย
    if (f.link) continue;
    if (!wanted && !nextNeeds) { filtered.set(extOf(path), (filtered.get(extOf(path)) || 0) + 1); if (!f.solid) st.reset(); continue; }
    const skip = (reason) => skipped.push({ path, reason });
    if (wanted && entries.length >= limits.maxEntries) { skip('เกินจำนวนไฟล์ที่ตรวจต่อครั้ง'); continue; }
    if (f.encrypted) { skip('ไฟล์ถูกเข้ารหัส (ต้องใช้รหัสผ่าน)'); continue; }
    if (f.unknown) { skip('ไม่ทราบขนาดไฟล์'); continue; }
    if (f.unp > limits.maxEntryBytes) { skip(`ไฟล์ใหญ่เกินเพดาน (${(f.unp / 1048576).toFixed(0)} MB)`); continue; }
    if (f.version > 1) { skip(`RAR เวอร์ชันบีบอัด ${f.version} ไม่รู้จัก`); continue; }
    if (f.version === 1) { skip('RAR เวอร์ชัน 7.0 (พจนานุกรมใหญ่) ยังไม่รองรับ'); continue; }
    try {
      let data;
      const packed = new Uint8Array(await blob.slice(f.dataStart, f.dataStart + f.dataSize).arrayBuffer());
      if (f.method === 0) data = packed.subarray(0, f.unp);
      else {
        if (broken) throw new Error(broken);
        if (!f.solid) st.reset();
        const base = st.pos;
        const filters = unpack5(st, packed, f.unp, limits.maxTotalBytes);
        data = st.win.subarray(base, base + f.unp);
        if (filters.length && wanted) { data = data.slice(); applyFilters(data, base, filters); }
      }
      if (wanted) {
        if (data.length > budget) { skip('ขนาดรวมเกินเพดาน'); continue; }
        budget -= data.length; entries.push({ path, file: new File([data.slice()], path.split('/').pop()) });
      }
      if (!f.solid && f.method === 0) st.reset();
    } catch (e) {
      skip(e.message); if (f.method > 0) { broken = `ข้ามต่อเนื่องจากไฟล์ก่อนหน้าถอดไม่สำเร็จ: ${e.message}`; st.reset(); if (!files[i + 1]?.solid) broken = null; }
    }
  }
  return { entries, skipped, filtered };
}
