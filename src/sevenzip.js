// อ่านไฟล์ 7z ในเบราว์เซอร์: header (รวม header ที่ถูกบีบอัด), solid folder, coder graph
// รองรับ: Copy, LZMA, LZMA2, Deflate, Deflate64, BZip2, Delta, BCJ x86, BCJ2, ARM
// ไม่รองรับ: AES (ต้องมีรหัสผ่าน), PPMd -> ข้ามเฉพาะไฟล์นั้นพร้อมเหตุผล
import { ZIP_LIMITS } from './zip.js';
import { inflateStream, inflate, bunzip2, lzmaDecode, lzma2Decode } from './codecs.js';

const TRUNC = 'ข้อมูลถูกตัดท้ายหรือเสียหาย';
const hex = (u) => [...u].map((b) => b.toString(16).padStart(2, '0')).join('');

class Reader {
  constructor(u8) { this.u = u8; this.p = 0; }
  u8() { if (this.p >= this.u.length) throw new Error(TRUNC); return this.u[this.p++]; }
  u32() { const v = this.u[this.p] | (this.u[this.p + 1] << 8) | (this.u[this.p + 2] << 16) | (this.u[this.p + 3] << 24); this.p += 4; return v >>> 0; }
  bytes(n) { if (this.p + n > this.u.length) throw new Error(TRUNC); const s = this.u.subarray(this.p, this.p + n); this.p += n; return s; }
  num() { // ตัวเลข 7z: ไบต์แรกบอกจำนวนไบต์ที่ตามมาด้วยบิตนำหน้า
    const first = this.u8(); let mask = 0x80, v = 0;
    for (let i = 0; i < 8; i++) {
      if ((first & mask) === 0) return v + (first & (mask - 1)) * 2 ** (8 * i);
      v += this.u8() * 2 ** (8 * i); mask >>= 1;
    }
    return v;
  }
  bits(n) { const a = new Array(n); let cur = 0, m = 0; for (let i = 0; i < n; i++) { if (!m) { cur = this.u8(); m = 0x80; } a[i] = !!(cur & m); m >>= 1; } return a; }
  definedBits(n) { return this.u8() ? new Array(n).fill(true) : this.bits(n); }
}

function readDigests(r, n) { const def = r.definedBits(n); return def.map((d) => (d ? r.u32() : null)); }

function readPackInfo(r) {
  const info = { packPos: r.num(), sizes: [] }; const n = r.num();
  for (let id = r.u8(); id !== 0; id = r.u8()) {
    if (id === 9) for (let i = 0; i < n; i++) info.sizes.push(r.num());
    else if (id === 10) readDigests(r, n);
    else r.bytes(r.num());
  }
  return info;
}

function readFolder(r) {
  const coders = [], bindPairs = []; let totalIn = 0, totalOut = 0;
  const nc = r.num();
  for (let i = 0; i < nc; i++) {
    const f = r.u8(), id = hex(r.bytes(f & 15));
    let nIn = 1, nOut = 1;
    if (f & 0x10) { nIn = r.num(); nOut = r.num(); }
    const props = f & 0x20 ? r.bytes(r.num()) : new Uint8Array(0);
    if (f & 0x80) throw new Error('7z coder แบบ alternative ไม่รองรับ');
    coders.push({ id, nIn, nOut, props, inBase: totalIn, outBase: totalOut }); totalIn += nIn; totalOut += nOut;
  }
  for (let i = 0; i < totalOut - 1; i++) bindPairs.push({ in: r.num(), out: r.num() });
  const nPacked = totalIn - bindPairs.length, packed = [];
  if (nPacked === 1) { for (let i = 0; i < totalIn; i++) if (!bindPairs.some((b) => b.in === i)) { packed.push(i); break; } }
  else for (let i = 0; i < nPacked; i++) packed.push(r.num());
  return { coders, bindPairs, packed, totalOut, unpackSizes: [], crc: null };
}

function readUnpackInfo(r) {
  if (r.u8() !== 0x0b) throw new Error('7z header เสียหาย (folder)');
  const n = r.num(); if (r.u8() !== 0) throw new Error('7z external header ไม่รองรับ');
  const folders = []; for (let i = 0; i < n; i++) folders.push(readFolder(r));
  if (r.u8() !== 0x0c) throw new Error('7z header เสียหาย (unpack size)');
  for (const f of folders) for (let i = 0; i < f.totalOut; i++) f.unpackSizes.push(r.num());
  for (let id = r.u8(); id !== 0; id = r.u8()) {
    if (id === 0x0a) readDigests(r, n).forEach((c, i) => { folders[i].crc = c; });
    else r.bytes(r.num());
  }
  return folders;
}
const mainOut = (f) => { for (let i = 0; i < f.totalOut; i++) if (!f.bindPairs.some((b) => b.out === i)) return i; throw new Error('7z folder ไม่มี output'); };

function readStreamsInfo(r) {
  const s = { pack: { packPos: 0, sizes: [] }, folders: [], nStreams: [], subSizes: [] };
  for (let id = r.u8(); id !== 0; id = r.u8()) {
    if (id === 6) s.pack = readPackInfo(r);
    else if (id === 7) s.folders = readUnpackInfo(r);
    else if (id === 8) {
      s.nStreams = s.folders.map(() => 1);
      let t = r.u8();
      if (t === 0x0d) { s.nStreams = s.folders.map(() => r.num()); t = r.u8(); }
      for (let i = 0; i < s.folders.length; i++) {
        const n = s.nStreams[i], total = s.folders[i].unpackSizes[mainOut(s.folders[i])]; let sum = 0;
        if (!n) continue;
        if (t === 9) for (let j = 0; j < n - 1; j++) { const v = r.num(); s.subSizes.push(v); sum += v; }
        else if (n > 1) throw new Error('7z header เสียหาย (substream)');
        s.subSizes.push(total - sum);
      }
      if (t === 9) t = r.u8();
      while (t !== 0) {
        if (t === 0x0a) { let c = 0; s.folders.forEach((f, i) => { c += s.nStreams[i] === 1 && f.crc !== null ? 0 : s.nStreams[i]; }); readDigests(r, c); }
        else r.bytes(r.num());
        t = r.u8();
      }
    } else r.bytes(r.num());
  }
  if (!s.nStreams.length) { s.nStreams = s.folders.map(() => 1); s.subSizes = s.folders.map((f) => f.unpackSizes[mainOut(f)]); }
  return s;
}

function readFiles(r) {
  const n = r.num(), files = Array.from({ length: n }, () => ({ name: '', stream: true, empty: false }));
  let emptyStream = null;
  for (let id = r.u8(); id !== 0; id = r.u8()) {
    const size = r.num(), end = r.p + size;
    if (id === 0x0e) { emptyStream = r.bits(n); emptyStream.forEach((e, i) => { files[i].stream = !e; }); }
    else if (id === 0x0f && emptyStream) { const ne = emptyStream.filter(Boolean).length, bits = r.bits(ne); let k = 0; emptyStream.forEach((e, i) => { if (e) files[i].empty = bits[k++]; }); }
    else if (id === 0x11) {
      if (r.u8() !== 0) throw new Error('7z external names ไม่รองรับ');
      const u = r.bytes(end - r.p), d = new TextDecoder('utf-16le'); let s = 0, i = 0;
      for (let p = 0; p + 1 < u.length && i < n; p += 2) if (u[p] === 0 && u[p + 1] === 0) { files[i++].name = d.decode(u.subarray(s, p)); s = p + 2; }
    }
    r.p = end;
  }
  return files;
}

function readHeader(r) {
  let streams = null, files = [];
  for (let id = r.u8(); id !== 0; id = r.u8()) {
    if (id === 2) { for (let t = r.u8(); t !== 0; t = r.u8()) r.bytes(r.num()); }
    else if (id === 3) readStreamsInfo(r);
    else if (id === 4) streams = readStreamsInfo(r);
    else if (id === 5) files = readFiles(r);
    else throw new Error('7z header เสียหาย');
  }
  return { streams, files };
}

// ---------- ตัวกรอง ----------
function bcjX86(buf) { // แปลงที่อยู่ E8/E9 กลับเป็น relative (ตาม x86 BCJ ของ 7-Zip/xz)
  const ALLOWED = [1, 1, 1, 0, 1, 0, 0, 0], BITNUM = [0, 1, 2, 2, 3, 3, 3, 3];
  const t = (b) => b === 0 || b === 0xff, size = buf.length; if (size < 5) return buf;
  let prevMask = 0, prevPos = -5, i = 0; const limit = size - 5;
  while (i <= limit) {
    let b = buf[i];
    if (b !== 0xe8 && b !== 0xe9) { i++; continue; }
    const offset = i - prevPos; prevPos = i;
    if (offset > 5) prevMask = 0; else for (let k = 0; k < offset; k++) { prevMask &= 0x77; prevMask <<= 1; }
    b = buf[i + 4];
    if (t(b) && ALLOWED[(prevMask >> 1) & 7] && (prevMask >> 1) < 0x10) {
      let src = ((b << 24) | (buf[i + 3] << 16) | (buf[i + 2] << 8) | buf[i + 1]) >>> 0, dest;
      for (;;) {
        dest = (src - (i + 5)) >>> 0;
        if (prevMask === 0) break;
        const idx = BITNUM[prevMask >> 1], bb = (dest >>> (24 - idx * 8)) & 0xff;
        if (!t(bb)) break;
        src = (dest ^ ((1 << (32 - idx * 8)) - 1)) >>> 0;
      }
      buf[i + 4] = (~(((dest >>> 24) & 1) - 1)) & 0xff; buf[i + 3] = (dest >>> 16) & 0xff; buf[i + 2] = (dest >>> 8) & 0xff; buf[i + 1] = dest & 0xff;
      i += 5; prevMask = 0;
    } else { i++; prevMask |= 1; if (t(b)) prevMask |= 0x10; }
  }
  return buf;
}
function bcjArm(buf) { for (let i = 0; i + 4 <= buf.length; i += 4) if (buf[i + 3] === 0xeb) { let s = (buf[i + 2] << 16) | (buf[i + 1] << 8) | buf[i]; s = ((s << 2) - (i + 8)) >>> 2; buf[i + 2] = (s >>> 16) & 255; buf[i + 1] = (s >>> 8) & 255; buf[i] = s & 255; } return buf; }
function delta(buf, dist) { for (let i = dist; i < buf.length; i++) buf[i] = (buf[i] + buf[i - dist]) & 255; return buf; }

function bcj2(main, call, jump, rcSrc, outSize) {
  const out = new Uint8Array(outSize), prob = new Uint16Array(258).fill(1024);
  let ip = 0, cp = 0, jp = 0, rp = 5, range = 0xffffffff, code = 0, op = 0, prev = 0;
  for (let i = 0; i < 5; i++) code = ((code << 8) | rcSrc[i]) >>> 0;
  const isJ = (b0, b1) => (b1 & 0xfe) === 0xe8 || (b0 === 0x0f && (b1 & 0xf0) === 0x80);
  for (;;) {
    let b = 0, found = false;
    while (ip < main.length && op < outSize) { b = main[ip++]; out[op++] = b; if (isJ(prev, b)) { found = true; break; } prev = b; }
    if (!found || op === outSize) break;
    const pi = b === 0xe8 ? prev : b === 0xe9 ? 256 : 257, p = prob[pi], bound = (range >>> 11) * p;
    if (code < bound) { range = bound; prob[pi] = p + ((2048 - p) >> 5); prev = b; }
    else {
      range -= bound; code -= bound; prob[pi] = p - (p >> 5);
      const s = b === 0xe8 ? call : jump; let q = b === 0xe8 ? cp : jp;
      if (q + 4 > s.length) throw new Error(TRUNC);
      const src = ((s[q] << 24) | (s[q + 1] << 16) | (s[q + 2] << 8) | s[q + 3]) >>> 0; q += 4; if (b === 0xe8) cp = q; else jp = q;
      const dest = (src - (op + 4)) >>> 0;
      for (let k = 0; k < 4 && op < outSize; k++) out[op++] = (dest >>> (8 * k)) & 255;
      prev = dest >>> 24;
    }
    if (range < 0x1000000) { range = (range << 8) >>> 0; code = ((code << 8) | rcSrc[rp++]) >>> 0; }
  }
  return out;
}

async function runCoder(c, ins, size, cap) {
  if (size > cap) throw new Error('ขนาดหลังแตกเกินเพดาน');
  switch (c.id) {
    case '00': return ins[0];
    case '21': return lzma2Decode(ins[0], size, cap);
    case '030101': return lzmaDecode(ins[0], c.props[0], size, cap);
    case '03': return delta(ins[0].slice(), c.props[0] + 1);
    case '04': case '03030103': return bcjX86(ins[0].slice());
    case '07': case '03030501': return bcjArm(ins[0].slice());
    case '0303011b': return bcj2(ins[0], ins[1], ins[2], ins[3], size);
    case '040108': return new Uint8Array(await (await inflateStream(new Blob([ins[0]]), 'deflate-raw', cap)).arrayBuffer());
    case '040109': return inflate(ins[0], cap, true);
    case '040202': return bunzip2(ins[0], cap);
    case '06f10701': throw new Error('ไฟล์ถูกเข้ารหัส AES (ต้องใช้รหัสผ่าน)');
    case '030401': case '030403': throw new Error('วิธีบีบอัด PPMd ยังไม่รองรับ');
    default: throw new Error(`coder 7z ${c.id} ยังไม่รองรับ`);
  }
}

async function decodeFolder(blob, f, packStart, packOffs, packSizes, cap) {
  const readPack = async (idx) => new Uint8Array(await blob.slice(packOffs[idx], packOffs[idx] + packSizes[idx]).arrayBuffer());
  const outStream = async (outIdx) => {
    const c = f.coders.find((k) => outIdx >= k.outBase && outIdx < k.outBase + k.nOut);
    if (c.nOut !== 1) throw new Error('7z coder หลาย output ไม่รองรับ');
    const ins = [];
    for (let k = 0; k < c.nIn; k++) {
      const inIdx = c.inBase + k, bp = f.bindPairs.find((b) => b.in === inIdx);
      if (bp) ins.push(await outStream(bp.out));
      else { const j = f.packed.indexOf(inIdx); if (j < 0) throw new Error('7z folder เสียหาย'); ins.push(await readPack(packStart + j)); }
    }
    return runCoder(c, ins, f.unpackSizes[outIdx], cap);
  };
  return outStream(mainOut(f));
}

async function loadStreams(blob, streams, packBase, cap) { // คืนฟังก์ชันถอด folder ตามลำดับ
  const offs = [], sizes = streams.pack.sizes; let o = packBase + streams.pack.packPos;
  for (const s of sizes) { offs.push(o); o += s; }
  const starts = []; let k = 0; for (const f of streams.folders) { starts.push(k); k += f.packed.length; }
  return (i) => decodeFolder(blob, streams.folders[i], starts[i], offs, sizes, cap);
}

export async function read7z(blob, limits = ZIP_LIMITS) {
  const sh = new Uint8Array(await blob.slice(0, 32).arrayBuffer());
  if (sh.length < 32 || hex(sh.subarray(0, 6)) !== '377abcaf271c') throw new Error('ไม่ใช่ไฟล์ 7z');
  const sr = new Reader(sh); sr.p = 12;
  const off = sr.u32() + sr.u32() * 2 ** 32, size = sr.u32() + sr.u32() * 2 ** 32;
  if (!size) return { entries: [], skipped: [], filtered: new Map() };
  if (32 + off + size > blob.size) throw new Error('7z ถูกตัดท้าย (ดาวน์โหลดไม่ครบ?)');
  let r = new Reader(new Uint8Array(await blob.slice(32 + off, 32 + off + size).arrayBuffer()));
  for (;;) { // header ถูกบีบอัด (0x17): แตกแล้วอ่านชนิดซ้ำ จนเจอ Header จริง (0x01)
    const t = r.u8();
    if (t === 0x01) break;
    if (t !== 0x17) throw new Error('7z header เสียหาย');
    const si = readStreamsInfo(r), dec = await loadStreams(blob, si, 32, 64 * 1024 * 1024);
    r = new Reader(await dec(0));
  }
  const { streams, files } = readHeader(r);
  const entries = [], skipped = [], filtered = new Map();
  const dec = streams ? await loadStreams(blob, streams, 32, limits.maxTotalBytes) : null;

  // ผูกไฟล์กับ substream ตามลำดับ
  const queue = []; // { fileIdx, folder, offset, size }
  if (streams) {
    const nf = streams.folders.length; let sub = 0, fi = 0;
    const order = files.map((f, i) => i).filter((i) => files[i].stream);
    for (let f = 0; f < nf; f++) {
      let offset = 0;
      for (let j = 0; j < streams.nStreams[f]; j++, sub++) { const idx = order[fi++]; if (idx === undefined) break; queue.push({ idx, folder: f, offset, size: streams.subSizes[sub] }); offset += streams.subSizes[sub]; }
    }
  }
  const extOf = (p) => (/\.[^./]+$/.exec(p)?.[0] || '(ไม่มีนามสกุล)').toLowerCase();
  const wanted = (path, size) => !limits.select || limits.select(path, size, files.length);
  let budget = limits.maxTotalBytes;
  const take = (path, data) => { // เข้ารายการ (ตรวจเพดาน)
    if (entries.length >= limits.maxEntries) { skipped.push({ path, reason: 'เกินจำนวนไฟล์ที่ตรวจต่อครั้ง' }); return; }
    budget -= data.length; entries.push({ path, file: new File([data], path.split('/').pop()) });
  };
  for (const [i, f] of files.entries()) { // ไฟล์ว่าง (ไม่มี stream)
    if (f.stream || !f.empty) continue;
    if (wanted(f.name, 0)) take(f.name, new Uint8Array(0)); else filtered.set(extOf(f.name), (filtered.get(extOf(f.name)) || 0) + 1);
  }
  const byFolder = new Map(); for (const q of queue) (byFolder.get(q.folder) || byFolder.set(q.folder, []).get(q.folder)).push(q);
  let folderNo = 0;
  for (const [fIdx, qs] of byFolder) {
    limits.progress?.(folderNo++ / byFolder.size);
    const want = [];
    for (const q of qs) {
      const path = files[q.idx].name.replace(/\\/g, '/');
      if (!wanted(path, q.size)) { filtered.set(extOf(path), (filtered.get(extOf(path)) || 0) + 1); continue; }
      if (q.size > limits.maxEntryBytes) { skipped.push({ path, reason: `ไฟล์ใหญ่เกินเพดาน (${(q.size / 1048576).toFixed(0)} MB)` }); continue; }
      want.push({ ...q, path });
    }
    if (!want.length) continue; // ไม่ต้องแตก folder (solid) นี้เลย
    let data;
    try { data = await dec(fIdx); } catch (e) { for (const w of want) skipped.push({ path: w.path, reason: e.message }); continue; }
    for (const w of want) {
      if (w.size > budget) { skipped.push({ path: w.path, reason: 'ขนาดรวมเกินเพดาน' }); continue; }
      take(w.path, data.subarray(w.offset, w.offset + w.size));
    }
  }
  return { entries, skipped, filtered };
}
