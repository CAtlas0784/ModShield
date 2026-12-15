// ตรวจชนิดไฟล์จาก magic bytes (ไม่ดูนามสกุล: .jar/.apk/.nupkg ก็คือ ZIP) แล้วแตกเป็นไฟล์ย่อย
// รองรับ: ZIP (ทุกวิธีบีบอัด, ZIP64), tar, gzip, bzip2 และซ้อนกัน เช่น .tar.gz / .tar.bz2 / ZIP ใน ZIP
import { readZip, ZIP_LIMITS } from './zip.js';
import { inflateStream, bunzip2, hooks } from './codecs.js';
import { read7z } from './sevenzip.js';
import { readRar } from './rar.js';

const MAX_DEPTH = 3;
const BULK_AT = 300; // archive ที่มีรายการเกินนี้ถือว่าใหญ่: แตกเฉพาะไฟล์ที่รันได้/archive ซ้อน (ไม่แตกไฟล์ดาต้านับหมื่น)
const SCAN_EXT = /\.(exe|dll|asi|sys|drv|ocx|scr|cpl|msi|so|dylib|node|bat|cmd|ps1|vbs|jar|zip|tar|gz|tgz|bz2|7z|rar)$/i;
const bulkSelect = (path, size, count) => count <= BULK_AT || SCAN_EXT.test(path);
const filteredNote = (label, m) => {
  const n = [...m.values()].reduce((a, b) => a + b, 0);
  const top = [...m].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([e, c]) => `${e} ${c.toLocaleString('th-TH')}`).join(', ');
  return `${label}: มี ${(n + 0).toLocaleString('th-TH')} ไฟล์ดาต้าที่ไม่ได้แตก (${top}) เพราะ archive ใหญ่ ตรวจเฉพาะไฟล์ที่รันได้ (.exe .dll .bat ฯลฯ)`;
};
const dec = new TextDecoder();
const asciiAt = (u, off, s) => [...s].every((c, i) => u[off + i] === c.charCodeAt(0));
const named = (blob, name) => new File([blob], name);

export async function sniff(blob) {
  const u = new Uint8Array(await blob.slice(0, 600).arrayBuffer());
  if (u.length < 4) return null;
  if (u[0] === 0x50 && u[1] === 0x4b && (u[2] === 3 || u[2] === 5) && (u[3] === 4 || u[3] === 6)) return 'zip';
  if (u[0] === 0x1f && u[1] === 0x8b) return 'gzip';
  if (asciiAt(u, 0, 'BZh') && u[3] >= 0x31 && u[3] <= 0x39) return 'bzip2';
  if (asciiAt(u, 257, 'ustar')) return 'tar';
  if (u[0] === 0x37 && u[1] === 0x7a && u[2] === 0xbc && u[3] === 0xaf) return '7z';
  if (asciiAt(u, 0, 'Rar!')) return 'rar';
  return null;
}

const cstr = (u, off, len) => { let e = off; while (e < off + len && u[e]) e++; return dec.decode(u.subarray(off, e)); };
const octal = (u, off, len) => {
  if (u[off] & 0x80) { let v = 0; for (let i = 1; i < len; i++) v = v * 256 + u[off + i]; return v; } // base-256 (ไฟล์ใหญ่)
  return parseInt(cstr(u, off, len).trim() || '0', 8);
};

// อ่าน tar: รองรับ ustar prefix, GNU longname (L), pax path (x)
export async function readTar(blob, limits = ZIP_LIMITS) {
  const entries = [], skipped = [], filtered = new Map();
  let off = 0, longName = null, paxPath = null, budget = limits.maxTotalBytes;
  while (off + 512 <= blob.size) {
    limits.progress?.(off / blob.size);
    const h = new Uint8Array(await blob.slice(off, off + 512).arrayBuffer());
    if (h.every((b) => b === 0)) break;
    const size = octal(h, 124, 12), type = String.fromCharCode(h[156] || 0x30);
    let path = cstr(h, 0, 100);
    if (asciiAt(h, 257, 'ustar') && h[345]) path = cstr(h, 345, 155) + '/' + path;
    const dataStart = off + 512;
    off = dataStart + Math.ceil(size / 512) * 512;
    if (!Number.isFinite(size) || dataStart + size > blob.size) { skipped.push({ path, reason: 'ข้อมูลถูกตัดท้าย' }); break; }
    if (type === 'L') { longName = cstr(new Uint8Array(await blob.slice(dataStart, dataStart + size).arrayBuffer()), 0, size); continue; }
    if (type === 'x') {
      const txt = dec.decode(await blob.slice(dataStart, dataStart + size).arrayBuffer());
      const m = /(?:^|\n)\d+ path=([^\n]*)/.exec(txt); if (m) paxPath = m[1]; continue;
    }
    if (type === 'g') continue;
    if (longName) { path = longName; longName = null; }
    if (paxPath) { path = paxPath; paxPath = null; }
    if (type === '5' || path.endsWith('/')) continue;
    if (type !== '0' && type !== '7') continue; // ลิงก์/อุปกรณ์: ไม่มีเนื้อหาให้ตรวจ
    if (limits.select && !limits.select(path, size, Infinity)) { const e = (/\.[^./]+$/.exec(path)?.[0] || '(ไม่มีนามสกุล)').toLowerCase(); filtered.set(e, (filtered.get(e) || 0) + 1); continue; }
    if (entries.length >= limits.maxEntries) { skipped.push({ path, reason: 'เกินจำนวนไฟล์สูงสุด' }); continue; }
    if (size > limits.maxEntryBytes || size > budget) { skipped.push({ path, reason: 'ไฟล์ใหญ่เกินเพดาน' }); continue; }
    budget -= size;
    entries.push({ path, file: named(blob.slice(dataStart, dataStart + size), path.split('/').pop()) });
  }
  return { entries, skipped, filtered };
}

// แตกหนึ่งไฟล์ให้เป็นรายการย่อย ; null = ไม่ใช่ archive (ให้ตรวจเป็นไฟล์ปกติ)
async function open(file, kind, depth, limits) {
  if (kind === 'zip') return readZip(file, { ...limits, select: bulkSelect });
  if (kind === 'tar') return readTar(file, limits);
  if (kind === 'rar') return readRar(file, { ...limits, select: bulkSelect });
  if (kind === '7z') return read7z(file, { ...limits, select: bulkSelect });
  if (kind === 'gzip' || kind === 'bzip2') {
    const data = kind === 'gzip'
      ? await inflateStream(file, 'gzip', limits.maxEntryBytes)
      : new Blob([bunzip2(new Uint8Array(await file.arrayBuffer()), limits.maxEntryBytes)]);
    if ((await sniff(data)) === 'tar') return readTar(data, limits);
    const inner = file.name.replace(/\.(gz|bz2|tgz)$/i, '') || 'data'; // .gz เดี่ยว: ไฟล์เดียวข้างใน
    return { entries: [{ path: inner, file: named(data, inner) }], skipped: [], filtered: new Map() };
  }
  return null;
}

// files -> { files, notes } ; archive ถูกแตกซ้อนได้ลึก MAX_DEPTH ชั้น
// onProgress({ label, frac }) : frac 0..1 หรือ null ถ้าไม่ทราบสัดส่วน (เรียกบ่อยได้ ผู้เรียกควร throttle เอง)
export async function expandArchives(files, baseLimits = ZIP_LIMITS, onProgress = null) {
  const out = [], notes = []; let cur = '';
  const limits = onProgress ? { ...baseLimits, progress: (frac) => onProgress({ label: cur, frac }) } : baseLimits;
  hooks.progress = onProgress ? (p, t) => onProgress({ label: cur, frac: p / t }) : null;
  const visit = async (file, label, depth) => {
    const kind = await sniff(file);
    if (!kind || depth >= MAX_DEPTH) { out.push(label === file.name ? file : named(file, label)); return; }
    cur = `กำลังแตก ${label}`; onProgress?.({ label: cur, frac: null });
    try {
      const res = await open(file, kind, depth, limits);
      const byReason = new Map(); // เหตุผลเดียวกันหลายไฟล์ -> รวมเป็นบรรทัดเดียว
      for (const s of res.skipped) (byReason.get(s.reason) || byReason.set(s.reason, []).get(s.reason)).push(s.path);
      for (const [reason, paths] of byReason) {
        notes.push(paths.length <= 3 ? paths.map((x) => `${label} › ${x}: ${reason}`).join('\n') : `${label}: ${paths.length} ไฟล์ (เช่น ${paths.slice(0, 2).join(', ')}): ${reason}`);
      }
      if (res.filtered?.size) notes.push(filteredNote(label, res.filtered));
      if (!res.entries.length && !res.skipped.length && !res.filtered?.size) notes.push(`${label}: ไม่มีไฟล์ให้ตรวจ`);
      for (const e of res.entries) await visit(e.file, `${label} › ${e.path}`, depth + 1);
    } catch (e) {
      notes.push(`${label}: ${e.message}`);
    }
  };
  try { for (const f of files) await visit(f, f.name, 0); } finally { hooks.progress = null; }
  return { files: out.slice(0, limits.maxEntries), notes };
}
