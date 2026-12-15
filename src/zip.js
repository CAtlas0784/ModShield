// อ่านไฟล์ ZIP ในเบราว์เซอร์ (ไม่พึ่งไลบรารี): parse central directory แล้วแตกด้วย DecompressionStream('deflate-raw')
// ไม่เขียนอะไรลงดิสก์ และไม่รันอะไรในไฟล์ — แค่ได้ File กลับมาให้ตรวจ

export const ZIP_LIMITS = {
  maxEntries: 2000,                   // จำนวนไฟล์ที่แตกออกมาตรวจได้
  maxListed: 1000000,                 // จำนวนรายการที่อ่านรายชื่อได้ (อ่านแค่ central directory)
  select: null,                       // (path, size, totalCount) => boolean ; ไฟล์ที่ไม่เลือกจะไม่ถูกแตก
  maxEntryBytes: 256 * 1024 * 1024,   // ต่อไฟล์ (หลังแตก)
  maxTotalBytes: 500 * 1024 * 1024,   // รวมทั้งไฟล์ ZIP กัน zip bomb
};

export const isZipName = (name) => /\.zip$/i.test(name);

import { inflateStream, inflate, bunzip2, lzmaDecode } from './codecs.js';

const dec = new TextDecoder('utf-8');
const decLatin = new TextDecoder('latin1');

async function extract(raw, method, usize, cap) {
  if (method === 0) return raw;
  if (method === 8) return inflateStream(raw, 'deflate-raw', cap);
  const src = new Uint8Array(await raw.arrayBuffer());
  if (method === 9) return new Blob([inflate(src, cap, true)]);
  if (method === 12) return new Blob([bunzip2(src, cap)]);
  // method 14 (LZMA): version(2) + propsSize(2) + props(5) + stream
  const psz = src[2] | (src[3] << 8);
  if (psz < 5 || src.length < 4 + psz) throw new Error('LZMA header เสียหาย');
  return new Blob([lzmaDecode(src.subarray(4 + psz), src[4], usize, cap)]);
}

// อ่านเป็นช่วงด้วย slice เพื่อไม่ต้องโหลด ZIP ทั้งก้อน (ZIP ใหญ่/ZIP64 ก็ไหว)
const part = async (blob, start, len) => new DataView(await blob.slice(start, start + len).arrayBuffer());
const u64 = (v, o) => Number(v.getBigUint64(o, true));

// คืน { entries: [{ path, file }], skipped: [{ path, reason }] } ; รองรับ ZIP64
export async function readZip(blob, limits = ZIP_LIMITS) {
  const size = blob.size;
  const tailLen = Math.min(size, 22 + 65535);
  const tail = await part(blob, size - tailLen, tailLen);
  let eocd = -1;
  for (let i = tailLen - 22; i >= 0; i--) if (tail.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('ไม่ใช่ไฟล์ ZIP ที่อ่านได้ (ไม่พบ End Of Central Directory)');
  let count = tail.getUint16(eocd + 10, true), cdSize = tail.getUint32(eocd + 12, true), cdOff = tail.getUint32(eocd + 16, true);

  if (count === 0xffff || cdSize === 0xffffffff || cdOff === 0xffffffff) { // ZIP64
    const locAt = size - tailLen + eocd - 20;
    const loc = locAt >= 0 ? await part(blob, locAt, 20) : null;
    if (!loc || loc.getUint32(0, true) !== 0x07064b50) throw new Error('ZIP64 เสียหาย (ไม่พบ locator)');
    const z = await part(blob, u64(loc, 8), 56);
    if (z.getUint32(0, true) !== 0x06064b50) throw new Error('ZIP64 เสียหาย (ไม่พบ end record)');
    count = u64(z, 32); cdSize = u64(z, 40); cdOff = u64(z, 48);
  }
  if (count > limits.maxListed) throw new Error(`มีไฟล์ใน ZIP เกิน ${limits.maxListed} รายการ (พบ ${count})`);
  if (cdOff + cdSize > size) throw new Error('central directory เสียหาย');

  const cd = await part(blob, cdOff, cdSize);
  const cdBytes = new Uint8Array(cd.buffer);
  const entries = [], skipped = [], filtered = new Map();
  let p = 0, budget = limits.maxTotalBytes;
  for (let n = 0; n < count; n++) {
    if (!(n & 31)) limits.progress?.(n / count);
    if (p + 46 > cdSize || cd.getUint32(p, true) !== 0x02014b50) throw new Error('central directory เสียหาย');
    const flags = cd.getUint16(p + 8, true), method = cd.getUint16(p + 10, true);
    let csize = cd.getUint32(p + 20, true), usize = cd.getUint32(p + 24, true), lho = cd.getUint32(p + 42, true);
    const nlen = cd.getUint16(p + 28, true), xlen = cd.getUint16(p + 30, true), clen = cd.getUint16(p + 32, true);
    const path = (flags & 0x800 ? dec : decLatin).decode(cdBytes.subarray(p + 46, p + 46 + nlen));
    if (csize === 0xffffffff || usize === 0xffffffff || lho === 0xffffffff) { // ค่าจริงอยู่ใน extra field 0x0001 ตามลำดับ usize, csize, lho
      let x = p + 46 + nlen; const xend = x + xlen;
      while (x + 4 <= xend) {
        const id = cd.getUint16(x, true), len = cd.getUint16(x + 2, true);
        if (id === 0x0001) {
          let q = x + 4;
          if (usize === 0xffffffff) { usize = u64(cd, q); q += 8; }
          if (csize === 0xffffffff) { csize = u64(cd, q); q += 8; }
          if (lho === 0xffffffff) { lho = u64(cd, q); }
          break;
        }
        x += 4 + len;
      }
    }
    p += 46 + nlen + xlen + clen;

    if (path.endsWith('/')) continue; // โฟลเดอร์
    if (limits.select && !limits.select(path, usize, count)) { // ไม่แตก แค่นับตามนามสกุลไว้สรุป
      const ext = (/\.[^./]+$/.exec(path)?.[0] || '(ไม่มีนามสกุล)').toLowerCase();
      filtered.set(ext, (filtered.get(ext) || 0) + 1); continue;
    }
    const skip = (reason) => skipped.push({ path, reason });
    if (entries.length >= limits.maxEntries) { skip('เกินจำนวนไฟล์ที่ตรวจต่อครั้ง'); continue; }
    if (flags & 1) { skip('ไฟล์ถูกเข้ารหัส'); continue; }
    if (usize > limits.maxEntryBytes) { skip(`ไฟล์ใหญ่เกินเพดาน (${(usize / 1048576).toFixed(0)} MB)`); continue; }
    if (usize > budget) { skip('ขนาดรวมเกินเพดาน'); continue; }
    if (method === 99) { skip('ไฟล์ถูกเข้ารหัส AES (ต้องใช้รหัสผ่าน)'); continue; }
    if (![0, 8, 9, 12, 14].includes(method)) { skip(`วิธีบีบอัด ${method} ไม่รู้จัก`); continue; }
    try {
      const lh = await part(blob, lho, 30);
      if (lh.getUint32(0, true) !== 0x04034b50) { skip('local header เสียหาย'); continue; }
      const start = lho + 30 + lh.getUint16(26, true) + lh.getUint16(28, true);
      if (start + csize > size) { skip('ข้อมูลถูกตัดท้าย'); continue; }
      const raw = blob.slice(start, start + csize);
      const data = await extract(raw, method, usize, Math.min(limits.maxEntryBytes, budget));
      budget -= data.size;
      entries.push({ path, file: new File([data], path.split('/').pop()) });
    } catch (e) { skip(e.message); }
  }
  return { entries, skipped, filtered };
}
