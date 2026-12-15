// สร้างไฟล์ PE32+ ปลอดภัยสำหรับทดสอบ: ไม่มีโค้ดทำงานจริง มีแค่ import table ที่ชี้ชื่อ API
// ใช้ทดสอบตัวตรวจเท่านั้น ห้ามรัน
import crypto from 'node:crypto';

export function buildPE({ imports = ['ExitProcess'], dll = 'kernel32.dll', packedBytes = 0, extraText = '', noImports = false } = {}) {
  const FA = 0x200;
  const align = (n, a) => Math.ceil(n / a) * a;

  // ---- .idata ----
  const idata = Buffer.alloc(0x400);
  const k = imports.length;
  const iltOff = 0x40, iatOff = iltOff + 8 * (k + 1);
  let cur = iatOff + 8 * (k + 1);
  const hintOffs = imports.map((n) => { const o = cur; idata.writeUInt16LE(0, o); idata.write(n + '\0', o + 2, 'latin1'); cur += align(2 + n.length + 1, 2); return o; });
  const dllOff = cur; idata.write(dll + '\0', dllOff, 'latin1');
  hintOffs.forEach((o, i) => { idata.writeBigUInt64LE(BigInt(0x2000 + o), iltOff + 8 * i); idata.writeBigUInt64LE(BigInt(0x2000 + o), iatOff + 8 * i); });
  idata.writeUInt32LE(0x2000 + iltOff, 0); idata.writeUInt32LE(0x2000 + dllOff, 12); idata.writeUInt32LE(0x2000 + iatOff, 16);

  // ---- .text (ใส่ข้อความเพิ่มได้เพื่อทดสอบกฎ pattern) ----
  const text = Buffer.alloc(align(Math.max(0x200, extraText.length + 16), FA));
  text.fill(0xcc); text.write(extraText, 4, 'latin1');

  const sections = [
    { name: '.text', rva: 0x1000, data: text, flags: 0x60000020 },
    { name: '.idata', rva: 0x2000, data: idata, flags: 0xc0000040 },
  ];
  if (packedBytes) sections.push({ name: '.packed', rva: 0x3000, data: crypto.randomBytes(packedBytes), flags: 0xc0000040 });

  const hdrSize = 0x400;
  let raw = hdrSize;
  sections.forEach((s) => { s.raw = raw; s.rawSize = align(s.data.length, FA); raw += s.rawSize; });
  const buf = Buffer.alloc(raw);
  buf.write('MZ', 0); buf.writeUInt32LE(0x40, 0x3c);
  const pe = 0x40; buf.write('PE\0\0', pe, 'latin1');
  buf.writeUInt16LE(0x8664, pe + 4); buf.writeUInt16LE(sections.length, pe + 6);
  buf.writeUInt16LE(240, pe + 20); buf.writeUInt16LE(0x0022, pe + 22);
  const o = pe + 24;
  buf.writeUInt16LE(0x20b, o); buf.writeUInt32LE(0x1000, o + 16);
  buf.writeBigUInt64LE(0x140000000n, o + 24);
  buf.writeUInt32LE(0x1000, o + 32); buf.writeUInt32LE(FA, o + 36);
  buf.writeUInt32LE(0x3000 + align(packedBytes || 1, 0x1000), o + 56); buf.writeUInt32LE(hdrSize, o + 60);
  buf.writeUInt16LE(3, o + 68); buf.writeUInt32LE(16, o + 108);
  if (!noImports) { buf.writeUInt32LE(0x2000, o + 112 + 8); buf.writeUInt32LE(0x400, o + 112 + 12); }
  const sh = o + 240;
  sections.forEach((s, i) => {
    const p = sh + i * 40; buf.write(s.name, p, 'latin1');
    buf.writeUInt32LE(s.data.length, p + 8); buf.writeUInt32LE(s.rva, p + 12);
    buf.writeUInt32LE(s.rawSize, p + 16); buf.writeUInt32LE(s.raw, p + 20); buf.writeUInt32LE(s.flags, p + 36);
    s.data.copy(buf, s.raw);
  });
  return buf;
}
