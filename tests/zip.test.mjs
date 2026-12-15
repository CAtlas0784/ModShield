// ทดสอบตัวอ่าน ZIP: สร้าง ZIP ในหน่วยความจำ (stored + deflate) แล้วอ่านกลับ
import assert from 'node:assert/strict';
import { deflateRawSync } from 'node:zlib';
import { readZip, isZipName } from '../src/zip.js';

function makeZip(files, { flags = 0 } = {}) {
  const parts = [], central = []; let off = 0;
  for (const { name, data, deflate } of files) {
    const nm = Buffer.from(name), raw = Buffer.from(data);
    const body = deflate ? deflateRawSync(raw) : raw;
    const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(flags, 6); lh.writeUInt16LE(deflate ? 8 : 0, 8);
    lh.writeUInt32LE(body.length, 18); lh.writeUInt32LE(raw.length, 22); lh.writeUInt16LE(nm.length, 26);
    const ch = Buffer.alloc(46); ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(flags | 0x800, 8); ch.writeUInt16LE(deflate ? 8 : 0, 10);
    ch.writeUInt32LE(body.length, 20); ch.writeUInt32LE(raw.length, 24); ch.writeUInt16LE(nm.length, 28); ch.writeUInt32LE(off, 42);
    parts.push(lh, nm, body); central.push(ch, nm); off += 30 + nm.length + body.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(files.length, 8); end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  return new Blob([Buffer.concat([...parts, cd, end])]);
}

const text = (f) => f.text();
const z = makeZip([
  { name: 'mods/a.dll', data: 'hello '.repeat(100), deflate: true },
  { name: 'readme.txt', data: 'plain' },
  { name: 'mods/', data: '' },
]);
const r = await readZip(z);
assert.deepEqual(r.entries.map((e) => e.path), ['mods/a.dll', 'readme.txt']);
assert.equal(await text(r.entries[0].file), 'hello '.repeat(100));
assert.equal(await text(r.entries[1].file), 'plain');
assert.equal(r.entries[0].file.name, 'a.dll');

// เพดานขนาดต่อไฟล์: ข้ามพร้อมเหตุผล ไม่ล้มทั้ง ZIP
const big = await readZip(makeZip([{ name: 'big.bin', data: 'x'.repeat(5000), deflate: true }, { name: 'ok.txt', data: 'ok' }]), { maxEntries: 10, maxEntryBytes: 1000, maxTotalBytes: 1e6 });
assert.equal(big.entries.length, 1); assert.equal(big.skipped[0].path, 'big.bin');

// ไฟล์เข้ารหัสถูกข้าม
const enc = await readZip(makeZip([{ name: 's.txt', data: 'x' }], { flags: 1 }));
assert.equal(enc.entries.length, 0); assert.match(enc.skipped[0].reason, /เข้ารหัส/);

await assert.rejects(readZip(new Blob(['not a zip at all'])), /ZIP/);
assert.ok(isZipName('A.ZIP') && !isZipName('a.zip.exe'));
console.log('zip tests passed');
