// ทดสอบตัวแตก archive ทุกรูปแบบด้วยไฟล์จริงที่ Python สร้าง (ข้ามถ้าไม่มี python)
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, openAsBlob, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expandArchives } from '../src/archive.js';

const dir = mkdtempSync(join(tmpdir(), 'ms-arch-'));
const py = `
import zipfile, tarfile, gzip, bz2, os, random, io, sys
d = sys.argv[1]; random.seed(7)
mixed = b''.join(random.choice([bytes(random.randrange(256) for _ in range(300)), b'ABCABCABC'*200, b'\\x00'*500, b'hello world '*50]) for _ in range(120))
files = {'mods/a.dll': mixed, 'readme.txt': b'plain text\\n'*10, 'deep/dir/ไทย.bin': bytes(range(256))*40, 'empty.txt': b''}
for name, comp in [('deflate', zipfile.ZIP_DEFLATED), ('bzip2', zipfile.ZIP_BZIP2), ('lzma', zipfile.ZIP_LZMA), ('stored', zipfile.ZIP_STORED)]:
    with zipfile.ZipFile(f'{d}/{name}.zip', 'w', comp) as z:
        for k, v in files.items(): z.writestr(k, v)
with zipfile.ZipFile(f'{d}/zip64.zip', 'w', zipfile.ZIP_DEFLATED) as z:
    for k, v in files.items():
        with z.open(k, 'w', force_zip64=True) as f: f.write(v)
for ext, mode in [('tar', 'w'), ('tar.gz', 'w:gz'), ('tar.bz2', 'w:bz2')]:
    with tarfile.open(f'{d}/t.{ext}', mode) as t:
        for k, v in files.items():
            if v: ti = tarfile.TarInfo(k); ti.size = len(v); t.addfile(ti, io.BytesIO(v))
        ti = tarfile.TarInfo('x/' + 'long'*40 + '/file.bin'); ti.size = 3; t.addfile(ti, io.BytesIO(b'abc'))
open(f'{d}/single.bin.gz', 'wb').write(gzip.compress(mixed))
open(f'{d}/single2.bin.bz2', 'wb').write(bz2.compress(mixed))
# zip ซ้อน tar.gz
with zipfile.ZipFile(f'{d}/nested.zip', 'w') as z: z.write(f'{d}/t.tar.gz', 'inner/t.tar.gz')
open(f'{d}/mixed.bin', 'wb').write(mixed)
`;
let ok = true;
try { execFileSync('python', ['-c', py, dir], { stdio: 'pipe' }); } catch (e) { ok = false; console.log('ข้ามเทสต์ archive: ใช้ python ไม่ได้ ->', String(e.message).split('\n')[0]); }

if (ok) {
  const orig = new Uint8Array(await (await openAsBlob(join(dir, 'mixed.bin'))).arrayBuffer());
  const same = async (f) => { const u = new Uint8Array(await f.arrayBuffer()); return u.length === orig.length && u.every((b, i) => b === orig[i]); };
  const expect = async (name, count) => {
    const { files, notes } = await expandArchives([new File([await openAsBlob(join(dir, name))], name)]);
    assert.deepEqual(notes, [], `${name}: ${notes}`);
    assert.equal(files.length, count, `${name}: ได้ ${files.length} ไฟล์`);
    return files;
  };
  for (const n of ['deflate', 'bzip2', 'lzma', 'stored', 'zip64']) {
    const fs = await expect(`${n}.zip`, 4);
    const a = fs.find((f) => f.name.endsWith('mods/a.dll')); assert.ok(a, n); assert.ok(await same(a), `${n}.zip เนื้อหาไม่ตรง`);
    assert.ok(fs.some((f) => f.name.endsWith('ไทย.bin')));
    const thai = fs.find((f) => f.name.endsWith('ไทย.bin')); assert.equal(thai.size, 256 * 40);
  }
  for (const n of ['t.tar', 't.tar.gz', 't.tar.bz2']) {
    const fs = await expect(n, 4);
    assert.ok(await same(fs.find((f) => f.name.endsWith('mods/a.dll'))), n);
    assert.ok(fs.some((f) => f.name.endsWith('long'.repeat(40) + '/file.bin')), `${n} longname`);
  }
  for (const n of ['single.bin.gz', 'single2.bin.bz2']) { const [f] = await expect(n, 1); assert.ok(await same(f), n); }
  assert.equal((await expect('nested.zip', 4)).length, 4);
  // 7z/rar แจ้งเหตุผล ไม่ล้ม
  const r = await expandArchives([new File([new Uint8Array([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 4])], 'x.7z')]);
  assert.equal(r.files.length, 0); assert.match(r.notes[0], /7z/);
  // ไฟล์ปกติผ่านตรงๆ
  const plain = await expandArchives([new File(['MZ....'], 'a.dll')]); assert.equal(plain.files[0].name, 'a.dll');
  console.log('archive tests passed (' + readdirSync(dir).length + ' fixtures)');
}

// inflate ที่เขียนเอง (ฐานของ Deflate64) ต้องตรงกับ zlib: ทั้ง fixed, dynamic และ stored
{
  const { inflate } = await import('../src/codecs.js');
  const { deflateRawSync } = await import('node:zlib');
  const rnd = Buffer.from({ length: 5000 }, (_, i) => (i * 7919 + (i >> 3)) & 255);
  const txt = Buffer.from('lorem ipsum dolor sit amet '.repeat(3000));
  for (const [buf, opt] of [[txt, {}], [txt, { level: 0 }], [rnd, {}], [Buffer.from('a'), {}], [Buffer.alloc(0), {}], [txt, { strategy: 4 }]]) {
    assert.deepEqual(Buffer.from(inflate(deflateRawSync(buf, opt), 1e8)), buf);
  }
  assert.throws(() => inflate(deflateRawSync(txt), 100), /เพดาน/);
  console.log('inflate tests passed');
}
