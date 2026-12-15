// ทดสอบ 7z ด้วยไฟล์จริงที่ 7z.exe สร้าง (ข้ามถ้าไม่มี 7-Zip) เทียบเนื้อหากับต้นฉบับทุกไบต์
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, openAsBlob, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expandArchives } from '../src/archive.js';

const Z = ['7z', 'C:/Program Files/7-Zip/7z.exe', '/usr/bin/7z', '/usr/bin/7zz'].find((p) => { try { execFileSync(p, ['i'], { stdio: 'pipe' }); return true; } catch { return false; } });
if (!Z) console.log('ข้ามเทสต์ 7z: ไม่พบ 7-Zip');
else {
  const root = mkdtempSync(join(tmpdir(), 'ms-7z-')), src = join(root, 'src');
  mkdirSync(join(src, 'sub'), { recursive: true });
  const rnd = Buffer.alloc(70000); for (let i = 0; i < rnd.length; i++) rnd[i] = (i * 2654435761 >>> 13) & 255;
  const files = { 'readme.txt': Buffer.from('hello 7z\n'.repeat(500)), 'empty.txt': Buffer.alloc(0), 'sub/rand.bin': rnd, 'sub/ไทย.dat': Buffer.from('สวัสดี'.repeat(3000)) };
  for (const x of ['C:/Windows/System32/notepad.exe', 'C:/Windows/System32/kernel32.dll']) if (existsSync(x)) files[x.split('/').pop()] = readFileSync(x); // x86/x64 จริง สำหรับ BCJ
  for (const [k, v] of Object.entries(files)) writeFileSync(join(src, k), v);
  const variants = { lzma2: [], lzma: ['-m0=LZMA'], copy: ['-mx0'], bzip2: ['-m0=BZip2'], deflate: ['-m0=Deflate'], nohc: ['-mhc=off'], nonsolid: ['-ms=off'], bcj: ['-mf=BCJ'], bcj2: ['-m0=BCJ2', '-m1=LZMA', '-m2=LZMA', '-m3=LZMA', '-mb0:1', '-mb0s1:2', '-mb0s2:3'], delta: ['-mf=Delta:4'], ultra: ['-mx9', '-mmt=4'] };
  for (const [name, args] of Object.entries(variants)) {
    const out = join(root, name + '.7z');
    execFileSync(Z, ['a', '-bso0', ...args, out, '.'], { cwd: src, stdio: 'pipe' });
    const r = await expandArchives([new File([await openAsBlob(out)], name + '.7z')]);
    assert.deepEqual(r.notes, [], `${name}: ${r.notes}`);
    assert.equal(r.files.length, Object.keys(files).length, `${name}: จำนวนไฟล์`);
    for (const f of r.files) {
      const key = f.name.slice(f.name.indexOf(' › ') + 3), want = files[key];
      assert.ok(want, `${name}: ไฟล์เกิน ${key}`);
      assert.ok(Buffer.from(await f.arrayBuffer()).equals(want), `${name}: เนื้อหา ${key} ไม่ตรง`);
    }
  }
  // เข้ารหัส -> แจ้งเหตุผล ไม่ล้ม
  const enc = join(root, 'enc.7z'); execFileSync(Z, ['a', '-bso0', '-mhe=on', '-pSECRET', enc, '.'], { cwd: src, stdio: 'pipe' });
  const e = await expandArchives([new File([await openAsBlob(enc)], 'enc.7z')]);
  assert.equal(e.files.length, 0); assert.match(e.notes[0], /เข้ารหัส/);
  console.log('7z tests passed (' + Object.keys(variants).length + ' variants)');
}
