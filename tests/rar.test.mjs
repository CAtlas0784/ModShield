// ทดสอบ RAR ด้วยไฟล์จริงที่ Rar.exe สร้าง (RAR5) และตัวอย่าง RAR4 ถ้ามี (ข้ามถ้าไม่มี WinRAR)
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, openAsBlob, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expandArchives } from '../src/archive.js';

const R = ['C:/Program Files/WinRAR/Rar.exe', 'rar', '/usr/bin/rar'].find((p) => { try { execFileSync(p, [], { stdio: 'pipe' }); return true; } catch (e) { return !!e.status || e.status === 0 ? e.code !== 'ENOENT' : false; } });
if (!R) console.log('ข้ามเทสต์ RAR: ไม่พบ WinRAR/rar');
else {
  const root = mkdtempSync(join(tmpdir(), 'ms-rar-')), src = join(root, 'src');
  mkdirSync(join(src, 'sub'), { recursive: true });
  const rnd = Buffer.alloc(70000); for (let i = 0; i < rnd.length; i++) rnd[i] = (i * 2654435761 >>> 13) & 255;
  const files = { 'readme.txt': Buffer.from('hello rar\n'.repeat(800)), 'empty.txt': Buffer.alloc(0), 'sub/rand.bin': rnd, 'sub/ไทย.dat': Buffer.from('สวัสดี'.repeat(3000)) };
  for (const x of ['C:/Windows/System32/notepad.exe', 'C:/Windows/System32/kernel32.dll']) if (existsSync(x)) files[x.split('/').pop()] = readFileSync(x); // มี E8/E8E9 filter จริง
  for (const [k, v] of Object.entries(files)) writeFileSync(join(src, k), v);
  const variants = { store: ['-m0'], m1: ['-m1'], m3: ['-m3'], m5: ['-m5'], solid: ['-m3', '-s'], solid5: ['-m5', '-s'], delta: ['-m5', '-mcd+'] };
  for (const [name, args] of Object.entries(variants)) {
    const out = join(root, name + '.rar');
    execFileSync(R, ['a', '-r', '-ma5', '-idq', ...args, out, '.'], { cwd: src, stdio: 'pipe' });
    const r = await expandArchives([new File([await openAsBlob(out)], name + '.rar')]);
    assert.deepEqual(r.notes, [], `${name}: ${r.notes}`);
    assert.equal(r.files.length, Object.keys(files).length, `${name}: จำนวนไฟล์`);
    for (const f of r.files) {
      const key = f.name.slice(f.name.indexOf(' › ') + 3), want = files[key];
      assert.ok(want, `${name}: ไฟล์เกิน ${key}`);
      assert.ok(Buffer.from(await f.arrayBuffer()).equals(want), `${name}: เนื้อหา ${key} ไม่ตรง`);
    }
  }
  // เข้ารหัส -> แจ้งเหตุผล ไม่ล้ม (ทั้งแบบ header เข้ารหัสและเนื้อไฟล์)
  for (const [n, flag] of [['enc', '-p'], ['hp', '-hp']]) {
    const out = join(root, n + '.rar'); execFileSync(R, ['a', '-r', '-ma5', '-idq', flag + 'SECRET', out, '.'], { cwd: src, stdio: 'pipe' });
    const e = await expandArchives([new File([await openAsBlob(out)], n + '.rar')]);
    assert.equal(e.files.length, 0, n); assert.match(e.notes.join(), /เข้ารหัส|รหัสผ่าน/, n);
  }
  console.log('rar tests passed (' + Object.keys(variants).length + ' variants)');
}
