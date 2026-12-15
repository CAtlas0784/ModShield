// ตรวจว่าไฟล์ตัวอย่างของเบราว์เซอร์ (src/demo.js) ให้ผลตรงกับที่ UI อธิบาย
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { DEMOS } from '../src/demo.js';
import { parsePE } from '../src/pe.js';
import { scanRules } from '../src/rules.js';
import { scoreFile } from '../src/score.js';
const known = JSON.parse(fs.readFileSync(new URL('../db/known-hashes.json', import.meta.url)));
const expect = { safe: ['low'], inject: ['mid', 'high'], keylog: ['mid', 'high'], packed: ['mid', 'high'], stealer: ['mid', 'high'], bad: ['bad'] };
for (const d of DEMOS) {
  const u8 = d.make(); const ab = u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
  let pe = null; try { pe = parsePE(ab); } catch { /* ไม่ใช่ PE */ }
  const hash = crypto.createHash('sha256').update(u8).digest('hex');
  const r = scoreFile({ pe, known: known[hash], rules: scanRules(ab) });
  assert.ok(expect[d.id].includes(r.level), `${d.id}: ได้ ${r.level} (${r.score}) คาด ${expect[d.id]}`);
  console.log(d.id.padEnd(8), String(r.score).padStart(3), r.level);
}
console.log('demo tests passed');
