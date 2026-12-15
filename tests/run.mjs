import fs from 'node:fs';
import { parsePE } from '../src/pe.js';
import { scoreFile } from '../src/score.js';
let fail = 0;
for (const p of process.argv.slice(2)) {
  const b = fs.readFileSync(p);
  const ab = b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
  const t = performance.now();
  try {
    const pe = parsePE(ab);
    const r = scoreFile({ pe });
    console.log(p, pe.is64 ? 'PE32+' : 'PE32', 'sections', pe.sections.length, 'dlls', pe.imports.length,
      'funcs', pe.imports.reduce((a, i) => a + i.functions.length, 0), 'score', r.score, Math.round(performance.now() - t) + 'ms');
  } catch (e) { console.log(p, 'ERR', e.message); }
}
