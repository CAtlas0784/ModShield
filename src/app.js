import { parsePE } from './pe.js';
import { scanRules } from './rules.js';
import { scoreFile, LEVEL_TEXT } from './score.js';

const $ = (id) => document.getElementById(id);
let db = {};
fetch('db/known-hashes.json').then((r) => r.json()).then((j) => { db = j; }).catch(() => {});

export async function sha256(buf) {
  const h = await crypto.subtle.digest('SHA-256', buf);
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtSize = (n) => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB';

let last = null;

function renderBody(r) {
  const { file, hash, size, ms, result, pe, peError, rules } = r;
  const lv = result.level;
  const sections = pe ? `<div class="card"><h3>Sections (entropy ใกล้ 8 = ข้อมูลถูกบีบอัด/เข้ารหัส)</h3>
    <table><tr><th>ชื่อ</th><th>ขนาด</th><th>entropy</th><th></th></tr>${pe.sections.map((s) =>
      `<tr><td>${esc(s.name)}</td><td>${fmtSize(s.rawSize)}</td><td>${s.entropy.toFixed(2)}</td><td><div class="bar"><i class="${s.entropy > 7.2 ? 'hot' : ''}" style="width:${(s.entropy / 8 * 100).toFixed(0)}%"></i></div></td></tr>`).join('')}</table></div>` : '';
  const imports = pe ? `<div class="card"><h3>Imports — ${pe.imports.length} DLL</h3>${pe.imports.map((i) =>
      `<details><summary>${esc(i.dll)} <small>(${i.functions.length})</small></summary><p>${esc(i.functions.join(', ') || '—')}</p></details>`).join('') || '<p class="meta">ไม่มี</p>'}</div>` : '';
  return `
    <div class="card"><div class="top lv-${lv}">
      <div class="gauge" style="--v:${result.score}"><div><b>${result.score}</b><span>/ 100</span></div></div>
      <div>
        <div class="verdict">${LEVEL_TEXT[lv]}</div>
        <div class="meta"><b>${esc(file)}</b> · ${fmtSize(size)} · วิเคราะห์ใน ${ms} ms${pe ? ` · ${pe.is64 ? '64' : '32'}-bit ${pe.isDll ? 'DLL' : 'EXE'}` : ''}</div>
        <div class="meta">SHA-256: <code>${hash}</code></div>
      </div></div></div>
    <div class="card"><h3>ทำไมถึงได้คะแนนนี้</h3><ul class="reasons">${result.reasons.map((x) =>
      `<li><span class="pts ${x.pts > 0 ? 'pos' : x.pts < 0 ? 'neg' : ''}">${x.pts > 0 ? '+' : ''}${x.pts}</span><span>${esc(x.text)}</span></li>`).join('')}</ul></div>
    ${peError ? `<p class="notice">อ่านโครงสร้าง PE ไม่ได้: ${esc(peError)}</p>` : ''}
    ${sections}${imports}`;
}

async function analyze(file) {
  $('loading').classList.remove('hidden');
  $('result').innerHTML = '';
  $('intro').classList.add('hidden');
  await new Promise((r) => setTimeout(r, 30)); // ให้ UI วาด loading ก่อน
  try {
    const t0 = performance.now();
    const buf = await file.arrayBuffer();
    const hash = await sha256(buf);
    let pe = null, peError = null;
    try { pe = parsePE(buf); } catch (e) { peError = e.message; }
    const rules = scanRules(buf);
    const result = scoreFile({ pe, known: db[hash], rules });
    last = { file: file.name, hash, size: file.size, ms: Math.round(performance.now() - t0), result, pe, peError, rules };
    $('result').innerHTML = renderBody(last) + `<div class="actions">
      <button class="primary" id="exp">⬇️ ดาวน์โหลดรายงาน HTML</button>
      <button id="again">ตรวจไฟล์อื่น</button></div>`;
    $('exp').onclick = exportReport;
    $('again').onclick = () => $('file').click();
  } catch (e) {
    $('result').innerHTML = `<p class="notice">เกิดข้อผิดพลาด: ${esc(e.message)}</p>`;
  } finally {
    $('loading').classList.add('hidden');
    $('result').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
}

function exportReport() {
  const css = [...document.styleSheets].map((s) => { try { return [...s.cssRules].map((r) => r.cssText).join('\n'); } catch { return ''; } }).join('\n');
  const html = `<!DOCTYPE html><html lang="th"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>รายงาน ModShield — ${esc(last.file)}</title><style>${css}</style></head><body><div class="wrap"><header><h1>🛡️ รายงาน ModShield</h1><p>สร้างเมื่อ ${new Date().toLocaleString('th-TH')}</p></header>${renderBody(last)}<p class="notice">รายงานนี้เป็นการประเมินความเสี่ยงเบื้องต้น ไม่ใช่การรับรองความปลอดภัย</p></div></body></html>`;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([html], { type: 'text/html' }));
  a.download = `modshield-${last.hash.slice(0, 8)}.html`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

const drop = $('drop');
$('file').addEventListener('change', (e) => { if (e.target.files[0]) analyze(e.target.files[0]); e.target.value = ''; });
['dragenter', 'dragover'].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add('over'); }));
['dragleave', 'drop'].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove('over'); }));
drop.addEventListener('drop', (e) => { if (e.dataTransfer.files[0]) analyze(e.dataTransfer.files[0]); });
drop.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('file').click(); } });
window.addEventListener('dragover', (e) => e.preventDefault());
window.addEventListener('drop', (e) => e.preventDefault());
