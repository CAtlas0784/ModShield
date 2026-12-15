import { parsePE } from './pe.js';
import { scanRules } from './rules.js';
import { scoreFile, LEVEL_TEXT } from './score.js';
import { takeSnapshot, diffSnapshots, pickFolder, supportsDirPicker } from './integrity.js';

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

// ---------- แท็บ ----------
function showTab(name) {
  const scan = name === 'scan';
  $('panel-scan').classList.toggle('hidden', !scan);
  $('panel-watch').classList.toggle('hidden', scan);
  $('tab-scan').classList.toggle('on', scan); $('tab-watch').classList.toggle('on', !scan);
  $('tab-scan').setAttribute('aria-selected', scan); $('tab-watch').setAttribute('aria-selected', !scan);
}
$('tab-scan').onclick = () => showTab('scan');
$('tab-watch').onclick = () => showTab('watch');
$('browsernote').textContent = supportsDirPicker() ? '' : 'เบราว์เซอร์นี้ไม่รองรับ File System Access API จะใช้การเลือกโฟลเดอร์แบบทั่วไปแทน (Chrome/Edge ใช้งานได้ลื่นกว่า)';

// ---------- Integrity monitor ----------
const KEY = (n) => 'modshield:snap:' + n;
const isExec = (p) => /\.(exe|dll|asi|sys|bat|cmd|ps1|jar)$/i.test(p);
const list = (cls, sign, items) => items.length ? `<ul class="diff-list ${cls}">${items.map((x) => `<li>${sign} ${esc(x.path)}${isExec(x.path) ? ' ⚠️' : ''}</li>`).join('')}</ul>` : '<p class="meta">ไม่มี</p>';

async function watch() {
  const out = $('watchresult');
  try {
    const { name, entries } = await pickFolder($('dirfallback'));
    if (!entries.length) { out.innerHTML = '<p class="notice">โฟลเดอร์ว่าง</p>'; return; }
    out.innerHTML = `<div class="spinner">⏳ กำลังคำนวณ hash ${entries.length} ไฟล์… <span id="prog"></span></div>`;
    const snap = await takeSnapshot(entries, name, (i, n) => { $('prog').textContent = `${i}/${n}`; });
    let prev = null;
    try { prev = JSON.parse(localStorage.getItem(KEY(name))); } catch { /* ไม่มี snapshot เดิม */ }
    const save = () => { try { localStorage.setItem(KEY(name), JSON.stringify(snap)); return true; } catch { return false; } };
    if (!prev) {
      const ok = save();
      out.innerHTML = `<div class="card"><h3>บันทึก snapshot แรกของ “${esc(name)}” แล้ว</h3><p>${snap.files.length} ไฟล์ ${ok ? '— เลือกโฟลเดอร์นี้อีกครั้งภายหลังเพื่อตรวจว่ามีอะไรเปลี่ยน' : '— พื้นที่เก็บของเบราว์เซอร์เต็ม บันทึกไม่ได้'}</p></div>`;
      return;
    }
    const d = diffSnapshots(prev, snap);
    const clean = !d.added.length && !d.removed.length && !d.changed.length;
    out.innerHTML = `<div class="card"><h3>เทียบกับ snapshot เมื่อ ${new Date(prev.takenAt).toLocaleString('th-TH')} · “${esc(name)}”</h3>
      <p><span class="stat diff-chg">แก้ไข ${d.changed.length}</span><span class="stat diff-add">เพิ่ม ${d.added.length}</span><span class="stat diff-del">หาย ${d.removed.length}</span><span class="stat">เหมือนเดิม ${d.unchanged}</span></p>
      ${clean ? '<p class="meta">✅ ไม่มีไฟล์ใดเปลี่ยนแปลง</p>' : ''}</div>
      ${clean ? '' : `<div class="card"><h3>ไฟล์ที่ถูกแก้ไข</h3>${list('diff-chg', '~', d.changed)}<h3 style="margin-top:1rem">ไฟล์ที่เพิ่มใหม่</h3>${list('diff-add', '+', d.added)}<h3 style="margin-top:1rem">ไฟล์ที่หายไป</h3>${list('diff-del', '−', d.removed)}<p class="meta">⚠️ = ไฟล์ที่รันได้ ควรนำไปตรวจในแท็บ “ตรวจไฟล์” ถ้าไม่ได้เป็นคนเปลี่ยนเอง</p></div>`}
      <div class="actions"><button class="primary" id="rebase">ตั้ง snapshot นี้เป็นฐานใหม่</button><button id="dlsnap">ดาวน์โหลด snapshot (JSON)</button></div>`;
    $('rebase').onclick = () => { $('rebase').textContent = save() ? '✅ บันทึกแล้ว' : 'บันทึกไม่ได้ (พื้นที่เต็ม)'; };
    $('dlsnap').onclick = () => {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([JSON.stringify(snap, null, 1)], { type: 'application/json' }));
      a.download = `modshield-snapshot-${name}.json`; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    };
  } catch (e) {
    out.innerHTML = e.name === 'AbortError' ? '' : `<p class="notice">เกิดข้อผิดพลาด: ${esc(e.message)}</p>`;
  }
}
$('pick').onclick = watch;
