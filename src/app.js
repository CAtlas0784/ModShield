import { parsePE } from './pe.js';
import { scanRules } from './rules.js';
import { scoreFile, LEVEL_TEXT, API_GROUPS } from './score.js';
import { takeSnapshot, diffSnapshots, pickFolder, supportsDirPicker } from './integrity.js';
import { dropEntries, filesFromDrop, filesFromFolderInput, expandZips } from './inputs.js';
import { entropyBars, stripHTML } from './strip.js';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtSize = (n) => (n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB');
const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));

// ฐาน hash: no-cache กันข้อมูลเก่าค้างในเบราว์เซอร์
let db = {};
const dbReady = fetch('db/known-hashes.json', { cache: 'no-cache' }).then((r) => r.json()).then((j) => { db = j; }).catch(() => { /* ไม่มีฐานก็ยังตรวจส่วนอื่นได้ */ });
const SUS = new Set(Object.values(API_GROUPS).flatMap((g) => Object.keys(g.apis)));

const GROUP = { bad: 'danger', high: 'danger', mid: 'warn', low: 'ok', safe: 'ok', unknown: 'unk' };
const ADVICE = {
  bad: 'ไฟล์นี้ตรงกับฐานข้อมูลไฟล์อันตราย อย่ารัน และลบทิ้งทันที',
  high: 'พบพฤติกรรมเสี่ยงสูงหลายอย่าง ไม่แนะนำให้รัน เว้นแต่คุณเขียนเองหรือรู้จักผู้เขียนดี ถ้าสงสัย ให้ลองใน virtual machine',
  mid: 'พบสัญญาณน่าสงสัย ตรวจที่มาของไฟล์ก่อน: ผู้เขียนเชื่อถือได้ไหม โหลดมาจากเว็บทางการหรือเปล่า แล้วอ่านเหตุผลด้านล่างว่าตรงกับหน้าที่ของ mod หรือไม่',
  low: 'ไม่พบสัญญาณผิดปกติจากกฎที่มี แต่นี่ไม่ใช่การรับรองความปลอดภัย โหลดจากแหล่งที่เชื่อถือเสมอ',
  safe: 'hash ตรงกับไฟล์ที่รู้จักว่าปลอดภัย',
  unknown: 'วิเคราะห์โครงสร้างไม่ได้ (ไม่ใช่ไฟล์ PE หรือไฟล์เสีย) จึงตรวจได้เฉพาะ hash กับข้อความที่ซ่อนอยู่ในไฟล์',
};

const toast = (msg) => {
  const t = document.createElement('div'); t.className = 'toast'; t.textContent = msg; $('toasts').append(t);
  setTimeout(() => t.remove(), 2600);
};
async function sha256(buf) {
  const h = await crypto.subtle.digest('SHA-256', buf);
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
const cssVar = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();

// ---------- วิเคราะห์ ----------
const STEPS = ['อ่านไฟล์', 'คำนวณ SHA-256', 'อ่านโครงสร้าง PE', 'ตรวจ API และข้อความ', 'วัด entropy', 'สรุปคะแนน'];
const records = [];
let filter = 'all';

async function analyze(file, onStep, fast = false) {
  const t0 = performance.now();
  const sleep = fast ? () => {} : sleepMs; // หลายไฟล์ -> ไม่หน่วงเพื่อแอนิเมชัน
  onStep(0); const buf = await file.arrayBuffer();
  onStep(1); const hash = await sha256(buf); await sleep(70);
  onStep(2); let pe = null, peError = null;
  try { pe = parsePE(buf); } catch (e) { peError = e.message; }
  await sleep(70);
  onStep(3); await dbReady; const rules = scanRules(buf); await sleep(70);
  onStep(4); const bars = entropyBars(buf); await sleep(70);
  onStep(5); const result = scoreFile({ pe, known: db[hash], rules }); await sleep(70);
  return { id: crypto.randomUUID(), name: file.name, hash, size: file.size, ms: Math.max(0, Math.round(performance.now() - t0 - (fast ? 0 : 350))), result, pe, peError, rules, bars, at: new Date() };
}

function stripOf(r) {
  if (!r.bars.length) return '';
  return stripHTML({ bars: r.bars, size: r.size, sections: r.pe?.sections || [], stops: [cssVar('--e0'), cssVar('--e1'), cssVar('--e2')] });
}

function detailHTML(r) {
  const lvl = r.result.level, score = r.result.score;
  const sections = r.pe ? `<div class="kv">Sections</div><table class="plain"><tr><th>ชื่อ</th><th>ขนาด</th><th>entropy</th></tr>${r.pe.sections.map((s) =>
    `<tr><td>${esc(s.name)}</td><td>${fmtSize(s.rawSize)}</td><td class="${s.entropy > 7.2 ? 'hotc' : ''}">${s.entropy.toFixed(2)}${s.entropy > 7.2 ? ' (สูงผิดปกติ)' : ''}</td></tr>`).join('')}</table>` : '';
  const imps = r.pe ? `<div class="kv">Imports — ${r.pe.imports.length} DLL <span class="muted">(สีแดง = API ที่ ModShield ติดตามเป็นพิเศษ)</span></div>
    <input class="imp-search" type="search" placeholder="ค้นหา API หรือชื่อ DLL" aria-label="ค้นหา import">
    ${r.pe.imports.map((i) => `<details class="imp-dll"><summary>${esc(i.dll)} <small>${i.functions.length}</small></summary><div class="fn">${i.functions.map((f) => `<span class="${SUS.has(f) ? 'sus' : ''}">${esc(f)}</span>`).join('') || '—'}</div></details>`).join('') || '<p class="muted">ไม่มี</p>'}` : '';
  return `
    ${stripOf(r)}
    <p class="advice">${ADVICE[lvl]}</p>
    <table class="ledger" aria-label="เหตุผลของคะแนน">
      ${r.result.reasons.map((x) => `<tr><td>${esc(x.text)}</td><td class="${x.pts > 0 ? 'pos' : x.pts < 0 ? 'neg' : ''}">${x.pts > 0 ? '+' : ''}${x.pts}</td></tr>`).join('')}
      <tr class="total"><td>รวม</td><td>${score} / 100</td></tr>
    </table>
    <div class="scale" aria-hidden="true"><i></i><i></i><i></i><b style="left:calc(${Math.min(99.5, score)}% - 1px)"></b></div>
    <div class="scale-l" aria-hidden="true"><span>0</span><span>30 น่าสงสัย</span><span>60 เสี่ยงสูง</span><span>100</span></div>
    <div class="kv">SHA-256</div>
    <div class="hash"><code>${r.hash}</code><button class="link" data-copy="${r.hash}">คัดลอก</button></div>
    ${r.peError ? `<p class="muted">อ่านโครงสร้าง PE ไม่ได้: ${esc(r.peError)}</p>` : ''}
    ${r.pe ? `<details class="more"><summary>รายละเอียดโครงสร้าง PE</summary>${sections}${imps}</details>` : ''}`;
}

function slipHTML(r) {
  return `<article class="slip lv-${r.result.level} sweep" data-id="${r.id}" data-g="${GROUP[r.result.level]}">
    <button class="slip-head" aria-expanded="false">
      <span class="v">${LEVEL_TEXT[r.result.level]}</span>
      <span class="nm"><b title="${esc(r.name)}">${esc(r.name)}</b><small>${fmtSize(r.size)} · ${r.ms} ms${r.pe ? ` · ${r.pe.is64 ? '64' : '32'}-bit ${r.pe.isDll ? 'DLL' : 'EXE'}` : ''}</small></span>
      <span class="sc">${r.result.score}<small>/100</small></span>
    </button>
    <div class="slip-body">${detailHTML(r)}
      <div class="actions"><button class="btn" data-report>ดาวน์โหลดรายงาน HTML</button><button class="link" data-remove>ลบผลนี้</button></div>
    </div></article>`;
}

function setOpen(slip, open) {
  slip.classList.toggle('open', open);
  slip.querySelector('.slip-head').setAttribute('aria-expanded', open);
}

function updateSummary() {
  const n = (g) => records.filter((r) => GROUP[r.result.level] === g).length;
  const parts = [`ตรวจแล้ว ${records.length} ไฟล์`];
  if (n('danger')) parts.push(`<span class="r">เสี่ยง ${n('danger')}</span>`);
  if (n('warn')) parts.push(`<span class="a">น่าสงสัย ${n('warn')}</span>`);
  if (n('ok')) parts.push(`<span class="g">ปกติ ${n('ok')}</span>`);
  if (n('unk')) parts.push(`อ่านโครงสร้างไม่ได้ ${n('unk')}`);
  $('summary').innerHTML = parts.join(' · ');
  $('board').hidden = !records.length;
}
function applyFilter() {
  document.querySelectorAll('#results .slip').forEach((c) => { c.hidden = filter !== 'all' && filter !== c.dataset.g; });
  document.querySelectorAll('.fl').forEach((b) => b.setAttribute('aria-pressed', b.dataset.f === filter));
}

// ---------- แถบสถานะตอนอ่าน/แตก archive ----------
let busy = 0;
function setStatus(label, frac) {
  const el = $('status'); el.hidden = false;
  $('st-t').textContent = label;
  const bar = $('st-b'), known = typeof frac === 'number' && isFinite(frac);
  bar.classList.toggle('ind', !known);
  bar.style.width = known ? Math.max(2, Math.min(100, frac * 100)) + '%' : '';
  $('st-p').textContent = known ? Math.round(frac * 100) + '%' : '';
}
const endStatus = () => { if (--busy <= 0) { busy = 0; $('status').hidden = true; } };

// แตกใน Web Worker เพื่อไม่ให้หน้าเว็บค้าง ; ถ้า worker ใช้ไม่ได้ค่อยถอยไปทำบน main thread
function expandInWorker(files) {
  return new Promise((resolve, reject) => {
    let w;
    try { w = new Worker(new URL('./archive.worker.js', import.meta.url), { type: 'module' }); }
    catch (e) { e.workerFailed = true; reject(e); return; }
    w.onmessage = ({ data: m }) => {
      if (m.t === 'p') { setStatus(m.label, m.frac); return; }
      w.terminate();
      if (m.t === 'done') resolve({ files: m.files, notes: m.notes }); else reject(new Error(m.message));
    };
    w.onerror = (ev) => { w.terminate(); const e = new Error(ev.message || 'worker ใช้ไม่ได้'); e.workerFailed = true; reject(e); };
    w.postMessage({ id: 1, files });
  });
}
async function expand(files) {
  try { return await expandInWorker(files); }
  catch (e) { if (!e.workerFailed) throw e; return expandZips(files); }
}

// รับไฟล์/โฟลเดอร์/archive ทุกแบบ แล้วแตก archive ก่อนส่งเข้าตรวจ
async function scanInputs(filesPromise) {
  let list, notes = [];
  const showNotes = (items) => {
    const el = $('notes'); el.hidden = !items.length;
    el.innerHTML = items.length ? `<b>ข้าม ${items.length} รายการ</b><ul>${items.slice(0, 30).map((n) => `<li>${esc(n)}</li>`).join('')}</ul>${items.length > 30 ? `<p class="muted">…และอีก ${items.length - 30} รายการ</p>` : ''}` : '';
  };
  showNotes([]);
  busy++; setStatus('กำลังอ่านรายการไฟล์…', null);
  try {
    const got = await expand(await filesPromise);
    list = got.files; notes = got.notes;
  } catch (e) { showNotes(['อ่านไม่สำเร็จ: ' + e.message]); return; }
  finally { endStatus(); }
  if (notes.length) showNotes(notes);
  if (!list.length) { if (!notes.length) showNotes(['ไม่พบไฟล์ให้ตรวจ (เบราว์เซอร์ไม่ส่งไฟล์มา)']); return; }
  if (list.length > 1) toast(`พบ ${list.length} ไฟล์ กำลังตรวจ`);
  await scanFiles(list);
}

async function scanFiles(files) {
  const list = [...files].filter(Boolean);
  if (!list.length) return;
  $('board').hidden = false;
  for (const file of list) {
    const ph = document.createElement('div');
    ph.className = 'scanning';
    ph.innerHTML = `<b>${esc(file.name)}</b><span>${fmtSize(file.size)}</span><span class="stp">กำลังเริ่ม…</span><span></span><div class="bar"><i></i></div>`;
    $('results').prepend(ph);
    if (file === list[0]) ph.scrollIntoView({ behavior: 'smooth', block: 'center' });
    const onStep = (i) => { ph.querySelector('.stp').textContent = STEPS[i] + '…'; ph.querySelector('.bar i').style.width = ((i + 1) / STEPS.length * 100) + '%'; };
    try {
      const rec = await analyze(file, onStep, list.length > 5);
      records.unshift(rec);
      const tpl = document.createElement('div'); tpl.innerHTML = slipHTML(rec);
      const slip = tpl.firstElementChild;
      ph.replaceWith(slip);
      if (list.length === 1) setOpen(slip, true);
      applyFilter(); updateSummary();
      if (rec.result.score >= 60) toast(`${rec.name}: ${LEVEL_TEXT[rec.result.level]} (${rec.result.score}/100)`);
    } catch (e) {
      ph.className = 'scanning'; ph.innerHTML = `<b>${esc(file.name)}</b><span>ตรวจไม่สำเร็จ</span><span class="muted" style="grid-column:1/-1">${esc(e.message)}</span>`;
    }
  }
}

// ---------- รายงาน ----------
function exportReport(r) {
  const css = [...document.styleSheets].map((s) => { try { return [...s.cssRules].map((x) => x.cssText).join('\n'); } catch { return ''; } }).join('\n');
  const html = `<!DOCTYPE html><html lang="th"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>รายงาน ModShield — ${esc(r.name)}</title><style>${css}
.slip-body{display:block!important}.slip .strip-bars svg{animation:none!important}.imp-search,[data-copy]{display:none}body{font-family:system-ui,"Leelawadee UI",Tahoma,sans-serif}</style></head><body><div class="page">
<header class="top"><span class="mark">ModShield</span><span class="muted">รายงาน · ${r.at.toLocaleString('th-TH')}</span></header>
<article class="slip lv-${r.result.level}" style="margin-top:2rem"><div class="slip-head" style="cursor:default"><span class="v">${LEVEL_TEXT[r.result.level]}</span><span class="nm"><b>${esc(r.name)}</b><small>${fmtSize(r.size)}</small></span><span class="sc">${r.result.score}<small>/100</small></span></div>
<div class="slip-body">${detailHTML(r)}</div></article>
<footer class="foot"><p>รายงานนี้เป็นการประเมินความเสี่ยงเบื้องต้นจากชื่อ API, entropy และข้อความในไฟล์ ไม่ใช่การรับรองความปลอดภัย</p></footer></div></body></html>`;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([html], { type: 'text/html' }));
  a.download = `modshield-${r.hash.slice(0, 8)}.html`; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  toast('ดาวน์โหลดรายงานแล้ว');
}

// ---------- events ----------
$('results').addEventListener('click', (e) => {
  const slip = e.target.closest('.slip'); if (!slip) return;
  const copy = e.target.closest('[data-copy]');
  if (copy) { navigator.clipboard?.writeText(copy.dataset.copy).then(() => toast('คัดลอก hash แล้ว'), () => toast('คัดลอกไม่ได้')); return; }
  if (e.target.closest('[data-report]')) { exportReport(records.find((r) => r.id === slip.dataset.id)); return; }
  if (e.target.closest('[data-remove]')) {
    const i = records.findIndex((r) => r.id === slip.dataset.id); if (i >= 0) records.splice(i, 1);
    slip.remove(); updateSummary(); return;
  }
  if (e.target.closest('.slip-head')) setOpen(slip, !slip.classList.contains('open'));
});
$('results').addEventListener('input', (e) => {
  if (!e.target.matches('.imp-search')) return;
  const q = e.target.value.trim().toLowerCase();
  e.target.closest('.more').querySelectorAll('.imp-dll').forEach((d) => {
    const hit = !q || d.textContent.toLowerCase().includes(q);
    d.hidden = !hit; if (q && hit) d.open = true;
  });
});
document.querySelectorAll('.fl').forEach((b) => b.addEventListener('click', () => { filter = b.dataset.f; applyFilter(); }));
$('clear').onclick = () => { records.length = 0; $('results').innerHTML = ''; updateSummary(); };

const drop = $('drop'), fileInput = $('file');
drop.onclick = () => fileInput.click();
drop.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.click(); } });
fileInput.addEventListener('change', () => { const fs = [...fileInput.files]; fileInput.value = ''; scanInputs(fs); });
const dirInput = $('scandir');
$('pickdir').onclick = () => dirInput.click();
dirInput.addEventListener('change', () => { const fs = filesFromFolderInput(dirInput.files); dirInput.value = ''; scanInputs(fs); });

let depth = 0;
const hasFiles = (e) => [...(e.dataTransfer?.types || [])].includes('Files');
window.addEventListener('dragenter', (e) => { if (!hasFiles(e)) return; e.preventDefault(); depth++; $('veil').hidden = false; drop.classList.add('over'); });
window.addEventListener('dragover', (e) => { if (hasFiles(e)) e.preventDefault(); });
window.addEventListener('dragleave', (e) => { if (hasFiles(e) && --depth <= 0) { depth = 0; $('veil').hidden = true; drop.classList.remove('over'); } });
window.addEventListener('drop', (e) => {
  e.preventDefault(); depth = 0; $('veil').hidden = true; drop.classList.remove('over');
  if (e.dataTransfer?.files?.length) {
    showTab('scan');
    scanInputs(filesFromDrop(dropEntries(e.dataTransfer))); // dropEntries ต้องเรียกตอนนี้ก่อนที่ event จะหมดอายุ
  }
});
window.addEventListener('paste', (e) => { if (e.clipboardData?.files?.length) { showTab('scan'); scanInputs([...e.clipboardData.files]); } });

// ---------- แท็บ ----------
function showTab(name) {
  const scan = name === 'scan';
  $('panel-scan').hidden = !scan; $('panel-watch').hidden = scan;
  $('tab-scan').setAttribute('aria-selected', scan); $('tab-watch').setAttribute('aria-selected', !scan);
}
$('tab-scan').onclick = () => showTab('scan');
$('tab-watch').onclick = () => showTab('watch');
$('browsernote').textContent = supportsDirPicker() ? '' : 'เบราว์เซอร์นี้ไม่รองรับ File System Access API จึงใช้การเลือกโฟลเดอร์แบบทั่วไปแทน (Chrome และ Edge ใช้งานได้ลื่นกว่า)';

// ---------- เฝ้าโฟลเดอร์ ----------
const KEY = (n) => 'modshield:snap:' + n;
const isExec = (p) => /\.(exe|dll|asi|sys|bat|cmd|ps1|jar)$/i.test(p);
const group = (cls, title, items) => `<div class="diffgrp ${cls}"><h2>${title} (${items.length})</h2>${items.length ? `<ul>${items.map((x) => `<li>${esc(x.path)}${isExec(x.path) ? ' — ไฟล์รันได้' : ''}</li>`).join('')}</ul>` : '<p class="muted">ไม่มี</p>'}</div>`;

async function watch() {
  const out = $('watchresult');
  try {
    const { name, entries } = await pickFolder($('dirfallback'));
    if (!entries.length) { out.innerHTML = '<p class="stats">โฟลเดอร์นี้ไม่มีไฟล์</p>'; return; }
    out.innerHTML = `<div class="scanning" style="margin-top:1.4rem"><b>${esc(name)}</b><span id="prog">0/${entries.length}</span><div class="bar"><i id="pbar"></i></div></div>`;
    const snap = await takeSnapshot(entries, name, (i, n) => { $('prog').textContent = `${i}/${n}`; $('pbar').style.width = (i / n * 100) + '%'; });
    let prev = null;
    try { prev = JSON.parse(localStorage.getItem(KEY(name))); } catch { /* ไม่มี snapshot เดิม */ }
    const save = () => { try { localStorage.setItem(KEY(name), JSON.stringify(snap)); return true; } catch { return false; } };
    if (!prev) {
      const ok = save();
      out.innerHTML = `<p class="stats">บันทึก snapshot แรกของ “${esc(name)}” แล้ว (${snap.files.length} ไฟล์)</p><p class="muted">${ok ? 'เลือกโฟลเดอร์นี้อีกครั้งภายหลังเพื่อดูว่ามีอะไรเปลี่ยน' : 'พื้นที่เก็บของเบราว์เซอร์เต็ม จึงบันทึกไม่ได้'}</p>`;
      return;
    }
    const d = diffSnapshots(prev, snap);
    const clean = !d.added.length && !d.removed.length && !d.changed.length;
    out.innerHTML = `<p class="stats">${clean ? 'ไม่มีไฟล์ใดเปลี่ยนแปลง' : `แก้ไข ${d.changed.length} · เพิ่ม ${d.added.length} · หาย ${d.removed.length}`} · เหมือนเดิม ${d.unchanged}</p>
      <p class="muted">เทียบกับ snapshot ของ “${esc(name)}” เมื่อ ${new Date(prev.takenAt).toLocaleString('th-TH')}</p>
      ${clean ? '' : group('chg', 'ถูกแก้ไข', d.changed) + group('add', 'เพิ่มใหม่', d.added) + group('del', 'หายไป', d.removed) + '<p class="muted" style="margin-top:1rem">ถ้าไม่ได้เป็นคนเปลี่ยนเอง ให้นำไฟล์ที่รันได้ไปตรวจในแท็บ “ตรวจไฟล์”</p>'}
      <div class="actions"><button class="btn" id="rebase">ตั้ง snapshot นี้เป็นฐานใหม่</button><button class="link" id="dlsnap">ดาวน์โหลด snapshot (JSON)</button></div>`;
    $('rebase').onclick = () => toast(save() ? 'บันทึกฐานใหม่แล้ว' : 'บันทึกไม่ได้ พื้นที่เต็ม');
    $('dlsnap').onclick = () => {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([JSON.stringify(snap, null, 1)], { type: 'application/json' }));
      a.download = `modshield-snapshot-${name}.json`; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    };
  } catch (e) {
    out.innerHTML = e.name === 'AbortError' ? '' : `<p class="stats">เกิดข้อผิดพลาด: ${esc(e.message)}</p>`;
  }
}
$('pick').onclick = watch;
