import { parsePE } from './pe.js';
import { scanRules } from './rules.js';
import { scoreFile, LEVEL_TEXT, API_GROUPS } from './score.js';
import { takeSnapshot, diffSnapshots, pickFolder, supportsDirPicker } from './integrity.js';
import { DEMOS, makeDemoFile } from './demo.js';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtSize = (n) => (n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const nextFrame = () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));

// ---------- ฐานข้อมูล hash (no-cache กันข้อมูลเก่าค้างในเบราว์เซอร์) ----------
let db = {};
const dbReady = fetch('db/known-hashes.json', { cache: 'no-cache' }).then((r) => r.json()).then((j) => { db = j; }).catch(() => { /* ไม่มีฐานก็ยังตรวจส่วนอื่นได้ */ });

const SUS = new Set(Object.values(API_GROUPS).flatMap((g) => Object.keys(g.apis)));

const LV = {
  bad: { icon: '☠️', group: 'danger', advice: 'ไฟล์นี้ตรงกับฐานข้อมูลไฟล์อันตราย <b>อย่ารัน</b> และลบทิ้งทันที' },
  high: { icon: '🚨', group: 'danger', advice: 'พฤติกรรมเสี่ยงสูงหลายอย่าง <b>ไม่แนะนำให้รัน</b> เว้นแต่คุณเขียนเองหรือรู้จักผู้เขียนดี ถ้าสงสัยให้ลองใน virtual machine' },
  mid: { icon: '⚠️', group: 'warn', advice: 'มีสัญญาณน่าสงสัย ตรวจที่มาของไฟล์ก่อน (ผู้เขียนเชื่อถือได้ไหม โหลดจากเว็บทางการหรือเปล่า) และอ่านเหตุผลด้านล่างว่าเข้าใจได้ไหม' },
  low: { icon: '✅', group: 'ok', advice: 'ไม่พบสัญญาณผิดปกติจากกฎที่มี แต่ยังไม่ใช่การรับรองความปลอดภัย โหลดจากแหล่งที่เชื่อถือเสมอ' },
  safe: { icon: '🛡️', group: 'ok', advice: 'hash ตรงกับไฟล์ที่รู้จักว่าปลอดภัย' },
  unknown: { icon: '❔', group: 'unk', advice: 'วิเคราะห์โครงสร้างไม่ได้ (ไม่ใช่ PE หรือไฟล์เสีย) ตรวจได้เฉพาะ hash กับ pattern ข้อความ' },
};

const toast = (msg) => {
  const t = document.createElement('div'); t.className = 'toast'; t.textContent = msg; $('toasts').append(t);
  setTimeout(() => { t.style.transition = 'opacity .3s'; t.style.opacity = 0; setTimeout(() => t.remove(), 300); }, 2600);
};

async function sha256(buf) {
  const h = await crypto.subtle.digest('SHA-256', buf);
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// ---------- วิเคราะห์ไฟล์ ----------
const STEPS = ['อ่านไฟล์', 'คำนวณ SHA-256', 'อ่านโครงสร้าง PE', 'ตรวจ API และ pattern', 'สรุปคะแนน'];
const records = [];
let filter = 'all';

async function analyze(file, onStep) {
  const t0 = performance.now();
  onStep(0); const buf = await file.arrayBuffer(); await sleep(60);
  onStep(1); const hash = await sha256(buf); await sleep(60);
  onStep(2); let pe = null, peError = null;
  try { pe = parsePE(buf); } catch (e) { peError = e.message; }
  await sleep(60);
  onStep(3); await dbReady; const rules = scanRules(buf); await sleep(60);
  onStep(4); const result = scoreFile({ pe, known: db[hash], rules }); await sleep(60);
  return { id: crypto.randomUUID(), name: file.name, hash, size: file.size, ms: Math.round(performance.now() - t0 - 300), result, pe, peError, rules, at: new Date() };
}

function detailHTML(r) {
  const lv = LV[r.result.level];
  const secs = r.pe ? `<div class="sec-h">Sections — entropy ใกล้ 8 = ข้อมูลถูกบีบอัด/เข้ารหัส</div><table><tr><th>ชื่อ</th><th>ขนาด</th><th>entropy</th><th></th></tr>${r.pe.sections.map((s) =>
    `<tr><td>${esc(s.name)}</td><td>${fmtSize(s.rawSize)}</td><td>${s.entropy.toFixed(2)}</td><td><div class="bar"><i class="${s.entropy > 7.2 ? 'hot' : ''}" style="width:${(s.entropy / 8 * 100).toFixed(0)}%"></i></div></td></tr>`).join('')}</table>` : '';
  const imps = r.pe ? `<div class="sec-h">Imports — ${r.pe.imports.length} DLL</div>
    <input class="imp-search" type="search" placeholder="🔎 ค้นหา API หรือชื่อ DLL…" aria-label="ค้นหา import">
    <div class="imp-list">${r.pe.imports.map((i) => `<details class="imp-dll"><summary>${esc(i.dll)} <small>(${i.functions.length})</small></summary><div class="fn">${i.functions.map((f) => `<span class="${SUS.has(f) ? 'sus' : ''}">${esc(f)}</span>`).join('') || '—'}</div></details>`).join('') || '<p class="muted">ไม่มี</p>'}</div>` : '';
  return `
    <div class="advice">${lv.icon} ${lv.advice}</div>
    <div class="meter"><i style="left:${Math.min(98, r.result.score)}%"></i></div>
    <div class="meter-l"><span>0 ปลอดภัย</span><span>30 น่าสงสัย</span><span>60 เสี่ยงสูง</span><span>100</span></div>
    <div class="sec-h">SHA-256</div>
    <div class="hash"><code>${r.hash}</code><button class="mini" data-copy="${r.hash}">คัดลอก</button></div>
    <div class="sec-h">ทำไมถึงได้คะแนนนี้</div>
    <ul class="reasons">${r.result.reasons.map((x, i) => `<li style="--i:${i}"><span class="pts ${x.pts > 0 ? 'pos' : x.pts < 0 ? 'neg' : ''}">${x.pts > 0 ? '+' : ''}${x.pts}</span><span>${esc(x.text)}</span></li>`).join('')}</ul>
    ${r.peError ? `<p class="muted">ℹ️ อ่านโครงสร้าง PE ไม่ได้: ${esc(r.peError)}</p>` : ''}
    ${secs}${imps}`;
}

const RING_C = 226.2;
function cardHTML(r) {
  const lv = LV[r.result.level];
  return `<article class="rc lv-${r.result.level}" data-id="${r.id}" data-g="${lv.group}">
    <button class="rc-head" aria-expanded="false">
      <div class="ring"><svg viewBox="0 0 80 80" aria-hidden="true"><circle class="tr" cx="40" cy="40" r="36"/><circle class="pg" cx="40" cy="40" r="36"/></svg><b>0</b></div>
      <div class="rc-main">
        <div class="rc-name" title="${esc(r.name)}">${esc(r.name)}</div>
        <div class="rc-sub">${fmtSize(r.size)} · ${r.ms} ms${r.pe ? ` · ${r.pe.is64 ? '64' : '32'}-bit ${r.pe.isDll ? 'DLL' : 'EXE'}` : ''}</div>
        <span class="verdict">${lv.icon} ${LEVEL_TEXT[r.result.level]}</span>
      </div>
      <span class="chev" aria-hidden="true">▾</span>
    </button>
    <div class="rc-body">${detailHTML(r)}
      <div class="actions"><button class="primary" data-report>⬇️ ดาวน์โหลดรายงาน HTML</button><button class="sec" data-remove>ลบผลนี้</button></div>
    </div></article>`;
}

function countUp(el, to, ms = 900) {
  const t0 = performance.now();
  const tick = (t) => { const p = Math.min(1, (t - t0) / ms); el.textContent = Math.round(to * (1 - Math.pow(1 - p, 3))); if (p < 1) requestAnimationFrame(tick); };
  requestAnimationFrame(tick);
}
function animateAnimated(node, score) {
  const pg = node.querySelector('.pg');
  pg.style.strokeDashoffset = RING_C * (1 - score / 100);
  countUp(node.querySelector('.ring b'), score);
}

function updateSummary() {
  const g = (k) => records.filter((r) => LV[r.result.level].group === k).length;
  const set = (id, v) => { const el = $(id); if (el.textContent !== String(v)) { el.textContent = v; el.animate([{ transform: 'scale(1.35)' }, { transform: 'scale(1)' }], { duration: 300 }); } };
  set('n-all', records.length); set('n-danger', g('danger')); set('n-warn', g('warn')); set('n-ok', g('ok'));
  $('board').classList.toggle('hidden', !records.length);
  $('how').classList.toggle('hidden', !!records.length);
}
function applyFilter() {
  document.querySelectorAll('#results .rc').forEach((c) => {
    const g = c.dataset.g;
    c.classList.toggle('hidden', filter !== 'all' && filter !== g);
  });
}

async function scanFiles(files) {
  const list = [...files].filter(Boolean);
  if (!list.length) return;
  $('board').classList.remove('hidden'); $('how').classList.add('hidden');
  for (const file of list) {
    const ph = document.createElement('article');
    ph.className = 'rc scan';
    ph.innerHTML = `<div class="scan"><div class="scan-t"><span class="spin"></span>${esc(file.name)} <span class="muted">(${fmtSize(file.size)})</span></div>
      <div class="steps">${STEPS.map((s) => `<span class="step">${s}</span>`).join('')}</div><div class="progress"><i></i></div></div>`;
    $('results').prepend(ph);
    if (list.length === 1 || file === list[0]) ph.scrollIntoView({ behavior: 'smooth', block: 'center' });
    const steps = ph.querySelectorAll('.step');
    const onStep = (i) => {
      steps.forEach((s, k) => { s.classList.toggle('done', k < i); s.classList.toggle('now', k === i); });
      ph.querySelector('.progress i').style.width = (i / STEPS.length * 100 + 10) + '%';
    };
    try {
      const rec = await analyze(file, onStep);
      records.unshift(rec);
      const tpl = document.createElement('div'); tpl.innerHTML = cardHTML(rec);
      const card = tpl.firstElementChild;
      ph.replaceWith(card);
      applyFilter(); updateSummary();
      await nextFrame();
      animateAnimated(card, rec.result.score);
      if (list.length === 1) openCard(card, true);
      if (rec.result.score >= 60) toast(`🚨 ${rec.name}: ${LEVEL_TEXT[rec.result.level]} (${rec.result.score}/100)`);
    } catch (e) {
      ph.innerHTML = `<div class="scan"><b>❌ ${esc(file.name)}</b><p class="muted">ตรวจไม่สำเร็จ: ${esc(e.message)}</p><button class="sec" data-remove>ปิด</button></div>`;
    }
  }
}

function openCard(card, open) {
  card.classList.toggle('open', open);
  card.querySelector('.rc-head').setAttribute('aria-expanded', open);
}

// ---------- รายงาน ----------
function exportReport(r) {
  const css = [...document.styleSheets].map((s) => { try { return [...s.cssRules].map((x) => x.cssText).join('\n'); } catch { return ''; } }).join('\n');
  const lv = LV[r.result.level];
  const html = `<!DOCTYPE html><html lang="th" data-theme="${document.documentElement.dataset.theme || 'dark'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>รายงาน ModShield — ${esc(r.name)}</title><style>${css}
.rc-body{display:block!important}.rc{animation:none!important}ul.reasons li{animation:none!important}.ring .pg{transition:none}.imp-search,.mini{display:none}</style></head><body><div class="wrap">
<h1 style="font-size:1.8rem">🛡️ รายงาน ModShield</h1><p class="muted">สร้างเมื่อ ${r.at.toLocaleString('th-TH')} · ไฟล์: <b>${esc(r.name)}</b> (${fmtSize(r.size)})</p>
<article class="rc lv-${r.result.level}"><div class="rc-head" style="cursor:default"><div class="ring"><svg viewBox="0 0 80 80"><circle class="tr" cx="40" cy="40" r="36"/><circle class="pg" cx="40" cy="40" r="36" style="stroke-dashoffset:${RING_C * (1 - r.result.score / 100)}"/></svg><b>${r.result.score}</b></div>
<div class="rc-main"><div class="rc-name">${esc(r.name)}</div><span class="verdict">${lv.icon} ${LEVEL_TEXT[r.result.level]}</span></div></div>
<div class="rc-body">${detailHTML(r)}</div></article>
<p class="notice">รายงานนี้เป็นการประเมินความเสี่ยงเบื้องต้น ไม่ใช่การรับรองความปลอดภัย</p></div></body></html>`;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([html], { type: 'text/html' }));
  a.download = `modshield-${r.hash.slice(0, 8)}.html`; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  toast('📄 ดาวน์โหลดรายงานแล้ว');
}

// ---------- events ----------
$('results').addEventListener('click', (e) => {
  const card = e.target.closest('.rc'); if (!card) return;
  if (e.target.closest('[data-copy]')) { navigator.clipboard?.writeText(e.target.closest('[data-copy]').dataset.copy).then(() => toast('คัดลอก hash แล้ว'), () => toast('คัดลอกไม่ได้')); return; }
  if (e.target.closest('[data-report]')) { exportReport(records.find((r) => r.id === card.dataset.id)); return; }
  if (e.target.closest('[data-remove]')) {
    const i = records.findIndex((r) => r.id === card.dataset.id); if (i >= 0) records.splice(i, 1);
    card.remove(); updateSummary(); return;
  }
  if (e.target.closest('.rc-head')) openCard(card, !card.classList.contains('open'));
});
$('results').addEventListener('input', (e) => {
  if (!e.target.matches('.imp-search')) return;
  const q = e.target.value.trim().toLowerCase();
  e.target.closest('.rc-body').querySelectorAll('.imp-dll').forEach((d) => {
    const hit = !q || d.textContent.toLowerCase().includes(q);
    d.classList.toggle('hidden', !hit); if (q && hit) d.open = true;
  });
});
document.querySelectorAll('.fl').forEach((b) => b.addEventListener('click', () => {
  filter = b.dataset.f; document.querySelectorAll('.fl').forEach((x) => x.classList.toggle('on', x === b)); applyFilter();
}));
$('clear').onclick = () => { records.length = 0; $('results').innerHTML = ''; updateSummary(); toast('ล้างผลทั้งหมดแล้ว'); };

const drop = $('drop'), fileInput = $('file');
drop.onclick = () => fileInput.click();
drop.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.click(); } });
fileInput.addEventListener('change', () => { const fs = [...fileInput.files]; fileInput.value = ''; scanFiles(fs); });

// วางไฟล์ได้ทั้งหน้า
let dragDepth = 0;
const hasFiles = (e) => [...(e.dataTransfer?.types || [])].includes('Files');
window.addEventListener('dragenter', (e) => { if (!hasFiles(e)) return; e.preventDefault(); dragDepth++; $('dropveil').classList.remove('hidden'); drop.classList.add('over'); });
window.addEventListener('dragover', (e) => { if (hasFiles(e)) e.preventDefault(); });
window.addEventListener('dragleave', (e) => { if (!hasFiles(e)) return; if (--dragDepth <= 0) { dragDepth = 0; $('dropveil').classList.add('hidden'); drop.classList.remove('over'); } });
window.addEventListener('drop', (e) => {
  e.preventDefault(); dragDepth = 0; $('dropveil').classList.add('hidden'); drop.classList.remove('over');
  if (e.dataTransfer?.files?.length) { showTab('scan'); scanFiles(e.dataTransfer.files); }
});
window.addEventListener('paste', (e) => { if (e.clipboardData?.files?.length) { showTab('scan'); scanFiles(e.clipboardData.files); } });

// ไฟล์ตัวอย่าง
$('demolist').innerHTML = DEMOS.map((d) => `<button class="demo" data-demo="${d.id}"><span class="em">${d.icon}</span><b>${d.label}</b><span>${d.hint}</span></button>`).join('');
$('demolist').addEventListener('click', (e) => {
  const b = e.target.closest('[data-demo]'); if (!b) return;
  scanFiles([makeDemoFile(DEMOS.find((d) => d.id === b.dataset.demo))]);
});

// ธีม
const root = document.documentElement;
const saved = localStorage.getItem('modshield:theme');
root.dataset.theme = saved || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
$('theme').onclick = () => { root.dataset.theme = root.dataset.theme === 'light' ? 'dark' : 'light'; localStorage.setItem('modshield:theme', root.dataset.theme); };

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
const dlist = (cls, sign, items) => items.length ? `<ul class="diff-list ${cls}">${items.map((x) => `<li>${sign} ${esc(x.path)}${isExec(x.path) ? ' ⚠️' : ''}</li>`).join('')}</ul>` : '<p class="muted">ไม่มี</p>';

async function watch() {
  const out = $('watchresult');
  try {
    const { name, entries } = await pickFolder($('dirfallback'));
    if (!entries.length) { out.innerHTML = '<div class="card">โฟลเดอร์ว่าง</div>'; return; }
    out.innerHTML = `<div class="card scan"><div class="scan-t"><span class="spin"></span>กำลังคำนวณ hash <span id="prog">0/${entries.length}</span></div><div class="progress"><i id="pbar"></i></div></div>`;
    const snap = await takeSnapshot(entries, name, (i, n) => { $('prog').textContent = `${i}/${n}`; $('pbar').style.width = (i / n * 100) + '%'; });
    let prev = null;
    try { prev = JSON.parse(localStorage.getItem(KEY(name))); } catch { /* ไม่มี snapshot เดิม */ }
    const save = () => { try { localStorage.setItem(KEY(name), JSON.stringify(snap)); return true; } catch { return false; } };
    if (!prev) {
      const ok = save();
      out.innerHTML = `<div class="card"><h3>📌 บันทึก snapshot แรกของ “${esc(name)}” แล้ว</h3><p>${snap.files.length} ไฟล์ ${ok ? '— เลือกโฟลเดอร์นี้อีกครั้งภายหลังเพื่อตรวจว่ามีอะไรเปลี่ยน' : '— พื้นที่เก็บของเบราว์เซอร์เต็ม บันทึกไม่ได้'}</p></div>`;
      toast(ok ? '📌 บันทึก snapshot แล้ว' : 'บันทึกไม่ได้ พื้นที่เต็ม');
      return;
    }
    const d = diffSnapshots(prev, snap);
    const clean = !d.added.length && !d.removed.length && !d.changed.length;
    out.innerHTML = `<div class="card"><h3>เทียบกับ snapshot เมื่อ ${new Date(prev.takenAt).toLocaleString('th-TH')} · “${esc(name)}”</h3>
      <div class="dstats"><span class="diff-chg">แก้ไข ${d.changed.length}</span><span class="diff-add">เพิ่ม ${d.added.length}</span><span class="diff-del">หาย ${d.removed.length}</span><span>เหมือนเดิม ${d.unchanged}</span></div>
      ${clean ? '<p>✅ ไม่มีไฟล์ใดเปลี่ยนแปลง</p>' : ''}</div>
      ${clean ? '' : `<div class="card"><h3>~ ไฟล์ที่ถูกแก้ไข</h3>${dlist('diff-chg', '~', d.changed)}<h3 style="margin-top:1rem">+ ไฟล์ที่เพิ่มใหม่</h3>${dlist('diff-add', '+', d.added)}<h3 style="margin-top:1rem">− ไฟล์ที่หายไป</h3>${dlist('diff-del', '−', d.removed)}<p class="muted">⚠️ = ไฟล์ที่รันได้ ถ้าไม่ได้เป็นคนเปลี่ยนเอง ให้นำไปตรวจในแท็บ “ตรวจไฟล์”</p></div>`}
      <div class="actions"><button class="primary" id="rebase">ตั้ง snapshot นี้เป็นฐานใหม่</button><button class="sec" id="dlsnap">ดาวน์โหลด snapshot (JSON)</button></div>`;
    if (!clean) toast(`พบการเปลี่ยนแปลง ${d.changed.length + d.added.length + d.removed.length} รายการ`);
    $('rebase').onclick = () => { toast(save() ? '✅ บันทึกฐานใหม่แล้ว' : 'บันทึกไม่ได้ (พื้นที่เต็ม)'); };
    $('dlsnap').onclick = () => {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([JSON.stringify(snap, null, 1)], { type: 'application/json' }));
      a.download = `modshield-snapshot-${name}.json`; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    };
  } catch (e) {
    out.innerHTML = e.name === 'AbortError' ? '' : `<div class="card">เกิดข้อผิดพลาด: ${esc(e.message)}</div>`;
  }
}
$('pick').onclick = watch;
