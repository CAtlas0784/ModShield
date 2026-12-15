// Integrity monitor: snapshot โฟลเดอร์ (path, size, sha256) แล้วเทียบกับ snapshot ก่อนหน้า
// ฟังก์ชัน diff เป็น pure function ทดสอบได้ใน Node

export function diffSnapshots(before, after) {
  const a = new Map(before.files.map((f) => [f.path, f]));
  const b = new Map(after.files.map((f) => [f.path, f]));
  const added = [], removed = [], changed = [];
  for (const [p, f] of b) {
    const o = a.get(p);
    if (!o) added.push(f);
    else if (o.hash !== f.hash) changed.push({ path: p, before: o, after: f });
  }
  for (const [p, f] of a) if (!b.has(p)) removed.push(f);
  const byPath = (x, y) => (x.path || '').localeCompare(y.path || '');
  return { added: added.sort(byPath), removed: removed.sort(byPath), changed: changed.sort(byPath), unchanged: b.size - added.length - changed.length };
}

const MAX_HASH = 200 * 1024 * 1024; // ข้ามไฟล์ใหญ่เกินนี้ (เทียบจากขนาดแทน)

async function sha256Hex(buf) {
  const h = await crypto.subtle.digest('SHA-256', buf);
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// entries: [{ path, file }]
export async function takeSnapshot(entries, folderName, onProgress) {
  const files = [];
  let i = 0;
  for (const { path, file } of entries) {
    const rec = { path, size: file.size, hash: null };
    if (file.size <= MAX_HASH) rec.hash = await sha256Hex(await file.arrayBuffer());
    else rec.hash = `size:${file.size}:${file.lastModified}`;
    files.push(rec);
    onProgress?.(++i, entries.length);
  }
  return { folder: folderName, takenAt: new Date().toISOString(), files };
}

export const supportsDirPicker = () => typeof window !== 'undefined' && 'showDirectoryPicker' in window;

async function walk(dirHandle, prefix, out) {
  for await (const [name, h] of dirHandle.entries()) {
    if (h.kind === 'file') out.push({ path: prefix + name, file: await h.getFile() });
    else await walk(h, prefix + name + '/', out);
  }
}

// ใช้ File System Access API (Chrome/Edge) ถ้าไม่มีให้ใช้ input webkitdirectory แทน
export async function pickFolder(fallbackInput) {
  if (supportsDirPicker()) {
    const dir = await window.showDirectoryPicker();
    const out = [];
    await walk(dir, '', out);
    return { name: dir.name, entries: out };
  }
  return new Promise((resolve, reject) => {
    fallbackInput.onchange = () => {
      const fs = [...fallbackInput.files];
      if (!fs.length) return reject(new Error('ไม่ได้เลือกโฟลเดอร์'));
      const root = fs[0].webkitRelativePath.split('/')[0];
      resolve({ name: root, entries: fs.map((f) => ({ path: f.webkitRelativePath.split('/').slice(1).join('/'), file: f })) });
      fallbackInput.value = '';
    };
    fallbackInput.click();
  });
}
