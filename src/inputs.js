// รวมทางเข้าของไฟล์: ไฟล์เดี่ยว, โฟลเดอร์ (ลากวาง / เลือกโฟลเดอร์) และ ZIP -> รายการ File พร้อมชื่อแสดงเป็น path
import { expandArchives } from './archive.js';

const MAX_FILES = 2000;
const named = (file, name) => (name === file.name ? file : new File([file], name, { lastModified: file.lastModified }));

async function readAllEntries(reader) {
  const all = [];
  for (;;) { // readEntries คืนทีละก้อน (~100) ต้องเรียกซ้ำจนว่าง
    const batch = await new Promise((res, rej) => reader.readEntries(res, rej));
    if (!batch.length) return all;
    all.push(...batch);
  }
}

async function walkEntry(entry, prefix, out) {
  if (out.length >= MAX_FILES) return;
  if (entry.isFile) {
    const file = await new Promise((res, rej) => entry.file(res, rej));
    out.push(named(file, prefix + entry.name));
  } else if (entry.isDirectory) {
    for (const child of await readAllEntries(entry.createReader())) await walkEntry(child, prefix + entry.name + '/', out);
  }
}

// ต้องเรียกแบบ synchronous ตอนอยู่ใน drop event (DataTransferItem หมดอายุหลัง await)
export function dropEntries(dt) {
  const items = [...(dt?.items || [])].filter((i) => i.kind === 'file');
  const entries = items.map((i) => i.webkitGetAsEntry?.()).filter(Boolean);
  if (entries.length) return { entries };
  return { files: [...(dt?.files || [])] };
}

export async function filesFromDrop({ entries, files }) {
  if (files) return files;
  const out = [];
  for (const e of entries) await walkEntry(e, '', out);
  return out;
}

// input[webkitdirectory] -> File ที่ชื่อเป็น path ใต้โฟลเดอร์ที่เลือก
export const filesFromFolderInput = (fileList) =>
  [...fileList].slice(0, MAX_FILES).map((f) => named(f, f.webkitRelativePath || f.name));

// แตก archive (zip/tar/gz/bz2 ตรวจจาก magic bytes) ให้เป็นไฟล์ข้างใน ; notes = สิ่งที่แตกไม่ได้พร้อมเหตุผล
export const expandZips = (files) => expandArchives(files);
