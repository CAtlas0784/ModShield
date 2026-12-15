// รันการแตก archive นอก main thread เพื่อให้หน้าเว็บไม่ค้างตอนถอดไฟล์ใหญ่ แล้วส่งความคืบหน้ากลับ
import { expandArchives } from './archive.js';

self.onmessage = async (e) => {
  const { id, files } = e.data;
  let last = 0;
  try {
    const r = await expandArchives(files, undefined, (p) => {
      const now = Date.now();
      if (now - last > 80) { last = now; self.postMessage({ id, t: 'p', label: p.label, frac: p.frac }); }
    });
    self.postMessage({ id, t: 'done', files: r.files, notes: r.notes });
  } catch (err) {
    self.postMessage({ id, t: 'err', message: err.message });
  }
};
