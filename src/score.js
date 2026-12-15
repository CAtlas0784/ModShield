// คะแนนความเสี่ยง 0-100 พร้อมเหตุผลภาษาคนทั่วไป
// หมวด API: จำกัดคะแนนสูงสุดต่อหมวด เพื่อลด false positive จากไฟล์ที่เรียก API เดี่ยวๆ ตามปกติ
export const API_GROUPS = {
  inject: { cap: 40, label: 'ฉีดโค้ดเข้าโปรแกรมอื่น', apis: { WriteProcessMemory: 'เขียนหน่วยความจำของโปรแกรมอื่น', CreateRemoteThread: 'สั่งรันโค้ดในโปรแกรมอื่น', VirtualAllocEx: 'จองหน่วยความจำในโปรแกรมอื่น', NtCreateThreadEx: 'สร้าง thread ในโปรแกรมอื่น' }, each: 12, comboBonus: 15 },
  spy: { cap: 30, label: 'ดักจับการกดแป้นพิมพ์', apis: { SetWindowsHookExA: 'ดักจับ input ทั่วระบบ', SetWindowsHookExW: 'ดักจับ input ทั่วระบบ', GetAsyncKeyState: 'อ่านสถานะปุ่มคีย์บอร์ด', GetKeyboardState: 'อ่านสถานะคีย์บอร์ด' }, each: 10, comboBonus: 10 },
  net: { cap: 20, label: 'เชื่อมต่อเครือข่าย/ดาวน์โหลด', apis: { URLDownloadToFileA: 'ดาวน์โหลดไฟล์แล้วบันทึกลงเครื่อง', URLDownloadToFileW: 'ดาวน์โหลดไฟล์แล้วบันทึกลงเครื่อง', InternetOpenUrlA: 'เปิดลิงก์อินเทอร์เน็ต', WinHttpOpen: 'เชื่อมต่อ HTTP', WSAStartup: 'ใช้ socket' }, each: 5, comboBonus: 0 },
  evade: { cap: 12, label: 'หลบการวิเคราะห์', apis: { IsDebuggerPresent: 'ตรวจว่ากำลังถูก debug', CheckRemoteDebuggerPresent: 'ตรวจ debugger ภายนอก' }, each: 6, comboBonus: 0 },
  persist: { cap: 12, label: 'ตั้งให้รันเองตอนเปิดเครื่อง', apis: { RegSetValueExA: 'แก้ค่า registry', RegSetValueExW: 'แก้ค่า registry', ShellExecuteA: 'สั่งรันโปรแกรมอื่น', ShellExecuteW: 'สั่งรันโปรแกรมอื่น' }, each: 4, comboBonus: 0 },
};

export function levelOf(score) {
  return score >= 60 ? 'high' : score >= 30 ? 'mid' : 'low';
}
export const LEVEL_TEXT = { high: 'เสี่ยงสูง', mid: 'น่าสงสัย', low: 'เสี่ยงต่ำ', safe: 'ปลอดภัย (รู้จักไฟล์นี้)', bad: 'อันตราย (ตรงฐานข้อมูล)', unknown: 'วิเคราะห์ไม่ได้' };

export function scoreFile({ pe, known, rules = [] }) {
  const reasons = [];
  if (known?.status === 'malicious') return { score: 100, level: 'bad', reasons: [{ pts: 100, text: `hash ตรงกับฐานข้อมูลไฟล์อันตราย: ${known.name}` }] };
  if (known?.status === 'safe') return { score: 0, level: 'safe', reasons: [{ pts: 0, text: `hash ตรงกับไฟล์ที่รู้จัก: ${known.name}` }] };
  let score = 0;
  const add = (pts, text) => { score += pts; reasons.push({ pts, text }); };

  const eicar = rules.find((r) => r.id === 'eicar');
  if (eicar) return { score: 100, level: 'bad', reasons: [{ pts: 100, text: eicar.text + ' (ไฟล์ทดสอบ antivirus ไม่เป็นอันตรายจริง)' }] };

  if (pe) {
    const names = new Set(pe.imports.flatMap((i) => i.functions));
    for (const g of Object.values(API_GROUPS)) {
      const hit = Object.keys(g.apis).filter((a) => names.has(a));
      if (!hit.length) continue;
      let pts = hit.length * g.each + (hit.length >= 2 ? g.comboBonus : 0);
      pts = Math.min(g.cap, pts);
      add(pts, `${g.label}: เรียก ${hit.join(', ')}`);
    }
    for (const s of pe.sections) {
      if (s.entropy > 7.2 && s.rawSize > 1024) add(20, `section ${s.name} มี entropy ${s.entropy.toFixed(2)} (น่าจะถูก pack/เข้ารหัส)`);
    }
    if (pe.imports.length === 0) add(10, 'ไม่มี import table (อาจถูก pack หรือโหลด API เอง)');
    if (pe.hasSignature) add(-10, 'มีลายเซ็นดิจิทัลฝังในไฟล์ (ยังไม่ได้ตรวจว่าถูกต้อง)');
  }
  const covered = new Set(['inject_strings', 'keylog', 'antidebug']); // ซ้ำกับการตรวจ import
  for (const r of rules) if (!(pe && covered.has(r.id))) add(r.pts, `${r.text} (พบ: ${r.found.join(', ')})`);

  score = Math.max(0, Math.min(100, score));
  if (!pe && !rules.length) {
    return { score: 0, level: 'unknown', reasons: [{ pts: 0, text: 'ไม่ใช่ไฟล์ PE จึงตรวจได้เฉพาะ hash และ pattern ข้อความ' }] };
  }
  if (!reasons.length) reasons.push({ pts: 0, text: 'ไม่พบสิ่งผิดปกติจากกฎที่มี (ไม่ได้แปลว่าปลอดภัย 100%)' });
  return { score, level: levelOf(score), reasons };
}
