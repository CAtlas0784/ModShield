// กฎตรวจ pattern แบบ YARA-lite (ทำงานด้วย JS ตามแผนสำรอง) เขียนเองทั้งหมด
// แต่ละกฎ: strings (ASCII, ไม่สนตัวพิมพ์), need = จำนวนขั้นต่ำที่ต้องพบ, pts = คะแนน
export const RULES = [
  { id: 'eicar', pts: 100, need: 1, text: 'ตรงกับ EICAR test file', strings: ['EICAR-STANDARD-ANTIVIRUS-TEST-FILE'] },
  { id: 'inject_strings', pts: 15, need: 2, text: 'มีข้อความที่เกี่ยวกับการฉีดโค้ดเข้าโปรเซสอื่น', strings: ['WriteProcessMemory', 'CreateRemoteThread', 'VirtualAllocEx', 'NtCreateThreadEx'] },
  { id: 'keylog', pts: 15, need: 2, text: 'มีข้อความที่เกี่ยวกับการดักจับคีย์บอร์ด', strings: ['GetAsyncKeyState', 'SetWindowsHookEx', 'GetKeyboardState', 'keylog'] },
  { id: 'downloader', pts: 15, need: 2, text: 'มีข้อความเหมือนตัวดาวน์โหลดไฟล์ภายนอก', strings: ['URLDownloadToFile', 'powershell -', 'Invoke-WebRequest', 'http://', 'certutil -urlcache'] },
  { id: 'persist', pts: 12, need: 1, text: 'อ้างถึงตำแหน่ง registry ที่ใช้ตั้งให้รันตอนเปิดเครื่อง', strings: ['CurrentVersion\\Run', 'CurrentVersion\\RunOnce'] },
  { id: 'discord_token', pts: 25, need: 1, text: 'อ้างถึงที่เก็บ token ของ Discord/เบราว์เซอร์ (อาจขโมยบัญชี)', strings: ['discord\\Local Storage', 'Login Data', 'leveldb', 'discord.com/api/webhooks'] },
  { id: 'antidebug', pts: 8, need: 1, text: 'มีเทคนิคหลบการวิเคราะห์ (anti-debug / anti-VM)', strings: ['IsDebuggerPresent', 'VBoxService', 'VMwareTray', 'SbieDll'] },
  { id: 'packer_upx', pts: 12, need: 1, text: 'ถูกบีบอัดด้วย UPX', strings: ['UPX0', 'UPX1', 'UPX!'] },
  { id: 'cmd_exec', pts: 8, need: 2, text: 'สั่งรันคำสั่งระบบ', strings: ['cmd.exe /c', 'powershell', 'wscript.shell', 'mshta'] },
  { id: 'ransom_note', pts: 30, need: 2, text: 'มีข้อความคล้ายโน้ตเรียกค่าไถ่', strings: ['your files have been encrypted', 'bitcoin', 'decrypt', 'ransom'] },
];

export function scanRules(buffer) {
  // แปลงเป็นข้อความ latin1 เพื่อค้นหา (จำกัด 64 MB)
  const bytes = new Uint8Array(buffer, 0, Math.min(buffer.byteLength, 64 * 1024 * 1024));
  const hay = new TextDecoder('latin1').decode(bytes).toLowerCase();
  const hits = [];
  for (const r of RULES) {
    const found = r.strings.filter((s) => hay.includes(s.toLowerCase()));
    if (found.length >= r.need) hits.push({ id: r.id, pts: r.pts, text: r.text, found });
  }
  return hits;
}
