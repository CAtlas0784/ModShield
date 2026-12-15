// สร้างชุดไฟล์ทดสอบลงโฟลเดอร์ test-files/ : node tests/make-samples.mjs
import fs from 'node:fs';
import crypto from 'node:crypto';
import { buildPE } from './gen-pe.mjs';

const out = new URL('../test-files/', import.meta.url);
fs.rmSync(out, { recursive: true, force: true });
const w = (rel, data) => { const u = new URL(rel, out); fs.mkdirSync(new URL('./', u), { recursive: true }); fs.writeFileSync(u, data); };

// 1) ควรได้ "เสี่ยงต่ำ"
w('1-ควรผ่าน/01_hello.exe', buildPE({ imports: ['ExitProcess', 'GetStdHandle', 'WriteFile'] }));
w('1-ควรผ่าน/02_modloader_ธรรมดา.dll', buildPE({ imports: ['LoadLibraryA', 'GetProcAddress', 'GetModuleHandleA'] }));
w('1-ควรผ่าน/03_readme.txt', 'ไฟล์ข้อความธรรมดา ไม่ใช่ PE');
// 2) ควรถูก flag (น่าสงสัย/เสี่ยงสูง) — ไฟล์จำลอง ไม่มีโค้ดทำงานจริง
w('2-ควรเตือน/01_injector.dll', buildPE({ imports: ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread'] }));
w('2-ควรเตือน/02_keylogger.exe', buildPE({ imports: ['SetWindowsHookExA', 'GetAsyncKeyState', 'GetKeyboardState'] }));
w('2-ควรเตือน/03_downloader.exe', buildPE({ imports: ['URLDownloadToFileA', 'ShellExecuteA', 'WinHttpOpen', 'WSAStartup'], extraText: 'http://evil.example/a.exe powershell -enc' }));
w('2-ควรเตือน/04_packed.exe', buildPE({ noImports: true, packedBytes: 8192 }));
w('2-ควรเตือน/05_upx_like.exe', buildPE({ packedBytes: 6000, extraText: 'UPX0 UPX1 UPX!' }));
w('2-ควรเตือน/06_token_stealer.exe', buildPE({ imports: ['InternetOpenUrlA', 'WinHttpOpen'], extraText: 'discord\\Local Storage\\leveldb discord.com/api/webhooks' }));
w('2-ควรเตือน/07_ransom_inject.exe', buildPE({ imports: ['WriteProcessMemory', 'CreateRemoteThread'], extraText: 'Your files have been encrypted. Pay bitcoin to decrypt.' }));
// 3) ควรได้ "อันตราย" (hash ตรงฐานข้อมูล)
w('3-ควรอันตราย/demo-known-bad.bin', 'ModShield demo: ไฟล์จำลองที่ถูกระบุว่าอันตรายในฐานข้อมูล (ไม่มีโค้ดจริง)'); // hash อยู่ใน db/known-hashes.json (ไม่ใช้ EICAR เพราะ Defender กักกัน)
// 4) ไฟล์เสีย — ต้องแจ้ง "อ่านไม่ได้" ห้ามพัง
const notepad = fs.readFileSync('C:/Windows/System32/notepad.exe');
w('4-ไฟล์เสีย/01_ว่าง.exe', Buffer.alloc(0));
w('4-ไฟล์เสีย/02_ตัดกลางไฟล์.exe', notepad.subarray(0, Math.floor(notepad.length / 2)));
w('4-ไฟล์เสีย/03_ข้อมูลสุ่ม.dll', crypto.randomBytes(1 << 20));
w('4-ไฟล์เสีย/04_header_เพี้ยน.exe', (() => { const b = Buffer.from(notepad.subarray(0, 4096)); b.writeUInt32LE(0xfffffff0, 0x3c); return b; })());
// 5) ไฟล์จริงของ Windows (สำเนา) — ควรเสี่ยงต่ำ ยกเว้น kernel32 ที่เป็น false positive ที่ทราบ
w('5-ไฟล์จริง/notepad.exe', notepad);
w('5-ไฟล์จริง/kernel32.dll(false-positive-ที่ทราบ).dll', fs.readFileSync('C:/Windows/System32/kernel32.dll'));
// 6) ทดสอบแท็บ "เฝ้าโฟลเดอร์": เลือก GameMods_v1 ก่อน แล้วเลือก GameMods_v2 (ชื่อโฟลเดอร์ต้องตรงกัน จึงให้ v2 อยู่คนละที่ชื่อเดียวกัน)
const game = (v) => {
  const base = `6-เฝ้าโฟลเดอร์/รอบ${v}/GameMods/`;
  w(base + 'game.exe', v === 1 ? 'game build 1' : 'game build 1 + แก้ไข');
  w(base + 'config.ini', 'volume=5');
  w(base + 'plugins/mod.asi', 'mod v1');
  if (v === 1) w(base + 'old_helper.dll', 'ตัวช่วยเก่า');
  else w(base + 'evil_new.dll', 'ไฟล์ที่โผล่มาใหม่');
};
game(1); game(2);
w('อ่านก่อน.txt', `ชุดไฟล์ทดสอบ ModShield — ทุกไฟล์ปลอดภัย รันไม่ได้ (ไม่มีโค้ดทำงานจริง)
โฟลเดอร์ 1-5: ลากทีละไฟล์ไปที่แท็บ "ตรวจไฟล์" เทียบผลกับชื่อโฟลเดอร์
โฟลเดอร์ 6: แท็บ "เฝ้าโฟลเดอร์" → เลือก รอบ1/GameMods → แล้วเลือก รอบ2/GameMods
  ควรเห็น: แก้ไข game.exe, เพิ่ม evil_new.dll, หาย old_helper.dll, เหมือนเดิม 2
หมายเหตุ: ไม่ได้ใส่ EICAR เพราะ Windows Defender กักกันทันที ใช้ demo-known-bad.bin (hash อยู่ในฐานข้อมูล) ทดสอบระดับ "อันตราย" แทน
`);
console.log('สร้างเสร็จ:', out.pathname);
