// สร้างไฟล์ตัวอย่างในเบราว์เซอร์ให้ลองกดตรวจได้ทันที (ปลอดภัย: ไม่มีโค้ดทำงานจริง มีแค่ชื่อ API ใน import table)
const enc = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff);
const align = (n, a) => Math.ceil(n / a) * a;

function randomBytes(n) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
  return out;
}

export function buildPE({ imports = ['ExitProcess'], dll = 'kernel32.dll', packedBytes = 0, extraText = '', noImports = false } = {}) {
  const FA = 0x200;
  const idata = new Uint8Array(0x400);
  const iv = new DataView(idata.buffer);
  const k = imports.length;
  const iltOff = 0x40, iatOff = iltOff + 8 * (k + 1);
  let cur = iatOff + 8 * (k + 1);
  const hintOffs = imports.map((n) => { const o = cur; idata.set(enc(n), o + 2); cur += align(2 + n.length + 1, 2); return o; });
  const dllOff = cur; idata.set(enc(dll), dllOff);
  hintOffs.forEach((o, i) => { iv.setUint32(iltOff + 8 * i, 0x2000 + o, true); iv.setUint32(iatOff + 8 * i, 0x2000 + o, true); });
  iv.setUint32(0, 0x2000 + iltOff, true); iv.setUint32(12, 0x2000 + dllOff, true); iv.setUint32(16, 0x2000 + iatOff, true);

  const text = new Uint8Array(align(Math.max(0x200, extraText.length + 16), FA)).fill(0xcc);
  text.set(enc(extraText), 4);

  const sections = [
    { name: '.text', rva: 0x1000, data: text, flags: 0x60000020 },
    { name: '.idata', rva: 0x2000, data: idata, flags: 0xc0000040 },
  ];
  if (packedBytes) sections.push({ name: '.packed', rva: 0x3000, data: randomBytes(packedBytes), flags: 0xc0000040 });
  const hdrSize = 0x400;
  let raw = hdrSize;
  sections.forEach((s) => { s.raw = raw; s.rawSize = align(s.data.length, FA); raw += s.rawSize; });
  const buf = new Uint8Array(raw);
  const v = new DataView(buf.buffer);
  buf.set(enc('MZ'), 0); v.setUint32(0x3c, 0x40, true);
  const pe = 0x40; buf.set(enc('PE\0\0'), pe);
  v.setUint16(pe + 4, 0x8664, true); v.setUint16(pe + 6, sections.length, true);
  v.setUint16(pe + 20, 240, true); v.setUint16(pe + 22, 0x0022, true);
  const o = pe + 24;
  v.setUint16(o, 0x20b, true); v.setUint32(o + 16, 0x1000, true);
  v.setUint32(o + 24, 0x40000000, true); v.setUint32(o + 28, 1, true);
  v.setUint32(o + 32, 0x1000, true); v.setUint32(o + 36, FA, true);
  v.setUint32(o + 56, 0x3000 + align(packedBytes || 1, 0x1000), true); v.setUint32(o + 60, hdrSize, true);
  v.setUint16(o + 68, 3, true); v.setUint32(o + 108, 16, true);
  if (!noImports) { v.setUint32(o + 120, 0x2000, true); v.setUint32(o + 124, 0x400, true); }
  const sh = o + 240;
  sections.forEach((s, i) => {
    const p = sh + i * 40; buf.set(enc(s.name), p);
    v.setUint32(p + 8, s.data.length, true); v.setUint32(p + 12, s.rva, true);
    v.setUint32(p + 16, s.rawSize, true); v.setUint32(p + 20, s.raw, true); v.setUint32(p + 36, s.flags, true);
    buf.set(s.data, s.raw);
  });
  return buf;
}

const utf8 = (s) => new TextEncoder().encode(s);

export const DEMOS = [
  { id: 'safe', icon: '✅', label: 'mod ธรรมดา', hint: 'เรียกแค่ LoadLibrary / GetProcAddress', name: 'nice_mod.dll', make: () => buildPE({ imports: ['LoadLibraryA', 'GetProcAddress', 'GetModuleHandleA', 'ExitProcess'] }) },
  { id: 'inject', icon: '💉', label: 'ฉีดโค้ด', hint: 'WriteProcessMemory + CreateRemoteThread', name: 'trainer_injector.dll', make: () => buildPE({ imports: ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread'] }) },
  { id: 'keylog', icon: '⌨️', label: 'ดักคีย์บอร์ด', hint: 'SetWindowsHookEx + GetAsyncKeyState', name: 'overlay_helper.exe', make: () => buildPE({ imports: ['SetWindowsHookExA', 'GetAsyncKeyState', 'GetKeyboardState'] }) },
  { id: 'packed', icon: '📦', label: 'ถูก pack', hint: 'entropy สูง ไม่มี import', name: 'launcher_packed.exe', make: () => buildPE({ noImports: true, packedBytes: 8192 }) },
  { id: 'stealer', icon: '🕵️', label: 'ขโมย token', hint: 'ข้อความ discord webhook', name: 'free_nitro.exe', make: () => buildPE({ imports: ['InternetOpenUrlA', 'WinHttpOpen'], extraText: 'discord\\Local Storage\\leveldb discord.com/api/webhooks' }) },
  { id: 'bad', icon: '☠️', label: 'hash อันตราย', hint: 'อยู่ในฐานข้อมูล (ไฟล์จำลอง)', name: 'demo-known-bad.bin', make: () => utf8('ModShield demo: ไฟล์จำลองที่ถูกระบุว่าอันตรายในฐานข้อมูล (ไม่มีโค้ดจริง)') },
];

export const makeDemoFile = (d) => new File([d.make()], d.name);
