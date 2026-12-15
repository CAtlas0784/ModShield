# บันทึกความรู้: PE format และ YARA

## PE (Portable Executable) — รูปแบบไฟล์ .exe/.dll บน Windows
โครงสร้างที่ ModShield อ่าน (`src/pe.js`):

| ส่วน | ตำแหน่ง | ใช้ทำอะไร |
|---|---|---|
| DOS header | offset 0, ขึ้นต้น `MZ` | ตรวจว่าเป็น PE; `e_lfanew` (offset 0x3C) ชี้ไป PE header |
| PE signature | `PE\0\0` | ยืนยันอีกชั้น |
| COFF header | 20 ไบต์ | machine, จำนวน section, flag (DLL หรือ EXE) |
| Optional header | 96 ไบต์ (PE32) / 112 ไบต์ (PE32+) + data directory 16 ช่อง | magic 0x10B=PE32, 0x20B=PE32+; data directory[1]=Import, [4]=Security (ลายเซ็น) |
| Section table | 40 ไบต์ต่อ section | ชื่อ, RVA, ขนาด, ตำแหน่งในไฟล์, flag |
| Import table | ตาม RVA ใน data directory | รายชื่อ DLL และฟังก์ชันที่โปรแกรมเรียก |

- **RVA → file offset:** หา section ที่ RVA ตกอยู่ แล้วคำนวณ `rva - section.rva + section.rawPtr`
- **Import table:** แต่ละ DLL มี descriptor 20 ไบต์; thunk (4 ไบต์ PE32 / 8 ไบต์ PE32+) ชี้ไปยัง hint+ชื่อฟังก์ชัน; บิตสูงสุดตั้ง = import ด้วย ordinal
- **Entropy:** ข้อมูลทั่วไป ~4–6, โค้ดที่ถูกบีบอัด/เข้ารหัส (packer) ใกล้ 8 → ใช้เกณฑ์ > 7.2

### สิ่งที่ทำให้ parser พัง และการป้องกัน
ค่าใน header เชื่อไม่ได้ (e_lfanew ชี้นอกไฟล์, จำนวน section มหาศาล, import วนลูป) → ตรวจขอบเขตทุกครั้งด้วย `need()`, จำกัดจำนวน section/DLL/ฟังก์ชัน, ถ้าผิดปกติ throw แล้ว UI แสดง "อ่านไม่ได้" แทนการล้ม

## YARA
เครื่องมือบรรยาย pattern ของไฟล์ด้วยกฎ: `strings` (ข้อความ/hex/regex) + `condition` (เช่น `2 of them`)

```
rule inject_strings {
  strings: $a = "WriteProcessMemory" $b = "CreateRemoteThread" $c = "VirtualAllocEx"
  condition: 2 of them
}
```

**ที่ ModShield ทำจริง:** ไม่ได้ใช้ YARA WASM แต่เขียนกฎ 10 ข้อใน `src/rules.js` ที่มีโครงเดียวกัน (`strings` + `need` = ขั้นต่ำที่ต้องพบ) ค้นด้วย JS ล้วน ตามแผนสำรองใน PLAN.md ข้อดีคือเบา ไม่ต้องโหลด WASM; ข้อเสียคือรองรับแค่ข้อความ ไม่มี regex/hex/เงื่อนไขซับซ้อน — ถ้าจะต่อยอดค่อยเปลี่ยนเป็น YARA WASM โดยแปลงกฎเดิมเป็นไวยากรณ์ YARA ได้ตรงๆ
