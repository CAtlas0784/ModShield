# 🛡️ ModShield

ตรวจไฟล์ mod / patch / DLL ก่อนรัน วิเคราะห์ในเบราว์เซอร์ทั้งหมด ไฟล์ไม่ถูกส่งออกจากเครื่อง

## วิธีใช้
เปิดหน้าเว็บ → ลากไฟล์มาวางหรือเลือกไฟล์ → อ่านคะแนน 0–100 และเหตุผล → ดาวน์โหลดรายงาน HTML ได้

## สิ่งที่ตรวจ
SHA-256 เทียบ `db/known-hashes.json` · โครงสร้าง PE (PE32/PE32+, sections, imports) · API น่าสงสัย · entropy · กฎ pattern 10 ข้อ (`src/rules.js`)

## รันในเครื่อง
```
python -m http.server 8765   # แล้วเปิด http://localhost:8765
node tests/run.mjs <ไฟล์.exe>  # ทดสอบ parser ด้วย Node
```

## ข้อจำกัด
ไม่ใช่ antivirus ผล "เสี่ยงต่ำ" ไม่ได้แปลว่าปลอดภัย ไฟล์ระบบ/เครื่องมือ mod ที่ทำงานถูกต้องอาจได้คะแนนสูง (false positive)

รายละเอียดแผนอยู่ใน PLAN.md
