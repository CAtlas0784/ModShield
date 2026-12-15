# 🛡️ ModShield

ตรวจไฟล์ mod / patch / DLL ก่อนรัน วิเคราะห์ในเบราว์เซอร์ทั้งหมด **ไฟล์ไม่ถูกส่งออกจากเครื่อง** ให้คะแนนความเสี่ยง 0–100 พร้อมเหตุผลที่อ่านเข้าใจ

## ฟีเจอร์
- **ตรวจไฟล์:** SHA-256 เทียบฐาน (`db/known-hashes.json`), อ่าน PE32/PE32+ (sections, imports), ตรวจ API น่าสงสัยแบ่งหมวด, entropy, กฎ pattern 10 ข้อ, ดาวน์โหลดรายงาน HTML
- **เฝ้าโฟลเดอร์ (Integrity monitor):** snapshot hash ของทุกไฟล์ในโฟลเดอร์เกม/mod แล้วเทียบครั้งถัดไปว่าไฟล์ไหนถูกแก้/เพิ่ม/หาย (Chrome/Edge ใช้ File System Access API, เบราว์เซอร์อื่นใช้การเลือกโฟลเดอร์แบบทั่วไป)

## ใช้งาน
เปิดหน้าเว็บ → ลากไฟล์มาวาง → อ่านคะแนนและเหตุผล หรือไปแท็บ "เฝ้าโฟลเดอร์" → เลือกโฟลเดอร์

## รันในเครื่อง
```
npm run serve   # เปิด http://localhost:8765
npm test        # ทดสอบ integrity + benchmark แล้วเขียน docs/test-results.md
node tests/run.mjs <ไฟล์.exe>   # ดูผลของไฟล์เดียวใน Node
```

## โครงสร้าง
`src/pe.js` parser · `src/score.js` คะแนน · `src/rules.js` กฎ pattern · `src/integrity.js` snapshot/diff · `src/app.js` UI · `tests/` ชุดทดสอบ (`gen-pe.mjs` สร้างไฟล์ PE ปลอดภัยสำหรับทดสอบ) · `docs/` บันทึกความรู้และผลทดสอบ

## ผลทดสอบ
ดู [docs/test-results.md](docs/test-results.md) — ไฟล์ปกติ 32 ไฟล์, ไฟล์น่าสงสัย 9 ไฟล์ (สร้างเอง + EICAR), ไฟล์เสีย 9 ไฟล์ พร้อมข้อจำกัดของชุดทดสอบ

## ข้อจำกัด
- ไม่ใช่ antivirus: ผล "เสี่ยงต่ำ" ไม่ได้แปลว่าปลอดภัย; ไฟล์ที่เข้ารหัสหรือโหลด API ตอนรันจะหลุดได้
- เกิด false positive ได้กับไฟล์ที่เรียก API ฉีดโค้ดตามหน้าที่ปกติ (เช่น DLL ระบบ kernel32 ได้ ~50 คะแนน, เครื่องมือ mod loader)
- ชุดทดสอบ detection เป็นไฟล์ที่สร้างเอง ไม่ใช่มัลแวร์จริง
- ยังไม่มี API ตรวจ hash บน Vercel และไม่ได้ใช้ YARA WASM (ใช้กฎ JS แทน)

แผนและสถานะ: [PLAN.md](PLAN.md)
