# ผลการทดสอบ ModShield

สร้างอัตโนมัติด้วย `node tests/bench.mjs` เมื่อ 2026-12-15 · เกณฑ์ flag = คะแนน ≥ 30

ใช้ไฟล์ปลอดภัยเท่านั้น: exe ของ Windows (อ่านอย่างเดียว), ไฟล์ PE ที่สร้างเองด้วย `tests/gen-pe.mjs` (ไม่มีโค้ดทำงานจริง มีแค่ชื่อ API ใน import table), EICAR

## สรุปตัวชี้วัด

| ตัวชี้วัด | ผลที่วัดได้ | เป้าหมาย | ผ่าน? |
|---|---|---|---|
| Detection rate | 9/9 = 100.0% | ≥ 90% | ✅ |
| False positive | 0/32 = 0.0% | ≤ 10% | ✅ |
| ความเร็ว (ไฟล์ 10.0 MB) | 0.20 วินาที (ดีที่สุดใน 3 ครั้ง) | < 3 วินาที | ✅ |
| ความทนทาน | ไฟล์เสียที่ทำให้พัง 0/9 | 0 ไฟล์ | ✅ |

จำนวนไฟล์ปกติ 32 (เป้าหมาย ≥ 20) · ไฟล์น่าสงสัย 9 (เป้าหมาย 5–10 + EICAR)

## ไฟล์ปกติ

| ไฟล์ | คะแนน | ผล | อ่าน PE ได้ |
|---|---|---|---|
| agentactivationruntimestarter.exe | 0 | low | ได้ |
| AggregatorHost.exe | 10 | low | ได้ |
| aitstatic.exe | 16 | low | ได้ |
| alg.exe | 10 | low | ได้ |
| AppHostRegistrationVerifier.exe | 10 | low | ได้ |
| appidcertstorecheck.exe | 4 | low | ได้ |
| appidpolicyconverter.exe | 4 | low | ได้ |
| appidtel.exe | 4 | low | ได้ |
| AppInstallerBackgroundUpdate.exe | 0 | low | ได้ |
| ApplicationFrameHost.exe | 0 | low | ได้ |
| ApplyTrustOffline.exe | 0 | low | ได้ |
| ApproveChildRequest.exe | 26 | low | ได้ |
| ARP.EXE | 0 | low | ได้ |
| at.exe | 0 | low | ได้ |
| AtBroker.exe | 14 | low | ได้ |
| attrib.exe | 0 | low | ได้ |
| audiodg.exe | 0 | low | ได้ |
| auditpol.exe | 0 | low | ได้ |
| AuthHost.exe | 0 | low | ได้ |
| AutoCatHost.exe | 26 | low | ได้ |
| autochk.exe | 0 | low | ได้ |
| autofstx.exe | 0 | low | ได้ |
| AxInstUI.exe | 0 | low | ได้ |
| backgroundTaskHost.exe | 0 | low | ได้ |
| BackgroundTransferHost.exe | 0 | low | ได้ |
| bcdboot.exe | 0 | low | ได้ |
| bcdedit.exe | 0 | low | ได้ |
| BdeUISrv.exe | 4 | low | ได้ |
| bdeunlock.exe | 0 | low | ได้ |
| bfscfg.exe | 6 | low | ได้ |
| synthetic: hello (ExitProcess,GetStdHandle,WriteFile) | 0 | low | ได้ |
| synthetic: mod-loader ธรรมดา (LoadLibraryA,GetProcAddress) | 0 | low | ได้ |

## ไฟล์น่าสงสัย

| ไฟล์ | คะแนน | ผล | อ่าน PE ได้ |
|---|---|---|---|
| injector (WriteProcessMemory+CreateRemoteThread+VirtualAllocEx) | 40 | mid | ได้ |
| keylogger (SetWindowsHookEx+GetAsyncKeyState) | 30 | mid | ได้ |
| downloader (URLDownloadToFile+ShellExecute) | 34 | mid | ได้ |
| packed (section entropy สูง + ไม่มี import) | 30 | mid | ได้ |
| token stealer (ข้อความ discord/webhook) | 35 | mid | ได้ |
| persistence+anti-debug | 41 | mid | ได้ |
| ransom-note strings + injection | 69 | high | ได้ |
| UPX-like packed | 32 | mid | ได้ |
| EICAR test file | 100 | bad | ไม่ได้ |

## ไฟล์เสีย / ไม่ใช่ PE

| ไฟล์ | คะแนน | ผล | อ่าน PE ได้ |
|---|---|---|---|
| ไฟล์ว่าง | 0 | unknown | ไม่ได้ |
| ข้อความธรรมดา | 0 | unknown | ไม่ได้ |
| MZ อย่างเดียว | 0 | unknown | ไม่ได้ |
| ตัดกลาง header | 0 | unknown | ไม่ได้ |
| ตัดกลางไฟล์ | 0 | unknown | ไม่ได้ |
| ข้อมูลสุ่ม 1 MB | 0 | unknown | ไม่ได้ |
| e_lfanew ชี้นอกไฟล์ | 0 | unknown | ไม่ได้ |
| จำนวน section เพี้ยน | 0 | unknown | ไม่ได้ |
| import table วนลูป/ชี้มั่ว | 10 | low | ได้ |

## ข้อจำกัดของการทดสอบ (อ่านก่อนอ้างตัวเลข)

- ไฟล์น่าสงสัยเป็นไฟล์ที่สร้างเอง จำลองเฉพาะ import table/ข้อความ ไม่ใช่มัลแวร์จริง ตัวเลข detection จึงสูงกว่าที่จะเจอในโลกจริง
- ครั้งแรกก่อนปรับน้ำหนัก detection ได้ 6/9 (66.7%) ผมปรับน้ำหนัก keylogger และ entropy หลังเห็นผล ชุดทดสอบจึงไม่เป็นกลางทั้งหมด
- ไฟล์ปกติเป็น exe ของ Windows ซึ่งไม่ครอบคลุม mod/ตัวติดตั้งจากภายนอก ส่วน DLL ระบบบางตัว (เช่น kernel32.dll) ได้คะแนน ~50 เพราะเรียก API ฉีดโค้ดตามหน้าที่ปกติ
- ตรวจจากชื่อ API และข้อความเท่านั้น ไม่รันไฟล์ ไฟล์ที่เข้ารหัสหรือโหลด API ตอนรันจะหลุดได้
