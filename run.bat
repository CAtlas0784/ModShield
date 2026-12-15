@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PORT=8765
where python >nul 2>nul && (set "PY=python") || (where py >nul 2>nul && (set "PY=py") || (echo ไม่พบ Python กรุณาติดตั้งจาก python.org & pause & exit /b 1))
echo ModShield: http://localhost:%PORT%/  (ปิดหน้าต่างนี้เพื่อหยุดเซิร์ฟเวอร์)
start "" "http://localhost:%PORT%/"
%PY% -m http.server %PORT% --bind 127.0.0.1
