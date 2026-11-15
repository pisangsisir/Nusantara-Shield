@echo off
rem -------------------------------------------------------------------------------------------------------------
rem Nusantara Shield - peluncur klik-ganda untuk Windows.
rem Yang dilakukan, sama persis dengan README bagian 1:
rem   1. mencari Python 3.11 atau lebih baru;
rem   2. membuat ruang kerja .venv bila belum ada (atau rusak karena disalin dari komputer lain);
rem   3. memasang perlengkapan dari requirements.txt bila belum lengkap (satu-satunya langkah yang butuh internet);
rem   4. menyalakan server di 127.0.0.1:8000 dan membuka peramban begitu server siap.
rem Sandi sementara akun operator dan pengamat tercetak di jendela ini dengan awalan [DEMO].
rem Posko tanpa internet memakai paket pasang luring (README bagian 1), bukan peluncur ini.
rem -------------------------------------------------------------------------------------------------------------
setlocal
cd /d "%~dp0"
chcp 65001 >nul
title Nusantara Shield
set "ALAMAT=http://127.0.0.1:8000"
echo Nusantara Shield - peluncur

set "PY="
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
if not errorlevel 1 set "PY=py -3"
if not defined PY (
  python -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
  if not errorlevel 1 set "PY=python"
)
if not defined PY (
  echo.
  echo Python 3.11 atau lebih baru belum terpasang.
  echo Pasang dari https://www.python.org/downloads/ ^(centang "Add python.exe to PATH"^), lalu jalankan berkas ini lagi.
  goto :gagal
)

%PY% -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('%ALAMAT%/api/health', timeout=1).status == 200 else 1)" >nul 2>&1
if not errorlevel 1 (
  echo Server sudah menyala. Membuka %ALAMAT% ...
  start "" "%ALAMAT%"
  exit /b 0
)

".venv\Scripts\python.exe" -c "import sys" >nul 2>&1
if errorlevel 1 (
  echo [1/3] Membuat ruang kerja Python ^(.venv^) ...
  if exist ".venv" rmdir /s /q ".venv"
  %PY% -m venv .venv
  if errorlevel 1 ( echo Gagal membuat .venv. & goto :gagal )
) else (
  echo [1/3] Ruang kerja Python ^(.venv^) sudah ada.
)

".venv\Scripts\python.exe" -c "import fastapi, uvicorn, reportlab, sklearn, cryptography" >nul 2>&1
if errorlevel 1 (
  echo [2/3] Memasang perlengkapan ^(sekali saja, butuh internet^) ...
  ".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r requirements.txt
  if errorlevel 1 ( echo Gagal memasang perlengkapan. Periksa koneksi internet, lalu jalankan berkas ini lagi. & goto :gagal )
) else (
  echo [2/3] Perlengkapan sudah lengkap.
)

echo [3/3] Menyalakan server di %ALAMAT% ^(tutup jendela ini untuk mematikan^) ...
start "" /b ".venv\Scripts\python.exe" tools\buka_peramban.py %ALAMAT%
".venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log --no-server-header
echo.
pause
exit /b 0

:gagal
echo.
pause
exit /b 1
