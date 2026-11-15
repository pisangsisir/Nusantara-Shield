# -*- mode: python ; coding: utf-8 -*-
# SPDX-License-Identifier: GPL-3.0-only
# Resep PyInstaller untuk aplikasi siap-klik. Dipakai .github/workflows/paket-aplikasi.yml di Windows, macOS, dan Linux:
#   pyinstaller --noconfirm --clean paket/nusantara-shield.spec
# Hasil: satu berkas dist/Nusantara-Shield(.exe) berisi Python, pustaka, kode app/, dan dasbor static/.
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

AKAR = Path(SPECPATH).resolve().parent
ikon = AKAR / "paket" / ("ikon.ico" if sys.platform == "win32" else "ikon.icns" if sys.platform == "darwin" else "tanpa-ikon")

a = Analysis(
    [str(AKAR / "paket" / "peluncur.py")],
    pathex=[str(AKAR)],
    datas=[(str(AKAR / "static"), "static")] + collect_data_files("reportlab"),
    hiddenimports=collect_submodules("uvicorn") + collect_submodules("app"),
    excludes=["tkinter", "pytest", "matplotlib", "IPython", "PyInstaller"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name="Nusantara-Shield",
    console=True,                 # jendela terminal = tanda server menyala; menutupnya mematikan server
    icon=str(ikon) if ikon.exists() and sys.platform != "linux" else None,
    upx=False,
)
