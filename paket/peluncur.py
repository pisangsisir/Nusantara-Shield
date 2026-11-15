# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
Pintu masuk aplikasi siap-klik (Windows .exe, macOS .dmg, Linux). Dibungkus PyInstaller oleh
.github/workflows/paket-aplikasi.yml; Python dan semua pustaka ikut di dalam berkas, jadi tidak ada yang perlu dipasang.

Analogi: kotak P3K yang sudah terisi. Penerima cukup membukanya; tidak perlu membeli isinya satu per satu.

Yang dilakukan saat diklik dua kali:
  1. memakai folder kerja milik pengguna (~/Nusantara-Shield), bukan folder unduhan;
  2. bila Nusantara Shield sudah menyala, cukup membuka lagi halaman Masuk;
  3. memilih port bebas 8000–8010 di 127.0.0.1 saja (tidak terjangkau komputer lain);
  4. membuat sandi demo acak untuk operator dan pengamat, menulisnya ke halaman Masuk lokal (MASUK.html, izin 0600),
     lalu membuka halaman itu begitu server siap. Sandi tidak pernah disajikan lewat server;
  5. menyalakan server. Menutup jendela ini mematikan server.
Mode demo: log audit dan bukti hanya di memori, data latihan sintetis. Posko operasi memakai paket pasang (README §1).
"""
from __future__ import annotations

import html
import os
import secrets
import socket
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

PORT_AWAL, PORT_AKHIR = 8000, 8010


def tulis(teks: str = "") -> None:
    print(teks, flush=True)


def folder_kerja() -> Path:
    folder = Path.home() / "Nusantara-Shield"
    folder.mkdir(exist_ok=True)
    return folder


def menjawab(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1) as r:
            return r.status == 200
    except Exception:
        return False


def port_bebas() -> int:
    for port in range(PORT_AWAL, PORT_AKHIR + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise SystemExit(f"Port {PORT_AWAL}–{PORT_AKHIR} sedang dipakai aplikasi lain. Tutup salah satunya, lalu coba lagi.")


def halaman_masuk(folder: Path, port: int, sandi_op: str, sandi_pg: str, versi: str) -> Path:
    alamat = f"http://127.0.0.1:{port}"
    e = html.escape
    isi = f"""<!doctype html><html lang="id"><head><meta charset="utf-8"><title>Masuk · Nusantara Shield</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><style>
body{{margin:0;font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;background:#0A1120;color:#E6EDF7;
display:grid;place-items:center;min-height:100vh}}main{{max-width:560px;padding:32px}}
h1{{font-size:26px;margin:0 0 4px}}.redup{{color:#A3B1C6}}.kartu{{border:1px solid #26385a;border-radius:12px;
padding:16px 18px;margin:14px 0;background:#0F1A2E}}code{{font:600 17px ui-monospace,Menlo,Consolas,monospace;
color:#3EF0A1;user-select:all}}a.tombol{{display:inline-block;margin-top:8px;padding:12px 20px;border-radius:10px;
background:#3EF0A1;color:#0A1120;font-weight:700;text-decoration:none}}small{{display:block;margin-top:18px}}
</style></head><body><main>
<h1>Nusantara Shield {e(versi)}</h1><p class="redup">Server menyala di komputer ini: <b>{e(alamat)}</b></p>
<div class="kartu"><b>Operator</b> (memutus, mengelola)<br>Nama: <code>operator</code><br>Sandi: <code>{e(sandi_op)}</code></div>
<div class="kartu"><b>Pengamat</b> (melihat, mencetak LAPSIT)<br>Nama: <code>pengamat</code><br>Sandi: <code>{e(sandi_pg)}</code></div>
<a class="tombol" href="{e(alamat)}/">Buka dasbor →</a>
<small class="redup">Sandi dibuat acak setiap aplikasi dinyalakan dan hanya tersimpan di berkas ini, di komputer Anda.
Mode demo: data latihan sintetis; log audit dan bukti hanya di memori. Tutup jendela aplikasi (terminal) untuk mematikan server.</small>
</main></body></html>"""
    berkas = folder / "MASUK.html"
    fd = os.open(berkas, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(isi)
    return berkas


def buka_saat_siap(port: int, berkas: Path) -> None:
    for _ in range(240):
        if menjawab(port):
            webbrowser.open(berkas.resolve().as_uri())
            return
        time.sleep(0.5)


def main() -> int:
    for aliran in (sys.stdout, sys.stderr):
        try:
            aliran.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    folder = folder_kerja()
    os.chdir(folder)
    tulis("Nusantara Shield · aplikasi siap-klik (mode demo, luring)")
    tulis(f"Folder kerja: {folder}")

    for port in range(PORT_AWAL, PORT_AKHIR + 1):
        if menjawab(port) and (folder / "MASUK.html").exists():
            tulis(f"Nusantara Shield sudah menyala di http://127.0.0.1:{port}. Membuka halaman Masuk ...")
            webbrowser.open((folder / "MASUK.html").resolve().as_uri())
            return 0

    port = port_bebas()
    sandi_op, sandi_pg = secrets.token_urlsafe(12), secrets.token_urlsafe(12)
    os.environ.update({
        "NS_OPERATOR_PASSWORD": sandi_op,
        "NS_VIEWER_PASSWORD": sandi_pg,
        "NS_ALLOWED_ORIGINS": f"http://127.0.0.1:{port},http://localhost:{port}",
    })
    tulis("Menyiapkan mesin (AI lokal, aturan deteksi, LAPSIT) ... pertama kali bisa sampai satu menit.")
    import uvicorn                      # diimpor sesudah sandi diatur: akun bawaan dibaca saat modul dimuat
    from app import main as aplikasi
    from app.versi import VERSI

    berkas = halaman_masuk(folder, port, sandi_op, sandi_pg, f"v{VERSI}")
    tulis()
    tulis(f"  Dasbor   : http://127.0.0.1:{port}")
    tulis(f"  Operator : operator / {sandi_op}")
    tulis(f"  Pengamat : pengamat / {sandi_pg}")
    tulis(f"  (juga di {berkas}, terbuka otomatis di peramban)")
    tulis()
    tulis("Biarkan jendela ini terbuka selama memakai dasbor. Tutup jendela ini untuk mematikan server.")
    threading.Thread(target=buka_saat_siap, args=(port, berkas), daemon=True).start()
    uvicorn.run(aplikasi.app, host="127.0.0.1", port=port, access_log=False, server_header=False, log_level="warning")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except KeyboardInterrupt:           # Ctrl+C = mematikan server dengan sengaja
        raise SystemExit(0)
    except BaseException as galat:      # jangan biarkan jendela tertutup tanpa pesan
        tulis(f"\nGagal menyalakan Nusantara Shield: {galat!r}")
        if sys.stdin and sys.stdin.isatty():
            input("Tekan Enter untuk menutup.")
        raise SystemExit(1)
