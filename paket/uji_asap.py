# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
Uji asap aplikasi siap-klik di mesin pembangun (Windows, macOS, Linux), sebelum berkasnya ditempel ke rilis.
Berkas yang gagal di sini tidak pernah sampai ke Dewan Juri.

Langkah: jalankan biner dengan folder rumah kosong → tunggu /api/health → baca sandi dari MASUK.html → masuk sebagai
Operator → dasbor, telemetri, AI lokal, impor log contoh, dan LAPSIT PDF → matikan.
Pemakaian:  python paket/uji_asap.py dist/Nusantara-Shield[.exe]
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

AKAR = Path(__file__).resolve().parent.parent


PORT = {"nilai": None}


def minta(metode: str, jalur: str, token: str | None = None, data: dict | None = None):
    port = PORT["nilai"]
    kepala = {"content-type": "application/json"}
    if token:
        kepala["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(f"http://127.0.0.1:{port}{jalur}", method=metode, headers=kepala,
                               data=json.dumps(data).encode() if data is not None else None)
    with urllib.request.urlopen(r, timeout=30) as jawab:
        return jawab.status, jawab.read()


def main() -> int:
    biner = Path(sys.argv[1]).resolve()
    rumah = Path(tempfile.mkdtemp(prefix="ns-rumah-"))
    env = {**os.environ, "HOME": str(rumah), "USERPROFILE": str(rumah), "BROWSER": "tidak-ada-peramban"}
    log = open(rumah / "aplikasi.log", "w", encoding="utf-8")
    proses = subprocess.Popen([str(biner)], env=env, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    mulai = time.monotonic()
    try:
        masuk = rumah / "Nusantara-Shield" / "MASUK.html"
        while time.monotonic() - mulai < 180:
            if proses.poll() is not None:
                raise SystemExit(f"Aplikasi berhenti sendiri (kode {proses.returncode})")
            try:
                if masuk.exists():                       # alamat diambil dari halaman Masuk: port bisa 8000–8010
                    PORT["nilai"] = int(re.search(r"127\.0\.0\.1:(\d+)", masuk.read_text("utf-8")).group(1))
                    if minta("GET", "/api/health")[0] == 200:
                        break
            except Exception:
                pass
            time.sleep(1)
        else:
            raise SystemExit("Server tidak siap dalam 180 detik")
        print(f"✓ siap dalam {time.monotonic() - mulai:.0f} detik di port {PORT['nilai']}")
        sandi = re.search(r"<code>operator</code><br>Sandi: <code>([^<]+)</code>", masuk.read_text("utf-8")).group(1)
        token = json.loads(minta("POST", "/api/login", data={"nama": "operator", "sandi": sandi})[1])["token"]
        assert b"Nusantara Shield" in minta("GET", "/")[1]
        assert minta("GET", "/static/app.js")[0] == 200
        t = json.loads(minta("GET", "/api/telemetri", token)[1])
        assert t["topologi"]["simpul"], "telemetri kosong"
        ai = json.loads(minta("POST", "/api/ai/latihan", token, {"aset_id": "genset", "pola": "modbus_tulis_asing"})[1])
        assert ai["anomali"], ai
        isi = (AKAR / "docs" / "contoh-log" / "auth.log").read_text("utf-8")
        imp = json.loads(minta("POST", "/api/deteksi/impor", token, {"nama": "auth.log", "isi": isi})[1])
        assert len(imp["temuan"]) >= 1, imp
        pdf = minta("POST", "/api/lapsit", token, {})[1]
        assert pdf[:5] == b"%PDF-", pdf[:40]
        print(f"✓ masuk · dasbor · telemetri · AI lokal ({ai['persen']}%) · impor log ({len(imp['temuan'])} temuan) "
              f"· LAPSIT PDF ({len(pdf)} bita)")
        return 0
    except BaseException:
        log.flush()
        print((rumah / "aplikasi.log").read_text("utf-8", errors="replace")[-4000:])
        raise
    finally:
        proses.terminate()
        try:
            proses.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proses.kill()


if __name__ == "__main__":
    raise SystemExit(main())
