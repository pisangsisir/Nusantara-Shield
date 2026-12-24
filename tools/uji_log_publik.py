#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
Uji aturan deteksi pada log SSH PUBLIK (bukan data sintetis kita).

Data: Loghub, OpenSSH_2k.log (2.000 baris auth.log asli dari satu server riset), https://github.com/logpai/loghub.
Lisensi Loghub: bebas untuk riset dan akademik dengan menyebut repositori tersebut. Berkasnya TIDAK disimpan di
repositori ini karena memuat alamat IP pihak ketiga; unduh sendiri lalu berikan jalurnya:

    curl -sSLO https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log
    python3 tools/uji_log_publik.py OpenSSH_2k.log            # ringkasan teks
    python3 tools/uji_log_publik.py OpenSSH_2k.log --json     # angka mentah

Yang diukur (jujur tentang batasnya):
1. Cakupan pengurai: berapa baris kegagalan login yang dibaca, dan baris kegagalan apa yang TIDAK terbaca.
2. Ketepatan penerapan aturan "login gagal berulang" (ambang 8 dalam 60 detik) terhadap ACUAN INDEPENDEN: penghitung
   sederhana di berkas ini, ditulis terpisah dari app/impor_log.py dan app/deteksi.py. Ini menguji apakah mesin
   menerapkan aturannya dengan benar pada format dunia nyata, BUKAN apakah setiap alamat itu benar-benar penyerang
   (Loghub tidak menyertakan label serangan).
3. Waktu urai dan deteksi untuk 2.000 baris di mesin ini.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.deteksi import ATURAN, MesinDeteksi           # noqa: E402
from app.impor_log import baca                         # noqa: E402
from app.telemetri import SIMPUL                       # noqa: E402

AMBANG, JENDELA = ATURAN["login_gagal"]["ambang"], ATURAN["login_gagal"]["jendela"]
TAHUN = 2026                                           # Loghub tidak mencantumkan tahun; dipakai untuk kedua sisi


def acuan(teks: str) -> dict:
    """Penghitung independen: tidak memakai regex pengurai aplikasi. Menghitung kegagalan per alamat, lalu alamat yang
    pernah mencapai AMBANG kegagalan dalam JENDELA detik."""
    gagal: dict[str, list[float]] = defaultdict(list)
    tak_terbaca = defaultdict(int)
    ringkas = 0
    for baris in teks.splitlines():
        if "sshd" not in baris:
            continue
        isi = baris.split(": ", 1)[1] if ": " in baris else ""
        if isi.startswith("Failed ") and " from " in isi and " port " in isi:
            ip = isi.split(" from ", 1)[1].split(" port ", 1)[0].strip()
            t = datetime.strptime(f"{TAHUN} {baris[:15]}", "%Y %b %d %H:%M:%S").timestamp()
            gagal[ip].append(t)
        elif isi.startswith("message repeated") and "[ Failed " in isi and " from " in isi:
            n = int(isi.split()[2])                          # "message repeated 5 times: [ Failed … ]"
            ip = isi.rsplit(" from ", 1)[1].split(" port ", 1)[0].strip()
            t = datetime.strptime(f"{TAHUN} {baris[:15]}", "%Y %b %d %H:%M:%S").timestamp()
            gagal[ip].extend([t] * n)
            ringkas += 1
        elif "authentication failure" in isi:
            tak_terbaca["pam_unix authentication failure (baris PAM, bukan sshd Failed)"] += 1
        elif isi.startswith("Invalid user"):
            tak_terbaca["Invalid user … (diikuti baris Failed password yang terbaca)"] += 1
    capai = set()
    for ip, daftar in gagal.items():
        antre: deque[float] = deque()
        for t in sorted(daftar):
            antre.append(t)
            while antre and t - antre[0] > JENDELA:
                antre.popleft()
            if len(antre) >= AMBANG:
                capai.add(ip)
                break
    return {"gagal": sum(len(v) for v in gagal.values()), "alamat": len(gagal), "capai_ambang": capai,
            "tak_terbaca": dict(tak_terbaca), "baris_ringkasan": ringkas}


def mesin(teks: str) -> dict:
    mulai = time.perf_counter()
    peristiwa, ringkasan = baca(teks, SIMPUL, "ssh", tahun=TAHUN)
    det = MesinDeteksi()
    temuan = [tm for t, ev in peristiwa for tm in det.proses(ev, t)]
    lama = (time.perf_counter() - mulai) * 1000
    login = [ev for _, ev in peristiwa if ev["jenis"] == "login"]
    return {"baris": ringkasan["baris"], "dikenali": ringkasan["dikenali"], "gagal": sum(1 for e in login if not e["berhasil"]),
            "berhasil": sum(1 for e in login if e["berhasil"]),
            "temuan_login_gagal": {tm.sumber for tm in temuan if tm.aturan == "login_gagal"},
            "temuan_login_tembus": sorted({tm.sumber for tm in temuan if tm.aturan == "login_tembus"}),
            "episode": sum(1 for tm in temuan if tm.aturan == "login_gagal"), "ms": round(lama, 1)}


def ukur(teks: str) -> dict:
    p, m = acuan(teks), mesin(teks)
    cocok = m["temuan_login_gagal"] & p["capai_ambang"]
    return {"baris_berkas": m["baris"], "baris_dikenali": m["dikenali"],
            "kegagalan_acuan": p["gagal"], "baris_ringkasan_rsyslog": p["baris_ringkasan"], "kegagalan_dibaca_mesin": m["gagal"], "login_berhasil": m["berhasil"],
            "alamat_gagal": p["alamat"], "alamat_capai_ambang": len(p["capai_ambang"]),
            "alamat_temuan_mesin": len(m["temuan_login_gagal"]), "alamat_cocok": len(cocok),
            "temuan_lebih": sorted(m["temuan_login_gagal"] - p["capai_ambang"]),
            "terlewat": sorted(p["capai_ambang"] - m["temuan_login_gagal"]),
            "episode_temuan": m["episode"], "login_tembus": m["temuan_login_tembus"],
            "tak_terbaca": p["tak_terbaca"], "waktu_ms": m["ms"], "ambang": f"{AMBANG} dalam {JENDELA} detik"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("berkas", type=Path, help="OpenSSH_2k.log dari Loghub")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    h = ukur(a.berkas.read_text("utf-8", errors="replace"))
    if a.json:
        print(json.dumps(h, ensure_ascii=False, indent=1))
        return 0
    print(f"Berkas: {a.berkas.name} · {h['baris_berkas']} baris · {h['baris_dikenali']} dikenali pengurai")
    print(f"Kegagalan login: acuan {h['kegagalan_acuan']} · dibaca mesin {h['kegagalan_dibaca_mesin']} "
          f"(termasuk {h['baris_ringkasan_rsyslog']} baris 'message repeated' yang dibuka)")
    print(f"Aturan {h['ambang']}: {h['alamat_capai_ambang']} alamat mencapai ambang (acuan) · "
          f"{h['alamat_temuan_mesin']} alamat ditemukan mesin · {h['alamat_cocok']} cocok")
    print(f"Temuan lebih: {len(h['temuan_lebih'])} · terlewat: {len(h['terlewat'])} · episode: {h['episode_temuan']}")
    print(f"Login berhasil setelah rentetan gagal: {len(h['login_tembus'])}")
    for k, v in h["tak_terbaca"].items():
        print(f"Tidak dibaca sebagai kegagalan: {v} × {k}")
    print(f"Waktu urai + deteksi: {h['waktu_ms']} ms")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
