#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
Mengukur "tanpa vs dengan" Nusantara Shield dari lima contoh log di docs/contoh-log/, lewat loket impor yang sama
dengan dasbor. Tidak ada angka yang diketik tangan: semua kolom dihitung ulang setiap kali alat ini dijalankan.

Analogi: petugas jaga menerima lima tumpukan kertas laporan. Tanpa alat, ia membaca setiap lembar. Dengan alat,
ia menerima daftar pendek kejadian yang patut diputuskan, masing-masing dengan alasan dan kode tekniknya, dan
tidak ada satu pun pintu yang ditutup tanpa perintahnya.

Yang diukur per berkas:
  - baris mentah            : yang harus dibaca manusia tanpa alat;
  - peristiwa dikenali      : baris yang diurai menjadi peristiwa (login, koneksi, perintah Modbus, peringatan sensor);
  - temuan beralasan        : yang perlu diputuskan Operator, tiap temuan membawa alasan dan teknik ATT&CK;
  - aset naik WASPADA       : aset yang dinaikkan statusnya;
  - diputus otomatis        : jalur yang diputus mesin tanpa perintah Operator (doktrin: harus 0);
  - waktu analisis          : diukur di mesin ini (bergantung perangkat keras).
Setiap berkas diukur dari keadaan bersih, karena mesin deteksi sengaja tidak menggandakan temuan dari pelaku yang
sama: bila diimpor berurutan, temuan yang sudah tercatat dari berkas sebelumnya tidak dihitung lagi.

Pemakaian (dari akar repo, tanpa internet):  python3 tools/ukur_banding.py [--markdown]
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

AKAR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(AKAR))
os.environ.setdefault("NS_OPERATOR_PASSWORD", "sandi-operator-ukur-banding")
os.environ.setdefault("NS_VIEWER_PASSWORD", "sandi-pengamat-ukur-banding")
os.environ.pop("NS_AUDIT_KEY", None)              # log audit di memori: alat ini tidak menulis ke data posko

from fastapi.testclient import TestClient          # noqa: E402

from app import main                               # noqa: E402

URUTAN = ["auth.log", "ufw.log", "peristiwa-ot.csv", "wazuh-alerts.json", "suricata-eve.json"]


def terputus(klien: TestClient, h: dict) -> int:
    """Jumlah aset berstatus isolasi ditambah kabel yang putus, menurut potret telemetri yang dilihat dasbor."""
    topo = klien.get("/api/telemetri", headers=h).json()["topologi"]
    return (sum(1 for s in topo["simpul"] if s["status"] == "isolasi")
            + sum(1 for k in topo["kabel"] if k["status"] == "putus"))


def ukur() -> list[dict]:
    klien = TestClient(main.app)
    r = klien.post("/api/login", json={"nama": "operator", "sandi": os.environ["NS_OPERATOR_PASSWORD"]})
    r.raise_for_status()
    h = {"Authorization": f"Bearer {r.json()['token']}"}
    hasil = []
    for nama in URUTAN:
        main.MENARA.reset()                         # tiap berkas diukur dari keadaan bersih, terpisah dari berkas lain
        awal = terputus(klien, h)
        isi = (AKAR / "docs" / "contoh-log" / nama).read_text("utf-8")
        mulai = time.perf_counter()
        r = klien.post(main.JALUR_IMPOR, headers=h, json={"nama": nama, "isi": isi})
        ms = (time.perf_counter() - mulai) * 1000
        r.raise_for_status()
        j = r.json()
        hasil.append({
            "berkas": nama,
            "baris": j["baris"],
            "dikenali": j["dikenali"],
            "temuan": len(j["temuan"]),
            "mitre": sorted({m["id"] for t in j["temuan"] for m in (t.get("mitre") or [])}),
            "waspada": len(j["waspada"]),
            "diputus": terputus(klien, h) - awal,
            "ms": ms,
        })
    return hasil


def main_() -> int:
    hasil = ukur()
    jumlah = {k: sum(x[k] for x in hasil) for k in ("baris", "dikenali", "temuan", "waspada")}
    teknik = sorted({m for x in hasil for m in x["mitre"]})
    diputus = sum(x["diputus"] for x in hasil)
    if "--markdown" in sys.argv:
        print("| Berkas | Tanpa: baris dibaca manusia | Peristiwa dikenali | Dengan: temuan beralasan | Teknik ATT&CK "
              "| Aset naik WASPADA | Diputus otomatis | Waktu analisis |")
        print("| --- | ---: | ---: | ---: | --- | ---: | ---: | ---: |")
        for x in hasil:
            print(f"| `{x['berkas']}` | {x['baris']} | {x['dikenali']} | **{x['temuan']}** | {', '.join(x['mitre']) or '—'} "
                  f"| {x['waspada']} | {x['diputus']} | {x['ms']:.0f} ms |")
        print(f"| **Jumlah** | **{jumlah['baris']}** | {jumlah['dikenali']} | **{jumlah['temuan']}** | {len(teknik)} teknik "
              f"| — | **{diputus}** | {sum(x['ms'] for x in hasil):.0f} ms |")
    else:
        for x in hasil:
            print(f"{x['berkas']:<20} baris {x['baris']:>4} → temuan {x['temuan']:>2} · ATT&CK {', '.join(x['mitre']) or '—'}"
                  f" · WASPADA {x['waspada']} · diputus otomatis {x['diputus']} · {x['ms']:.0f} ms")
        print(f"JUMLAH: {jumlah['baris']} baris mentah → {jumlah['temuan']} temuan beralasan "
              f"({len(teknik)} teknik ATT&CK), diputus otomatis: {diputus}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main_())
