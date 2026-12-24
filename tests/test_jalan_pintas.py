# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
Uji v6: Coba Jalan Pintas (app/jalan_pintas.py).

Prinsip yang dikunci:
- Setiap jalan pintas DITOLAK, dan alasannya adalah teks asli kode penegak (bukan jawaban yang ditulis untuk demo).
- Lab sekali pakai: keadaan posko (layanan, bukti, log audit, nomor BB/IR) tidak berubah sedikit pun.
- Boleh dicoba Pengamat (hanya melihat), dan nama percobaan di luar daftar ditolak 422.
"""

import pytest
from fastapi.testclient import TestClient

from app import jalan_pintas, main
from app.audit import LOG
from app.bukti import RANTAI
from app.keamanan import PEMBATAS
from app.penomoran import PENCACAH


@pytest.fixture(autouse=True)
def bersihkan():
    PEMBATAS.reset()
    main.LAYANAN = main.salin_layanan_awal()
    main.MENARA.reset()


@pytest.fixture
def k():
    return TestClient(main.app)


def masuk(k, nama="pengamat", sandi="sandi-pengamat-uji-123"):
    j = k.post("/api/login", json={"nama": nama, "sandi": sandi}).json()
    return {"Authorization": f"Bearer {j['token']}"}


ALASAN = {
    "putus_tanpa_bukti": "Bukti forensik belum diamankan",
    "pulih_tanpa_bukti": "Isolasi darurat dijalankan tanpa bukti",
    "bukti_diubah": "TIDAK COCOK",
    "pengamat_memutus": "tidak diizinkan",
    "log_diubah": "Isi entri #3 telah diubah",
}


def test_semua_jalan_pintas_ditolak_kode_penegak_tanpa_menyentuh_posko(k):
    h = masuk(k)
    sebelum = (len(LOG.salinan_entri()), len(RANTAI.buku.salinan_entri()), dict(PENCACAH._hitung),
               [l["insiden"] for l in main.LAYANAN.values()])
    assert {x["id"] for x in k.get("/api/jalan-pintas", headers=h).json()} == set(ALASAN)
    for nama, potongan in ALASAN.items():
        r = k.post("/api/jalan-pintas", headers=h, json={"percobaan": nama})
        assert r.status_code == 200, nama
        d = r.json()
        assert d["dengan"]["hasil"] == "DITOLAK", (nama, d["dengan"]["alasan"])
        assert potongan in d["dengan"]["alasan"], (nama, d["dengan"]["alasan"])
        assert d["tanpa"]["sifat"].startswith("gambaran")                  # kolom kiri jujur: bukan hasil hitung
    sesudah = (len(LOG.salinan_entri()), len(RANTAI.buku.salinan_entri()), dict(PENCACAH._hitung),
               [l["insiden"] for l in main.LAYANAN.values()])
    assert sesudah == sebelum


def test_lab_bukti_diubah_memakai_brankas_dan_buku_sendiri():
    d = jalan_pintas.jalankan("bukti_diubah")
    assert d["dengan"]["hasil"] == "DITOLAK" and "layanan pulih: tidak" in d["dengan"]["keadaan_akhir"]
    d = jalan_pintas.jalankan("putus_tanpa_bukti")
    assert d["dengan"]["keadaan_akhir"].startswith("0 jalur terputus")


def test_percobaan_tak_dikenal_ditolak(k):
    h = masuk(k)
    assert k.post("/api/jalan-pintas", headers=h, json={"percobaan": "hapus_semua"}).status_code == 422
    assert k.post("/api/jalan-pintas", json={"percobaan": "log_diubah"}).status_code == 401
