# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
Uji v6: bagian "Pelaporan ke CSIRT" di LAPSIT menurut Peraturan BSSN Nomor 1 Tahun 2024.

Prinsip yang dikunci:
- Isi wajib Pasal 15 ayat (4) (kontak pelapor, deskripsi, kronologi, dampak) diperiksa kelengkapannya.
- Tenggat Pasal 15 ayat (5) dihitung 1 x 24 jam dari mulainya insiden dan ditandai LEWAT bila terlampaui.
- Bukti Pasal 18 ayat (6) huruf b: insiden tanpa bukti tersegel dinyatakan BELUM lengkap.
- Kontak pelapor tidak pernah dikarang: tanpa NS_KONTAK_PELAPOR tertulis "Belum diisi".
"""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import lapsit, main
from app.keamanan import PEMBATAS
from test_ot_mitre_lapsit import teks_pdf
from test_tindak_lanjut import JAM, masuk


@pytest.fixture(autouse=True)
def bersihkan(monkeypatch):
    monkeypatch.delenv("NS_KONTAK_PELAPOR", raising=False)
    PEMBATAS.reset()
    main.LAYANAN = main.salin_layanan_awal()
    JAM["t"] = 9000.0
    main.MENARA._jam = lambda: JAM["t"]
    main.MENARA.reset()
    main.MENARA.osint.berikut = 1e12


@pytest.fixture
def k():
    return TestClient(main.app)


def data_lapsit():
    with main._kunci_state:
        data = [main._tampilan(l) for l in main.LAYANAN.values()]
        rincian = main.MENARA.rincian_lapsit(main.LAYANAN)
    return data, rincian


def picu(k, h, lid="kesehatan", sk="ransomware"):
    assert k.post("/api/simulasi", headers=h, json={"layanan_id": lid, "skenario": sk}).status_code == 200


def test_tanpa_insiden_tidak_ada_yang_wajib_dilaporkan_dan_kontak_tidak_dikarang(k):
    data, rincian = data_lapsit()
    p = lapsit.butir_pelaporan_bssn(data, rincian, datetime.now(timezone.utc))
    assert p["insiden"] == [] and p["kontak"] is None and p["lengkap"] is False
    teks = teks_pdf(k.post("/api/lapsit", headers=masuk(k)).content)
    for kata in ("Pelaporan ke CSIRT (Peraturan BSSN 1/2024)", "Pasal 15 ayat (4)", "Pasal 18 ayat (6) huruf b",
                 "Belum diisi", "Tidak ada insiden aktif yang perlu dilaporkan"):
        assert kata in teks, kata


def test_insiden_tanpa_bukti_belum_lengkap_dan_tenggat_24_jam_dihitung_dari_mulai(k):
    h = masuk(k)
    picu(k, h)
    data, rincian = data_lapsit()
    mulai = datetime.fromisoformat(next(l for l in data if l.get("insiden"))["insiden"]["mulai"])
    if mulai.tzinfo is None:
        mulai = mulai.replace(tzinfo=timezone.utc)
    p = lapsit.butir_pelaporan_bssn(data, rincian, mulai + timedelta(hours=3), kontak="Lettu Uji, Posko Siber, 0800")
    x = p["insiden"][0]
    assert x["bukti"] is None and p["lengkap"] is False                      # Pasal 18: bukti belum ada
    assert x["sisa_jam"] == 21.0 and x["lewat"] is False
    assert datetime.fromisoformat(x["batas"]) == mulai + timedelta(hours=24)
    lewat = lapsit.butir_pelaporan_bssn(data, rincian, mulai + timedelta(hours=25), kontak="x")["insiden"][0]
    assert lewat["lewat"] is True and lewat["sisa_jam"] == -1.0


def test_bukti_tersegel_dan_kontak_terisi_membuat_isi_wajib_lengkap(k, monkeypatch):
    monkeypatch.setenv("NS_KONTAK_PELAPOR", "Lettu Inf Uji · Posko Siber Yon-X · 0800-000")
    h = masuk(k)
    picu(k, h)
    assert k.post("/api/soar/jalankan", headers=h,
                  json={"layanan_id": "kesehatan", "aksi": "isolasi"}).status_code == 200
    for _ in range(12):
        JAM["t"] += 1.5
        k.get("/api/telemetri", headers=h)
    data, rincian = data_lapsit()
    p = lapsit.butir_pelaporan_bssn(data, rincian, datetime.now(timezone.utc))
    assert p["kontak"].startswith("Lettu Inf Uji") and p["insiden"][0]["bukti"]
    assert p["insiden"][0]["kronologi"] > 0 and p["lengkap"] is True
    teks = teks_pdf(k.post("/api/lapsit", headers=h).content)
    assert "Lettu Inf Uji" in teks and "LENGKAP" in teks and "Batas lapor (1 x 24 jam)" in teks
    assert "Tim Tanggap Insiden Siber sektoral" in teks
