# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
Uji v6: tabel Pembagian Hak Akses diturunkan dari rute yang sungguh ada, bukan ditulis tangan.

Prinsip yang dikunci:
- Setiap baris tabel menunjuk rute yang ada dan dijaga butuh_izin(); rute hilang atau gerbang dicabut = uji gagal.
- Pengamat hanya melihat: setiap baris berizin "ubah" ditolak 403 untuk Pengamat di server, bukan hanya disembunyikan.
- Tindakan yang memutus, memulihkan, atau menyerahkan bukti tidak pernah boleh untuk Pengamat.
"""

import pytest
from fastapi.testclient import TestClient

from app import main
from app.keamanan import PEMBATAS, PERAN_IZIN


@pytest.fixture(autouse=True)
def bersihkan():
    PEMBATAS.reset()
    main.LAYANAN = main.salin_layanan_awal()
    main.MENARA.reset()


def test_setiap_baris_menunjuk_rute_yang_dijaga_dan_sesuai_peran_izin():
    tabel = main.hak_peran()
    assert len(tabel) == len(main.HAK_TINDAKAN)
    for b in tabel:
        assert b["izin"] in {"lihat", "ubah", "kelola_akun"}, b
        for peran, daftar in PERAN_IZIN.items():
            assert b[peran] == (b["izin"] in daftar), (peran, b)
    terlarang = [b for b in tabel if any(k in b["tindakan"] for k in ("memutus", "Memulihkan", "Menyerahkan"))]
    assert len(terlarang) == 3 and not any(b["pengamat"] for b in terlarang)


def test_pengamat_ditolak_server_pada_setiap_baris_ubah():
    k = TestClient(main.app)
    j = k.post("/api/login", json={"nama": "pengamat", "sandi": "sandi-pengamat-uji-123"}).json()
    h = {"Authorization": f"Bearer {j['token']}"}
    assert k.get("/api/hak-peran", headers=h).status_code == 200
    for b in main.hak_peran():
        if b["pengamat"]:
            continue
        metode, jalur = b["rute"].split(" ", 1)
        r = k.request(metode, jalur.replace("{nomor}", "BB-2026-001"), headers=h, json={})
        assert r.status_code == 403, (b["rute"], r.status_code)
