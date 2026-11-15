# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
Uji v5.4.4 (hasil audit T1 dan T2): alat latihan tidak boleh menghapus atau salah menyebut kejadian sungguhan.

- Reset demo dan mesin waktu DITOLAK selama ada insiden dari log asli yang belum dipulihkan, atau temuan log asli yang
  belum dibuka maupun ditriase. Penolakan tercatat di log audit.
- Data latihan (simulasi, Drill) tetap boleh direset seperti biasa.
- NS_LATIHAN=0 mematikan semua alat latihan; jalur operasi (impor log, insiden dari temuan) tetap berjalan.
- Insiden dari log asli yang dipulihkan disebut "Insiden dari temuan log asli", bukan "Insiden latihan".
"""

import pytest
from fastapi.testclient import TestClient

from app import main
from app.audit import LOG
from app.keamanan import PEMBATAS
from test_insiden_temuan import impor

JAM = {"t": 9000.0}


@pytest.fixture(autouse=True)
def bersihkan(monkeypatch):
    monkeypatch.delenv("NS_LATIHAN", raising=False)
    PEMBATAS.reset()
    main.LAYANAN = main.salin_layanan_awal()
    JAM["t"] = 9000.0
    main.MENARA._jam = lambda: JAM["t"]
    main.MENARA.reset()
    main.MENARA.osint.berikut = 1e12
    main.DRILL.batal()


@pytest.fixture
def k():
    return TestClient(main.app)


def masuk(k, nama="operator", sandi="sandi-operator-uji-123"):
    j = k.post("/api/login", json={"nama": nama, "sandi": sandi}).json()
    return {"Authorization": f"Bearer {j['token']}"}


def buka_dari_log(k, h) -> str:
    tm = impor(k, h, "auth.log")["login_tembus"]
    r = k.post("/api/insiden/dari-temuan", headers=h, json={"temuan_id": tm["id"]})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def tangani_sampai_pulih(k, h, lid):
    assert k.post("/api/soar/jalankan", headers=h, json={"layanan_id": lid, "aksi": "isolasi"}).status_code == 200
    for _ in range(12):
        JAM["t"] += 1.5
        k.get("/api/telemetri", headers=h)
    for i, selesai in enumerate(main.LAYANAN[lid]["insiden"]["langkah_selesai"]):
        if not selesai:
            r = k.post("/api/playbook/langkah", headers=h, json={"layanan_id": lid, "indeks": i, "selesai": True})
            assert r.status_code == 200, r.text
    r = k.post("/api/pulihkan", headers=h, json={"layanan_id": lid})
    assert r.status_code == 200, r.text


def pesan_peristiwa():
    return [e["pesan"] for e in main.MENARA._peristiwa]


def test_pulih_insiden_log_asli_tidak_disebut_latihan(k):
    h = masuk(k)
    lid = buka_dari_log(k, h)
    tangani_sampai_pulih(k, h, lid)
    pulih = [p for p in pesan_peristiwa() if "dipulihkan dari cadangan teruji" in p]
    assert pulih and "Insiden dari temuan log asli ditutup" in pulih[-1] and "latihan" not in pulih[-1]
    # Insiden latihan tetap disebut latihan
    assert k.post("/api/simulasi", headers=h, json={"layanan_id": "pajak", "skenario": "ransomware"}).status_code == 200
    tangani_sampai_pulih(k, h, "pajak")
    assert "Insiden latihan ditutup" in [p for p in pesan_peristiwa() if "dipulihkan" in p][-1]


def test_reset_dan_mesin_waktu_ditolak_selama_insiden_log_asli(k):
    h = masuk(k)
    lid = buka_dari_log(k, h)
    jam_awal = {i: l["jam_sejak_backup"] for i, l in main.LAYANAN.items()}
    for jalur, isi, aksi in (("/api/reset-demo", None, "RESET_DEMO_DITOLAK"),
                             ("/api/demo/majukan-waktu", {"jam": 30}, "MAJUKAN_WAKTU_DEMO_DITOLAK")):
        r = k.post(jalur, headers=h, json=isi)
        assert r.status_code == 409 and "log asli" in r.json()["detail"], r.text
        e = LOG.daftar(1)[0]
        assert e["aksi"] == aksi and "belum dipulihkan" in e["detail"]["alasan"]
    assert main.LAYANAN[lid]["insiden"] and main.LAYANAN[lid]["insiden"]["temuan"]      # insiden nyata tetap utuh
    assert {i: l["jam_sejak_backup"] for i, l in main.LAYANAN.items()} == jam_awal          # jam tidak dimajukan
    tangani_sampai_pulih(k, h, lid)
    r = k.post("/api/reset-demo", headers=h)                    # temuan kedua dari berkas yang sama belum ditriase
    assert r.status_code == 409 and "belum ditriase" in r.json()["detail"]
    t = k.post("/api/peringatan/tutup", headers=h, json={"aset_id": "ssh", "status": "selesai",
                                                          "alasan": "Ditangani bersama insiden dari log yang sama"})
    assert t.status_code == 200, t.text
    assert k.post("/api/reset-demo", headers=h).status_code == 200                       # sesudah semua ditangani


def test_temuan_log_asli_yang_belum_ditriase_juga_mengunci_reset(k):
    h = masuk(k)
    impor(k, h, "auth.log")
    r = k.post("/api/reset-demo", headers=h)
    assert r.status_code == 409 and "belum ditriase" in r.json()["detail"]
    t = k.post("/api/peringatan/tutup", headers=h, json={"aset_id": "ssh", "status": "false_positive",
                                                          "alasan": "Uji penetrasi resmi oleh tim jaringan satuan"})
    assert t.status_code == 200, t.text
    assert k.post("/api/reset-demo", headers=h).status_code == 200


def test_data_latihan_dan_drill_tetap_boleh_direset(k):
    h = masuk(k)
    assert k.post("/api/simulasi", headers=h, json={"layanan_id": "pajak", "skenario": "ransomware"}).status_code == 200
    assert k.post("/api/drill/mulai", headers=h, json={"kode": next(iter(main.KATALOG_DRILL))}).status_code == 200
    assert k.post("/api/demo/majukan-waktu", headers=h, json={"jam": 2}).status_code == 200
    assert k.post("/api/reset-demo", headers=h).status_code == 200


def test_ns_latihan_0_mematikan_alat_latihan_tanpa_mengganggu_operasi(k, monkeypatch):
    monkeypatch.setenv("NS_LATIHAN", "0")
    h = masuk(k)
    latihan = [("/api/simulasi", {"layanan_id": "pajak", "skenario": "ddos"}), ("/api/reset-demo", None),
               ("/api/demo/majukan-waktu", {"jam": 1}), ("/api/cti/siarkan", {}),
               ("/api/ai/latihan", {"aset_id": "genset"}), ("/api/deteksi/latihan", {"jenis": "pindai_port"}),
               ("/api/drill/mulai", {"kode": next(iter(main.KATALOG_DRILL))})]
    for jalur, isi in latihan:
        r = k.post(jalur, headers=h, json=isi)
        assert r.status_code == 403 and "NS_LATIHAN=0" in r.json()["detail"], (jalur, r.text)
    assert not any(l["insiden"] for l in main.LAYANAN.values())
    lid = buka_dari_log(k, h)                                    # jalur operasi tetap berjalan
    assert main.LAYANAN[lid]["insiden"]["temuan"]
    assert k.get("/api/telemetri", headers=h).json()["latihan"] is False
    monkeypatch.setenv("NS_LATIHAN", "1")
    assert k.get("/api/telemetri", headers=h).json()["latihan"] is True
