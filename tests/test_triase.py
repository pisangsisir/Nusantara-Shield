"""
Uji triase peringatan.

Prinsip yang dikunci:
- v6: Nilai Kesiapan Siber (huruf A–E dari bobot buatan sendiri) DIBUANG dari dasbor; yang tersisa adalah
  triase peringatan dan tingkat risiko heuristik yang diberi label jujur.
- Hanya Operator yang boleh menutup peringatan WASPADA, wajib dengan alasan tertulis.
- Penutupan TIDAK menghapus apa pun: menjadi halaman baru di Buku Rantai Bukti (HMAC berantai) dan log audit;
  berita CTI tetap aktif; bukti baru membuka peringatan lagi.
"""

import pytest
from fastapi.testclient import TestClient

from app import main
from app.audit import LOG
from app.bukti import PERINGATAN_DITUTUP
from app.istilah import ISTILAH
from app.keamanan import PEMBATAS
from app.telemetri import SUMBER_AI


def _perketat(k, h, aset):
    """v5.5: Perketat menerbitkan paket; aset contoh ditandai TERLAPOR (SIMULASI) lewat alat latihan."""
    r = k.post("/api/soar/perketat", headers=h, json={"aset_id": aset})
    if r.status_code == 200:
        assert k.post(f"/api/pengerasan/{r.json()['paket']['nomor']}/simulasi", headers=h).status_code == 200
    return r.status_code


JAM = {"t": 7000.0}


@pytest.fixture(autouse=True)
def bersihkan():
    PEMBATAS.reset()
    main.LAYANAN = main.salin_layanan_awal()
    JAM["t"] = 7000.0
    main.MENARA._jam = lambda: JAM["t"]
    main.MENARA.reset()
    main.MENARA.osint.berikut = 1e12        # matikan siaran CTI otomatis: uji yang menentukan


@pytest.fixture
def klien():
    return TestClient(main.app)


def masuk(klien, nama="operator", sandi="sandi-operator-uji-123"):
    j = klien.post("/api/login", json={"nama": nama, "sandi": sandi}).json()
    return {"Authorization": f"Bearer {j['token']}"}


def potret(klien, h):
    return klien.get("/api/telemetri", headers=h).json()


def siarkan(klien, h, berita_id):
    r = klien.post("/api/cti/siarkan", headers=h, json={"berita_id": berita_id})
    main.MENARA.osint.berikut = 1e12
    return r


def tutup(klien, h, aset_id, status="false_positive", alasan="Port Modbus genset hanya terbuka ke jaringan kendali lokal"):
    return klien.post("/api/peringatan/tutup", headers=h, json={"aset_id": aset_id, "status": status, "alasan": alasan})


def prediksi(k):
    return {p["id"]: p for p in k["cti"]["prediksi"]}


# ---------- v6: nilai huruf kesiapan sudah tidak ada; tingkat risiko berlabel heuristik ----------
def test_potret_tanpa_nilai_huruf_kesiapan(klien):
    k = potret(klien, masuk(klien))
    assert "kesiapan" not in k and set(k["triase"]) == {"jumlah", "riwayat", "min_alasan"}


def test_peringatan_dini_memakai_tingkat_bukan_persen_di_log(klien):
    h = masuk(klien)
    siarkan(klien, h, "CTI-109")                          # Modbus → genset WASPADA
    k = potret(klien, h)
    g = prediksi(k)["genset"]
    assert g["proaktif"] and g["tingkat"] in ("tinggi", "sangat tinggi")
    log = [p["pesan"] for p in k["peristiwa"] if p["jenis"] == "cti"]
    assert any("tingkat risiko" in x and "heuristik" in x for x in log)
    assert not any("peluang serangan" in x and "%" in x for x in log)


# ---------- Triase: penutupan peringatan ----------
def test_false_positive_menurunkan_waspada_tanpa_menghapus_apa_pun(klien):
    h = masuk(klien)
    siarkan(klien, h, "CTI-109")
    halaman_awal = main.MENARA.rantai.buku.jumlah
    r = tutup(klien, h, "genset")
    assert r.status_code == 200
    j = r.json()
    assert j["status"] == "false_positive" and j["label"] == ISTILAH["tutup_fp"] and j["sumber"] == ["CTI-109"]
    k = potret(klien, h)
    assert "genset" not in prediksi(k)                    # tidak lagi dinaikkan ke WASPADA
    assert any(b["id"] == "CTI-109" for b in k["cti"]["berita"])   # berita CTI tetap aktif, tidak dihapus
    # halaman baru di Buku Rantai Bukti, rantai tetap utuh, dicerminkan ke log audit
    assert main.MENARA.rantai.buku.jumlah == halaman_awal + 1
    e = main.MENARA.rantai.daftar(1)[0]
    assert e["aksi"] == PERINGATAN_DITUTUP and e["detail"]["alasan"].startswith("Port Modbus") and e["aktor"] == "operator"
    assert main.MENARA.rantai.buku.verifikasi()["utuh"]
    assert any(x["aksi"] == PERINGATAN_DITUTUP and x["detail"]["status"] == "false_positive" for x in LOG.daftar(10))
    t = k["triase"]
    assert t["jumlah"] == {"selesai": 0, "false_positive": 1} and t["riwayat"][0]["aset"] == "genset"


def test_selesai_dihitung_terpisah_dari_false_positive(klien):
    h = masuk(klien)
    siarkan(klien, h, "CTI-102")                          # RDP 3389 → WASPADA
    assert tutup(klien, h, "rdp", "selesai", "Akses RDP sudah ditutup manual oleh Perwira Siber Satuan").status_code == 200
    t = potret(klien, h)["triase"]
    assert t["jumlah"] == {"selesai": 1, "false_positive": 0} and t["riwayat"][0]["label"] == ISTILAH["tutup_selesai"]


def test_bukti_baru_membuka_peringatan_lagi(klien):
    h = masuk(klien)
    siarkan(klien, h, "CTI-109")
    tutup(klien, h, "genset")
    klien.post("/api/ai/latihan", headers=h, json={"aset_id": "genset"})   # sumber BARU: AI lokal
    p = prediksi(potret(klien, h))["genset"]
    assert p["proaktif"] and p["sumber"] == [SUMBER_AI]   # CTI-109 tetap tertutup, AI membuka lagi
    assert tutup(klien, h, "genset", alasan="Teknisi sedang mengalibrasi genset sesuai jadwal").status_code == 200
    assert "genset" not in prediksi(potret(klien, h))
    klien.post("/api/ai/latihan", headers=h, json={"aset_id": "genset"})   # latihan baru = episode baru
    assert prediksi(potret(klien, h))["genset"]["proaktif"]


def test_penutupan_berakhir_saat_berita_kedaluwarsa(klien):
    h = masuk(klien)
    siarkan(klien, h, "CTI-109")
    tutup(klien, h, "genset")
    JAM["t"] += 1000                                       # berita memudar dan habis
    potret(klien, h)
    assert "genset" not in main.MENARA._ditutup


@pytest.mark.parametrize("data,kode", [
    ({"aset_id": "genset", "status": "false_positive", "alasan": "ok"}, 422),            # alasan terlalu pendek
    ({"aset_id": "genset", "status": "abaikan", "alasan": "alasan yang cukup panjang"}, 422),
    ({"aset_id": "tidak-ada", "status": "selesai", "alasan": "alasan yang cukup panjang"}, 422),
    ({"aset_id": "genset", "status": "selesai", "alasan": "alasan yang cukup panjang", "lain": 1}, 422),
])
def test_masukan_aneh_ditolak(klien, data, kode):
    h = masuk(klien)
    siarkan(klien, h, "CTI-109")
    assert klien.post("/api/peringatan/tutup", headers=h, json=data).status_code == kode


def test_tidak_ada_peringatan_terbuka_ditolak_409(klien):
    h = masuk(klien)
    r = tutup(klien, h, "genset")
    assert r.status_code == 409 and "Tidak ada peringatan" in r.json()["detail"]


def test_aset_dalam_insiden_ditangani_lewat_playbook(klien):
    h = masuk(klien)
    siarkan(klien, h, "CTI-101")                          # SMB 445 → berbagi berkas WASPADA
    klien.post("/api/simulasi", headers=h, json={"layanan_id": "kesehatan", "skenario": "ransomware"})
    r = tutup(klien, h, "smb")
    assert r.status_code == 409 and "insiden aktif" in r.json()["detail"]


def test_hanya_operator_yang_boleh_menutup(klien):
    siarkan(klien, masuk(klien), "CTI-109")
    data = {"aset_id": "genset", "status": "false_positive", "alasan": "alasan yang cukup panjang"}
    assert klien.post("/api/peringatan/tutup", json=data).status_code == 401
    h = masuk(klien, "pengamat", "sandi-pengamat-uji-123")
    assert klien.post("/api/peringatan/tutup", headers=h, json=data).status_code == 403
