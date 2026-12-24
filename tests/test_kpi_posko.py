"""
Uji KPI posko (MTTC, insiden sejak posko aktif) dan pemangkasan v6.

Prinsip yang dikunci:
- v6: tidak ada lagi angka yang tampak terukur padahal rekaan (beban jaringan, paket/detik, peta asal serangan,
  radar, nilai huruf kesiapan). Potret dasbor tidak memuatnya, berkasnya tidak disajikan.
- KPI dihitung dari kejadian sebenarnya: insiden yang dimulai dan waktu penahanan yang tercatat (bukan angka tetap).
"""

import pytest
from fastapi.testclient import TestClient

from app import main
from app.keamanan import PEMBATAS

JAM = {"t": 5000.0}


@pytest.fixture(autouse=True)
def bersihkan():
    PEMBATAS.reset()
    main.LAYANAN = main.salin_layanan_awal()
    JAM["t"] = 5000.0
    main.MENARA._jam = lambda: JAM["t"]
    main.MENARA.reset()
    main.MENARA.osint.berikut = 1e12


@pytest.fixture
def k():
    return TestClient(main.app)


def masuk(k):
    j = k.post("/api/login", json={"nama": "operator", "sandi": "sandi-operator-uji-123"}).json()
    return {"Authorization": f"Bearer {j['token']}"}


def potret(k, h):
    return k.get("/api/telemetri", headers=h).json()


def test_potret_tanpa_komponen_dekoratif(k):
    """v6: peta global, radar, meteran beban, linimasa beban, dan nilai huruf kesiapan dibuang (angka rekaan)."""
    p = potret(k, masuk(k))
    for kunci in ("peta", "radar", "lalu_lintas", "linimasa", "kesiapan"):
        assert kunci not in p
    assert "beban" not in p["postur"]["ringkasan"] and "risiko_tertinggi" not in p["kpi"]
    assert not hasattr(main.MENARA, "beban") and not hasattr(main.MENARA, "_peta")


@pytest.mark.parametrize("jalur", ["/static/radar.js", "/static/peta.js", "/static/penjadwal.js"])
def test_berkas_dekoratif_sudah_tidak_disajikan(k, jalur):
    assert k.get(jalur).status_code == 404


def test_cek_indikator_dibuang(k):
    assert k.post("/api/indikator/cari", headers=masuk(k), json={"nilai": "203.0.113.45"}).status_code in (404, 405)


def test_kpi_insiden_dan_mttc_dari_kejadian_sebenarnya(k):
    h = masuk(k)
    kpi = potret(k, h)["kpi"]
    assert kpi["insiden_sejak"] == 0 and kpi["mttc_rata"] is None and kpi["mttc_n"] == 0
    assert kpi["posko_sejak"]
    assert k.post("/api/simulasi", headers=h, json={"layanan_id": "kesehatan", "skenario": "ransomware"}).status_code == 200
    JAM["t"] += 30
    assert k.post("/api/soar/jalankan", headers=h, json={"layanan_id": "kesehatan", "aksi": "isolasi"}).status_code == 200
    JAM["t"] += 5
    p = potret(k, h)
    detik = p["soar"]["mttc"]["kesehatan"]["detik"]
    assert p["kpi"]["insiden_sejak"] == 1 and p["kpi"]["mttc_n"] == 1 and p["kpi"]["mttc_rata"] == detik >= 30
    main.MENARA.reset()                                                  # reset demo = hitungan baru
    assert potret(k, h)["kpi"]["insiden_sejak"] == 0
