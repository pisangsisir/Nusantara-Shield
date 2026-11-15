"""
Uji v5.4.4 (audit internal T5–T7) — akun terkendali.

Prinsip yang dikunci:
- T5: lima sandi salah untuk satu NAMA → nama itu dikunci sementara, sandi yang benar pun ditolak;
  nama yang tidak terdaftar diperlakukan sama (tidak membocorkan nama mana yang ada);
  catatan LOGIN_GAGAL dari luar tidak bisa membanjiri log audit, dan yang dilewati tetap terhitung.
- T6: jatah laju loket yang butuh login dihitung per akun; LAPSIT dan Berkas Saksi tidak berebut jatah.
- T7: Operator tidak bisa melahirkan Operator lain tanpa kode undangan administrator; akun bisa
  dinonaktifkan (tidak dihapus), sesinya langsung dicabut, dan setiap perubahan tercatat.
"""

import pytest
from fastapi.testclient import TestClient

from app import keamanan, main
from app.audit import LOG
from app.keamanan import AKUN, KUNCI_LOGIN, PEMBATAS, PEREDAM_LOGIN_GAGAL

SANDI = "sandi-panjang-uji-777"
SANDI_OP = "sandi-operator-uji-123"
KODE = "kode-undangan-uji-999"


@pytest.fixture(autouse=True)
def bersihkan(monkeypatch):
    PEMBATAS.reset()
    keamanan._uji_reset_akun()
    monkeypatch.delenv("NS_KODE_OPERATOR", raising=False)
    monkeypatch.delenv("NS_AKUN_FILE", raising=False)
    yield
    keamanan._uji_reset_akun()
    PEMBATAS.reset()


@pytest.fixture
def k():
    return TestClient(main.app)


def login(k, nama, sandi):
    return k.post("/api/login", json={"nama": nama, "sandi": sandi})


def h(k, nama="operator", sandi=SANDI_OP):
    r = login(k, nama, sandi)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def aksi(n):
    return [e for e in LOG.daftar(200) if e["aksi"] == n]


# ---------- T5 ----------
def test_lima_sandi_salah_mengunci_akun_termasuk_untuk_sandi_benar(k):
    for _ in range(5):
        assert login(k, "operator", "tebakan-salah-xx").status_code == 401
        PEMBATAS.reset()                     # = penebak berganti alamat IP; batas per IP tidak menolong
    r = login(k, "operator", SANDI_OP)
    assert r.status_code == 429 and "dikunci sementara" in r.json()["detail"] and "Retry-After" in r.headers
    assert aksi("AKUN_DIKUNCI_SEMENTARA")[0]["detail"]["nama"] == "operator"
    KUNCI_LOGIN.reset()                      # = waktu kunci habis
    assert login(k, "operator", SANDI_OP).status_code == 200


def test_nama_tak_terdaftar_dikunci_dengan_cara_sama_tanpa_dicatat_namanya(k):
    for _ in range(5):
        login(k, "hantu_tak_ada", "tebakan-salah-xx")
        PEMBATAS.reset()
    assert login(k, "hantu_tak_ada", "apa-saja").status_code == 429       # jawaban sama dengan akun yang ada
    assert "hantu_tak_ada" not in str(LOG.daftar(200))


def test_login_berhasil_menghapus_hitungan_gagal(k):
    for _ in range(4):
        login(k, "operator", "tebakan-salah-xx")
    PEMBATAS.reset()
    assert login(k, "operator", SANDI_OP).status_code == 200
    PEMBATAS.reset()
    assert login(k, "operator", "tebakan-salah-xx").status_code == 401   # hitungan mulai dari nol lagi


def test_banjir_login_gagal_tidak_membanjiri_log_audit_dan_tetap_terhitung(k):
    sebelum = len(aksi("LOGIN_GAGAL"))
    for i in range(30):
        login(k, f"coba_{i:02d}", "salah-salah-salah")
        PEMBATAS.reset()
    assert len(aksi("LOGIN_GAGAL")) - sebelum == PEREDAM_LOGIN_GAGAL.batas
    PEREDAM_LOGIN_GAGAL._waktu.clear()       # = jendela 10 menit berlalu
    login(k, "coba_akhir", "salah-salah-salah")
    assert aksi("LOGIN_GAGAL")[0]["detail"] == {"tidak_dicatat_sebelumnya": 30 - PEREDAM_LOGIN_GAGAL.batas}


# ---------- T6 ----------
def test_jatah_laju_dihitung_per_akun_bukan_per_alamat(k):
    keamanan.daftarkan_akun("pengamat_dua", SANDI, "pengamat", "mandiri")
    a, b = h(k, "pengamat", "sandi-pengamat-uji-123"), h(k, "pengamat_dua", SANDI)
    kode_a = [k.get("/api/akun/ringkasan", headers=a).status_code for _ in range(3)]   # 403, tetap dihitung
    assert kode_a == [403] * 3
    batas = keamanan.ATURAN_LAJU["umum"][0]
    for _ in range(batas):
        k.get("/api/layanan", headers=a)
    assert k.get("/api/layanan", headers=a).status_code == 429
    assert k.get("/api/layanan", headers=b).status_code == 200               # alamat sama, akun lain: lolos


def test_lapsit_dan_saksi_punya_jatah_sendiri(k):
    ho = h(k)
    for _ in range(keamanan.ATURAN_LAJU["lapsit"][0]):
        assert k.post("/api/lapsit", headers=ho).status_code == 200
    assert k.post("/api/lapsit", headers=ho).status_code == 429
    assert k.post("/api/saksi", headers=ho).status_code != 429               # sebelumnya ikut habis


# ---------- T7 ----------
def test_operator_tidak_bisa_melahirkan_operator_tanpa_kode(k, monkeypatch):
    ho = h(k)
    r = k.post("/api/akun", headers=ho, json={"nama": "op_baru", "sandi": SANDI, "peran": "operator"})
    assert r.status_code == 403 and aksi("AKUN_OPERATOR_DITOLAK")[0]["aktor"] == "operator"
    monkeypatch.setenv("NS_KODE_OPERATOR", KODE)
    r = k.post("/api/akun", headers=ho, json={"nama": "op_baru", "sandi": SANDI, "peran": "operator",
                                             "kode_operator": "kode-tebakan-salah"})
    assert r.status_code == 403
    r = k.post("/api/akun", headers=ho, json={"nama": "op_baru", "sandi": SANDI, "peran": "operator",
                                             "kode_operator": KODE})
    assert r.status_code == 201
    assert k.post("/api/akun", headers=ho, json={"nama": "lihat_baru", "sandi": SANDI}).status_code == 201


def test_nonaktifkan_pengamat_mencabut_sesi_dan_menolak_login(k):
    keamanan.daftarkan_akun("serda_ani", SANDI, "pengamat", "mandiri")
    hp, ho = h(k, "serda_ani", SANDI), h(k)
    assert k.get("/api/layanan", headers=hp).status_code == 200
    r = k.post("/api/akun/status", headers=ho, json={"nama": "serda_ani", "aktif": False})
    assert r.status_code == 200 and r.json()["aktif"] is False
    assert k.get("/api/layanan", headers=hp).status_code == 401              # sesi yang terbuka langsung putus
    assert login(k, "serda_ani", SANDI).status_code == 401
    assert "serda_ani" in AKUN                                                # tidak dihapus
    ring = k.get("/api/akun/ringkasan", headers=ho).json()
    assert next(a for a in ring["akun"] if a["nama"] == "serda_ani")["aktif"] is False
    assert aksi("AKUN_DINONAKTIFKAN")[0]["detail"] == {"nama": "serda_ani", "peran": "pengamat"}
    assert k.post("/api/akun/status", headers=ho, json={"nama": "serda_ani", "aktif": True}).status_code == 200
    assert login(k, "serda_ani", SANDI).status_code == 200


def test_status_akun_operator_wajib_kode_dan_batasnya(k, monkeypatch):
    keamanan.daftarkan_akun("letda_budi", SANDI, "operator", "kode_undangan")
    ho = h(k)
    assert k.post("/api/akun/status", headers=ho, json={"nama": "letda_budi", "aktif": False}).status_code == 403
    assert AKUN["letda_budi"].aktif and aksi("STATUS_AKUN_DITOLAK")
    monkeypatch.setenv("NS_KODE_OPERATOR", KODE)
    r = k.post("/api/akun/status", headers=ho, json={"nama": "letda_budi", "aktif": False, "kode_operator": KODE})
    assert r.status_code == 200 and not AKUN["letda_budi"].aktif
    assert k.post("/api/akun/status", headers=ho, json={"nama": "operator", "aktif": False}).status_code == 409
    assert k.post("/api/akun/status", headers=ho, json={"nama": "pengamat", "aktif": False}).status_code == 409
    assert k.post("/api/akun/status", headers=ho, json={"nama": "tidak_ada", "aktif": False}).status_code == 404
    hp = h(k, "pengamat", "sandi-pengamat-uji-123")
    assert k.post("/api/akun/status", headers=hp, json={"nama": "letda_budi", "aktif": True}).status_code == 403


def test_status_nonaktif_bertahan_setelah_server_menyala_ulang(k, tmp_path, monkeypatch):
    berkas = tmp_path / "akun.json"
    monkeypatch.setenv("NS_AKUN_FILE", str(berkas))
    keamanan.daftarkan_akun("serda_ani", SANDI, "pengamat", "mandiri")
    assert k.post("/api/akun/status", headers=h(k), json={"nama": "serda_ani", "aktif": False}).status_code == 200
    del AKUN["serda_ani"]                                                     # = server menyala ulang
    keamanan.muat_akun_terdaftar(berkas)
    assert AKUN["serda_ani"].aktif is False and login(k, "serda_ani", SANDI).status_code == 401
