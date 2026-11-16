# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
Uji v5.5 — Brankas Bukti: terenkripsi ke kunci satuan atasan, tulis-sekali, dan dikeraskan di disk.

Yang dikunci uji ini:
  1. Kerahasiaan: isi asli tidak pernah ada di disk; server tidak bisa membuka amplop; hanya kunci privat
     satuan atasan yang bisa.
  2. Keutuhan: satu bita berubah, amplop ditukar antarbarang, atau berkas hilang → ketahuan tanpa membuka amplop,
     dan pemulihan dikunci.
  3. Pengerasan disk: izin 0700/0500/0400, tidak pernah menimpa, tautan simbolik ditolak.
  4. Bukti asli: berkas log yang diimpor Operator disegel apa adanya; SHA-256-nya sama dengan saat impor.
  5. Serah terima: paket zip hanya berisi amplop, diperiksa dan dibuka dengan tools/brankas.py.
"""

import hashlib
import io
import json
import os
import stat
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient

from app import main
from app.audit import LOG, LogAudit
from app.brankas import Brankas, GagalBrankas, buka, pem_publik, segel
from app.bukti import BUKTI_DIAMANKAN, RantaiBukti
from app.keamanan import PEMBATAS
from app.penomoran import PencacahIR
from tools import brankas as alat

CONTOH = Path(__file__).resolve().parent.parent / "docs" / "contoh-log"
JAM = {"t": 31000.0}
SANDI = "sandi-kunci-atasan-uji-1234"


@pytest.fixture
def kunci_atasan(tmp_path):
    privat = X25519PrivateKey.generate()
    pem = tmp_path / "kunci-publik-atasan.pem"
    pem.write_bytes(pem_publik(privat.public_key()))
    return privat, pem


def _barang(n=2):
    return [(f"berkas_{i}.log", "keterangan", "1 KB", f"isi rahasia pasien {i}".encode() * 40) for i in range(n)]


# ---------------------------------------------------------------------------------------------------------------
# 1. Amplop
# ---------------------------------------------------------------------------------------------------------------
def test_amplop_hanya_dibuka_kunci_atasan_dan_terikat_ke_nomor_dan_nama(kunci_atasan):
    privat, _ = kunci_atasan
    a = segel(b"jejak penyerang", privat.public_key(), "BB-2026-001", "log.txt")
    assert b"jejak penyerang" not in a
    assert buka(a, privat, "BB-2026-001", "log.txt") == b"jejak penyerang"
    with pytest.raises(GagalBrankas, match="kunci lain"):
        buka(a, X25519PrivateKey.generate(), "BB-2026-001", "log.txt")
    with pytest.raises(GagalBrankas, match="diubah"):                  # amplop dipindah ke bukti/nama lain
        buka(a, privat, "BB-2026-002", "log.txt")
    with pytest.raises(GagalBrankas, match="diubah"):
        buka(a, privat, "BB-2026-001", "lain.txt")
    rusak = bytearray(a)
    rusak[-1] ^= 1
    with pytest.raises(GagalBrankas, match="diubah"):
        buka(bytes(rusak), privat, "BB-2026-001", "log.txt")


def test_dua_segel_isi_sama_menghasilkan_amplop_berbeda(kunci_atasan):
    privat, _ = kunci_atasan
    assert segel(b"x", privat.public_key(), "BB-2026-001", "a") != segel(b"x", privat.public_key(), "BB-2026-001", "a")


# ---------------------------------------------------------------------------------------------------------------
# 2–3. Disk: isi asli tidak pernah tertulis, izin dikeraskan, tulis-sekali
# ---------------------------------------------------------------------------------------------------------------
@pytest.mark.skipif(os.name == "nt", reason="mode disk hanya Linux/macOS")
def test_disk_tanpa_isi_asli_izin_dikeraskan_dan_tidak_pernah_menimpa(tmp_path, kunci_atasan):
    privat, pem = kunci_atasan
    b = Brankas(tmp_path / "brankas", pem)
    assert b.status()["mode"] == "disk" and b.status()["asal_kunci"] == "atasan" and b.galat is None
    catatan = b.simpan("BB-2026-001", _barang())
    akar = tmp_path / "brankas"
    folder = akar / "BB-2026-001"
    assert stat.S_IMODE(akar.stat().st_mode) == 0o700
    assert stat.S_IMODE(folder.stat().st_mode) == 0o500
    nama = sorted(p.name for p in folder.iterdir())
    assert nama == ["MANIFEST.json", "berkas_0.log.nsbb", "berkas_1.log.nsbb"]
    for p in folder.iterdir():
        assert stat.S_IMODE(p.stat().st_mode) == 0o400
        assert b"isi rahasia pasien" not in p.read_bytes()             # isi asli tidak pernah ada di disk
    for c in catatan:
        a = (folder / f"{c['nama']}.nsbb").read_bytes()
        assert hashlib.sha256(a).hexdigest() == c["sha256_amplop"]
        assert hashlib.sha256(buka(a, privat, "BB-2026-001", c["nama"])).hexdigest() == c["sha256"]
    assert b.periksa("BB-2026-001", catatan, cepat=False) == (True, "amplop utuh")
    with pytest.raises(GagalBrankas, match="tidak pernah menimpa"):
        b.simpan("BB-2026-001", _barang())
    with pytest.raises(GagalBrankas, match="tidak sah"):
        b.simpan("BB-2026-002", [("../keluar.log", "", "", b"x")])
    with pytest.raises(GagalBrankas, match="tidak sah"):
        b.simpan("../BB-2026-003", _barang(1))


@pytest.mark.skipif(os.name == "nt", reason="mode disk hanya Linux/macOS")
def test_disk_satu_bita_berubah_atau_berkas_hilang_ketahuan_tanpa_membuka(tmp_path, kunci_atasan):
    _, pem = kunci_atasan
    b = Brankas(tmp_path / "brankas", pem)
    catatan = b.simpan("BB-2026-001", _barang())
    assert b.periksa("BB-2026-001", catatan)[0]                          # mengisi cache tampilan
    b._uji_rusak("BB-2026-001", "berkas_0.log")
    assert b.periksa("BB-2026-001", catatan, cepat=False) == (False, "sidik jari berkas_0.log berubah")
    os.unlink(tmp_path / "brankas" / "BB-2026-001" / "berkas_1.log.nsbb")
    ok, pesan = b.periksa("BB-2026-001", catatan[1:], cepat=False)
    assert not ok and "hilang" in pesan


@pytest.mark.skipif(os.name == "nt", reason="mode disk hanya Linux/macOS")
def test_amplop_ditukar_antarbarang_ketahuan(tmp_path, kunci_atasan):
    _, pem = kunci_atasan
    b = Brankas(tmp_path / "brankas", pem)
    catatan = b.simpan("BB-2026-001", _barang())
    f = tmp_path / "brankas" / "BB-2026-001"
    os.chmod(f, 0o700)
    a0, a1 = (f / "berkas_0.log.nsbb").read_bytes(), (f / "berkas_1.log.nsbb").read_bytes()
    for p in f.iterdir():
        os.chmod(p, 0o600)
    (f / "berkas_0.log.nsbb").write_bytes(a1)
    (f / "berkas_1.log.nsbb").write_bytes(a0)
    assert not b.periksa("BB-2026-001", catatan, cepat=False)[0]


@pytest.mark.skipif(os.name == "nt", reason="mode disk hanya Linux/macOS")
def test_folder_brankas_tautan_simbolik_ditolak(tmp_path, kunci_atasan):
    _, pem = kunci_atasan
    (tmp_path / "asli").mkdir()
    os.symlink(tmp_path / "asli", tmp_path / "brankas")
    b = Brankas(tmp_path / "brankas", pem)
    assert b.galat and "tautan simbolik" in b.galat
    with pytest.raises(GagalBrankas):
        b.simpan("BB-2026-001", _barang(1))


@pytest.mark.skipif(os.name == "nt", reason="mode disk hanya Linux/macOS")
def test_disk_tanpa_kunci_atasan_memakai_kunci_sementara_yang_ditandai(tmp_path):
    b = Brankas(tmp_path / "brankas", None)
    st = b.status()
    assert st["asal_kunci"] == "sementara" and st["mode"] == "disk"
    k = tmp_path / "brankas" / ".kunci-sementara.pem"
    assert stat.S_IMODE(k.stat().st_mode) == 0o400
    assert Brankas(tmp_path / "brankas", None).status()["sidik_kunci"] == st["sidik_kunci"]   # tetap setelah restart


def test_kunci_atasan_bukan_x25519_ditolak_dan_mode_disk_menolak_menyimpan(tmp_path):
    pem = tmp_path / "salah.pem"
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    pem.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    b = Brankas(tmp_path / "brankas", pem)
    assert b.galat and "X25519" in b.galat
    with pytest.raises(GagalBrankas):
        b.simpan("BB-2026-001", _barang(1))


# ---------------------------------------------------------------------------------------------------------------
# 4–5. Lewat server: bukti asli dari log impor, pemulihan dikunci dari disk, serah terima
# ---------------------------------------------------------------------------------------------------------------
@pytest.fixture
def server(tmp_path, kunci_atasan, request):
    privat, pem = kunci_atasan
    PEMBATAS.reset()
    main.LAYANAN = main.salin_layanan_awal()
    JAM["t"] = 31000.0
    main.MENARA._jam = lambda: JAM["t"]
    main.MENARA.reset()
    main.MENARA.osint.berikut = 1e12
    asli = main.MENARA.rantai
    folder = None if getattr(request, "param", "disk") == "memori" or os.name == "nt" else tmp_path / "brankas"
    main.MENARA.rantai = RantaiBukti(LogAudit("NS_BUKTI_FILE_UJI", "-", "buku uji"), PencacahIR(None),
                                     Brankas(folder, pem))
    yield TestClient(main.app), privat, tmp_path
    main.MENARA.rantai = asli


def masuk(k):
    j = k.post("/api/login", json={"nama": "operator", "sandi": "sandi-operator-uji-123"}).json()
    return {"Authorization": f"Bearer {j['token']}"}


def _isolasi_dari_log(k, h):
    isi = (CONTOH / "auth.log").read_text(encoding="utf-8")
    r = k.post("/api/deteksi/impor", headers=h, json={"nama": "auth.log", "isi": isi})
    tm = {t["aturan"]: t for t in r.json()["temuan"]}["login_tembus"]
    assert k.post("/api/insiden/dari-temuan", headers=h, json={"temuan_id": tm["id"]}).status_code == 200
    assert k.post("/api/soar/jalankan", headers=h, json={"layanan_id": "logistik", "aksi": "isolasi"}).status_code == 200
    return next(e for e in main.MENARA.rantai.daftar(10) if e["aksi"] == BUKTI_DIAMANKAN)


def test_log_impor_disegel_apa_adanya_sebagai_bukti_asli(server):
    k, privat, _ = server
    h = masuk(k)
    ba = _isolasi_dari_log(k, h)
    asli = [b for b in ba["detail"]["barang"] if b["asli"]]
    assert len(asli) == 1 and asli[0]["nama"] == "log_impor_asli_auth.log"
    sha_impor = hashlib.sha256((CONTOH / "auth.log").read_bytes()).hexdigest()
    assert asli[0]["sha256"] == sha_impor == ba["detail"]["sumber_temuan"]["sha256_berkas"]
    assert all(not b["asli"] and "SIMULASI" in b["ket"] for b in ba["detail"]["barang"] if b is not asli[0])
    assert ba["detail"]["brankas"]["asal_kunci"] == "atasan"
    a = main.MENARA.rantai.brankas.isi_bukti(ba["detail"]["nomor"])["log_impor_asli_auth.log.nsbb"]
    assert buka(a, privat, ba["detail"]["nomor"], "log_impor_asli_auth.log") == (CONTOH / "auth.log").read_bytes()


def test_amplop_di_disk_dirusak_pemulihan_dikunci_dan_serah_terima_ditolak(server):
    k, _, _ = server
    h = masuk(k)
    ba = _isolasi_dari_log(k, h)
    nomor = ba["detail"]["nomor"]
    main.MENARA.rantai._uji_rusak_brankas(nomor, "log_impor_asli_auth.log")
    for _ in range(4):
        JAM["t"] += 1.5
        k.get("/api/telemetri", headers=h)
    syarat = k.get("/api/telemetri", headers=h).json()["soar"]["syarat_pulih"]["logistik"]
    assert syarat and "TIDAK COCOK" in syarat
    r = k.post(f"/api/bukti/{nomor}/serahkan", headers=h)
    assert r.status_code == 409 and "tidak utuh" in r.json()["detail"]
    assert any(e["aksi"] == "SERAH_BUKTI_DITOLAK" for e in LOG.daftar(10))


def test_serah_terima_zip_hanya_amplop_lalu_diperiksa_dan_dibuka_satuan_atasan(server):
    k, privat, tmp = server
    h = masuk(k)
    nomor = _isolasi_dari_log(k, h)["detail"]["nomor"]
    pengamat = k.post("/api/login", json={"nama": "pengamat", "sandi": "sandi-pengamat-uji-123"}).json()["token"]
    assert k.post(f"/api/bukti/{nomor}/serahkan", headers={"Authorization": f"Bearer {pengamat}"}).status_code == 403
    r = k.post(f"/api/bukti/{nomor}/serahkan", headers=h)
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        nama = sorted(z.namelist())
        assert f"{nomor}/MANIFEST.json" in nama and f"{nomor}/BERITA-ACARA.json" in nama
        assert all(b"Accepted password" not in z.read(n) for n in nama if n.endswith(".nsbb"))
    serah = next(e for e in LOG.daftar(10) if e["aksi"] == "SERAH_BUKTI")
    assert serah["detail"]["sha256_paket"] == hashlib.sha256(r.content).hexdigest()
    paket = tmp / f"BUKTI-{nomor}.zip"
    paket.write_bytes(r.content)
    assert alat.main(["periksa", str(paket)]) == 0
    kunci = tmp / "kunci-atasan.pem"
    kunci.write_bytes(privat.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.BestAvailableEncryption(SANDI.encode())))
    os.chmod(kunci, 0o600)
    sandi = tmp / "sandi.txt"
    sandi.write_text(SANDI)
    keluar = tmp / "keluar"
    assert alat.main(["buka", str(paket), "--keluar", str(keluar), "--kunci-privat", str(kunci),
                      "--sandi-berkas", str(sandi)]) == 0
    assert (keluar / nomor / "log_impor_asli_auth.log").read_bytes() == (CONTOH / "auth.log").read_bytes()
    # LAPSIT terkini ikut di paket dan tersalin; ringkasan yang bisa dibaca pejabat penerima ditulis
    lapsit = [p for p in (keluar / nomor).iterdir() if p.name.startswith("LAPSIT-")]
    assert len(lapsit) == 1 and lapsit[0].read_bytes().startswith(b"%PDF")
    assert hashlib.sha256(lapsit[0].read_bytes()).hexdigest() == serah["detail"]["sha256_lapsit"]
    teks = (keluar / nomor / "RINGKASAN.txt").read_text()
    for kata in (nomor, "kunci satuan atasan", "[ASLI    ] log_impor_asli_auth.log", "[SIMULASI]", "Lampiran", "akun operator"):
        assert kata in teks, kata
    with zipfile.ZipFile(paket) as z:                                    # paket diubah di perjalanan (MITM)
        isi = {n: z.read(n) for n in z.namelist()}
    lap = next(n for n in isi if n.endswith(".pdf"))                    # LAPSIT ditukar di perjalanan → ditolak
    palsu_l = tmp / "palsu-lapsit.zip"
    with zipfile.ZipFile(palsu_l, "w") as z:
        for n, d in isi.items():
            z.writestr(n, d + b"%" if n == lap else d)
    assert alat.main(["periksa", str(palsu_l)]) == 1
    korban = next(n for n in isi if n.endswith(".nsbb"))
    isi[korban] = isi[korban][:-1] + bytes([isi[korban][-1] ^ 1])
    palsu = tmp / "palsu.zip"
    with zipfile.ZipFile(palsu, "w") as z:
        for n, d in isi.items():
            z.writestr(n, d)
    assert alat.main(["periksa", str(palsu)]) == 1


def test_alat_menolak_kunci_lain_dan_jalur_zip_aneh(server):
    k, _, tmp = server
    h = masuk(k)
    nomor = _isolasi_dari_log(k, h)["detail"]["nomor"]
    paket = tmp / "p.zip"
    paket.write_bytes(k.post(f"/api/bukti/{nomor}/serahkan", headers=h).content)
    lain = tmp / "lain.pem"
    lain.write_bytes(X25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(SANDI.encode())))
    os.chmod(lain, 0o600)
    (tmp / "s.txt").write_text(SANDI)
    assert alat.main(["buka", str(paket), "--keluar", str(tmp / "o"), "--kunci-privat", str(lain),
                      "--sandi-berkas", str(tmp / "s.txt")]) == 1
    aneh = tmp / "aneh.zip"
    with zipfile.ZipFile(paket) as z, zipfile.ZipFile(aneh, "w") as w:
        for n in z.namelist():
            w.writestr(n, z.read(n))
        w.writestr("../../keluar.txt", b"jahat")
    _, berkas = alat.baca_paket(aneh)
    assert "keluar.txt" not in berkas and not (tmp.parent / "keluar.txt").exists()


def test_status_brankas_tanpa_isi_bukti(server):
    k, privat, _ = server
    st = k.get("/api/brankas", headers=masuk(k)).json()
    assert st["asal_kunci"] == "atasan" and st["algoritme"].startswith("X25519")
    assert st["sidik_kunci"] == hashlib.sha256(privat.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).hexdigest()
    assert json.dumps(st).count("isi") == 0


# ---------- v6: mode produksi menolak kunci sementara ----------
def test_produksi_tanpa_kunci_atasan_menolak_menyegel_dan_tidak_menulis_kunci_privat(tmp_path):
    folder = tmp_path / "brankas"
    b = Brankas(folder, None, wajib_atasan=True)
    assert b.asal_kunci == "tidak_ada" and "NS_KUNCI_ATASAN" in b.galat
    assert not any(p.name.endswith(".pem") for p in folder.iterdir())        # tidak ada kunci privat di server
    with pytest.raises(GagalBrankas):
        b.simpan("BB-2026-001", [("a.txt", "uji", "1 KB", b"isi")])


def test_produksi_mode_memori_juga_menolak():
    b = Brankas(None, None, wajib_atasan=True)
    with pytest.raises(GagalBrankas):
        b.simpan("BB-2026-002", [("a.txt", "uji", "1 KB", b"isi")])


def test_produksi_dengan_kunci_atasan_berjalan(tmp_path):
    privat = X25519PrivateKey.generate()
    pem = privat.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    (tmp_path / "atasan.pem").write_bytes(pem)
    b = Brankas(tmp_path / "brankas", tmp_path / "atasan.pem", wajib_atasan=True)
    assert b.asal_kunci == "atasan" and b.galat is None
    assert b.simpan("BB-2026-003", [("a.txt", "uji", "1 KB", b"isi")])[0]["sha256"]


def test_dari_lingkungan_mengikuti_ns_mode(monkeypatch, tmp_path):
    from app.brankas import dari_lingkungan
    monkeypatch.setenv("NS_BRANKAS_DIR", str(tmp_path / "b"))
    monkeypatch.delenv("NS_KUNCI_ATASAN", raising=False)
    monkeypatch.setenv("NS_MODE", "prod")
    assert dari_lingkungan().wajib_atasan is True
    monkeypatch.setenv("NS_MODE", "dev")
    assert dari_lingkungan().wajib_atasan is False
