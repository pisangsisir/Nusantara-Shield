# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
Uji v5.5 — Pengerasan nyata: tombol Perketat menerbitkan paket, admin menerapkannya, paparan turun hanya setelah
laporan periksa TERLAPOR.

Yang dikunci uji ini:
  1. Perketat tidak lagi menurunkan angka begitu diklik: paket DIRENCANAKAN dulu, angka tetap.
  2. Laporan periksa harus dari paket ini (kode paket), lengkap, dan semua lulus; selain itu ditolak atau GAGAL.
  3. Simulasi hanya untuk latihan, berlabel SIMULASI, dan hilang saat reset; yang dilaporkan dari aset nyata tetap.
  v6. TERLAPOR = laporan mandiri aset: pengunggah dicatat, masa berlaku 7 hari lalu KEDALUWARSA, satu alamat satu
      paket aktif, dan paket beserta kode paketnya bertahan saat server dinyalakan ulang.
  4. Aset OT tidak pernah mendapat skrip yang menyentuh pengendali.
  5. Skrip Linux DIJALANKAN SUNGGUHAN (nftables di namespace jaringan terpisah, sshd -t / sshd -T): terapkan,
     konfirmasi, periksa → TERLAPOR; batalkan mengembalikan; tanpa konfirmasi batal otomatis.
     Uji kelompok ini dilewati bila tidak berjalan sebagai root dengan nft dan unshare.
"""

import hashlib
import io
import json
import os
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import main
from app.keamanan import PEMBATAS
from app.pengerasan import CEK, JENIS_LAPORAN, PROFIL, ManajerPengerasan
from app.telemetri import INDEKS_SIMPUL

JAM = {"t": 41000.0}
NYATA = (os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0
         and all(shutil.which(x) for x in ("nft", "unshare", "bash", "sha256sum")))
perlu_nyata = pytest.mark.skipif(not NYATA, reason="butuh root + nft + unshare (Linux) untuk menjalankan skrip sungguhan")


@pytest.fixture(autouse=True)
def bersihkan():
    PEMBATAS.reset()
    main.LAYANAN = main.salin_layanan_awal()
    JAM["t"] = 41000.0
    main.MENARA._jam = lambda: JAM["t"]
    main.MENARA.pengerasan = ManajerPengerasan()
    main.MENARA.reset()
    main.MENARA.osint.berikut = 1e12
    yield
    main.MENARA.pengerasan = ManajerPengerasan()
    main.MENARA.reset()


@pytest.fixture
def k():
    return TestClient(main.app)


def masuk(k, nama="operator", sandi="sandi-operator-uji-123"):
    j = k.post("/api/login", json={"nama": nama, "sandi": sandi}).json()
    return {"Authorization": f"Bearer {j['token']}"}


def peluang(k, h, aset):
    p = next((x for x in k.get("/api/telemetri", headers=h).json()["cti"]["prediksi"] if x["id"] == aset), None)
    return p and p["persen"]


def perketat(k, h, aset):
    r = k.post("/api/soar/perketat", headers=h, json={"aset_id": aset})
    assert r.status_code == 200, r.text
    return r.json()["paket"]


def isi_zip(k, h, nomor):
    r = k.get(f"/api/pengerasan/{nomor}/unduh", headers=h)
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    return {n.split("/", 1)[1]: (z.read(n), (z.getinfo(n).external_attr >> 16) & 0o777) for n in z.namelist()}, r.content


def laporan(p, nonce, lulus=True, buang=None, tambah=None):
    cek = [{"id": i, "lulus": lulus} for i, _k in CEK[p["profil"]] if i != buang]
    if tambah:
        cek.append({"id": tambah, "lulus": True})
    return json.dumps({"jenis": JENIS_LAPORAN, "paket": p["nomor"], "nonce": nonce, "aset": p["aset"],
                       "host": "srv-uji", "waktu": "2026-11-16T01:00:00Z", "cek": cek})


def nonce(p):
    return main.MENARA.pengerasan.paket[p["nomor"]]["_nonce"]


def kirim(k, h, p, teks):
    return k.post(f"/api/pengerasan/{p['nomor']}/laporan", headers=h, json={"laporan": teks})


# ---------------------------------------------------------------------------------------------------------------
# v6. Batas yang jujur: laporan mandiri, dicatat pengunggahnya, punya masa berlaku, bertahan saat server mulai ulang
# ---------------------------------------------------------------------------------------------------------------
def test_laporan_mencatat_pengunggah_dan_masa_berlaku(k):
    h = masuk(k)
    p = perketat(k, h, "portal")
    j = kirim(k, h, p, laporan(p, nonce(p))).json()
    assert j["status"] == "TERLAPOR" and j["diunggah_oleh"] == "operator" and j["berlaku_sampai"] > j["diterima"]


def test_laporan_kedaluwarsa_mengembalikan_bobot_paparan_dan_bisa_dilapor_ulang(k):
    jam = {"t": 1_000_000.0}
    main.MENARA.pengerasan = ManajerPengerasan(jam=lambda: jam["t"])
    main.MENARA.reset()
    h = masuk(k)
    p = perketat(k, h, "portal")
    assert kirim(k, h, p, laporan(p, nonce(p))).json()["status"] == "TERLAPOR"
    assert main.MENARA.pengerasan.berlaku("portal")
    jam["t"] += 8 * 86400                                                   # lewat masa berlaku bawaan 7 hari
    k.get("/api/telemetri", headers=h)                                      # detak: kedaluwarsa terdeteksi
    assert not main.MENARA.pengerasan.berlaku("portal") and "portal" not in main.MENARA._diperketat
    assert main.MENARA.pengerasan.aktif("portal")["status"] == "KEDALUWARSA"
    assert any("KEDALUWARSA" in e["pesan"] for e in main.MENARA._peristiwa)
    assert kirim(k, h, p, laporan(p, nonce(p))).json()["status"] == "TERLAPOR"   # periksa ulang = berlaku lagi


def test_satu_alamat_satu_paket_aktif():
    m = ManajerPengerasan()
    a = dict(INDEKS_SIMPUL["portal"])
    b = {**INDEKS_SIMPUL["api"], "ip": a["ip"]}                               # dua layanan di host yang sama
    m.buat("PK-2026-001", a, "operator", [])
    with pytest.raises(ValueError, match="sudah punya paket aktif"):
        m.buat("PK-2026-002", b, "operator", [])
    m.batalkan("PK-2026-001")
    assert m.buat("PK-2026-003", b, "operator", [])["status"] == "DIRENCANAKAN"


def test_paket_dan_kode_paket_bertahan_saat_server_mulai_ulang(tmp_path):
    berkas = tmp_path / "pengerasan.json"
    m = ManajerPengerasan(berkas)
    p = m.buat("PK-2026-010", dict(INDEKS_SIMPUL["db"]), "operator", [])
    assert oct(berkas.stat().st_mode & 0o777) == "0o600"
    m2 = ManajerPengerasan(berkas)                                           # "server dinyalakan ulang"
    assert m2.zip("PK-2026-010") == m.zip("PK-2026-010")
    lap = laporan(p, m.paket["PK-2026-010"]["_nonce"])
    assert m2.terima_laporan("PK-2026-010", lap, "operator")["status"] == "TERLAPOR"
    assert ManajerPengerasan(berkas).berlaku("db")


def test_berkas_pengerasan_yang_diubah_diabaikan(tmp_path):
    berkas = tmp_path / "pengerasan.json"
    m = ManajerPengerasan(berkas)
    m.buat("PK-2026-011", dict(INDEKS_SIMPUL["db"]), "operator", [])
    data = json.loads(berkas.read_text())
    data["paket"]["PK-2026-011"]["sha256_paket"] = "0" * 64                  # zip tidak lagi cocok sidik jarinya
    berkas.write_text(json.dumps(data))
    assert "PK-2026-011" not in ManajerPengerasan(berkas).paket


# ---------------------------------------------------------------------------------------------------------------
# 1–3. Alur di server
# ---------------------------------------------------------------------------------------------------------------
def test_perketat_menerbitkan_paket_tanpa_menurunkan_angka(k):
    h = masuk(k)
    p = perketat(k, h, "genset")
    assert p["status"] == "DIRENCANAKAN" and p["platform"] == "ot" and "_nonce" not in p
    assert main.MENARA._diperketat == set()
    assert k.post("/api/soar/perketat", headers=h, json={"aset_id": "genset"}).status_code == 409
    snap = k.get("/api/telemetri", headers=h).json()["cti"]
    assert snap["pengerasan"]["genset"]["status"] == "DIRENCANAKAN"


def test_paket_utuh_sha256sums_cocok_dan_unduhan_tercatat(k):
    h = masuk(k)
    p = perketat(k, h, "ssh")
    berkas, mentah = isi_zip(k, h, p["nomor"])
    assert hashlib.sha256(mentah).hexdigest() == p["sha256_paket"]
    assert {"terapkan.sh", "konfirmasi.sh", "periksa.sh", "batalkan.sh", "aturan.nft", "sshd-nusantara-shield.conf",
            "SHA256SUMS", "BACA-SAYA.txt"} == set(berkas)
    for baris in berkas["SHA256SUMS"][0].decode().splitlines():
        h_, nama = baris.split("  ")
        assert hashlib.sha256(berkas[nama][0]).hexdigest() == h_
    assert berkas["terapkan.sh"][1] == 0o755
    assert nonce(p).encode() in berkas["periksa.sh"][0]
    from app.audit import LOG
    assert any(e["aksi"] == "PAKET_PENGERASAN_DIUNDUH" and e["detail"]["paket"] == p["nomor"] for e in LOG.daftar(10))
    pengamat = masuk(k, "pengamat", "sandi-pengamat-uji-123")
    assert k.get(f"/api/pengerasan/{p['nomor']}/unduh", headers=pengamat).status_code == 403


@pytest.mark.parametrize("ubah,pesan", [
    ({"nonce": "0" * 32}, "Kode paket"),
    ({"buang": "sshd_root"}, "tidak lengkap"),
    ({"tambah": "cek_palsu"}, "tidak lengkap"),
    ({"jenis": "lain"}, "bukan keluaran"),
    ({"paket": "PK-2026-999"}, "paket atau aset lain"),
])
def test_laporan_palsu_atau_tidak_lengkap_ditolak(k, ubah, pesan):
    h = masuk(k)
    p = perketat(k, h, "ssh")
    teks = laporan(p, nonce(p), buang=ubah.get("buang"), tambah=ubah.get("tambah"))
    j = json.loads(teks)
    for kunci in ("nonce", "jenis", "paket"):
        if kunci in ubah:
            j[kunci] = ubah[kunci]
    r = kirim(k, h, p, json.dumps(j))
    assert r.status_code == 422 and pesan in r.json()["detail"]
    assert main.MENARA.pengerasan.paket[p["nomor"]]["status"] == "DIRENCANAKAN"
    assert "ssh" not in main.MENARA._diperketat


def test_laporan_gagal_tidak_menurunkan_angka_lalu_lulus_menurunkan(k):
    h = masuk(k)
    p = perketat(k, h, "ssh")
    j = json.loads(laporan(p, nonce(p)))
    j["cek"][-1]["lulus"] = False
    r = kirim(k, h, p, json.dumps(j))
    assert r.status_code == 200 and r.json()["status"] == "GAGAL"
    assert [c["id"] for c in r.json()["cek"] if c["lulus"] is False] == [CEK["ssh"][-1][0]]
    assert "ssh" not in main.MENARA._diperketat
    r = kirim(k, h, p, laporan(p, nonce(p)))
    assert r.status_code == 200 and r.json()["status"] == "TERLAPOR" and r.json()["host"] == "srv-uji"
    assert "ssh" in main.MENARA._diperketat
    assert kirim(k, h, p, laporan(p, nonce(p))).status_code == 422          # paket yang sudah terverifikasi terkunci


def test_angka_turun_hanya_setelah_terverifikasi(k):
    h = masuk(k)
    aset = "genset"
    main.MENARA.latihan_ai(main.LAYANAN, aset, "modbus_tulis_asing")
    awal = peluang(k, h, aset)
    assert awal and awal >= 50
    p = perketat(k, h, aset)
    assert peluang(k, h, aset) == awal                                      # rencana saja: angka tetap
    assert kirim(k, h, p, laporan(p, nonce(p))).json()["status"] == "TERLAPOR"
    assert peluang(k, h, aset) < awal
    assert k.post(f"/api/pengerasan/{p['nomor']}/batal", headers=h).status_code == 200
    assert peluang(k, h, aset) == awal


def test_simulasi_hanya_latihan_berlabel_dan_hilang_saat_reset(k, monkeypatch):
    h = masuk(k)
    p = perketat(k, h, "rdp")
    monkeypatch.setenv("NS_LATIHAN", "0")
    assert k.post(f"/api/pengerasan/{p['nomor']}/simulasi", headers=h).status_code == 403
    monkeypatch.setenv("NS_LATIHAN", "1")
    r = k.post(f"/api/pengerasan/{p['nomor']}/simulasi", headers=h)
    assert r.status_code == 200 and r.json()["status"] == "TERLAPOR_SIMULASI"
    assert "rdp" in main.MENARA._diperketat
    nyata = perketat(k, h, "ssh")
    kirim(k, h, nyata, laporan(nyata, nonce(nyata)))
    main.MENARA.reset()
    assert main.MENARA._diperketat == {"ssh"}                               # simulasi hilang, yang nyata tetap
    assert set(main.MENARA.pengerasan.ringkasan()) == {"ssh"}


def test_aset_ot_tidak_pernah_mendapat_skrip_untuk_pengendali(k):
    h = masuk(k)
    p = perketat(k, h, "genset")
    berkas, _ = isi_zip(k, h, p["nomor"])
    assert set(berkas) == {"aturan-gerbang.nft", "periksa-jalur.sh", "SHA256SUMS", "BACA-SAYA.txt"}
    jalur = berkas["periksa-jalur.sh"][0].decode()
    assert "/dev/tcp/192.0.2.120/502" in jalur and "printf '\\x" not in jalur and ">&3" not in jalur
    assert "hook forward" in berkas["aturan-gerbang.nft"][0].decode()
    assert "TIDAK PERNAH mengubah pengendali" in berkas["BACA-SAYA.txt"][0].decode()


def test_paket_windows_ditandai_belum_diuji(k):
    h = masuk(k)
    p = perketat(k, h, "smb")
    assert p["diuji_nyata"] is False
    berkas, _ = isi_zip(k, h, p["nomor"])
    assert "BELUM DIUJI" in berkas["BACA-SAYA.txt"][0].decode()
    assert b"Set-SmbServerConfiguration -EnableSMB1Protocol $false" in berkas["terapkan.ps1"][0]


def test_semua_aset_berport_punya_profil_dan_sumber_tidak_sah_ditolak(k, monkeypatch):
    assert {a for a, s in INDEKS_SIMPUL.items() if s["port"]} == set(PROFIL)
    monkeypatch.setenv("NS_PERKETAT_SUMBER", "10.0.0.0/8; rm -rf /")
    r = k.post("/api/soar/perketat", headers=masuk(k), json={"aset_id": "db"})
    assert r.status_code == 409


# ---------------------------------------------------------------------------------------------------------------
# 5. Skrip dijalankan sungguhan (namespace jaringan terpisah: aturan server ini tidak tersentuh)
# ---------------------------------------------------------------------------------------------------------------
def _ekstrak(berkas: dict, tujuan: Path) -> Path:
    tujuan.mkdir()
    for nama, (isi, mode) in berkas.items():
        (tujuan / nama).write_bytes(isi)
        os.chmod(tujuan / nama, mode)
    return tujuan


def _jalankan(folder: Path, akar: Path, perintah: str, **env) -> subprocess.CompletedProcess:
    lingkungan = {**os.environ, "NS_PENGERASAN_AKAR": str(akar), **env}
    return subprocess.run(["unshare", "--net", "bash", "-c", perintah], cwd=folder, env=lingkungan,
                          capture_output=True, text=True, timeout=60)


@perlu_nyata
@pytest.mark.parametrize("aset", ["portal", "dns", "db"])
def test_nyata_linux_terapkan_konfirmasi_periksa_terverifikasi_lalu_batalkan(k, tmp_path, aset):
    h = masuk(k)
    p = perketat(k, h, aset)
    berkas, _ = isi_zip(k, h, p["nomor"])
    folder = _ekstrak(berkas, tmp_path / "paket")
    akar = tmp_path / "akar"
    r = _jalankan(folder, akar, "bash terapkan.sh && bash konfirmasi.sh && bash periksa.sh > laporan.json "
                                "&& nft list table inet nusantara_shield > aturan-terpasang.txt && bash batalkan.sh "
                                "&& { nft list tables > sesudah.txt; true; }")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "BATAL OTOMATIS" in r.stdout and "Dikonfirmasi" in r.stdout and "dibatalkan" in r.stdout
    assert f"nusantara-shield {p['nomor']}" in (folder / "aturan-terpasang.txt").read_text()
    assert "nusantara_shield" not in (folder / "sesudah.txt").read_text()     # batalkan bersih
    assert not (akar / "etc" / "nusantara-shield-pengerasan" / "aturan.nft").exists()
    hasil = kirim(k, h, p, (folder / "laporan.json").read_text())
    assert hasil.status_code == 200, hasil.text
    assert hasil.json()["status"] == "TERLAPOR", hasil.json()["cek"]
    assert aset in main.MENARA._diperketat


@perlu_nyata
@pytest.mark.skipif(not shutil.which("sshd"), reason="butuh sshd untuk sshd -t / sshd -T")
def test_nyata_ssh_konfigurasi_diuji_sshd_dan_dikembalikan(k, tmp_path):
    os.makedirs("/run/sshd", exist_ok=True)
    h = masuk(k)
    p = perketat(k, h, "ssh")
    berkas, _ = isi_zip(k, h, p["nomor"])
    folder = _ekstrak(berkas, tmp_path / "paket")
    akar = tmp_path / "akar"
    (akar / "etc" / "ssh" / "sshd_config.d").mkdir(parents=True)
    konfig = akar / "etc" / "ssh" / "sshd_config"
    kunci = tmp_path / "kunci_host"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(kunci)], check=True)
    konfig.write_text(f"Include {akar}/etc/ssh/sshd_config.d/*.conf\nHostKey {kunci}\nPermitRootLogin yes\n")
    r = _jalankan(folder, akar, "bash terapkan.sh && bash konfirmasi.sh && bash periksa.sh > laporan.json "
                                "&& bash batalkan.sh", NS_SSHD_CONFIG=str(konfig))
    assert r.returncode == 0, r.stdout + r.stderr
    lap = json.loads((folder / "laporan.json").read_text())
    assert {c["id"]: c["lulus"] for c in lap["cek"]} == {i: True for i, _k in CEK["ssh"]}
    assert not (akar / "etc" / "ssh" / "sshd_config.d" / "10-nusantara-shield.conf").exists()
    assert kirim(k, h, p, (folder / "laporan.json").read_text()).json()["status"] == "TERLAPOR"
    # sshd menolak konfigurasi → TIDAK ADA yang berubah (termasuk nftables)
    konfig.write_text(konfig.read_text() + "OpsiYangTidakAda yes\n")
    r = _jalankan(folder, akar, "bash terapkan.sh; kode=$?; nft list tables > sesudah.txt; exit $kode",
                  NS_SSHD_CONFIG=str(konfig))
    assert r.returncode == 5 and "tidak ada yang diubah" in r.stderr
    assert "nusantara_shield" not in (folder / "sesudah.txt").read_text()
    assert not (akar / "etc" / "ssh" / "sshd_config.d" / "10-nusantara-shield.conf").exists()


@perlu_nyata
def test_nyata_tanpa_konfirmasi_batal_otomatis_dan_paket_diubah_ditolak(k, tmp_path):
    h = masuk(k)
    p = perketat(k, h, "db")
    berkas, _ = isi_zip(k, h, p["nomor"])
    folder = _ekstrak(berkas, tmp_path / "paket")
    r = _jalankan(folder, tmp_path / "akar", "bash terapkan.sh >/dev/null && nft list tables > saat.txt && sleep 3 "
                                             "&& nft list tables > sesudah.txt", NS_BATAS_KONFIRMASI="1")
    assert r.returncode == 0, r.stderr
    assert "nusantara_shield" in (folder / "saat.txt").read_text()
    assert "nusantara_shield" not in (folder / "sesudah.txt").read_text()
    (folder / "aturan.nft").write_text((folder / "aturan.nft").read_text().replace("drop", "accept"))
    r = _jalankan(folder, tmp_path / "akar2", "bash terapkan.sh; kode=$?; nft list tables > x.txt; exit $kode")
    assert r.returncode == 3 and "SHA256SUMS tidak cocok" in r.stderr
    assert "nusantara_shield" not in (folder / "x.txt").read_text()


@perlu_nyata
def test_nyata_periksa_jalur_ot_tertutup_dan_terbuka(tmp_path):
    m = ManajerPengerasan()
    aset = {**INDEKS_SIMPUL["genset"], "ip": "127.0.0.1", "port": 5020}
    p = m.buat("PK-2026-001", aset, "operator", [])
    z = zipfile.ZipFile(io.BytesIO(m.zip(p["nomor"])))
    berkas = {n.split("/", 1)[1]: (z.read(n), (z.getinfo(n).external_attr >> 16) & 0o777) for n in z.namelist()}
    folder = _ekstrak(berkas, tmp_path / "paket")
    lo_naik = ("python3 -c 'import fcntl,socket,struct; fcntl.ioctl(socket.socket(), 0x8914, "
               "struct.pack(\"16sH14s\", b\"lo\", 0x41, b\"\"))'; ")         # SIOCSIFFLAGS: lo UP tanpa perintah ip
    r = _jalankan(folder, tmp_path, lo_naik + "bash periksa-jalur.sh > tertutup.json; "
                                    "python3 -c 'import socket,time; s=socket.socket(); s.bind((\"127.0.0.1\",5020)); "
                                    "s.listen(); time.sleep(6)' & sleep 1; bash periksa-jalur.sh > terbuka.json; kill %1")
    assert r.returncode in (0, 1), r.stderr
    tutup = json.loads((folder / "tertutup.json").read_text())
    buka = json.loads((folder / "terbuka.json").read_text())
    assert tutup["cek"] == [{"id": "jalur_tertutup", "lulus": True}]
    assert buka["cek"] == [{"id": "jalur_tertutup", "lulus": False}]
    assert m.terima_laporan(p["nomor"], json.dumps(buka))["status"] == "GAGAL"
    assert m.terima_laporan(p["nomor"], json.dumps(tutup))["status"] == "TERLAPOR"
