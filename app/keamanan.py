# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
keamanan.py — Lapisan pengaman aplikasi.

Analogi besar: aplikasi ini adalah sebuah kantor.
- Autentikasi        = satpam yang memeriksa kartu tanda pegawai.
- Rate limiting      = antrean bernomor: satu orang tidak boleh menyerobot
                       loket ratusan kali per menit.
- Header keamanan    = stiker "dilarang merekam / dilarang membawa barang
                       dari luar" yang ditempel di setiap pintu ruangan.
- CORS               = daftar alamat kantor lain yang boleh menelepon kita.
- Validasi input     = petugas yang menolak formulir yang diisi ngawur.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer


# --------------------------------------------------------------------------
# KONFIGURASI — semua rahasia dibaca dari environment variable, tidak ditulis
# langsung di kode (analogi: kunci brankas tidak ditempel di pintu brankas).
# --------------------------------------------------------------------------
def _daftar(env: str, bawaan: str) -> list[str]:
    return [x.strip() for x in os.getenv(env, bawaan).split(",") if x.strip()]


class Konfigurasi:
    def __init__(self) -> None:
        self.mode_dev = os.getenv("NS_MODE", "dev") == "dev"
        self.origin_diizinkan = _daftar(
            "NS_ALLOWED_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000"
        )
        self.host_diizinkan = _daftar("NS_ALLOWED_HOSTS", "127.0.0.1,localhost,testserver")
        self.pakai_https = os.getenv("NS_HTTPS", "0") == "1"
        # v6: di mode produksi, akses dari luar mesin ini lewat HTTP polos ditolak (token sesi akan melintas tanpa
        # enkripsi di jaringan posko). Akses lewat reverse proxy TLS (skema https) dan dari 127.0.0.1 tetap boleh.
        self.izinkan_http_jaringan = os.getenv("NS_IZINKAN_HTTP_JARINGAN", "0") == "1"
        self.masa_berlaku_token_detik = int(os.getenv("NS_TOKEN_TTL", str(8 * 3600)))
        self.batas_body_byte = 16 * 1024  # 16 KB cukup untuk semua formulir aplikasi ini
        # Siaran langsung (telemetri): umur maksimal satu sambungan & jumlah per akun.
        # Sambungan lama ditutup rapi lalu browser menyambung ulang, sehingga tidak ada
        # "sambungan hantu" yang menumpuk dan menghabiskan memori server.
        self.umur_siaran_detik = int(os.getenv("NS_SIARAN_UMUR", "900"))
        self.maks_siaran_per_akun = int(os.getenv("NS_SIARAN_MAKS", "4"))


KONFIG = Konfigurasi()


# --------------------------------------------------------------------------
# AKUN PENGGUNA
# --------------------------------------------------------------------------
# Hanya dua peran (prinsip "hak akses seminimal mungkin"):
#   pengamat : boleh melihat
#   operator : boleh melihat + mengubah (simulasi, pulihkan, ekspor)
PERAN_IZIN = {
    "pengamat": {"lihat"},
    "operator": {"lihat", "ubah", "kelola_akun"},
}


# PBKDF2 = mengaduk kata sandi berkali-kali agar sulit ditebak paksa. v6: 600.000 putaran (anjuran OWASP 2023 untuk
# PBKDF2-HMAC-SHA256). Hash lama (200.000 putaran) tetap bisa login dan diaduk ulang otomatis saat login berhasil.
PUTARAN_LAMA = 200_000
PUTARAN = max(PUTARAN_LAMA, int(os.getenv("NS_PBKDF2_PUTARAN", "600000")))


def _hash_sandi(sandi: str, garam: bytes, putaran: int = PUTARAN) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", sandi.encode(), garam, putaran)


@dataclass
class Akun:
    nama: str
    peran: str
    garam: bytes
    hash_sandi: bytes
    dibuat: str = ""
    asal: str = "bawaan"      # bawaan (dari environment) | mandiri | kode_undangan | operator
    wajib_ganti: bool = False  # True = sandi awal dari pemasang; hanya boleh mengganti sandi atau keluar
    aktif: bool = True         # v5.4.4: False = dinonaktifkan; tidak bisa login, sesinya dicabut, catatannya tetap ada
    putaran: int = PUTARAN     # v6: jumlah putaran PBKDF2 hash ini (hash lama = 200.000, diaduk ulang saat login)


def _muat_akun() -> dict[str, Akun]:
    """Membaca kata sandi dari environment. Kata sandi asli tidak disimpan;
    yang disimpan hanya hasil 'aduknya' (hash)."""
    akun: dict[str, Akun] = {}
    for nama, peran, env in (
        ("operator", "operator", "NS_OPERATOR_PASSWORD"),
        ("pengamat", "pengamat", "NS_VIEWER_PASSWORD"),
    ):
        sandi = os.getenv(env)
        if not sandi:
            if not KONFIG.mode_dev:
                raise RuntimeError(f"{env} wajib diisi di mode produksi")
            # Mode demo: buat sandi acak dan tampilkan SEKALI di terminal.
            sandi = secrets.token_urlsafe(12)
            print(f"[DEMO] Sandi sementara untuk '{nama}': {sandi}  (atur {env} agar tetap)")
        if len(sandi) < 12:
            raise RuntimeError(f"{env} minimal 12 karakter")
        garam = secrets.token_bytes(16)
        # Pemasang produksi (installer/pasang.sh) menyalakan NS_WAJIB_GANTI_SANDI=1: sandi awal tertulis di berkas
        # env server, jadi pemiliknya wajib menggantinya sebelum boleh memakai dasbor (gagasan dari LogCrunch).
        akun[nama] = Akun(nama, peran, garam, _hash_sandi(sandi, garam),
                          wajib_ganti=os.getenv("NS_WAJIB_GANTI_SANDI", "0") == "1")
    return akun


AKUN = _muat_akun()
_BAWAAN_AWAL = {n: (a.garam, a.hash_sandi, a.wajib_ganti) for n, a in AKUN.items()}
KUNCI_BAWAAN_DIGANTI = "__sandi_bawaan_diganti__"   # bukan nama akun yang sah, jadi tidak pernah bentrok


# --------------------------------------------------------------------------
# PENDAFTARAN AKUN (Fase 5, temuan audit #7)
# --------------------------------------------------------------------------
# Analogi: kantor punya dua jenis kartu.
#   - Kartu TAMU (pengamat) boleh dibuat sendiri di meja resepsionis: hanya bisa melihat.
#   - Kartu PETUGAS (operator) bisa memutus jaringan, jadi TIDAK boleh dicetak sendiri:
#     harus membawa surat undangan (kode NS_KODE_OPERATOR) atau dibuatkan oleh petugas yang sudah ada.
POLA_NAMA = re.compile(r"^[a-z][a-z0-9_]{2,19}$")
MIN_SANDI = 12
_kunci_akun = threading.Lock()


class GalatAkun(Exception):
    def __init__(self, kode: int, pesan: str) -> None:
        super().__init__(pesan)
        self.kode, self.pesan = kode, pesan


def pendaftaran_pengamat_terbuka() -> bool:
    return os.getenv("NS_DAFTAR_PENGAMAT", "1") == "1"


def kode_operator_sah(kode: str | None) -> bool:
    """Tanpa NS_KODE_OPERATOR di environment, pendaftaran operator mandiri tertutup sama sekali."""
    rahasia = os.getenv("NS_KODE_OPERATOR", "")
    if not rahasia or not kode:
        return False
    return hmac.compare_digest(kode.encode(), rahasia.encode())


def _berkas_akun() -> Path | None:
    jalur = os.getenv("NS_AKUN_FILE")
    if jalur:
        return Path(jalur)
    if os.getenv("NS_AUDIT_KEY"):                   # mode permanen → akun terdaftar ikut permanen
        return Path("data/akun.json")
    return None


def _simpan_akun() -> None:
    """Hanya akun TERDAFTAR yang ditulis (akun bawaan selalu dari environment). Sandi asli tidak
    pernah ditulis: hanya garam + hash PBKDF2. Penulisan atomik (berkas sementara lalu ganti)."""
    berkas = _berkas_akun()
    if not berkas:
        return
    isi = {a.nama: {"peran": a.peran, "garam": a.garam.hex(), "hash": a.hash_sandi.hex(), "putaran": a.putaran,
                    "dibuat": a.dibuat, "asal": a.asal, **({} if a.aktif else {"nonaktif": True})}
           for a in AKUN.values() if a.asal != "bawaan"}
    # Akun bawaan yang sudah mengganti sandinya: hanya garam + hash pengganti (sandi env tidak berlaku lagi).
    diganti = {a.nama: {"garam": a.garam.hex(), "hash": a.hash_sandi.hex(), "putaran": a.putaran}
               for a in AKUN.values() if a.asal == "bawaan" and (a.garam, a.hash_sandi) != _BAWAAN_AWAL[a.nama][:2]}
    if diganti:
        isi[KUNCI_BAWAAN_DIGANTI] = diganti
    berkas.parent.mkdir(parents=True, exist_ok=True)
    sementara = berkas.with_suffix(".tmp")
    sementara.write_text(json.dumps(isi, ensure_ascii=False, indent=1), "utf-8")
    os.chmod(sementara, 0o600)
    os.replace(sementara, berkas)


def muat_akun_terdaftar(berkas: Path | None = None) -> int:
    """Dipanggil saat server menyala. Nama yang bentrok dengan akun bawaan diabaikan."""
    berkas = berkas or _berkas_akun()
    if not berkas or not berkas.exists():
        return 0
    n = 0
    with _kunci_akun:
        data = json.loads(berkas.read_text("utf-8"))
        for nama, d in data.pop(KUNCI_BAWAAN_DIGANTI, {}).items():
            if nama in AKUN and AKUN[nama].asal == "bawaan":
                a = AKUN[nama]
                a.garam, a.hash_sandi, a.wajib_ganti = bytes.fromhex(d["garam"]), bytes.fromhex(d["hash"]), False
                a.putaran = int(d.get("putaran", PUTARAN_LAMA))
        for nama, d in data.items():
            if nama in AKUN or d.get("peran") not in PERAN_IZIN or not POLA_NAMA.match(nama):
                continue
            AKUN[nama] = Akun(nama, d["peran"], bytes.fromhex(d["garam"]), bytes.fromhex(d["hash"]),
                              d.get("dibuat", ""), d.get("asal", "mandiri"), aktif=not d.get("nonaktif", False),
                              putaran=int(d.get("putaran", PUTARAN_LAMA)))   # berkas lama tanpa kolom = 200.000
            n += 1
    return n


def _syarat_sandi(nama: str, sandi: str) -> None:
    if len(sandi) < MIN_SANDI or len(sandi) > 128:
        raise GalatAkun(422, f"Kata sandi minimal {MIN_SANDI} karakter")
    if nama in sandi.lower():
        raise GalatAkun(422, "Kata sandi tidak boleh memuat nama akun")


def ganti_sandi(akun: Akun, sandi_lama: str, sandi_baru: str) -> None:
    """Mengganti sandi akun yang sedang login. GalatAkun(403) = sandi lama salah; 422 = syarat tidak terpenuhi."""
    if not hmac.compare_digest(_hash_sandi(sandi_lama, akun.garam, akun.putaran), akun.hash_sandi):
        raise GalatAkun(403, "Sandi lama salah")
    _syarat_sandi(akun.nama, sandi_baru)
    if hmac.compare_digest(sandi_lama.encode(), sandi_baru.encode()):
        raise GalatAkun(422, "Sandi baru harus berbeda dari sandi lama")
    garam = secrets.token_bytes(16)
    hash_baru = _hash_sandi(sandi_baru, garam)
    with _kunci_akun:
        akun.garam, akun.hash_sandi, akun.wajib_ganti, akun.putaran = garam, hash_baru, False, PUTARAN
        _simpan_akun()


def daftarkan_akun(nama: str, sandi: str, peran: str, asal: str) -> Akun:
    """Membuat akun baru. GalatAkun(422) = isian tidak memenuhi syarat; GalatAkun(409) = nama dipakai.
    Pemeriksaan HAK (siapa boleh membuat operator) dilakukan di loket, sebelum fungsi ini dipanggil."""
    if not POLA_NAMA.match(nama):
        raise GalatAkun(422, "Nama akun 3–20 karakter: huruf kecil, angka, atau garis bawah, diawali huruf")
    if peran not in PERAN_IZIN:
        raise GalatAkun(422, "Peran tidak dikenal")
    _syarat_sandi(nama, sandi)
    garam = secrets.token_bytes(16)
    hash_sandi = _hash_sandi(sandi, garam)               # diaduk DI LUAR kunci: 600.000 putaran itu lambat
    with _kunci_akun:
        if nama in AKUN:
            raise GalatAkun(409, "Nama akun sudah dipakai")
        akun = Akun(nama, peran, garam, hash_sandi,
                    datetime.now(timezone.utc).isoformat(timespec="seconds"), asal)
        AKUN[nama] = akun
        _simpan_akun()
    return akun


muat_akun_terdaftar()          # akun yang didaftarkan sebelum server dinyalakan ulang (mode permanen)

# Hash palsu untuk menyamakan waktu respons bila nama pengguna tidak ada,
# supaya penyerang tidak bisa menebak nama akun dari lamanya jawaban.
_GARAM_PALSU = secrets.token_bytes(16)
_HASH_PALSU = _hash_sandi(secrets.token_urlsafe(16), _GARAM_PALSU)


def periksa_sandi(nama: str, sandi: str) -> Akun | None:
    akun = AKUN.get(nama)
    garam = akun.garam if akun else _GARAM_PALSU
    target = akun.hash_sandi if akun else _HASH_PALSU
    cocok = hmac.compare_digest(_hash_sandi(sandi, garam, akun.putaran if akun else PUTARAN), target)
    if akun and cocok and akun.putaran < PUTARAN:
        # v6: hash lama diaduk ulang dengan putaran baru selagi sandi asli ada di tangan (hanya saat login berhasil)
        garam_baru = secrets.token_bytes(16)
        hash_baru = _hash_sandi(sandi, garam_baru)
        with _kunci_akun:
            akun.garam, akun.hash_sandi, akun.putaran = garam_baru, hash_baru, PUTARAN
            _simpan_akun()
    return akun if (akun and cocok and akun.aktif) else None


def ubah_status_akun(nama: str, aktif: bool) -> Akun:
    """v5.4.4 (audit T7): menonaktifkan atau mengaktifkan kembali akun TERDAFTAR. Akun tidak dihapus,
    agar jejak siapa pernah memegang peran apa tetap utuh. Akun bawaan dikelola lewat berkas env server.
    Pemeriksaan HAK (siapa boleh) dilakukan di loket."""
    with _kunci_akun:
        akun = AKUN.get(nama)
        if not akun:
            raise GalatAkun(404, "Akun tidak ditemukan")
        if akun.asal == "bawaan":
            raise GalatAkun(409, "Akun bawaan dikelola lewat berkas pengaturan server, bukan dari dasbor")
        akun.aktif = aktif
        _simpan_akun()
    if not aktif:
        with _kunci_sesi:
            for h in [h for h, (n, _) in _sesi.items() if n == nama]:
                del _sesi[h]
    return akun


# --------------------------------------------------------------------------
# PENGUNCIAN PER AKUN (v5.4.4, audit T5)
# --------------------------------------------------------------------------
# Batas laju per alamat IP saja bisa diakali dengan menebak dari banyak komputer. Penguncian ini
# menghitung kegagalan per NAMA yang dicoba: 5 kali gagal dalam 15 menit → nama itu dikunci 15 menit,
# termasuk untuk sandi yang benar. Nama yang tidak terdaftar dikunci dengan cara yang sama, sehingga
# jawaban server tidak membocorkan nama mana yang ada. Disimpan di memori saja.
class PenguncianLogin:
    MAKS_NAMA = 5000

    def __init__(self) -> None:
        self._gagal: dict[str, deque] = defaultdict(deque)
        self._sampai: dict[str, float] = {}
        self._kunci = threading.Lock()

    @staticmethod
    def _aturan() -> tuple[int, int]:
        return int(os.getenv("NS_KUNCI_GAGAL", "5")), int(os.getenv("NS_KUNCI_MENIT", "15")) * 60

    def sisa_detik(self, nama: str) -> int:
        with self._kunci:
            sampai = self._sampai.get(nama, 0.0)
            sisa = sampai - time.monotonic()
            if sisa <= 0:
                self._sampai.pop(nama, None)
                return 0
            return int(sisa) + 1

    def gagal(self, nama: str) -> bool:
        """Mencatat satu kegagalan. True bila kegagalan ini membuat nama itu terkunci."""
        batas, jendela = self._aturan()
        sekarang = time.monotonic()
        with self._kunci:
            if len(self._gagal) >= self.MAKS_NAMA and nama not in self._gagal:
                self._gagal.pop(next(iter(self._gagal)))        # buang yang paling lama tercatat
            antre = self._gagal[nama]
            while antre and antre[0] <= sekarang - jendela:
                antre.popleft()
            antre.append(sekarang)
            if len(antre) >= batas:
                self._sampai[nama] = sekarang + jendela
                antre.clear()
                return True
            return False

    def berhasil(self, nama: str) -> None:
        with self._kunci:
            self._gagal.pop(nama, None)

    def reset(self) -> None:
        with self._kunci:
            self._gagal.clear()
            self._sampai.clear()


KUNCI_LOGIN = PenguncianLogin()


class PeredamCatatan:
    """Membatasi berapa banyak catatan dari pihak yang BELUM login (mis. LOGIN_GAGAL) yang ditulis ke
    log audit, agar log tidak bisa dibanjiri dari luar. Yang tidak ditulis tetap dihitung dan jumlahnya
    dilaporkan pada catatan berikutnya yang ditulis, jadi tidak ada yang hilang tanpa jejak."""

    def __init__(self, batas: int = 20, jendela_detik: int = 600) -> None:
        self.batas, self.jendela = batas, jendela_detik
        self._waktu: deque = deque()
        self._dilewati = 0
        self._kunci = threading.Lock()

    def boleh(self) -> tuple[bool, int]:
        """(boleh_ditulis, jumlah_yang_dilewati_sebelumnya)."""
        sekarang = time.monotonic()
        with self._kunci:
            while self._waktu and self._waktu[0] <= sekarang - self.jendela:
                self._waktu.popleft()
            if len(self._waktu) >= self.batas:
                self._dilewati += 1
                return False, 0
            self._waktu.append(sekarang)
            dilewati, self._dilewati = self._dilewati, 0
            return True, dilewati

    def reset(self) -> None:
        with self._kunci:
            self._waktu.clear()
            self._dilewati = 0


PEREDAM_LOGIN_GAGAL = PeredamCatatan()


# --------------------------------------------------------------------------
# TOKEN SESI (kartu tamu sementara)
# --------------------------------------------------------------------------
# Setelah login, pengguna menerima token acak. Server hanya menyimpan HASH
# token-nya, jadi bila memori server bocor pun token tidak bisa dipakai ulang.
_sesi: dict[str, tuple[str, float]] = {}  # hash_token -> (nama_akun, kedaluwarsa)
_kunci_sesi = threading.Lock()


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def buat_token(akun: Akun) -> str:
    token = secrets.token_urlsafe(32)
    with _kunci_sesi:
        _sesi[_hash_token(token)] = (akun.nama, time.time() + KONFIG.masa_berlaku_token_detik)
    return token


def cabut_token(token: str) -> None:
    with _kunci_sesi:
        _sesi.pop(_hash_token(token), None)


def cabut_sesi_lain(nama: str, token_kini: str) -> int:
    """Setelah sandi diganti, semua sesi lain akun itu dicabut (mis. sesi yang dibuka penyusup dengan sandi lama)."""
    kini = _hash_token(token_kini)
    with _kunci_sesi:
        lain = [h for h, (n, _) in _sesi.items() if n == nama and h != kini]
        for h in lain:
            del _sesi[h]
    return len(lain)


_bearer = HTTPBearer(auto_error=False)


def akun_dari_token(token: str) -> Akun | None:
    """Memeriksa satu token. Dipakai satpam di pintu DAN oleh siaran langsung
    yang memeriksa ulang secara berkala (agar logout langsung memutus siaran)."""
    kunci = _hash_token(token)
    with _kunci_sesi:
        data = _sesi.get(kunci)
        if data and data[1] < time.time():
            _sesi.pop(kunci, None)  # token kedaluwarsa dibuang
            data = None
    akun = AKUN.get(data[0]) if data else None
    return akun if (akun and akun.aktif) else None


def pengguna_sesi(
    kred: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> Akun:
    """Token sah saja, TANPA memeriksa kewajiban ganti sandi. Hanya untuk loket ganti sandi dan keluar."""
    if kred is None or kred.scheme.lower() != "bearer":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Perlu login",
                            headers={"WWW-Authenticate": "Bearer"})
    akun = akun_dari_token(kred.credentials)
    if not akun:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sesi tidak sah atau kedaluwarsa",
                            headers={"WWW-Authenticate": "Bearer"})
    return akun


def pengguna_saat_ini(akun: Akun = Depends(pengguna_sesi)) -> Akun:
    """Satpam: setiap permintaan ke API wajib membawa token yang sah, dan sandi awal sudah diganti."""
    if akun.wajib_ganti:
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "Wajib ganti sandi: sandi awal dari pemasang harus diganti sebelum memakai dasbor")
    return akun


class PengelolaSiaran:
    """Menghitung siaran langsung yang sedang terbuka per akun.
    Analogi: satu meja hanya boleh memesan beberapa pelayan pribadi sekaligus."""

    def __init__(self) -> None:
        self._aktif: dict[str, int] = defaultdict(int)
        self._kunci = threading.Lock()

    def masuk(self, nama: str) -> bool:
        with self._kunci:
            if self._aktif[nama] >= KONFIG.maks_siaran_per_akun:
                return False
            self._aktif[nama] += 1
            return True

    def keluar(self, nama: str) -> None:
        with self._kunci:
            self._aktif[nama] = max(0, self._aktif[nama] - 1)

    def jumlah(self, nama: str) -> int:
        with self._kunci:
            return self._aktif[nama]


SIARAN = PengelolaSiaran()


def ringkasan_akun() -> dict:
    """Untuk dasbor operator. 'Aktif' = punya sesi login yang sah (belum keluar & belum kedaluwarsa);
    'memantau' = sedang membuka siaran langsung. Tidak memuat hash, garam, token, maupun alamat IP."""
    sekarang = time.time()
    with _kunci_sesi:
        sesi: dict[str, int] = defaultdict(int)
        for nama, kedaluwarsa in _sesi.values():
            if kedaluwarsa > sekarang:
                sesi[nama] += 1
    daftar = []
    for a in sorted(AKUN.values(), key=lambda a: (a.peran, a.nama)):
        daftar.append({"nama": a.nama, "peran": a.peran, "asal": a.asal, "dibuat": a.dibuat or None,
                       "aktif": a.aktif, "sesi": sesi.get(a.nama, 0), "siaran": SIARAN.jumlah(a.nama)})
    hitung = {}
    for peran in PERAN_IZIN:
        milik = [d for d in daftar if d["peran"] == peran and d["aktif"]]
        hitung[peran] = {"terdaftar": len(milik), "aktif": sum(1 for d in milik if d["sesi"]),
                         "memantau": sum(1 for d in milik if d["siaran"])}
    return {"hitung": hitung, "akun": daftar,
            "pendaftaran": {"pengamat_terbuka": pendaftaran_pengamat_terbuka(),
                            "operator_dengan_kode": bool(os.getenv("NS_KODE_OPERATOR"))}}


def _uji_reset_akun() -> None:
    """Hanya untuk pengujian otomatis: hapus akun terdaftar & semua sesi."""
    with _kunci_akun:
        for nama in [n for n, a in AKUN.items() if a.asal != "bawaan"]:
            del AKUN[nama]
        for a in AKUN.values():
            a.aktif = True
        for nama, (garam, hash_sandi, wajib) in _BAWAAN_AWAL.items():
            AKUN[nama].garam, AKUN[nama].hash_sandi, AKUN[nama].wajib_ganti = garam, hash_sandi, wajib
            AKUN[nama].putaran = PUTARAN
    with _kunci_sesi:
        _sesi.clear()
    KUNCI_LOGIN.reset()
    PEREDAM_LOGIN_GAGAL.reset()


def butuh_izin(izin: str):
    """Pembuat 'gerbang' per izin. Contoh: Depends(butuh_izin('ubah'))."""
    def gerbang(akun: Akun = Depends(pengguna_saat_ini)) -> Akun:
        if izin not in PERAN_IZIN.get(akun.peran, set()):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Peran Anda tidak diizinkan")
        return akun
    return gerbang


# --------------------------------------------------------------------------
# RATE LIMITING (antrean bernomor)
# --------------------------------------------------------------------------
# Disimpan di memori saja dan otomatis terlupa (minimisasi data): kita tidak
# menulis alamat IP pengunjung ke berkas mana pun.
class PembatasLaju:
    def __init__(self) -> None:
        self._catatan: dict[tuple[str, str], deque] = defaultdict(deque)
        self._kunci = threading.Lock()

    def izinkan(self, kunci: str, ember: str, batas: int, jendela_detik: int) -> bool:
        sekarang = time.monotonic()
        with self._kunci:
            antre = self._catatan[(kunci, ember)]
            while antre and antre[0] <= sekarang - jendela_detik:
                antre.popleft()
            if len(antre) >= batas:
                return False
            antre.append(sekarang)
            return True

    def reset(self) -> None:
        with self._kunci:
            self._catatan.clear()


PEMBATAS = PembatasLaju()

# (batas permintaan, jendela detik) per kelompok endpoint
ATURAN_LAJU = {
    "login": (5, 60),     # tebak sandi paling banyak 5x per menit
    "daftar": (5, 300),   # Fase 5: pembuatan akun mandiri paling banyak 5x per 5 menit per alamat
    "ubah": (30, 60),     # tindakan yang mengubah data
    "lapsit": (5, 60),    # membuat PDF LAPSIT cukup berat
    "saksi": (5, 60),     # v5.4.4 (audit T6): Berkas Saksi punya jatah sendiri, tidak berebut dengan LAPSIT
    "impor": (6, 60),     # impor log luring: berkas sampai 2 MB, dibatasi lebih ketat
    "umum": (120, 60),    # baca biasa
}


EMBER_TANPA_LOGIN = {"login", "daftar"}


def _kunci_laju(request: Request, ember: str) -> str:
    """v5.4.4 (audit T6): loket yang butuh login dihitung per AKUN, bukan per alamat IP, sehingga
    beberapa Operator di balik satu alamat (NAT posko) tidak saling menghabiskan jatah, dan satu akun
    tidak bisa menghindari batas dengan berganti alamat. Token yang tidak sah → dihitung per IP."""
    ip = request.client.host if request.client else "tanpa-ip"
    if ember in EMBER_TANPA_LOGIN:
        return f"ip:{ip}"
    jenis, _, token = request.headers.get("authorization", "").partition(" ")
    akun = akun_dari_token(token) if jenis.lower() == "bearer" and token else None
    return f"akun:{akun.nama}" if akun else f"ip:{ip}"


def batasi(ember: str):
    batas, jendela = ATURAN_LAJU[ember]

    def gerbang(request: Request) -> None:
        if not PEMBATAS.izinkan(_kunci_laju(request, ember), ember, batas, jendela):
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                                "Terlalu banyak permintaan, coba lagi sebentar lagi",
                                headers={"Retry-After": str(jendela)})
    return gerbang


# --------------------------------------------------------------------------
# MIDDLEWARE ASGI MURNI (Fase 2, temuan F-08 & F-15)
# --------------------------------------------------------------------------
# Kenapa bukan BaseHTTPMiddleware lagi? BaseHTTPMiddleware membungkus SETIAP respons (termasuk
# aliran SSE yang hidup berjam-jam) dalam lapisan tugas & antrean tambahan, dan hanya bisa memeriksa
# header Content-Length. Middleware ASGI murni bekerja langsung pada pesan mentah server:
# lebih ringan untuk aliran panjang, dan bisa menghitung byte body yang SEBENARNYA datang.
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
    "frame-ancestors 'none'"
)

_HEADER_TETAP: list[tuple[bytes, bytes]] = [
    (b"content-security-policy", CSP.encode()),                 # hanya jalankan skrip milik sendiri
    (b"x-content-type-options", b"nosniff"),                    # jangan menebak-nebak jenis berkas
    (b"x-frame-options", b"DENY"),                              # tidak boleh ditanam di situs lain
    (b"referrer-policy", b"no-referrer"),                       # jangan bocorkan alamat asal
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
]
_HSTS = (b"strict-transport-security", b"max-age=63072000; includeSubDomains")


class HeaderKeamanan:
    """Menempelkan 'stiker' keamanan pada SETIAP respons, termasuk respons 413/400 dari lapisan
    lain (karena middleware ini dipasang paling luar). Tidak menyentuh isi body sama sekali."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        api = scope["path"].startswith("/api/")
        tambahan = _HEADER_TETAP + ([(b"cache-control", b"no-store")] if api else []) \
            + ([_HSTS] if KONFIG.pakai_https else [])
        diganti = {k for k, _ in tambahan} | {b"server"}           # jangan umumkan merek server

        async def kirim(pesan) -> None:
            if pesan["type"] == "http.response.start":
                lama = [(k, v) for k, v in pesan.get("headers", []) if k.lower() not in diganti]
                pesan = {**pesan, "headers": lama + tambahan}
            await send(pesan)

        await self.app(scope, receive, kirim)


_LOOPBACK = {"127.0.0.1", "::1", "localhost"}


class WajibHTTPS:
    """v6 (audit keamanan #7): mode produksi menolak permintaan HTTP polos dari alamat selain loopback.
    Dengan uvicorn --proxy-headers dan --forwarded-allow-ips 127.0.0.1 (lihat installer/nusantara-shield.service),
    permintaan yang datang lewat reverse proxy TLS di mesin yang sama terbaca berskema https dan diizinkan."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if (scope["type"] in ("http", "websocket") and not KONFIG.mode_dev and not KONFIG.izinkan_http_jaringan
                and scope.get("scheme") in ("http", "ws") and (scope.get("client") or ("",))[0] not in _LOOPBACK):
            if scope["type"] == "websocket":
                return await send({"type": "websocket.close", "code": 1008})
            await send({"type": "http.response.start", "status": 403,
                        "headers": [(b"content-type", b"application/json"), (b"connection", b"close")]})
            return await send({"type": "http.response.body",
                               "body": b'{"detail":"Akses dari jaringan wajib lewat HTTPS (reverse proxy TLS). '
                                       b'Lihat README: Pemasangan produksi."}'})
        return await self.app(scope, receive, send)


_METODE_BERBODY = {"POST", "PUT", "PATCH", "DELETE"}


class BatasBody:
    """Penjaga pintu ukuran kiriman (F-08). Bekerja SEBELUM router/aplikasi melihat permintaan.

    1. Content-Length di atas batas (atau tidak berupa angka) → 413 seketika; 0 byte body dibaca.
       Klien yang mengirim 'Expect: 100-continue' bahkan tidak pernah diberi izin mengunggah.
    2. Tanpa Content-Length (chunked transfer encoding) → body DIPRA-BACA di sini, dihitung per
       potongan. Begitu melewati batas → 413 + 'Connection: close', sisa aliran tidak dibaca dan
       server menutup soketnya. Router tidak pernah dipanggil.
    3. Body yang lolos (≤ batas) diteruskan ke aplikasi dari memori, persis seperti aslinya.
    Memori yang dipakai per permintaan dibatasi ≈batas byte, berapa pun besar kiriman penyerang."""

    def __init__(self, app, batas: int, khusus: dict[str, int] | None = None) -> None:
        self.app, self.batas, self.khusus = app, batas, khusus or {}

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        header = dict(scope["headers"])                       # nama header sudah huruf kecil (ASGI)
        batas = self.batas
        if scope["path"] in self.khusus:                      # jalur berkas besar (impor log): hanya untuk token SAH.
            otorisasi = header.get(b"authorization", b"")      # Token kosong, palsu, atau kedaluwarsa → 401 dan body
            token = otorisasi[7:].decode("latin-1") if otorisasi.startswith(b"Bearer ") else ""   # tidak dibaca sama
            if not token or akun_dari_token(token) is None:   # sekali (v5.4.1: dulu cukup berawalan "Bearer ").
                return await self._tolak(send, 401, b'{"detail":"Wajib login"}')
            batas = self.khusus[scope["path"]]
        panjang = header.get(b"content-length")
        if panjang is not None and (not panjang.isdigit() or int(panjang) > batas):
            return await self._tolak(send)
        berbody = (panjang not in (None, b"0") or b"transfer-encoding" in header
                   or scope["method"] in _METODE_BERBODY)
        if not berbody:                                       # GET biasa & aliran SSE: lewat tanpa disentuh
            return await self.app(scope, receive, send)

        potongan: list[bytes] = []
        total = 0
        while True:
            pesan = await receive()
            if pesan["type"] == "http.disconnect":
                return                                        # klien sudah pergi; tidak ada yang dijawab
            isi = pesan.get("body", b"")
            total += len(isi)
            if total > batas:
                return await self._tolak(send)                # router TIDAK PERNAH dipanggil
            potongan.append(isi)
            if not pesan.get("more_body", False):
                break

        diserahkan = False

        async def terima():
            nonlocal diserahkan
            if not diserahkan:                                # satu kali: seluruh body yang sudah divalidasi
                diserahkan = True
                return {"type": "http.request", "body": b"".join(potongan), "more_body": False}
            return await receive()                            # sesudahnya: sinyal putus dari klien, dsb.

        await self.app(scope, terima, send)

    @staticmethod
    async def _tolak(send, status: int = 413, isi: bytes = b'{"detail":"Kiriman terlalu besar"}') -> None:
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"), (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": isi})
