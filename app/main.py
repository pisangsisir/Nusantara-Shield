# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
main.py — Pintu masuk aplikasi Nusantara Shield (v4: + CTI, SOAR, Rantai Komando).

Cara membaca file ini untuk non-IT:
- Setiap fungsi yang diawali "@app.get" atau "@app.post" adalah sebuah LOKET.
  Browser datang ke loket, menyerahkan formulir, lalu menerima jawaban.
- "Depends(...)" adalah petugas yang wajib dilewati dulu sebelum sampai ke
  loket: satpam (cek login), antrean (rate limit), dan pemeriksa peran.
- Kelas "...Masuk" (pydantic) adalah FORMULIR baku. Isian yang tidak sesuai
  format otomatis ditolak sebelum diproses.
- MENARA (telemetri.py) adalah "dapur" pemantauan jaringan. Setiap loket yang
  mengubah state memberi tahu dapur (MENARA.ubah / MENARA.catat), lalu loket
  siaran (/api/telemetri/siaran) mengantar hasilnya ke semua browser.
- v3: loket /api/cti/siarkan (radio satpam), /api/soar/jalankan (tombol tindakan
  cepat) dan /api/soar/perketat (pengerasan proaktif berdasarkan prediksi).
- v5.1 (Pre-Authorized Containment): SOAR TIDAK dikunci menunggu izin. Laporan otomatis ke
  manajemen (simulasi) terbit setelah SEMUA tindakan pemutus selesai (Fase 1, F-02).
- Fase 1: aksi "isolasi" dan "pulihkan" dipisah (F-04); label dari app/istilah.py (F-10),
  disajikan ke browser lewat GET /api/istilah.
- Fase 2: SATU dapur untuk semua layar (dapur() + siaran.HUB, R1: F-05/F-06/F-07) dan
  middleware ASGI murni (BatasBody, HeaderKeamanan: F-08/F-15).
- Fase 3: dapur hanya menyiarkan TAMBALAN (delta.beda, R2); potret utuh hanya untuk layar baru.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import re
import threading
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi import Path as PathParam
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from .audit import LOG
from .titik_periksa import TitikPeriksa
from .versi import VERSI
from .data_contoh import (BATAS_JAM_BACKUP, INDEKS_BERITA, LOG_PERINGATAN,
                          PLAYBOOK, SKENARIO, salin_layanan_awal)
from .keamanan import (KONFIG, PERAN_IZIN, MIN_SANDI, SIARAN, Akun, BatasBody, GalatAkun, HeaderKeamanan, WajibHTTPS,
                       akun_dari_token, batasi, buat_token, butuh_izin, cabut_token, daftarkan_akun, kode_operator_sah,
                       pendaftaran_pengamat_terbuka, periksa_sandi, pengguna_saat_ini, pengguna_sesi, ringkasan_akun)
from .keamanan import KUNCI_LOGIN, PEREDAM_LOGIN_GAGAL, AKUN, cabut_sesi_lain, ubah_status_akun
from .keamanan import ganti_sandi as _ganti_sandi
from .delta import beda
from .siaran import HUB
from .lapsit import buat_pdf
from .istilah import ISTILAH
from .telemetri import (AKSI_GABUNGAN, ASET_BERPORT, MENARA, MIN_ALASAN_DARURAT, MIN_ALASAN_TUTUP, SEMUA_AKSI_SOAR,
                        SOAR, STATUS_TUTUP, dampak_dari_temuan, langkah_pemutus)
from .ai_anomali import POLA
from .deteksi import JENIS_LATIHAN
from .impor_log import GalatImpor
from .drill import DRILL, KATALOG as KATALOG_DRILL, GalatDrill, awal_cerita, log_cerita
from . import jalan_pintas

JALUR_IMPOR = "/api/deteksi/impor"
MAKS_ISI_IMPOR = 2_000_000                # karakter isi berkas log (≈2 MB)
BATAS_BODY_IMPOR = 2_600_000              # byte kiriman JSON untuk jalur impor (isi + pembungkus JSON)

FOLDER_STATIS = Path(__file__).resolve().parent.parent / "static"

log = logging.getLogger("nusantara")
JENDELA_GABUNG = 0.05   # detik: beberapa perubahan beruntun digabung jadi satu siaran


@contextlib.asynccontextmanager
async def umur_aplikasi(_app: FastAPI):
    """Menyalakan SATU dapur saat server hidup, dan mematikannya dengan rapi saat server berhenti."""
    loop = asyncio.get_running_loop()
    HUB.mulai()
    HUB.siapkan()

    def bangunkan() -> None:            # dipanggil MENARA.ubah() dari thread mana pun
        try:
            loop.call_soon_threadsafe(HUB.bangunkan)
        except RuntimeError:            # loop sudah ditutup (server sedang berhenti)
            pass

    MENARA.saat_ubah = bangunkan
    galat_brankas = MENARA.rantai.brankas.galat
    if galat_brankas:                    # v6: posko harus tahu SEBELUM insiden pertama, bukan saat tombol ditahan
        log.warning("Brankas Bukti: %s", galat_brankas)
    tugas = asyncio.create_task(dapur(), name="dapur")
    try:
        yield
    finally:
        MENARA.saat_ubah = None
        tugas.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await tugas


# Dokumentasi API otomatis (/docs) DIMATIKAN: tidak perlu memberi peta
# lengkap semua loket kepada orang asing.
app = FastAPI(title="Nusantara Shield", docs_url=None, redoc_url=None, openapi_url=None,
              lifespan=umur_aplikasi)

# Urutan middleware: yang ditambahkan TERAKHIR dijalankan PERTAMA (paling luar).
# Jalur masuk: HeaderKeamanan → WajibHTTPS → TrustedHost → BatasBody → CORS → router.
app.add_middleware(
    CORSMiddleware,
    allow_origins=KONFIG.origin_diizinkan,   # hanya alamat yang terdaftar, BUKAN "*"
    allow_credentials=False,                  # token dikirim lewat header, bukan cookie
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)
app.add_middleware(BatasBody, batas=KONFIG.batas_body_byte,    # F-08: sebelum router
                   khusus={JALUR_IMPOR: BATAS_BODY_IMPOR})    # Fase 3: hanya impor log boleh ≈2 MB
app.add_middleware(TrustedHostMiddleware, allowed_hosts=KONFIG.host_diizinkan)
app.add_middleware(WajibHTTPS)                                # v6: produksi menolak HTTP polos dari jaringan
app.add_middleware(HeaderKeamanan)                            # F-15: paling luar, ASGI murni
app.mount("/static", StaticFiles(directory=FOLDER_STATIS), name="static")

# --------------------------------------------------------------------------
# KEADAAN (state) DEMO — disimpan di memori, dijaga kunci agar tidak bentrok
# --------------------------------------------------------------------------
_kunci_state = threading.Lock()
LAYANAN = salin_layanan_awal()

# F-02: setiap laporan yang lahir (dari SOAR, antrean, ATAU centang manual) masuk log audit berantai.
# Fase 4: berikut rujukan bukti (nomor + SHA-256) atau ALASAN isolasi darurat bila bukti belum ada.
MENARA.saat_ir = lambda ir: LOG.catat("sistem", "IR_OTOMATIS", {
    "nomor": ir["nomor"], "uuid": ir["uuid"], "layanan": ir["layanan_id"],
    "kepada": " & ".join(ir["kepada"]), "tindakan": ", ".join(ir["tindakan"]),
    "bukti": ir["bukti"]["nomor"] if ir.get("bukti") else None,
    "bukti_sha256": ir["bukti"]["sha256"] if ir.get("bukti") else None,
    "darurat_alasan": ir["darurat"]["alasan"] if ir.get("darurat") else None,
    "darurat_hash_buku": ir["darurat"]["hash_buku"] if ir.get("darurat") else None})
# Fase 4: setiap halaman buku rantai bukti dicerminkan ke log audit (dua buku, dua rantai HMAC).
MENARA.saat_bukti = lambda petugas, aksi, detail: LOG.catat(petugas, aksi, detail)
# Titik periksa Ed25519 atas kedua buku (Dokumentasi Teknis §2.7): auditor memeriksa dengan kunci publik saja.
TITIK = TitikPeriksa({"audit_log": LOG, "rantai_bukti": MENARA.rantai.buku})


def _waktu() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _status(l: dict) -> tuple[str, str]:
    """Menentukan lampu hijau/kuning/merah beserta alasannya."""
    if l["insiden"]:
        return "merah", f"Insiden aktif: {l['insiden']['judul']}"
    if l["jam_sejak_backup"] > BATAS_JAM_BACKUP:
        return "kuning", f"Umur cadangan {l['jam_sejak_backup']} jam (batas {BATAS_JAM_BACKUP} jam)"
    if not l["backup_teruji"]:
        return "kuning", "Cadangan ada, tetapi belum pernah diuji pulih"
    return "hijau", "Normal; cadangan terbaru dan sudah diuji"


def _tampilan(l: dict) -> dict:
    status, alasan = _status(l)
    return {**l, "status": status, "alasan": alasan}


# --------------------------------------------------------------------------
# FORMULIR (validasi input) — extra="forbid": kolom tak dikenal ditolak
# --------------------------------------------------------------------------
class Formulir(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


IdLayanan = Literal["imigrasi", "perizinan", "pajak", "kesehatan", "listrik", "logistik"]
IdSkenario = Literal["ransomware", "backup_dimatikan", "ddos", "sabotase_ot"]


POLA_NAMA_AKUN = r"^[a-z][a-z0-9_]{2,19}$"   # sama dengan keamanan.POLA_NAMA


class LoginMasuk(Formulir):
    nama: str = Field(pattern=POLA_NAMA_AKUN)
    sandi: str = Field(min_length=1, max_length=128)


class DaftarMasuk(Formulir):
    """Pendaftaran mandiri. Peran operator WAJIB membawa kode undangan yang sah."""
    nama: str = Field(pattern=POLA_NAMA_AKUN)
    sandi: str = Field(min_length=MIN_SANDI, max_length=128)
    peran: Literal["pengamat", "operator"] = "pengamat"
    kode_operator: str | None = Field(default=None, max_length=128)


class BuatAkunMasuk(Formulir):
    """Dibuat Operator dari dasbor. v5.4.4 (audit T7): akun OPERATOR baru tetap wajib kode undangan dari
    administrator, sehingga Operator tidak bisa melahirkan Operator lain sendirian."""
    nama: str = Field(pattern=POLA_NAMA_AKUN)
    sandi: str = Field(min_length=MIN_SANDI, max_length=128)
    peran: Literal["pengamat", "operator"] = "pengamat"
    kode_operator: str | None = Field(default=None, max_length=128)


class StatusAkunMasuk(Formulir):
    nama: str = Field(pattern=POLA_NAMA_AKUN)
    aktif: bool
    kode_operator: str | None = Field(default=None, max_length=128)


class SimulasiMasuk(Formulir):
    layanan_id: IdLayanan
    skenario: IdSkenario
    gangguan_bukti: bool = False   # Fase 4: latihan "agen forensik gagal" → hanya isolasi darurat yang bisa


class JalanPintasMasuk(Formulir):
    percobaan: Literal[tuple(jalan_pintas.PERCOBAAN)]  # type: ignore[valid-type]


class DaruratMasuk(Formulir):
    layanan_id: IdLayanan
    alasan: str = Field(min_length=MIN_ALASAN_DARURAT, max_length=500)
    tahan: str | None = Field(default=None, max_length=64)


class LangkahMasuk(Formulir):
    layanan_id: IdLayanan
    indeks: int = Field(ge=0, le=20)
    selesai: bool
    tahan: str | None = Field(default=None, max_length=64)   # v5.4.2: wajib bila mencentang langkah PEMUTUS


class LayananMasuk(Formulir):
    layanan_id: IdLayanan


@app.exception_handler(RequestValidationError)
async def _tolak_input(_: Request, err: RequestValidationError) -> JSONResponse:
    # Jawaban ringkas: sebut kolom yang salah tanpa memantulkan isi kiriman.
    kesalahan = [{"kolom": ".".join(str(x) for x in e["loc"][1:]), "pesan": e["msg"]}
                 for e in err.errors()]
    return JSONResponse({"detail": "Isian tidak valid", "kesalahan": kesalahan}, status_code=422)


@app.exception_handler(Exception)
async def _galat_umum(_: Request, __: Exception) -> JSONResponse:
    # Jangan pernah tampilkan detail galat internal ke pengguna.
    return JSONResponse({"detail": "Terjadi kesalahan internal"}, status_code=500)


# --------------------------------------------------------------------------
# LOKET-LOKET
# --------------------------------------------------------------------------
@app.get("/", include_in_schema=False)
def halaman_utama() -> FileResponse:
    return FileResponse(FOLDER_STATIS / "index.html")


@app.get("/api/health", dependencies=[Depends(batasi("umum"))])
def kesehatan_aplikasi() -> dict:
    # Sengaja minimal: tidak membocorkan path, versi, atau isi basis data.
    return {"status": "ok"}


@app.get("/api/istilah", dependencies=[Depends(batasi("umum"))])
def istilah() -> dict:
    """Kamus label untuk browser (F-10). Publik karena hanya berisi label tampilan,
    dibutuhkan sebelum login (nama produk di halaman masuk)."""
    return ISTILAH


@app.post("/api/login", dependencies=[Depends(batasi("login"))])
def login(f: LoginMasuk) -> dict:
    sisa = KUNCI_LOGIN.sisa_detik(f.nama)
    if sisa:      # v5.4.4 (audit T5): terkunci = sandi yang benar pun ditolak sampai waktunya habis
        raise HTTPException(429, f"Akun dikunci sementara karena terlalu banyak sandi salah; coba lagi "
                                 f"{(sisa + 59) // 60} menit lagi", headers={"Retry-After": str(sisa)})
    akun = periksa_sandi(f.nama, f.sandi)
    if not akun:
        dikunci = KUNCI_LOGIN.gagal(f.nama)
        boleh, dilewati = PEREDAM_LOGIN_GAGAL.boleh()
        if boleh:     # nama yang dicoba tidak dicatat; banjir dari luar diringkas, tidak ditulis satu per satu
            LOG.catat("tidak-dikenal", "LOGIN_GAGAL", {"tidak_dicatat_sebelumnya": dilewati} if dilewati else {})
        if dikunci and f.nama in AKUN:   # nama akun yang ADA boleh dicatat: Operator perlu tahu siapa disasar
            LOG.catat("sistem", "AKUN_DIKUNCI_SEMENTARA", {"nama": f.nama, "menit": KUNCI_LOGIN._aturan()[1] // 60})
        raise HTTPException(401, "Nama atau sandi salah")
    KUNCI_LOGIN.berhasil(f.nama)
    LOG.catat(akun.nama, "LOGIN", {"peran": akun.peran})
    return {"token": buat_token(akun), "nama": akun.nama, "peran": akun.peran,
            "berlaku_detik": KONFIG.masa_berlaku_token_detik, "wajib_ganti": akun.wajib_ganti}


class GantiSandiMasuk(Formulir):
    sandi_lama: str = Field(min_length=1, max_length=128)
    sandi_baru: str = Field(min_length=1, max_length=128)


@app.post("/api/akun/ganti-sandi", dependencies=[Depends(batasi("login"))])
def ganti_sandi(f: GantiSandiMasuk, request: Request, akun: Akun = Depends(pengguna_sesi)) -> dict:
    """Mengganti sandi sendiri. Wajib untuk akun bawaan pada pemasangan produksi sebelum dasbor terbuka.
    Dibatasi laju seperti login, karena sandi lama bisa ditebak lewat loket ini."""
    try:
        _ganti_sandi(akun, f.sandi_lama, f.sandi_baru)
    except GalatAkun as e:
        raise HTTPException(e.kode, e.pesan) from None
    dicabut = cabut_sesi_lain(akun.nama, request.headers.get("authorization", "").split(" ", 1)[-1])
    LOG.catat(akun.nama, "GANTI_SANDI", {"sesi_lain_dicabut": dicabut})   # sandi lama maupun baru tidak dicatat
    return {"ok": True, "wajib_ganti": False}


# --------------------------------------------------------------------------
# Fase 5 (audit #7): MANAJEMEN AKUN
# --------------------------------------------------------------------------
def _buat_akun(nama: str, sandi: str, peran: str, asal: str, oleh: str) -> dict:
    try:
        akun = daftarkan_akun(nama, sandi, peran, asal)
    except GalatAkun as e:
        raise HTTPException(e.kode, e.pesan) from None
    # Sandi TIDAK pernah dicatat; cukup siapa membuat akun apa, dengan cara apa.
    LOG.catat(oleh, "AKUN_DIBUAT", {"nama": akun.nama, "peran": akun.peran, "cara": asal})
    return {"nama": akun.nama, "peran": akun.peran, "dibuat": akun.dibuat}


@app.post("/api/akun/daftar", status_code=201, dependencies=[Depends(batasi("daftar"))])
def daftar_mandiri(f: DaftarMasuk) -> dict:
    """Pendaftaran tanpa login. Pengamat: terbuka (kecuali NS_DAFTAR_PENGAMAT=0).
    Operator: hanya dengan kode undangan NS_KODE_OPERATOR; tanpa variabel itu, tertutup sama sekali."""
    if f.peran == "operator":
        if not kode_operator_sah(f.kode_operator):
            LOG.catat("tidak-dikenal", "DAFTAR_OPERATOR_DITOLAK", {})
            raise HTTPException(403, "Akun Operator memerlukan kode undangan yang sah dari administrator")
        asal = "kode_undangan"
    else:
        if not pendaftaran_pengamat_terbuka():
            raise HTTPException(403, "Pendaftaran Pengamat sedang ditutup administrator")
        asal = "mandiri"
    return _buat_akun(f.nama, f.sandi, f.peran, asal, f.nama)


@app.post("/api/akun", status_code=201, dependencies=[Depends(batasi("ubah"))])
def buat_akun_oleh_operator(f: BuatAkunMasuk, akun: Akun = Depends(butuh_izin("kelola_akun"))) -> dict:
    if f.peran == "operator" and not kode_operator_sah(f.kode_operator):
        LOG.catat(akun.nama, "AKUN_OPERATOR_DITOLAK", {"nama": f.nama})
        raise HTTPException(403, "Akun Operator baru memerlukan kode undangan yang sah dari administrator")
    return _buat_akun(f.nama, f.sandi, f.peran, "operator", akun.nama)


@app.post("/api/akun/status", dependencies=[Depends(batasi("ubah"))])
def ubah_status(f: StatusAkunMasuk, akun: Akun = Depends(butuh_izin("kelola_akun"))) -> dict:
    """v5.4.4 (audit T7): menonaktifkan atau mengaktifkan kembali akun terdaftar. Akun Pengamat cukup
    oleh Operator; akun Operator wajib kode undangan administrator. Tidak boleh mengubah akun sendiri."""
    if f.nama == akun.nama:
        raise HTTPException(409, "Tidak bisa mengubah status akun sendiri")
    sasaran = AKUN.get(f.nama)
    if sasaran and sasaran.peran == "operator" and not kode_operator_sah(f.kode_operator):
        LOG.catat(akun.nama, "STATUS_AKUN_DITOLAK", {"nama": f.nama, "aktif": f.aktif})
        raise HTTPException(403, "Mengubah status akun Operator memerlukan kode undangan administrator")
    try:
        hasil = ubah_status_akun(f.nama, f.aktif)
    except GalatAkun as e:
        raise HTTPException(e.kode, e.pesan) from None
    LOG.catat(akun.nama, "AKUN_DIAKTIFKAN" if f.aktif else "AKUN_DINONAKTIFKAN",
              {"nama": hasil.nama, "peran": hasil.peran})
    return {"nama": hasil.nama, "peran": hasil.peran, "aktif": hasil.aktif}


@app.get("/api/akun/ringkasan", dependencies=[Depends(batasi("umum"))])
def ringkasan_akun_operator(akun: Akun = Depends(butuh_izin("kelola_akun"))) -> dict:
    """Dasbor operator: jumlah pengamat terdaftar, yang sedang login, dan yang sedang memantau."""
    return ringkasan_akun()


@app.post("/api/logout", dependencies=[Depends(batasi("umum"))])
def logout(request: Request, akun: Akun = Depends(pengguna_sesi)) -> dict:
    token = request.headers.get("authorization", "").split(" ", 1)[-1]
    cabut_token(token)
    LOG.catat(akun.nama, "LOGOUT", {})
    return {"ok": True}


@app.get("/api/layanan", dependencies=[Depends(batasi("umum"))])
def daftar_layanan(akun: Akun = Depends(butuh_izin("lihat"))) -> dict:
    with _kunci_state:
        return {"layanan": [_tampilan(l) for l in LAYANAN.values()],
                "batas_jam_backup": BATAS_JAM_BACKUP, "peran": akun.peran}


def _mulai_insiden(layanan_id: str, skenario: str, gangguan_bukti: bool, temuan=None,
                   aset: list[str] | None = None) -> dict:
    """Memulai insiden di satu layanan. Pemanggil WAJIB memegang _kunci_state.
    temuan = None → insiden LATIHAN dengan kronologi sintetis; temuan = objek temuan log ASLI (v5.4.2) → kronologi
    dan aset terdampak diambil dari temuan itu sendiri, tanpa perangkat atau alamat rekaan dari templat."""
    l = LAYANAN[layanan_id]
    if l["insiden"]:
        raise HTTPException(409, "Layanan ini sudah dalam insiden aktif")
    langkah = PLAYBOOK[skenario]
    mulai = datetime.now(timezone.utc)
    if temuan is None:
        kronologi = LOG_PERINGATAN[skenario]
        # Log peringatan latihan: waktu tiap kejadian dihitung mundur dari awal insiden.
        log = [{"waktu": (mulai + timedelta(minutes=m)).isoformat(timespec="seconds"),
                "tingkat": t, "pesan": p} for m, t, p in kronologi]
        judul = SKENARIO[skenario]
    else:
        pesan = f"{temuan.nama} ({temuan.id}) dari {temuan.sumber}: {temuan.alasan()} — log impor {temuan.berkas}"
        kronologi = [(0, temuan.keparahan, pesan)]
        log = [{"waktu": MENARA.waktu_temuan(temuan), "tingkat": temuan.keparahan, "pesan": pesan}]   # waktu kejadian
        judul = f"Temuan log asli: {temuan.nama}"            # bukan judul templat skenario
    l["insiden"] = {"id": uuid.uuid4().hex[:12], "skenario": skenario, "judul": judul,
                    "gangguan_bukti": gangguan_bukti,
                    "mulai": mulai.isoformat(timespec="seconds"), "log_peringatan": log,
                    "langkah": langkah, "langkah_selesai": [False] * len(langkah)}
    info = None
    if temuan is not None:
        info = {"id": temuan.id, "aturan": temuan.aturan, "nama": temuan.nama, "berkas": temuan.berkas,
                "sumber": temuan.sumber, "aset": list(aset or temuan.aset),
                "aset_nama": [n for n in (MENARA.nama_aset(a) for a in (aset or temuan.aset)) if n],
                "sha256_berkas": getattr(temuan, "sha256_berkas", None), "baris": getattr(temuan, "baris_berkas", None)}
        l["insiden"]["temuan"] = info
        l["insiden"]["dampak"] = dampak_dari_temuan(skenario, info["aset"], f"{temuan.nama}: {temuan.alasan()}")
    # Beri tahu dapur: topologi dan log semua browser ikut berubah.
    MENARA.insiden_dimulai(LAYANAN, layanan_id, skenario, judul, kronologi, temuan=info)
    return _tampilan(l)


# --------------------------------------------------------------------------
# v5.4.2 — TAHAN DIJAGA SERVER. Tombol pemutus wajib ditahan (0,6 detik; isolasi darurat 1,5 detik). Saat tombol mulai
# ditahan, peramban meminta token sekali pakai; eksekusi ditolak (428) bila token tidak ada, milik akun/layanan lain,
# kedaluwarsa, atau datang lebih cepat dari batas minimum. Ini menjaga DOKTRIN (setiap pemutusan didahului niat yang
# disengaja dan tercatat, juga dari klien lain), BUKAN pengaman terhadap skrip yang sengaja menunggu.
# --------------------------------------------------------------------------
MIN_TAHAN = {"isolasi": 0.5, "darurat": 1.4}      # detik; tombol 0,6 / 1,5 detik, toleransi jaringan 0,1 detik
UMUR_TAHAN = 15.0                                 # detik; token lebih tua dari ini ditolak
_TAHAN: dict[str, tuple[str, str, str, float, str | None]] = {}   # token → (akun, layanan, tujuan, mulai, id insiden)
AKSI_PEMUTUS = {a["id"] for daftar in SOAR.values() for a in daftar if a["jenis"] == "pemutus"} | {"isolasi"}


def _pakai_tahan(token: str | None, akun: str, layanan_id: str, tujuan: str) -> int:
    """Habiskan token tahan; kembalikan lama tahan (ms). 428 bila tidak sah. Pemanggil WAJIB memegang _kunci_state."""
    sekarang = time.monotonic()
    data = _TAHAN.pop(token, None) if token else None
    syarat = f"tombol harus ditahan {str(MIN_TAHAN[tujuan] + 0.1).replace('.', ',')} detik sampai bilahnya penuh"
    if data is None:
        raise HTTPException(428, f"Pemutusan ditolak: {syarat} (token tahan tidak ada atau sudah dipakai)")
    milik, lid, maksud, mulai, insiden_id = data
    ins = LAYANAN[layanan_id]["insiden"]
    if (milik, lid, maksud) != (akun, layanan_id, tujuan) or insiden_id != (ins["id"] if ins else None):
        raise HTTPException(428, f"Pemutusan ditolak: token tahan milik tombol atau insiden lain; {syarat}")
    lama = sekarang - mulai
    if lama > UMUR_TAHAN:
        raise HTTPException(428, f"Pemutusan ditolak: token tahan kedaluwarsa; {syarat}")
    if lama < MIN_TAHAN[tujuan]:
        raise HTTPException(428, f"Pemutusan ditolak: tombol dilepas setelah {lama:.2f} detik; {syarat}".replace(".", ",", 1))
    return round(lama * 1000)


class TahanMasuk(Formulir):
    layanan_id: IdLayanan
    tujuan: Literal["isolasi", "darurat"]


@app.post("/api/tahan", dependencies=[Depends(batasi("umum"))])
def mulai_tahan(f: TahanMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """Dipanggil peramban saat tombol pemutus MULAI ditahan. Token sekali pakai, berlaku UMUR_TAHAN detik."""
    sekarang = time.monotonic()
    with _kunci_state:
        for t in [t for t, v in _TAHAN.items() if sekarang - v[3] > UMUR_TAHAN or v[0] == akun.nama and v[1:3] == (
                f.layanan_id, f.tujuan)]:
            _TAHAN.pop(t, None)                  # satu token aktif per akun·layanan·tujuan; yang lama dibuang
        while len(_TAHAN) >= 200:
            _TAHAN.pop(next(iter(_TAHAN)))
        token = secrets.token_urlsafe(18)
        ins = LAYANAN[f.layanan_id]["insiden"]
        _TAHAN[token] = (akun.nama, f.layanan_id, f.tujuan, sekarang, ins["id"] if ins else None)
    return {"token": token, "minimal_ms": round((MIN_TAHAN[f.tujuan] + 0.1) * 1000), "berlaku_detik": UMUR_TAHAN}


# --------------------------------------------------------------------------
# v5.4.4 (audit T1) — ALAT LATIHAN TERPISAH DARI OPERASI. Simulasi, kabar CTI sintetis, latihan deteksi/AI, Drill,
# mesin waktu, dan Reset demo adalah alat LATIHAN. Administrator posko operasi bisa mematikannya (NS_LATIHAN=0).
# Reset demo dan mesin waktu juga ditolak selama masih ada data NYATA (insiden atau temuan dari log asli) yang belum
# ditangani, supaya satu klik latihan tidak pernah menghapus kejadian sungguhan.
# --------------------------------------------------------------------------
def latihan_aktif() -> bool:
    return os.getenv("NS_LATIHAN", "1") == "1"


def _wajib_latihan() -> None:
    if not latihan_aktif():
        raise HTTPException(403, "Alat latihan dimatikan administrator (NS_LATIHAN=0): posko ini dipakai untuk "
                                 "operasi sungguhan")


def _tolak_bila_data_nyata(akun: Akun, aksi: str) -> None:
    """Pemanggil WAJIB memegang _kunci_state. Penolakan ikut dicatat di log audit (jejak niat menghapus data)."""
    alasan = MENARA.data_nyata_aktif(LAYANAN)
    if alasan:
        LOG.catat(akun.nama, f"{aksi}_DITOLAK", {"alasan": alasan})
        raise HTTPException(409, f"Ditolak: {alasan}. Pulihkan insidennya atau triase temuannya dulu; alat latihan "
                                 "tidak boleh menghapus kejadian sungguhan.")


class InsidenTemuanMasuk(Formulir):
    temuan_id: str = Field(min_length=1, max_length=40, pattern=r"^[A-Za-z0-9._-]+$")


@app.post("/api/insiden/dari-temuan", dependencies=[Depends(batasi("ubah"))])
def buka_insiden_dari_temuan(f: InsidenTemuanMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """v5.4.2 — Operator membuka insiden dari temuan log ASLI (impor berkas). Playbook dan layanan diusulkan dari
    aturan dan aset temuan; setelah itu doktrin sama persis: bukti dulu, baru putus, tombol ditahan."""
    with _kunci_state:
        tm = MENARA.cari_temuan(f.temuan_id)
        if tm is None:
            raise HTTPException(404, "Temuan tidak ditemukan")
        usul, alasan = MENARA.usul_insiden(LAYANAN, tm)
        if usul is None:
            raise HTTPException(409, alasan)
        hasil = _mulai_insiden(usul["layanan_id"], usul["skenario"], False, temuan=tm, aset=usul["aset"])
    LOG.catat(akun.nama, "INSIDEN_DARI_TEMUAN", {"temuan": tm.id, "aturan": tm.aturan, "berkas": tm.berkas,
                                                 "layanan": usul["layanan_id"], "skenario": usul["skenario"]})
    return hasil


@app.post("/api/simulasi", dependencies=[Depends(batasi("ubah"))])
def simulasi_insiden(f: SimulasiMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    _wajib_latihan()
    with _kunci_state:
        hasil = _mulai_insiden(f.layanan_id, f.skenario, f.gangguan_bukti)
    LOG.catat(akun.nama, "SIMULASI_INSIDEN", {"layanan": f.layanan_id, "skenario": f.skenario,
                                             "gangguan_bukti": f.gangguan_bukti})
    return hasil


@app.post("/api/playbook/langkah", dependencies=[Depends(batasi("ubah"))])
def tandai_langkah(f: LangkahMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    with _kunci_state:
        # F-04 + Fase 4: centang manual tunduk pada kunci urutan yang SAMA dengan tombol SOAR:
        # bukti → pemutusan → (cocokkan hash) → pemulihan. Efek di topologi dan MTTC ikut dihitung.
        # v5.4.2: mencentang langkah PEMUTUS = memutus jaringan, jadi wajib membawa token tahan seperti tombol isolasi.
        ins = LAYANAN[f.layanan_id]["insiden"]
        tahan_ms = None
        if f.selesai and ins and f.indeks in langkah_pemutus(ins["skenario"]) and not ins["langkah_selesai"][f.indeks]:
            tahan_ms = _pakai_tahan(f.tahan, akun.nama, f.layanan_id, "isolasi")
        try:
            MENARA.tandai_manual(LAYANAN, f.layanan_id, f.indeks, f.selesai, akun.nama)
        except IndexError as e:
            raise HTTPException(422, str(e)) from None
        except ValueError as e:
            raise HTTPException(409, str(e)) from None
        hasil = _tampilan(LAYANAN[f.layanan_id])
    LOG.catat(akun.nama, "LANGKAH_PLAYBOOK",
              {"layanan": f.layanan_id, "langkah": f.indeks + 1, "selesai": f.selesai}
              | ({"tahan_ms": tahan_ms} if tahan_ms is not None else {}))
    return hasil


@app.post("/api/pulihkan", dependencies=[Depends(batasi("ubah"))])
def pulihkan_layanan(f: LayananMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    with _kunci_state:
        l = LAYANAN[f.layanan_id]
        ins = l["insiden"]
        if not ins:
            raise HTTPException(409, "Tidak ada insiden aktif di layanan ini")
        if not all(ins["langkah_selesai"]):
            # Disiplin prosedur: layanan baru boleh dinyatakan pulih bila semua langkah beres.
            raise HTTPException(409, "Selesaikan semua langkah playbook sebelum memulihkan")
        try:   # Fase 4: memulihkan dari cadangan = menghapus jejak penyerang → cocokkan hash bukti dulu
            MENARA.verifikasi_untuk_pemulihan(LAYANAN, f.layanan_id, akun.nama)
        except ValueError as e:
            raise HTTPException(409, str(e)) from None
        # v5.4.4 (audit T2): jenis insiden ditentukan SEBELUM insiden dikosongkan; dulu selalu terbaca "latihan".
        jenis_insiden = "Insiden dari temuan log asli" if ins.get("temuan") else "Insiden latihan"
        l["insiden"] = None
        l["jam_sejak_backup"], l["backup_teruji"] = 0, True  # dipulihkan dari cadangan teruji
        MENARA.insiden_ditutup(f.layanan_id)
        MENARA.catat("info", f"{l['nama']} dipulihkan dari cadangan teruji. {jenis_insiden} ditutup.",
                     layanan=f.layanan_id)
        MENARA.ubah()
        hasil = _tampilan(l)
    LOG.catat(akun.nama, "PULIHKAN_LAYANAN", {"layanan": f.layanan_id, "skenario": ins["skenario"]})
    return hasil


class BackupMasuk(Formulir):
    layanan_id: IdLayanan
    uji_pulih: bool  # True = cadangan sudah dicoba dipulihkan dan berhasil dibaca


class WaktuMasuk(Formulir):
    jam: int = Field(ge=1, le=72)


@app.post("/api/backup/catat", dependencies=[Depends(batasi("ubah"))])
def catat_backup(f: BackupMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """Fitur kepatuhan pencadangan (prioritas hasil riset kasus PDNS 2024).

    Analogi: buku piket fotokopi arsip. Petugas mencatat kapan fotokopi
    terakhir dibuat, dan apakah fotokopi itu sudah dicoba dibaca ulang.
    Cadangan yang tidak pernah diuji ibarat payung yang belum pernah dibuka:
    baru ketahuan bolong saat hujan.
    """
    with _kunci_state:
        l = LAYANAN[f.layanan_id]
        l["jam_sejak_backup"] = 0
        l["backup_teruji"] = f.uji_pulih
        MENARA.catat("info" if f.uji_pulih else "sedang",
                     f"Cadangan {l['nama']} dicatat" + (" dan sudah diuji pulih" if f.uji_pulih else " (belum diuji)"),
                     layanan=f.layanan_id)
        MENARA.ubah()
        hasil = _tampilan(l)
    LOG.catat(akun.nama, "CATAT_BACKUP", {"layanan": f.layanan_id, "uji_pulih": f.uji_pulih})
    return hasil


@app.post("/api/demo/majukan-waktu", dependencies=[Depends(batasi("ubah"))])
def majukan_waktu(f: WaktuMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """Mesin waktu demo: memajukan jam agar juri bisa melihat cadangan yang
    'menua' berubah dari hijau ke kuning tanpa menunggu sehari penuh."""
    _wajib_latihan()
    with _kunci_state:
        _tolak_bila_data_nyata(akun, "MAJUKAN_WAKTU_DEMO")
        for l in LAYANAN.values():
            l["jam_sejak_backup"] = min(l["jam_sejak_backup"] + f.jam, 9999)
        MENARA.catat("sedang", f"Mesin waktu demo: jam dimajukan {f.jam} jam")
        MENARA.ubah()
        hasil = [_tampilan(l) for l in LAYANAN.values()]
    LOG.catat(akun.nama, "MAJUKAN_WAKTU_DEMO", {"jam": f.jam})
    return {"layanan": hasil}


@app.post("/api/reset-demo", dependencies=[Depends(batasi("ubah"))])
def reset_demo(akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    global LAYANAN
    _wajib_latihan()
    with _kunci_state:
        _tolak_bila_data_nyata(akun, "RESET_DEMO")
        LAYANAN = salin_layanan_awal()
        MENARA.reset()
        _TAHAN.clear()
        MENARA.catat("sedang", "Demo direset ke kondisi awal")
        drill_batal = DRILL.batal()                 # riwayat hasil drill tetap disimpan
    LOG.catat(akun.nama, "RESET_DEMO", {})  # log audit sengaja TIDAK ikut dihapus
    if drill_batal:
        LOG.catat(akun.nama, "DRILL_DIBATALKAN", {"drill": drill_batal, "alasan": "reset demo"})
    return {"ok": True}


# --------------------------------------------------------------------------
# TELEMETRI: hidangan untuk dasbor (ringkasan posko, topologi, log)
# --------------------------------------------------------------------------
@app.get("/api/telemetri", dependencies=[Depends(batasi("umum"))])
def telemetri(akun: Akun = Depends(butuh_izin("lihat"))) -> dict:
    """Satu potret lengkap. Dipakai saat pertama tersambung dan sebagai
    cadangan (polling) bila siaran langsung terputus."""
    with _kunci_state:
        hasil = MENARA.potret(LAYANAN, _tampilan)
    return {**hasil, "peran": akun.peran, "latihan": latihan_aktif()}


def _sse_mentah(jenis: str, json_satu_baris: str, eid: int | None = None) -> str:
    """Format Server-Sent Events: [id:], event:, data: (JSON satu baris), lalu baris kosong."""
    kepala = f"id: {eid}\n" if eid is not None else ""
    return f"{kepala}event: {jenis}\ndata: {json_satu_baris}\n\n"


def _sse(jenis: str, data: dict, eid: int | None = None) -> str:
    return _sse_mentah(jenis, json.dumps(data, separators=(",", ":"), ensure_ascii=False), eid)


async def dapur() -> None:
    """SATU-SATUNYA pemasak (Fase 2, R1) yang kini hanya menyiarkan RALAT (Fase 3, R2).

    Tiap detik (atau ≈50 ms setelah ada perubahan):
      1. masak potret utuh SEKALI, di thread pekerja (kunci tidak pernah dipegang event loop);
      2. bandingkan dengan potret sebelumnya → daftar operasi kecil (delta.beda);
      3. peristiwa log dikirim apa adanya (append-only), bukan dibandingkan;
      4. siarkan tambalan ke semua layar; simpan potret utuh hanya untuk layar yang baru datang.
    Tick tanpa perubahan apa pun tidak menyiarkan apa-apa."""
    lalu: dict | None = None            # potret sebelumnya (tanpa 'peristiwa'), hasil json.loads
    nomor, seq, terakhir = 0, 0, 0.0

    def masak(dasar: dict | None, nomor_baru: int, seq_lalu: int):
        with _kunci_state:                                     # kunci dipegang di THREAD PEKERJA
            data = {**MENARA.potret(LAYANAN, _tampilan), "latihan": latihan_aktif()}   # v6: mode latihan/operasi
        # salinan dalam lewat JSON: potret berbagi objek dengan state hidup, jadi tidak boleh disimpan langsung
        teks = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
        struktur = json.loads(teks)
        peristiwa_baru = [e for e in struktur.pop("peristiwa") if e["seq"] > seq_lalu]
        keadaan = _sse_mentah("keadaan", teks, nomor_baru).encode()
        if dasar is None:
            return struktur, data["seq_terakhir"], keadaan, None
        ops = beda(dasar, struktur)
        if not ops and not peristiwa_baru:
            return struktur, data["seq_terakhir"], keadaan, b""          # tidak ada yang berubah
        tambalan = _sse("tambalan", {"dari": nomor_baru - 1, "ops": ops, "peristiwa": peristiwa_baru},
                        nomor_baru).encode()
        return struktur, data["seq_terakhir"], keadaan, tambalan

    while True:
        try:
            await asyncio.wait_for(HUB.bangun.wait(), timeout=max(0.0, 1.0 - (time.monotonic() - terakhir)))
            await asyncio.sleep(JENDELA_GABUNG)    # beberapa ubah() beruntun = satu siaran
        except asyncio.TimeoutError:
            pass                                   # tidak ada perubahan: detak rutin 1x per detik
        HUB.bangun.clear()
        terakhir = time.monotonic()
        try:
            hasil = await asyncio.to_thread(masak, lalu, nomor + 1, seq)
        except Exception:                          # dapur tidak boleh mati karena satu masakan gagal
            log.exception("dapur gagal memasak; dicoba lagi pada detak berikutnya")
            continue
        struktur, seq_baru, keadaan, tambalan = hasil
        if tambalan == b"":
            continue                               # nomor tidak naik: rantai tetap utuh
        nomor, lalu, seq = nomor + 1, struktur, seq_baru
        HUB.terbitkan(keadaan, tambalan)


async def _alirkan(token: str, nama: str):
    """Pelayan TIPIS untuk satu layar: tidak memasak apa pun, hanya meneruskan bytes dari Hub.
    - Layar baru menerima SATU potret utuh terkini, lalu tambalan-tambalan sesudahnya (Fase 3).
    - Tiap ≈2 detik token diperiksa ulang: logout/kedaluwarsa = siaran ditutup.
    - Komentar SSE ': tetap-hidup' menjaga proxy tidak memutus sambungan yang sedang sepi."""
    # Kursi dihitung DI DALAM generator: bila browser pergi sebelum siaran dimulai,
    # kursi tidak pernah terpakai sehingga hitungan tidak bocor.
    if not SIARAN.masuk(nama):
        yield _sse("tutup", {"alasan": "penuh"})
        return
    q = HUB.langganan()
    cek_terakhir = time.monotonic()
    batas_umur = cek_terakhir + KONFIG.umur_siaran_detik
    try:
        while True:
            try:
                yield await asyncio.wait_for(q.get(), timeout=2.0)
            except asyncio.TimeoutError:
                yield ": tetap-hidup\n\n"
            sekarang = time.monotonic()
            if sekarang - cek_terakhir >= 2 or sekarang >= batas_umur:
                cek_terakhir = sekarang
                if akun_dari_token(token) is None:
                    yield _sse("tutup", {"alasan": "sesi"})
                    return
                if sekarang >= batas_umur:
                    yield _sse("tutup", {"alasan": "segarkan"})  # browser akan menyambung ulang
                    return
    finally:
        HUB.lepas(q)
        SIARAN.keluar(nama)  # selalu dijalankan, termasuk saat browser ditutup mendadak


@app.get("/api/telemetri/siaran", dependencies=[Depends(batasi("umum"))])
async def siaran_telemetri(request: Request, akun: Akun = Depends(butuh_izin("lihat"))) -> StreamingResponse:
    """Siaran langsung (Server-Sent Events) yang tetap memakai token di header.
    Sengaja TIDAK memakai token di URL (?token=...) karena URL mudah tercatat
    di riwayat browser dan log server."""
    token = request.headers.get("authorization", "").split(" ", 1)[-1]
    if SIARAN.jumlah(akun.nama) >= KONFIG.maks_siaran_per_akun:
        raise HTTPException(429, "Terlalu banyak siaran terbuka untuk akun ini")
    return StreamingResponse(_alirkan(token, akun.nama), media_type="text/event-stream",
                             headers={"X-Accel-Buffering": "no"})


# --------------------------------------------------------------------------
# v3: THREAT INTELLIGENCE & SOAR
# --------------------------------------------------------------------------
IdAksiSoar = Literal[tuple(SEMUA_AKSI_SOAR + AKSI_GABUNGAN)]
IdAset = Literal[tuple(ASET_BERPORT)]


class CtiMasuk(Formulir):
    berita_id: str | None = Field(default=None, pattern=r"^CTI-\d{3}$")


class SoarMasuk(Formulir):
    layanan_id: IdLayanan
    aksi: IdAksiSoar
    tahan: str | None = Field(default=None, max_length=64)   # v5.4.2: wajib untuk tindakan pemutus (/api/tahan)


class PerketatMasuk(Formulir):
    aset_id: IdAset


class TutupPeringatanMasuk(Formulir):
    aset_id: IdAset
    status: Literal[tuple(STATUS_TUTUP)]
    alasan: str = Field(min_length=MIN_ALASAN_TUTUP, max_length=500)


IdPolaAI = Literal[tuple(POLA)]


class LatihanAIMasuk(Formulir):
    aset_id: IdAset
    pola: IdPolaAI | None = None


class LatihanDeteksiMasuk(Formulir):
    jenis: Literal[tuple(JENIS_LATIHAN)]
    aset_id: IdAset | None = None


class ImporLogMasuk(Formulir):
    # v5.4.2: isi TIDAK dipangkas, supaya SHA-256 berkas di berita acara bukti sama dengan `sha256sum` berkas aslinya
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)
    nama: str = Field(min_length=1, max_length=120)
    isi: str = Field(min_length=1, max_length=MAKS_ISI_IMPOR)
    aset_id: IdAset | None = None            # sasaran baris auth.log (bawaan: Akses admin SSH)


@app.post("/api/cti/siarkan", dependencies=[Depends(batasi("ubah"))])
def siarkan_cti(f: CtiMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """Radio satpam: siarkan berita ancaman berikutnya SEKARANG (untuk mengatur tempo demo).
    Tanpa tombol ini pun berita tetap terbit otomatis secara berkala."""
    if f.berita_id and f.berita_id not in INDEKS_BERITA:
        raise HTTPException(404, "Berita tidak ada di katalog")
    _wajib_latihan()
    with _kunci_state:
        b = MENARA.siarkan_berita(LAYANAN, f.berita_id)
        hasil = {"id": b["id"], "judul": b["judul"], "korelasi": b.get("korelasi", [])}
    LOG.catat(akun.nama, "CTI_SIARKAN", {"berita": b["id"], "cocok": len(hasil["korelasi"])})
    return hasil


@app.post("/api/soar/jalankan", dependencies=[Depends(batasi("ubah"))])
def jalankan_soar(f: SoarMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """Tombol tindakan cepat — PRE-AUTHORIZED: tidak menunggu izin.
    aksi="isolasi"  → hanya tindakan pemutus, berurutan; laporan terbit setelah semuanya selesai.
    aksi="pulihkan" → hanya bila syarat_pemulihan() terpenuhi (409 + alasan bila belum).
    Pencatatan laporan ke log audit dilakukan kait MENARA.saat_ir, bukan di sini."""
    with _kunci_state:
        tahan_ms = _pakai_tahan(f.tahan, akun.nama, f.layanan_id, "isolasi") if f.aksi in AKSI_PEMUTUS else None
        try:
            hasil = MENARA.jalankan_soar(LAYANAN, f.layanan_id, f.aksi, akun.nama)
        except ValueError as e:
            raise HTTPException(409, str(e)) from None
        hasil["layanan"] = _tampilan(LAYANAN[f.layanan_id])
    LOG.catat(akun.nama, "SOAR_JALANKAN", {"layanan": f.layanan_id, "aksi": f.aksi}
              | ({"tahan_ms": tahan_ms} if tahan_ms is not None else {}))
    return hasil


@app.post("/api/soar/darurat", dependencies=[Depends(batasi("ubah"))])
def isolasi_darurat(f: DaruratMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """Fase 4 — EMERGENCY OVERRIDE: putus jaringan tanpa menunggu bukti. Alasan wajib; tercatat di
    buku rantai bukti, log audit (kait saat_bukti), dan laporan ke manajemen."""
    with _kunci_state:
        hasil_tahan = _pakai_tahan(f.tahan, akun.nama, f.layanan_id, "darurat")
        try:
            hasil = MENARA.isolasi_darurat(LAYANAN, f.layanan_id, f.alasan, akun.nama)
        except ValueError as e:
            raise HTTPException(409, str(e)) from None
        hasil["layanan"] = _tampilan(LAYANAN[f.layanan_id])
        hasil["tahan_ms"] = hasil_tahan
    return hasil


@app.get("/api/bukti", dependencies=[Depends(batasi("umum"))])
def lihat_buku_bukti(akun: Akun = Depends(butuh_izin("lihat"))) -> dict:
    """Fase 4: berita acara barang bukti (terbaru di atas) + hasil verifikasi rantai."""
    return {"entri": MENARA.rantai.daftar(50), "verifikasi": MENARA.rantai.buku.verifikasi(),
            "sementara": MENARA.rantai.buku.sementara}


@app.post("/api/soar/perketat", dependencies=[Depends(batasi("ubah"))])
def perketat_aset(f: PerketatMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """SOAR proaktif: terbitkan PAKET pengerasan nyata untuk aset yang diprediksi akan diserang (app/pengerasan.py).
    Paparan belum turun di sini; baru turun saat laporan periksa dari aset itu TERLAPOR."""
    with _kunci_state:
        try:
            p = MENARA.perketat(LAYANAN, f.aset_id, akun.nama)
        except ValueError as e:
            raise HTTPException(409, str(e)) from None
    LOG.catat(akun.nama, "PENGERASAN_DIRENCANAKAN", {"aset": f.aset_id, "paket": p["nomor"],
                                                     "sha256_paket": p["sha256_paket"]})
    return {"ok": True, "aset_id": f.aset_id, "paket": p}


class LaporanPengerasanMasuk(Formulir):
    laporan: str = Field(min_length=2, max_length=64 * 1024)


_NOMOR_PAKET = r"^PK-\d{4}-\d{3,6}$"


@app.get("/api/pengerasan/{nomor}/unduh", dependencies=[Depends(batasi("saksi"))])
def unduh_pengerasan(nomor: str = PathParam(pattern=_NOMOR_PAKET), akun: Akun = Depends(butuh_izin("ubah"))) -> Response:
    """Paket pengerasan (zip): skrip terapkan/konfirmasi/periksa/batalkan + SHA256SUMS. Unduhan dicatat di log audit."""
    with _kunci_state:
        try:
            isi, p = MENARA.pengerasan.zip(nomor), MENARA.pengerasan.paket[nomor]
        except KeyError:
            raise HTTPException(404, f"Paket {nomor} tidak ditemukan") from None
    LOG.catat(akun.nama, "PAKET_PENGERASAN_DIUNDUH", {"paket": nomor, "aset": p["aset"], "sha256_paket": p["sha256_paket"]})
    return Response(isi, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{nomor}-{p["aset"]}.zip"'})


@app.post("/api/pengerasan/{nomor}/laporan", dependencies=[Depends(batasi("ubah"))])
def laporan_pengerasan(f: LaporanPengerasanMasuk, nomor: str = PathParam(pattern=_NOMOR_PAKET),
                       akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """Laporan periksa.sh/periksa.ps1/periksa-jalur.sh dari aset. Semua cek lulus → TERLAPOR → paparan turun."""
    with _kunci_state:
        try:
            p = MENARA.laporan_pengerasan(LAYANAN, nomor, f.laporan, akun.nama)
        except KeyError:
            raise HTTPException(404, f"Paket {nomor} tidak ditemukan") from None
        except ValueError as e:
            LOG.catat(akun.nama, "LAPORAN_PENGERASAN_DITOLAK", {"paket": nomor, "alasan": str(e)})
            raise HTTPException(422, str(e)) from None
    LOG.catat(akun.nama, "PENGERASAN_" + p["status"], {"paket": nomor, "aset": p["aset"], "host": p.get("host"),
                                                       "sha256_laporan": p.get("sha256_laporan"),
                                                       "gagal": [c["id"] for c in p["cek"] if c["lulus"] is False]})
    return p


@app.post("/api/pengerasan/{nomor}/simulasi", dependencies=[Depends(batasi("ubah"))])
def simulasi_pengerasan(nomor: str = PathParam(pattern=_NOMOR_PAKET), akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """Alat LATIHAN: aset contoh tidak ada di dunia nyata, jadi paket ditandai TERLAPOR (SIMULASI)."""
    _wajib_latihan()
    with _kunci_state:
        try:
            p = MENARA.simulasi_pengerasan(LAYANAN, nomor)
        except KeyError:
            raise HTTPException(404, f"Paket {nomor} tidak ditemukan") from None
        except ValueError as e:
            raise HTTPException(409, str(e)) from None
    LOG.catat(akun.nama, "PENGERASAN_SIMULASI", {"paket": nomor, "aset": p["aset"]})
    return p


@app.post("/api/pengerasan/{nomor}/batal", dependencies=[Depends(batasi("ubah"))])
def batal_pengerasan(nomor: str = PathParam(pattern=_NOMOR_PAKET), akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """Catat bahwa admin aset menjalankan batalkan: paparan aset kembali seperti semula."""
    with _kunci_state:
        try:
            p = MENARA.batalkan_pengerasan(LAYANAN, nomor)
        except KeyError:
            raise HTTPException(404, f"Paket {nomor} tidak ditemukan") from None
        except ValueError as e:
            raise HTTPException(409, str(e)) from None
    LOG.catat(akun.nama, "PENGERASAN_DIBATALKAN", {"paket": nomor, "aset": p["aset"]})
    return p


@app.post("/api/peringatan/tutup", dependencies=[Depends(batasi("ubah"))])
def tutup_peringatan(f: TutupPeringatanMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """Triase: Operator menutup peringatan WASPADA (selesai ditangani / alarm keliru) dengan alasan tertulis.
    Tidak ada yang dihapus: penutupan dicatat di buku rantai bukti dan log audit (kait saat_bukti)."""
    with _kunci_state:
        try:
            return MENARA.tutup_peringatan(LAYANAN, f.aset_id, f.status, f.alasan, akun.nama)
        except ValueError as e:
            raise HTTPException(409, str(e)) from None


@app.post("/api/deteksi/latihan", dependencies=[Depends(batasi("ubah"))])
def latihan_deteksi(f: LatihanDeteksiMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """Mesin deteksi aturan (app/deteksi.py): putar peristiwa mentah sintetis (login / koneksi). Temuan lahir dari aturan dengan
    ambang terbuka (app/deteksi.py) dan hanya menaikkan status; memutus jaringan tetap keputusan Operator."""
    _wajib_latihan()
    with _kunci_state:
        try:
            hasil = MENARA.latihan_deteksi(LAYANAN, f.jenis, f.aset_id)
        except ValueError as e:
            raise HTTPException(422, str(e)) from None
    LOG.catat(akun.nama, "DETEKSI_LATIHAN", {"jenis": f.jenis, "aset": hasil["aset_id"]})
    return hasil


@app.post(JALUR_IMPOR, dependencies=[Depends(batasi("impor"))])
def impor_log(f: ImporLogMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """Fase 3 — impor log ASLI secara luring (auth.log OpenSSH, log firewall UFW/iptables, atau CSV). Aturan yang sama
    dengan latihan menilainya; temuan hanya menaikkan WASPADA. Log audit mencatat nama berkas dan jumlah saja,
    bukan isi log."""
    nama = re.sub(r"[^\w.\- ]", "_", f.nama.replace("\\", "/").rsplit("/", 1)[-1])[:80] or "berkas"
    try:   # v5.4.1 (audit): berkas diurai DI LUAR kunci keadaan, jadi berkas besar tidak membekukan dasbor layar lain
        terurai = MENARA.urai_log(f.isi, f.aset_id or "ssh")
    except (GalatImpor, ValueError) as e:
        raise HTTPException(422, str(e)) from None
    with _kunci_state:
        try:
            hasil = MENARA.impor_log(LAYANAN, nama, f.isi, f.aset_id or "ssh", terurai=terurai)
        except (GalatImpor, ValueError) as e:
            raise HTTPException(422, str(e)) from None
    LOG.catat(akun.nama, "IMPOR_LOG", {"berkas": nama, "baris": hasil["baris"], "dikenali": hasil["dikenali"],
                                       "temuan": len(hasil["temuan"])})
    return hasil


@app.post("/api/ai/latihan", dependencies=[Depends(batasi("ubah"))])
def latihan_ai(f: LatihanAIMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """AI lokal: suntikkan pola lalu lintas tidak wajar (data sintetis) ke satu aset, lalu mesin
    deteksi anomali (Isolation Forest, berjalan di server ini) menilainya. Tidak ada panggilan ke luar."""
    _wajib_latihan()
    with _kunci_state:
        hasil = MENARA.latihan_ai(LAYANAN, f.aset_id, f.pola)
    LOG.catat(akun.nama, "AI_LATIHAN", {"aset": f.aset_id, "pola": hasil["pola"]})
    return hasil


# --------------------------------------------------------------------------
# DRILL KESIAPAN (app/drill.py): latihan tanggap insiden untuk Operator, dinilai dari jejak yang tercatat
# --------------------------------------------------------------------------
class DrillMulaiMasuk(Formulir):
    kode: Literal[tuple(KATALOG_DRILL)]


class DrillJawabMasuk(Formulir):
    no: int = Field(ge=0, le=3)
    pilihan: Literal["a", "b", "c", "d"]


@app.get("/api/drill", dependencies=[Depends(batasi("umum"))])
def lihat_drill(akun: Akun = Depends(butuh_izin("lihat"))) -> dict:
    """Katalog, drill yang sedang berjalan (tanpa kunci jawaban yang belum dijawab), dan riwayat hasil."""
    with _kunci_state:
        return {"katalog": DRILL.katalog(), "aktif": DRILL.tampil(), "riwayat": list(DRILL.riwayat)}


@app.post("/api/drill/mulai", dependencies=[Depends(batasi("ubah"))])
def mulai_drill(f: DrillMulaiMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """Log cerita sintetis lewat jalur impor yang sama dengan log asli, lalu insiden latihan di layanan sasaran."""
    k = KATALOG_DRILL[f.kode]
    _wajib_latihan()
    with _kunci_state:
        if DRILL.aktif:
            raise HTTPException(409, f"Drill {DRILL.aktif['id']} masih berjalan: selesaikan dulu")
        if LAYANAN[k["layanan_id"]]["insiden"]:
            raise HTTPException(409, f"{LAYANAN[k['layanan_id']]['nama']} masih dalam insiden: pulihkan dulu")
        awal = awal_cerita(f.kode, time.time())     # ≈4 menit sebelum drill, atau jam tetap skenario OT
        teks = log_cerita(f.kode, awal)
        nama = f"drill-{f.kode}.log"
        impor = MENARA.impor_log(LAYANAN, nama, teks, k["aset_ssh"], drill=True)
        _mulai_insiden(k["layanan_id"], k["skenario"], False)
        aktif = DRILL.mulai(f.kode, akun.nama, teks, awal, impor)
    LOG.catat(akun.nama, "IMPOR_LOG", {"berkas": nama, "baris": impor["baris"], "dikenali": impor["dikenali"],
                                       "temuan": len(impor["temuan"])})
    LOG.catat(akun.nama, "SIMULASI_INSIDEN", {"layanan": k["layanan_id"], "skenario": k["skenario"],
                                             "gangguan_bukti": False})
    LOG.catat(akun.nama, "DRILL_MULAI", {"drill": aktif["id"], "kode": f.kode, "layanan": k["layanan_id"],
                                         "temuan": len(impor["temuan"])})
    return {"aktif": aktif}


@app.post("/api/drill/jawab", dependencies=[Depends(batasi("ubah"))])
def jawab_drill(f: DrillJawabMasuk, akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    with _kunci_state:
        try:
            hasil = DRILL.jawab(f.no, f.pilihan)
        except GalatDrill as e:
            raise HTTPException(409, str(e)) from None
        drill_id = DRILL.aktif["id"]
    # isi pilihan tidak dicatat: cukup benar/salah per fase
    LOG.catat(akun.nama, "DRILL_JAWAB", {"drill": drill_id, "no": f.no + 1, "fase": hasil["fase"],
                                         "benar": hasil["benar"]})
    return hasil


@app.post("/api/drill/selesai", dependencies=[Depends(batasi("ubah"))])
def selesai_drill(akun: Akun = Depends(butuh_izin("ubah"))) -> dict:
    """Nilai dihitung dari jejak respons yang tercatat sistem (MTTC, buku bukti, isolasi darurat)."""
    with _kunci_state:
        if not DRILL.aktif:
            raise HTTPException(409, "Tidak ada drill yang sedang berjalan")
        respons = MENARA.respons(LAYANAN, DRILL.aktif["layanan_id"])
        hasil = DRILL.selesai(respons, akun.nama)
        MENARA.catat("info", f"{hasil['id']} selesai: nilai kesiapan {hasil['nilai']}/100 ({hasil['huruf']}) "
                             f"· latihan, data sintetis", layanan=hasil["layanan_id"])
        MENARA.ubah()
    LOG.catat(akun.nama, "DRILL_SELESAI", {"drill": hasil["id"], "nilai": hasil["nilai"], "huruf": hasil["huruf"],
                                           "benar": hasil["benar"], "mttc_detik": hasil["mttc_detik"],
                                           "darurat": hasil["darurat"], "deteksi_lengkap": hasil["deteksi_lengkap"]})
    return {"hasil": hasil}


@app.get("/api/audit", dependencies=[Depends(batasi("umum"))])
def lihat_audit(akun: Akun = Depends(butuh_izin("lihat"))) -> dict:
    return {"entri": LOG.daftar(50), "sementara": LOG.sementara}


@app.get("/api/brankas", dependencies=[Depends(batasi("umum"))])
def status_brankas(akun: Akun = Depends(butuh_izin("lihat"))) -> dict:
    """v5.5: Brankas Bukti — mode, sidik jari kunci satuan atasan, algoritme. Tidak pernah memuat isi bukti."""
    return MENARA.rantai.brankas.status()


@app.post("/api/bukti/{nomor}/serahkan", dependencies=[Depends(batasi("saksi"))])
def serahkan_bukti(nomor: str, akun: Akun = Depends(butuh_izin("ubah"))) -> Response:
    """v5.5: paket serah terima barang bukti untuk satuan atasan: amplop terenkripsi + MANIFEST + berita acara.
    Server tidak bisa membuka amplopnya; isi asli tidak ikut. Setiap penyerahan dicatat di log audit."""
    with _kunci_state:
        ba = MENARA.rantai.berita_acara(nomor)
        if ba is None:
            raise HTTPException(404, f"Berita acara {nomor} tidak ditemukan")
        cocok, pesan = MENARA.rantai.periksa(nomor, cepat=False)
        if not cocok:
            LOG.catat(akun.nama, "SERAH_BUKTI_DITOLAK", {"nomor": nomor, "pesan": pesan})
            raise HTTPException(409, f"Bukti {nomor} tidak utuh ({pesan}); penyerahan ditolak, laporkan ke tim forensik")
    # LAPSIT terkini ikut di paket: satu serahan berisi laporan untuk dibaca dan bukti untuk diperiksa.
    lapsit, nama_lapsit = _buat_lapsit(akun, keperluan=f"SERAH_BUKTI {nomor}")
    with _kunci_state:
        try:
            isi = MENARA.rantai.brankas.zip_bukti(nomor, ba, lampiran={nama_lapsit: lapsit})
        except ValueError as e:
            raise HTTPException(409, str(e)) from e
    LOG.catat(akun.nama, "SERAH_BUKTI", {"nomor": nomor, "sha256_paket": hashlib.sha256(isi).hexdigest(),
                                         "sha256_segel": ba["detail"].get("sha256_segel"),
                                         "lapsit": nama_lapsit, "sha256_lapsit": hashlib.sha256(lapsit).hexdigest()})
    return Response(isi, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="BUKTI-{nomor}.zip"'})


@app.get("/api/jalan-pintas", dependencies=[Depends(batasi("umum"))])
def daftar_jalan_pintas(akun: Akun = Depends(butuh_izin("lihat"))) -> list[dict]:
    return jalan_pintas.daftar()


@app.post("/api/jalan-pintas", dependencies=[Depends(batasi("umum"))])
def coba_jalan_pintas(f: JalanPintasMasuk, akun: Akun = Depends(butuh_izin("lihat"))) -> dict:
    """v6 Coba Jalan Pintas: percobaan melanggar doktrin di lab sekali pakai (app/jalan_pintas.py). Tidak mengubah
    keadaan posko dan tidak dicatat di log audit; boleh untuk Pengamat karena tidak ada yang dijalankan di posko."""
    return jalan_pintas.jalankan(f.percobaan)


# v6 Pembagian hak akses: kolom izin DITURUNKAN dari dependency butuh_izin() setiap rute, bukan ditulis tangan, jadi
# tabel di dasbor tidak bisa berbeda dari yang ditegakkan server. tests/test_hak_peran.py gagal bila satu rute hilang.
HAK_TINDAKAN = [
    ("Melihat dasbor, peringatan, dan log audit", "GET", "/api/telemetri"),
    ("Mencetak LAPSIT", "POST", "/api/lapsit"),
    ("Coba Jalan Pintas (lab, tanpa efek samping)", "POST", "/api/jalan-pintas"),
    ("Mengimpor log dan membuka insiden dari temuan", "POST", "/api/insiden/dari-temuan"),
    ("Mengamankan bukti lalu memutus (Isolasi)", "POST", "/api/soar/jalankan"),
    ("Isolasi Darurat beralasan", "POST", "/api/soar/darurat"),
    ("Memulihkan layanan", "POST", "/api/pulihkan"),
    ("Menerbitkan paket Perketat", "POST", "/api/soar/perketat"),
    ("Menyerahkan bukti ke satuan atasan", "POST", "/api/bukti/{nomor}/serahkan"),
    ("Mengekspor Berkas Saksi", "POST", "/api/saksi"),
    ("Menutup peringatan (triase)", "POST", "/api/peringatan/tutup"),
    ("Mengelola akun", "POST", "/api/akun"),
]


def _izin_rute(metode: str, jalur: str) -> str | None:
    for r in app.routes:
        if getattr(r, "path", None) == jalur and metode in getattr(r, "methods", set()):
            for d in r.dependant.dependencies:
                fungsi = d.call
                if getattr(fungsi, "__qualname__", "") == "butuh_izin.<locals>.gerbang" and fungsi.__closure__:
                    return fungsi.__closure__[0].cell_contents
    return None


def hak_peran() -> list[dict]:
    hasil = []
    for tindakan, metode, jalur in HAK_TINDAKAN:
        izin = _izin_rute(metode, jalur)
        hasil.append({"tindakan": tindakan, "rute": f"{metode} {jalur}", "izin": izin,
                      **{peran: izin in daftar for peran, daftar in PERAN_IZIN.items()}})
    return hasil


@app.get("/api/hak-peran", dependencies=[Depends(batasi("umum"))])
def daftar_hak_peran(akun: Akun = Depends(butuh_izin("lihat"))) -> list[dict]:
    return hak_peran()


@app.get("/api/audit/verifikasi", dependencies=[Depends(batasi("umum"))])
def verifikasi_audit(akun: Akun = Depends(butuh_izin("lihat"))) -> dict:
    return {**LOG.verifikasi(), "titik_periksa": TITIK.ringkasan()}


@app.post("/api/saksi", dependencies=[Depends(batasi("saksi"))])
def ekspor_saksi(akun: Akun = Depends(butuh_izin("ubah"))) -> Response:
    """Saksi Berjenjang Luring: rantai titik periksa untuk diserahkan ke satuan atasan (tools/saksi.py)."""
    if not TITIK.aktif:
        raise HTTPException(409, TITIK.galat or "Titik periksa tidak aktif; Berkas Saksi tidak bisa dibuat.")
    LOG.catat(akun.nama, "EKSPOR_SAKSI", {"titik_sebelumnya": TITIK.ringkasan()["no"]})
    saksi = TITIK.berkas_saksi(os.getenv("NS_NAMA_POSKO", "Posko Nusantara Shield"), VERSI)
    if saksi is None:
        raise HTTPException(409, "Titik periksa tidak aktif; Berkas Saksi tidak bisa dibuat.")
    isi = json.dumps(saksi, ensure_ascii=False, indent=1).encode()
    nama_berkas = f"SAKSI-NusantaraShield-titik{saksi['titik_terakhir']}-{datetime.now(timezone.utc):%Y%m%d-%H%M}.json"
    return Response(isi, media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{nama_berkas}"'})


def _buat_lapsit(akun: Akun, keperluan: str = "EKSPOR_LAPSIT") -> tuple[bytes, str]:
    """LAPSIT PDF dari keadaan saat ini; dicatat di log audit dan membuat titik periksa. Dipakai tombol Ekspor LAPSIT
    dan paket Serahkan bukti, supaya keduanya selalu sama."""
    with _kunci_state:
        data = [_tampilan(l) for l in LAYANAN.values()]
        rincian = MENARA.rincian_lapsit(LAYANAN)      # antrean SOAR & deteksi diproses dulu
        peringatan = MENARA.peringatan_lapsit(LAYANAN)
    LOG.catat(akun.nama, "EKSPOR_LAPSIT", {"jumlah_layanan": len(data)} | ({"keperluan": keperluan}
                                                                         if keperluan != "EKSPOR_LAPSIT" else {}))
    titik = TITIK.buat("EKSPOR_LAPSIT")
    with _kunci_state:
        drill = list(DRILL.riwayat)[:3]
    pdf = buat_pdf(data, LOG.verifikasi(), akun.nama, peringatan, rincian, titik=TITIK.ringkasan(titik), drill=drill,
                   peran=akun.peran)
    return pdf, f"LAPSIT-NusantaraShield-{datetime.now(timezone.utc):%Y%m%d-%H%M}.pdf"


@app.post("/api/lapsit", dependencies=[Depends(batasi("lapsit"))])
def ekspor_lapsit(akun: Akun = Depends(butuh_izin("lihat"))) -> Response:
    pdf, nama_berkas = _buat_lapsit(akun)
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{nama_berkas}"'})
