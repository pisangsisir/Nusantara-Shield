# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
brankas.py — Brankas Bukti: barang bukti disimpan TERENKRIPSI ke kunci publik satuan atasan, tulis-sekali.

Analogi: kotak surat kantor pos. Petugas posko bisa MEMASUKKAN amplop dan menyerahkannya, tetapi tidak bisa
membukanya; kuncinya ada di satuan atasan. Setiap amplop juga disegel (sidik jari SHA-256), jadi amplop yang
dibuka paksa, ditukar, atau diubah satu bita pun langsung ketahuan sebelum pemulihan diizinkan.

Dua ancaman, dua alat (keduanya wajib):
  - KERAHASIAAN: siapa yang bisa MEMBACA bukti?  → enkripsi X25519 + HKDF-SHA256 + AES-256-GCM ke kunci publik
    satuan atasan. Kunci privatnya tidak pernah ada di server posko, jadi server (dan penyerang yang
    membobolnya) tidak bisa membuka bukti. Isi asli tidak pernah ditulis ke disk.
  - KEUTUHAN: apakah bukti DIUBAH?  → SHA-256 isi asli (diperiksa satuan atasan setelah membuka), SHA-256 amplop
    (diperiksa server sebelum pemulihan, tanpa perlu membuka), tag AES-GCM, dan data terikat (AAD) yang
    mengikat amplop ke nomor bukti dan nama berkasnya, jadi amplop tidak bisa dipindah ke bukti lain.

Pengerasan penyimpanan di disk (mode disk, Linux/macOS):
  - folder brankas 0700 milik pengguna layanan; ditolak bila tautan simbolik, milik orang lain, atau bisa ditulis
    grup/umum;
  - satu folder per nomor bukti, dibuat eksklusif (tidak pernah menimpa), lalu dikunci 0500;
  - setiap berkas ditulis lewat berkas sementara O_EXCL|O_NOFOLLOW, fsync, rename atomik, izin 0400;
  - semua operasi memakai deskriptor folder (dir_fd) supaya tidak bisa dibelokkan tautan simbolik di tengah jalan;
  - pembacaan menolak apa pun yang bukan berkas biasa.

Batas yang jujur:
  - Isi bukti di purwarupa masih SIMULASI, kecuali berkas log yang diimpor Operator (disegel apa adanya).
  - Izin berkas tidak menghalangi root. Yang menjamin keutuhan adalah sidik jari yang tercatat di Buku Rantai
    Bukti (HMAC berantai + titik periksa Ed25519), bukan izin berkas.
  - v6: di mode produksi (NS_MODE=prod) brankas MENOLAK menyegel bukti tanpa NS_KUNCI_ATASAN. Kunci SEMENTARA
    (kunci privat tersimpan di server) dan kunci demo hanya ada di mode pengembangan, dan ditandai jelas di dasbor
    serta LAPSIT. Alasannya: kunci privat di server yang sama berarti penyerang yang membobol server bisa membaca
    bukti, persis yang ingin dicegah.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import threading
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

JENIS = b"nusantara-shield/bukti/1"
MAGIC = b"NSBB1\n"                       # 6 bita penanda format amplop
_PANJANG_KEPALA = len(MAGIC) + 32 + 32 + 12
BATAS_BARANG = 64 * 1024 * 1024          # satu barang bukti maksimal 64 MB (bukti cepat, bukan salinan disk)
_NAMA = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
_NOMOR = re.compile(r"^[A-Z]{2}-\d{4}-\d{3,6}$")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class GagalBrankas(ValueError):
    """Brankas menolak operasi (nama tidak sah, sudah ada, folder tidak aman, amplop rusak)."""


# ---------------------------------------------------------------------------------------------------------------
# Amplop: enkripsi ke kunci publik penerima (pola ECIES)
# ---------------------------------------------------------------------------------------------------------------
def _mentah(kunci: X25519PublicKey) -> bytes:
    return kunci.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sidik_kunci(kunci: X25519PublicKey) -> str:
    """Sidik jari kunci publik = SHA-256 atas 32 bita kunci mentah (dicetak di berita acara)."""
    return hashlib.sha256(_mentah(kunci)).hexdigest()


def _kunci_sesi(rahasia: bytes, eph: bytes, penerima: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=eph + penerima, info=JENIS).derive(rahasia)


def _aad(kepala: bytes, nomor: str, nama: str) -> bytes:
    return kepala + JENIS + b"|" + nomor.encode() + b"|" + nama.encode()


def segel(data: bytes, penerima: X25519PublicKey, nomor: str, nama: str) -> bytes:
    """Bungkus `data` untuk pemegang kunci privat `penerima`. Pengirim sendiri tidak bisa membukanya lagi."""
    eph = X25519PrivateKey.generate()
    eph_pub, pen = _mentah(eph.public_key()), _mentah(penerima)
    kunci = _kunci_sesi(eph.exchange(penerima), eph_pub, pen)
    nonce = os.urandom(12)
    kepala = MAGIC + hashlib.sha256(pen).digest() + eph_pub + nonce
    return kepala + AESGCM(kunci).encrypt(nonce, data, _aad(kepala, nomor, nama))


def buka(amplop: bytes, privat: X25519PrivateKey, nomor: str, nama: str) -> bytes:
    """Hanya untuk satuan atasan (tools/brankas.py buka). Gagal bila kunci salah atau satu bita pun berubah."""
    if len(amplop) < _PANJANG_KEPALA + 16 or not amplop.startswith(MAGIC):
        raise GagalBrankas(f"{nama}: bukan amplop bukti Nusantara Shield")
    kepala = amplop[:_PANJANG_KEPALA]
    sidik, eph_pub = kepala[6:38], kepala[38:70]
    nonce = kepala[70:82]
    pen = _mentah(privat.public_key())
    if hashlib.sha256(pen).digest() != sidik:
        raise GagalBrankas(f"{nama}: amplop ini disegel untuk kunci lain")
    kunci = _kunci_sesi(privat.exchange(X25519PublicKey.from_public_bytes(eph_pub)), eph_pub, pen)
    try:
        return AESGCM(kunci).decrypt(nonce, amplop[_PANJANG_KEPALA:], _aad(kepala, nomor, nama))
    except Exception as e:  # InvalidTag
        raise GagalBrankas(f"{nama}: amplop rusak atau diubah (tag AES-GCM tidak sah)") from e


def muat_publik(pem: bytes) -> X25519PublicKey:
    k = serialization.load_pem_public_key(pem)
    if not isinstance(k, X25519PublicKey):
        raise GagalBrankas("kunci satuan atasan harus kunci publik X25519 (buat dengan tools/brankas.py buat-kunci)")
    return k


def pem_publik(k: X25519PublicKey) -> bytes:
    return k.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sidik_manifest(barang: list[dict]) -> str:
    """Satu sidik jari untuk seluruh isi amplop (urutan nama tetap)."""
    baris = sorted(f"{b['nama']}:{b['sha256']}:{b['sha256_amplop']}" for b in barang)
    return _sha("\n".join(baris).encode())


# ---------------------------------------------------------------------------------------------------------------
# Brankas
# ---------------------------------------------------------------------------------------------------------------
class Brankas:
    """mode "memori" (demo) atau "disk" (folder di NS_BRANKAS_DIR, atau data/brankas bila log disimpan)."""

    def __init__(self, folder: Path | None, kunci_atasan: Path | None = None, wajib_atasan: bool = False) -> None:
        self._kunci = threading.Lock()
        self._memori: dict[str, dict[str, bytes]] = {}
        self._cache: dict[tuple[str, str], tuple[tuple, str]] = {}
        self.folder = folder
        self.galat: str | None = None
        self._privat_demo: X25519PrivateKey | None = None
        self.asal_kunci = "atasan"
        self.wajib_atasan = wajib_atasan           # v6: mode produksi tidak menerima kunci selain milik satuan atasan
        if folder is not None:
            try:
                self._siapkan_folder(folder)
            except (OSError, GagalBrankas) as e:
                self.galat = f"folder brankas tidak aman: {e}"
        try:
            self.penerima = self._muat_kunci(kunci_atasan)
        except (OSError, ValueError) as e:
            self.galat = f"kunci satuan atasan tidak bisa dimuat: {e}"
            self._privat_demo = X25519PrivateKey.generate()
            self.penerima, self.asal_kunci = self._privat_demo.public_key(), "demo"

    @property
    def mode(self) -> str:
        return "disk" if self.folder is not None else "memori"

    # -- kunci ---------------------------------------------------------------------------------------------------
    def _muat_kunci(self, jalur: Path | None) -> X25519PublicKey:
        if jalur:
            return muat_publik(Path(jalur).read_bytes())
        if self.wajib_atasan:
            # Mode produksi: JANGAN membuat kunci privat di server. Kunci di bawah ini hanya pengisi agar status bisa
            # dilaporkan; simpan() menolak selama galat terisi, jadi tidak ada satu bukti pun yang disegel dengannya.
            self.asal_kunci = "tidak_ada"
            self.galat = ("mode produksi menolak menyegel bukti tanpa kunci publik satuan atasan (NS_KUNCI_ATASAN); "
                          "buat kunci dengan tools/brankas.py buat-kunci DI SATUAN ATASAN lalu pasang kunci publiknya")
            return X25519PrivateKey.generate().public_key()
        if self.folder is None:
            self._privat_demo = X25519PrivateKey.generate()
            self.asal_kunci = "demo"
            return self._privat_demo.public_key()
        # Mode disk tanpa kunci atasan: kunci sementara, kunci privat di server (ditandai di dasbor).
        self.asal_kunci = "sementara"
        fd = self._buka_folder(self.folder)
        try:
            try:
                data = self._baca_di(fd, ".kunci-sementara.pem")
                privat = serialization.load_pem_private_key(data, password=None)
                if not isinstance(privat, X25519PrivateKey):
                    raise GagalBrankas("kunci sementara bukan X25519")
            except FileNotFoundError:
                privat = X25519PrivateKey.generate()
                pem = privat.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption())
                self._tulis_di(fd, ".kunci-sementara.pem", pem)
            return privat.public_key()
        finally:
            os.close(fd)

    # -- folder dan berkas yang dikeraskan ----------------------------------------------------------------------
    @staticmethod
    def _siapkan_folder(folder: Path) -> None:
        if os.name == "nt":
            raise GagalBrankas("mode disk brankas hanya untuk Linux/macOS; di Windows pakai mode demo")
        folder.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.mkdir(folder, 0o700)
        except FileExistsError:
            pass
        st = os.lstat(folder)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise GagalBrankas(f"{folder} bukan folder biasa (tautan simbolik ditolak)")
        if st.st_uid != os.geteuid():
            raise GagalBrankas(f"{folder} bukan milik pengguna layanan")
        if st.st_mode & 0o077:
            os.chmod(folder, 0o700)          # perketat izin yang terlalu longgar

    @staticmethod
    def _buka_folder(folder: Path, dir_fd: int | None = None, nama: str | None = None) -> int:
        flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
        if dir_fd is None:
            return os.open(folder, flags)
        return os.open(nama, flags, dir_fd=dir_fd)

    @staticmethod
    def _tulis_di(dir_fd: int, nama: str, data: bytes) -> None:
        sementara = f".{nama}.tulis"
        fd = os.open(sementara, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC, 0o600,
                     dir_fd=dir_fd)
        try:
            tampilan = memoryview(data)
            while tampilan:
                tampilan = tampilan[os.write(fd, tampilan):]
            os.fchmod(fd, 0o400)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.stat(nama, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            os.rename(sementara, nama, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.fsync(dir_fd)
            return
        os.unlink(sementara, dir_fd=dir_fd)
        raise GagalBrankas(f"{nama} sudah ada: brankas tidak pernah menimpa")

    @staticmethod
    def _stat_di(dir_fd: int, nama: str) -> tuple[int, os.stat_result]:
        fd = os.open(nama, os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise GagalBrankas(f"{nama} bukan berkas biasa")
        return fd, st

    @classmethod
    def _baca_di(cls, dir_fd: int, nama: str) -> bytes:
        fd, st = cls._stat_di(dir_fd, nama)
        try:
            if st.st_size > BATAS_BARANG + _PANJANG_KEPALA + 16 + 65536:
                raise GagalBrankas(f"{nama} melebihi batas ukuran")
            potong = []
            while chunk := os.read(fd, 1 << 20):
                potong.append(chunk)
            return b"".join(potong)
        finally:
            os.close(fd)

    # -- simpan ---------------------------------------------------------------------------------------------------
    def simpan(self, nomor: str, barang: list[tuple[str, str, str, bytes]]) -> list[dict]:
        """barang = [(nama, keterangan, ukuran tampilan, isi)]. Mengembalikan catatan per barang untuk berita
        acara. Isi asli tidak pernah ditulis ke disk; yang disimpan hanya amplop."""
        if self.galat and (self.mode == "disk" or self.wajib_atasan):
            raise GagalBrankas(self.galat)
        if not _NOMOR.match(nomor):
            raise GagalBrankas(f"nomor bukti tidak sah: {nomor!r}")
        catatan, amplop = [], {}
        for nama, ket, ukuran, isi in barang:
            if not _NAMA.match(nama) or nama.startswith(".") or nama == "MANIFEST.json":
                raise GagalBrankas(f"nama barang bukti tidak sah: {nama!r}")
            if nama in amplop:
                raise GagalBrankas(f"nama barang bukti ganda: {nama}")
            if len(isi) > BATAS_BARANG:
                raise GagalBrankas(f"{nama} melebihi {BATAS_BARANG // (1024 * 1024)} MB: bukti cepat, bukan disk")
            a = segel(isi, self.penerima, nomor, nama)
            amplop[nama] = a
            catatan.append({"nama": nama, "ket": ket, "ukuran": ukuran, "byte": len(isi),
                            "sha256": _sha(isi), "sha256_amplop": _sha(a)})
        manifest = json.dumps({
            "jenis": JENIS.decode(), "nomor": nomor, "kunci_penerima": sidik_kunci(self.penerima),
            "asal_kunci": self.asal_kunci, "disegel": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "algoritme": "X25519 + HKDF-SHA256 + AES-256-GCM", "barang": catatan,
            "sidik_manifest": sidik_manifest(catatan)}, ensure_ascii=False, indent=1).encode()
        with self._kunci:
            if self.mode == "memori":
                if nomor in self._memori:
                    raise GagalBrankas(f"bukti {nomor} sudah ada: brankas tidak pernah menimpa")
                self._memori[nomor] = {**amplop, "MANIFEST.json": manifest}
            else:
                self._simpan_disk(nomor, amplop, manifest)
        return catatan

    def _simpan_disk(self, nomor: str, amplop: dict[str, bytes], manifest: bytes) -> None:
        akar = self._buka_folder(self.folder)
        try:
            try:
                os.mkdir(nomor, 0o700, dir_fd=akar)
            except FileExistsError as e:
                raise GagalBrankas(f"folder bukti {nomor} sudah ada: brankas tidak pernah menimpa") from e
            sub = self._buka_folder(self.folder, akar, nomor)
            try:
                for nama, a in amplop.items():
                    self._tulis_di(sub, f"{nama}.nsbb", a)
                self._tulis_di(sub, "MANIFEST.json", manifest)
                os.fchmod(sub, 0o500)            # disegel: tidak ada berkas yang bisa ditambah atau dihapus
                os.fsync(sub)
            finally:
                os.close(sub)
            os.fsync(akar)
        finally:
            os.close(akar)

    def sudah_ada(self, nomor: str) -> bool:
        if self.mode == "memori":
            return nomor in self._memori
        try:
            return os.path.lexists(self.folder / nomor)
        except OSError:
            return False

    # -- periksa --------------------------------------------------------------------------------------------------
    def _amplop(self, nomor: str, nama: str, cepat: bool) -> str | None:
        """SHA-256 amplop yang tersimpan kini; None bila hilang. cepat=True memakai cache selama berkas tidak
        berubah (inode, ukuran, mtime, ctime) — hanya untuk tampilan; pemulihan selalu menghitung penuh."""
        if self.mode == "memori":
            a = self._memori.get(nomor, {}).get(nama)
            return None if a is None else _sha(a)
        akar = self._buka_folder(self.folder)
        sub = fd = None
        try:
            try:
                sub = self._buka_folder(self.folder, akar, nomor)
                fd, st = self._stat_di(sub, f"{nama}.nsbb")
            except FileNotFoundError:
                return None
            tanda = (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            lama = self._cache.get((nomor, nama))
            if cepat and lama and lama[0] == tanda:
                return lama[1]
            h = hashlib.sha256()
            while chunk := os.read(fd, 1 << 20):
                h.update(chunk)
            self._cache[(nomor, nama)] = (tanda, h.hexdigest())
            return h.hexdigest()
        finally:
            for x in (fd, sub, akar):
                if x is not None:
                    os.close(x)

    def periksa(self, nomor: str, barang: list[dict], cepat: bool = True) -> tuple[bool, str]:
        """Bandingkan amplop yang tersimpan dengan sidik jari di berita acara. Tidak perlu membuka amplop."""
        try:
            for b in barang:
                if "sha256_amplop" not in b:
                    return False, f"berita acara {nomor} tidak memuat sidik jari amplop {b.get('nama')}"
                kini = self._amplop(nomor, b["nama"], cepat)
                if kini is None:
                    return False, f"berkas {b['nama']} hilang dari brankas"
                if kini != b["sha256_amplop"]:
                    return False, f"sidik jari {b['nama']} berubah"
        except (OSError, GagalBrankas) as e:
            return False, f"brankas tidak bisa dibaca dengan aman ({e})"
        return True, "amplop utuh"

    # -- ekspor untuk satuan atasan -------------------------------------------------------------------------------
    def isi_bukti(self, nomor: str) -> dict[str, bytes]:
        if not _NOMOR.match(nomor):
            raise GagalBrankas("nomor bukti tidak sah")
        if self.mode == "memori":
            isi = self._memori.get(nomor)
            if isi is None:
                raise GagalBrankas(f"bukti {nomor} tidak ada di brankas")
            return {(n if n == "MANIFEST.json" else f"{n}.nsbb"): a for n, a in isi.items()}
        akar = self._buka_folder(self.folder)
        try:
            try:
                sub = self._buka_folder(self.folder, akar, nomor)
            except FileNotFoundError as e:
                raise GagalBrankas(f"bukti {nomor} tidak ada di brankas") from e
            try:
                return {n: self._baca_di(sub, n) for n in sorted(os.listdir(sub))
                        if n == "MANIFEST.json" or n.endswith(".nsbb")}
            finally:
                os.close(sub)
        finally:
            os.close(akar)

    def zip_bukti(self, nomor: str, berita_acara: dict, lampiran: dict[str, bytes] | None = None) -> bytes:
        """Paket serah terima: amplop + MANIFEST + salinan halaman berita acara, ditambah lampiran (mis. LAPSIT
        terkini) beserta SHA-256-nya di LAMPIRAN.json. Isi asli barang bukti tidak ikut."""
        buf = io.BytesIO()
        lampiran = {n: d for n, d in (lampiran or {}).items() if _NAMA.match(n)}
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
            for n, a in self.isi_bukti(nomor).items():
                z.writestr(f"{nomor}/{n}", a)
            z.writestr(f"{nomor}/BERITA-ACARA.json", json.dumps(berita_acara, ensure_ascii=False, indent=1))
            for n, d in lampiran.items():
                z.writestr(f"{nomor}/{n}", d)
            if lampiran:
                z.writestr(f"{nomor}/LAMPIRAN.json", json.dumps({n: _sha(d) for n, d in lampiran.items()},
                                                                ensure_ascii=False, indent=1))
            z.writestr(f"{nomor}/BACA-SAYA.txt",
                       f"Barang bukti {nomor} — Nusantara Shield\n"
                       f"Isi terenkripsi untuk kunci satuan atasan dengan sidik jari {sidik_kunci(self.penerima)}.\n"
                       "Periksa tanpa kunci : python3 tools/brankas.py periksa <folder>\n"
                       "Buka (satuan atasan): python3 tools/brankas.py buka <folder> --kunci kunci-privat-atasan.pem\n"
                       "Sidik jari di BERITA-ACARA.json harus sama dengan yang tercetak di LAPSIT dan log audit.\n"
                       "LAPSIT terlampir untuk dibaca; SHA-256-nya ada di LAMPIRAN.json dan di log audit (SERAH_BUKTI).\n")
        return buf.getvalue()

    # -- status dan uji -------------------------------------------------------------------------------------------
    def status(self) -> dict:
        return {"mode": self.mode, "asal_kunci": self.asal_kunci, "sidik_kunci": sidik_kunci(self.penerima),
                "algoritme": "X25519 + HKDF-SHA256 + AES-256-GCM", "galat": self.galat,
                "jumlah": len(self._memori) if self.mode == "memori" else self._hitung_disk()}

    def _hitung_disk(self) -> int:
        try:
            return sum(1 for n in os.listdir(self.folder) if _NOMOR.match(n))
        except OSError:
            return 0

    def _uji_rusak(self, nomor: str, nama: str) -> None:
        """Hanya untuk pengujian otomatis: ubah satu bita amplop."""
        if self.mode == "memori":
            a = bytearray(self._memori[nomor][nama])
            a[-1] ^= 0xFF
            self._memori[nomor][nama] = bytes(a)
            return
        jalur = self.folder / nomor / f"{nama}.nsbb"
        os.chmod(self.folder / nomor, 0o700)
        os.chmod(jalur, 0o600)
        data = bytearray(jalur.read_bytes())
        data[-1] ^= 0xFF
        jalur.write_bytes(bytes(data))


def dari_lingkungan() -> Brankas:
    """NS_BRANKAS_DIR = folder disk; bila tidak diatur tetapi log disimpan (NS_AUDIT_KEY), folder "brankas" di
    sebelah buku rantai bukti (NS_BUKTI_FILE, bawaan data/rantai_bukti.jsonl → data/brankas).
    NS_KUNCI_ATASAN = berkas PEM kunci publik X25519 satuan atasan."""
    jalur = os.getenv("NS_BRANKAS_DIR")
    buku = Path(os.getenv("NS_BUKTI_FILE") or "data/rantai_bukti.jsonl")
    folder = Path(jalur) if jalur else (buku.parent / "brankas" if os.getenv("NS_AUDIT_KEY") else None)
    kunci = os.getenv("NS_KUNCI_ATASAN")
    return Brankas(folder, Path(kunci) if kunci else None, wajib_atasan=os.getenv("NS_MODE", "dev") != "dev")
