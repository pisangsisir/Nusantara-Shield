# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
brankas.py — alat satuan atasan untuk Brankas Bukti (app/brankas.py).

Analogi: kotak surat dan kuncinya. Posko hanya memegang lubang kotak surat (kunci publik); satuan atasan memegang
kunci kotaknya (kunci privat). Alat ini dipakai DI SATUAN ATASAN, bukan di server posko.

    python3 tools/brankas.py buat-kunci                       → kunci privat ~/.nusantara-shield/kunci-atasan.pem
                                                                (terenkripsi kata sandi, izin 600) dan kunci publik
                                                                kunci-publik-atasan.pem untuk dipasang di posko
    python3 tools/brankas.py sidik-jari kunci-publik-atasan.pem
    python3 tools/brankas.py periksa BUKTI-BB-2026-001.zip     → tanpa kunci: amplop utuh dan cocok dengan berita acara
    python3 tools/brankas.py buka BUKTI-BB-2026-001.zip --keluar hasil/
                                                              → dengan kunci privat: buka, cocokkan SHA-256 isi asli

Kode keluar: 0 = utuh/berhasil, 1 = bukti tidak utuh atau gagal dibuka, 2 = kesalahan pemakaian.
Di posko, pasang kunci publiknya: NS_KUNCI_ATASAN=/etc/nusantara-shield/kunci-publik-atasan.pem
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import re
import sys
import zipfile
from pathlib import Path

AKAR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(AKAR))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402

from app.brankas import GagalBrankas, buka, muat_publik, pem_publik, sidik_kunci, sidik_manifest  # noqa: E402

KUNCI_PRIVAT_BAWAAN = Path.home() / ".nusantara-shield" / "kunci-atasan.pem"
SANDI_MINIMAL = 16
_NAMA = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,90}$")


class Gagal(Exception):
    def __init__(self, pesan: str, kode: int = 1):
        super().__init__(pesan)
        self.kode = kode


def _sandi(berkas: str | None, konfirmasi: bool) -> bytes:
    if berkas:
        baris = Path(berkas).read_text(encoding="utf-8").splitlines()
        s = baris[0] if baris else ""
    else:
        s = getpass.getpass("Kata sandi kunci satuan atasan: ")
        if konfirmasi and getpass.getpass("Ulangi kata sandi             : ") != s:
            raise Gagal("kedua kata sandi tidak sama", 2)
    if konfirmasi and len(s) < SANDI_MINIMAL:
        raise Gagal(f"kata sandi minimal {SANDI_MINIMAL} karakter", 2)
    if not s:
        raise Gagal("kata sandi kosong", 2)
    return s.encode()


def buat_kunci(privat: Path, publik: Path, sandi: bytes) -> str:
    if privat.exists() or publik.exists():
        raise Gagal("berkas kunci sudah ada; kunci lama tidak akan ditimpa", 2)
    k = X25519PrivateKey.generate()
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.BestAvailableEncryption(sandi))
    privat.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(privat, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    publik.parent.mkdir(parents=True, exist_ok=True)
    publik.write_bytes(pem_publik(k.public_key()))
    return sidik_kunci(k.public_key())


def _muat_privat(jalur: Path, sandi: bytes) -> X25519PrivateKey:
    if not jalur.is_file():
        raise Gagal(f"kunci privat tidak ditemukan: {jalur}", 2)
    if os.name == "posix" and jalur.stat().st_mode & 0o077:
        raise Gagal(f"izin {jalur} terlalu longgar; jalankan: chmod 600 '{jalur}'", 2)
    try:
        k = serialization.load_pem_private_key(jalur.read_bytes(), password=sandi)
    except (ValueError, TypeError) as e:
        raise Gagal("kata sandi salah atau berkas kunci rusak") from e
    if not isinstance(k, X25519PrivateKey):
        raise Gagal("kunci privat bukan X25519")
    return k


def baca_paket(sumber: Path) -> tuple[str, dict[str, bytes]]:
    """Folder bukti (data/brankas/BB-...) atau zip serah terima → (nomor, {nama berkas: isi})."""
    berkas: dict[str, bytes] = {}
    if sumber.is_dir():
        for p in sorted(sumber.iterdir()):
            if p.is_file() and not p.is_symlink() and _NAMA.match(p.name):
                berkas[p.name] = p.read_bytes()
    elif zipfile.is_zipfile(sumber):
        with zipfile.ZipFile(sumber) as z:
            for info in z.infolist():
                bagian = info.filename.split("/")
                if info.is_dir() or len(bagian) != 2 or not _NAMA.match(bagian[1]):
                    continue                     # tolak jalur aneh (../, folder bertingkat)
                if info.file_size > 80 * 1024 * 1024:
                    raise Gagal(f"{info.filename} terlalu besar")
                berkas[bagian[1]] = z.read(info)
    else:
        raise Gagal(f"{sumber} bukan folder bukti atau zip serah terima", 2)
    if "MANIFEST.json" not in berkas:
        raise Gagal("MANIFEST.json tidak ada")
    try:
        manifest = json.loads(berkas["MANIFEST.json"])
    except ValueError as e:
        raise Gagal("MANIFEST.json rusak") from e
    return manifest.get("nomor", ""), berkas


def periksa(berkas: dict[str, bytes]) -> tuple[bool, list[str], dict]:
    """Tanpa kunci: setiap amplop cocok dengan MANIFEST, MANIFEST utuh, dan (bila ada) cocok dengan berita acara."""
    m = json.loads(berkas["MANIFEST.json"])
    pesan, utuh = [], True
    barang = m.get("barang", [])
    if sidik_manifest(barang) != m.get("sidik_manifest"):
        utuh = False
        pesan.append("✖ sidik jari MANIFEST tidak cocok dengan isinya")
    for b in barang:
        a = berkas.get(f"{b['nama']}.nsbb")
        if a is None:
            utuh = False
            pesan.append(f"✖ {b['nama']}: amplop hilang")
        elif hashlib.sha256(a).hexdigest() != b["sha256_amplop"]:
            utuh = False
            pesan.append(f"✖ {b['nama']}: sidik jari amplop berubah")
        else:
            pesan.append(f"✔ {b['nama']}: amplop utuh")
    if "LAMPIRAN.json" in berkas:
        for n, h in json.loads(berkas["LAMPIRAN.json"]).items():
            if n not in berkas or hashlib.sha256(berkas[n]).hexdigest() != h:
                utuh = False
                pesan.append(f"✖ lampiran {n}: hilang atau tidak cocok dengan LAMPIRAN.json")
            else:
                pesan.append(f"✔ lampiran {n}: cocok")
    if "BERITA-ACARA.json" in berkas:
        ba = json.loads(berkas["BERITA-ACARA.json"]).get("detail", {})
        if ba.get("sha256_segel") != m.get("sidik_manifest"):
            utuh = False
            pesan.append("✖ sidik jari segel di berita acara BERBEDA dengan MANIFEST")
        else:
            pesan.append("✔ berita acara dan MANIFEST cocok")
    return utuh, pesan, m


def ringkasan(berkas: dict[str, bytes]) -> list[str]:
    """Ringkasan yang bisa dibaca pejabat penerima, dari MANIFEST, berita acara, dan lampiran."""
    m = json.loads(berkas["MANIFEST.json"])
    halaman = json.loads(berkas["BERITA-ACARA.json"]) if "BERITA-ACARA.json" in berkas else {}
    ba = {**halaman.get("detail", {}), "petugas": halaman.get("aktor", "—")}
    asal = {"atasan": "kunci satuan atasan", "sementara": "kunci SEMENTARA posko (bukan kunci satuan atasan!)",
            "demo": "kunci DEMO"}.get(m.get("asal_kunci"), m.get("asal_kunci", "?"))
    baris = [f"Nomor bukti     : {m.get('nomor', '?')}",
             f"Insiden         : {ba.get('insiden_id', '—')} · layanan {ba.get('layanan', '—')} · skenario {ba.get('skenario', '—')}",
             f"Diamankan       : {ba.get('diambil') or m.get('disegel', '—')} oleh akun {ba.get('petugas', '—')}"
             f" ({ba.get('metode', '—')}){' · SUSULAN setelah isolasi darurat' if ba.get('susulan') else ''}",
             f"Disegel untuk   : {asal} · sidik jari {m.get('kunci_penerima', '?')[:16]}…",
             f"Algoritme       : {m.get('algoritme', '?')}"]
    st = ba.get("sumber_temuan")
    if st:
        baris.append(f"Sumber temuan   : {st.get('id', '—')} · berkas {st.get('berkas', '—')} · aturan {st.get('aturan', '—')}")
    baris.append("Barang bukti    :")
    for b in m.get("barang", []):
        jenis = "ASLI    " if b.get("asli") or not str(b.get("ket", "")).endswith("(SIMULASI)") else "SIMULASI"
        baris.append(f"  [{jenis}] {b['nama']} · {b.get('ukuran', '?')} · SHA-256 {b['sha256'][:16]}…")
    if "LAMPIRAN.json" in berkas:
        for n, h in json.loads(berkas["LAMPIRAN.json"]).items():
            baris.append(f"Lampiran        : {n} · SHA-256 {h[:16]}…")
    return baris


def buka_semua(berkas: dict[str, bytes], privat: X25519PrivateKey, keluar: Path) -> list[str]:
    m = json.loads(berkas["MANIFEST.json"])
    nomor = m["nomor"]
    if sidik_kunci(privat.public_key()) != m.get("kunci_penerima"):
        raise Gagal("bukti ini disegel untuk kunci lain (sidik jari kunci penerima berbeda)")
    tujuan = keluar / nomor
    tujuan.mkdir(parents=True, exist_ok=False, mode=0o700)
    hasil = []
    for b in m["barang"]:
        try:
            isi = buka(berkas[f"{b['nama']}.nsbb"], privat, nomor, b["nama"])
        except (KeyError, GagalBrankas) as e:
            raise Gagal(f"{b['nama']}: {e}") from e
        if hashlib.sha256(isi).hexdigest() != b["sha256"]:
            raise Gagal(f"{b['nama']}: SHA-256 isi asli tidak cocok dengan MANIFEST")
        fd = os.open(tujuan / b["nama"], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(isi)
        hasil.append(f"✔ {b['nama']}: dibuka, SHA-256 {b['sha256'][:16]}… cocok")
    for n in (json.loads(berkas["LAMPIRAN.json"]) if "LAMPIRAN.json" in berkas else {}):
        fd = os.open(tujuan / n, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(berkas[n])
        hasil.append(f"✔ {n}: disalin (lampiran untuk dibaca)")
    fd = os.open(tujuan / "RINGKASAN.txt", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(ringkasan(berkas) + ["", *hasil]) + "\n")
    return hasil


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="brankas.py", description="Brankas Bukti Nusantara Shield (sisi satuan atasan).")
    sub = ap.add_subparsers(dest="perintah", required=True)
    b = sub.add_parser("buat-kunci", help="membuat pasangan kunci satuan atasan (sekali saja)")
    b.add_argument("--kunci-privat", default=str(KUNCI_PRIVAT_BAWAAN))
    b.add_argument("--kunci-publik", default="kunci-publik-atasan.pem")
    b.add_argument("--sandi-berkas")
    s = sub.add_parser("sidik-jari", help="mencetak sidik jari kunci publik")
    s.add_argument("pem")
    p = sub.add_parser("periksa", help="memeriksa keutuhan bukti tanpa kunci")
    p.add_argument("sumber")
    o = sub.add_parser("buka", help="membuka bukti dengan kunci privat satuan atasan")
    o.add_argument("sumber")
    o.add_argument("--keluar", required=True)
    o.add_argument("--kunci-privat", default=str(KUNCI_PRIVAT_BAWAAN))
    o.add_argument("--sandi-berkas")
    a = ap.parse_args(argv)
    try:
        if a.perintah == "buat-kunci":
            sidik = buat_kunci(Path(a.kunci_privat).expanduser(), Path(a.kunci_publik), _sandi(a.sandi_berkas, True))
            print(f"Kunci privat : {a.kunci_privat} (terenkripsi, izin 600; JANGAN dikirim ke posko)")
            print(f"Kunci publik : {a.kunci_publik} → pasang di posko sebagai NS_KUNCI_ATASAN")
            print(f"Sidik jari   : {sidik}   (catat di berita acara serah terima)")
            return 0
        if a.perintah == "sidik-jari":
            print(sidik_kunci(muat_publik(Path(a.pem).read_bytes())))
            return 0
        nomor, berkas = baca_paket(Path(a.sumber))
        utuh, pesan, m = periksa(berkas)
        print("\n".join(ringkasan(berkas)))
        print("Pemeriksaan     :")
        print("\n".join("  " + x for x in pesan))
        if not utuh:
            print("BUKTI TIDAK UTUH: jangan dibuka, laporkan ke tim forensik.")
            return 1
        if a.perintah == "periksa":
            print("BUKTI UTUH.")
            return 0
        privat = _muat_privat(Path(a.kunci_privat).expanduser(), _sandi(a.sandi_berkas, False))
        print("\n".join("  " + x for x in buka_semua(berkas, privat, Path(a.keluar))))
        print(f"Selesai: isi asli di {Path(a.keluar) / nomor} (izin 600).")
        return 0
    except Gagal as e:
        print(f"GAGAL: {e}", file=sys.stderr)
        return e.kode
    except (OSError, GagalBrankas) as e:
        print(f"GAGAL: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
