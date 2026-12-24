# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
bukti.py — Rantai bukti forensik (chain of custody), Fase 4.

Analogi olah TKP: sebelum garis polisi dipasang dan sebelum TKP dibersihkan, petugas
(1) memotret dan mengantongi barang bukti, (2) menyegel kantongnya dengan nomor segel, dan
(3) mencatat di BERITA ACARA siapa yang mengambil, kapan, dan nomor segelnya.
Di sistem ini:
  - "kantong bukti"  = amplop terenkripsi di BRANKAS BUKTI (app/brankas.py): hanya satuan atasan yang bisa
                       membukanya, dan setiap amplop disegel sidik jarinya;
  - "nomor segel"    = sidik jari SHA-256 tiap berkas + sidik jari gabungan (manifest);
  - "berita acara"   = BUKU RANTAI BUKTI: buku tambah-saja yang tiap halamannya memuat sidik jari
                       HMAC halaman sebelumnya (kelas yang sama dengan log audit).
Sebelum layanan dipulihkan (yang akan MENGHAPUS jejak penyerang), isi brankas dihitung ulang
sidik jarinya dan dicocokkan dengan berita acara. Tidak cocok = pemulihan dikunci.

Yang sungguhan: enkripsi, penyimpanan tulis-sekali, sidik jari, dan penguncian pemulihan. Yang masih SIMULASI:
isi barang bukti templat (512 bita acak, ditandai "SIMULASI"; ukurannya hanya perkiraan di lapangan). Berkas log
yang diimpor Operator disegel APA ADANYA sebagai barang bukti asli.
"""

from __future__ import annotations

import hashlib
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path

from .audit import LogAudit
from .brankas import Brankas, GagalBrankas, dari_lingkungan, sidik_manifest
from .penomoran import PencacahIR

# Barang bukti per skenario: (nama berkas, keterangan, ukuran perkiraan di lapangan). Isinya SIMULASI (512 bita
# acak); ukuran di kolom ketiga hanya perkiraan untuk berkas sungguhan dan ditampilkan sebagai "perkiraan".
# v5.5: berkas log yang diimpor Operator ikut disegel APA ADANYA sebagai barang bukti asli.
ARTEFAK: dict[str, list[tuple[str, str, str]]] = {
    "ransomware": [
        ("memori_server_berkas.raw", "Salinan memori (RAM) server berbagi berkas", "8 GB"),
        ("log_keamanan_server.evtx", "Log sistem & keamanan server terdampak", "214 MB"),
        ("lalu_lintas_ke_c2.pcap", "Rekaman lalu lintas ke server kendali (C2)", "96 MB"),
    ],
    "ddos": [
        ("sampel_trafik_banjir.pcap", "Sampel rekaman trafik banjir", "512 MB"),
        ("log_firewall.log", "Log firewall & penyaring trafik", "128 MB"),
        ("ringkasan_aliran.csv", "Ringkasan aliran (NetFlow) 30 menit terakhir", "22 MB"),
    ],
    "sabotase_ot": [
        ("lalu_lintas_modbus.pcap", "Rekaman lalu lintas Modbus/TCP ke pengendali genset", "64 MB"),
        ("log_workstation_teknisi.evtx", "Log login & proses workstation teknisi fasilitas", "120 MB"),
        ("konfigurasi_pengendali_genset.bin", "Salinan konfigurasi & jadwal pengendali genset", "2 MB"),
    ],
    # v5.4.2: insiden dari temuan log asli. Barang di bawah tetap simulasi; berkas log yang diimpor dicatat terpisah
    # ("sumber_temuan") dengan SHA-256 ASLI yang dihitung saat impor.
    "intrusi_log": [
        ("salinan_log_aset_terdampak.log", "Salinan log sistem aset terdampak saat diisolasi", "48 MB"),
        ("daftar_akun_dan_kunci.json", "Daftar akun, kunci SSH, dan hak akses saat kejadian", "1 MB"),
        ("koneksi_aktif_aset.csv", "Koneksi jaringan aktif aset terdampak", "3 MB"),
    ],
    "backup_dimatikan": [
        ("riwayat_konfigurasi_backup.json", "Riwayat perubahan jadwal pencadangan", "1 MB"),
        ("jejak_login_admin.log", "Jejak login admin (SSH)", "34 MB"),
        ("potret_akun_dan_hak_akses.json", "Daftar akun & hak akses saat kejadian", "2 MB"),
    ],
}

# v5.4.2: insiden dari temuan log asli tidak memakai barang templat yang menyebut perangkat lain (mis. workstation
# teknisi); hanya barang umum aset terdampak, ditambah rekaman Modbus untuk temuan OT.
ARTEFAK_TEMUAN: dict[str, list[tuple[str, str, str]]] = {
    "intrusi_log": ARTEFAK["intrusi_log"],
    "sabotase_ot": [
        ("lalu_lintas_modbus.pcap", "Rekaman lalu lintas Modbus/TCP ke pengendali genset", "64 MB"),
        ("konfigurasi_pengendali_genset.bin", "Salinan konfigurasi & jadwal pengendali genset", "2 MB"),
    ],
}

# Aksi di buku rantai bukti (juga dicerminkan ke log audit)
BUKTI_DIAMANKAN = "BUKTI_DIAMANKAN"
BUKTI_GAGAL = "PENGAMBILAN_BUKTI_GAGAL"
ISOLASI_DARURAT = "ISOLASI_DARURAT"
BUKTI_DIVERIFIKASI = "BUKTI_DIVERIFIKASI"
VERIFIKASI_GAGAL = "VERIFIKASI_BUKTI_GAGAL"
PERINGATAN_DITUTUP = "PERINGATAN_DITUTUP"   # triase: Operator menutup peringatan WASPADA beralasan


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _ukuran(n: int) -> str:
    return f"{n} bita" if n < 1024 else f"{n / 1024:.1f} KB" if n < 1024 * 1024 else f"{n / 1048576:.1f} MB"


def _manifest(barang: list[dict]) -> str:
    """Sidik jari gabungan: urutan nama berkas tetap, jadi satu angka mewakili seluruh kantong."""
    return _sha256("\n".join(f"{b['nama']}:{b['sha256']}" for b in sorted(barang, key=lambda b: b["nama"])).encode())


def _berkas_nomor() -> Path | None:
    jalur = os.getenv("NS_BUKTI_NOMOR_FILE")
    if jalur:
        return Path(jalur)
    if os.getenv("NS_AUDIT_KEY"):
        return Path("data/nomor_bukti.json")
    return None


class RantaiBukti:
    def __init__(self, buku: LogAudit, pencacah: PencacahIR, brankas: Brankas | None = None) -> None:
        self.buku = buku
        self._pencacah = pencacah
        self.brankas: Brankas = brankas if brankas is not None else dari_lingkungan()
        self._cache_utuh: tuple[int, dict] | None = None

    # -- pengambilan ---------------------------------------------------------------
    def amankan(self, *, layanan_id: str, insiden_id: str, skenario: str, petugas: str,
                metode: str, susulan: bool = False, sumber_temuan: dict | None = None,
                log_asli: tuple[str, bytes] | None = None) -> dict:
        """Segel barang bukti ke Brankas Bukti (terenkripsi ke kunci satuan atasan), hitung SHA-256 isi dan amplop,
        catat berita acara. log_asli = (nama berkas, isi) log yang diimpor Operator: disegel apa adanya."""
        nomor, uid = self._pencacah.berikutnya("BB")
        for _ in range(50):                      # berkas nomor hilang tetapi brankas lama masih ada: lompati nomor
            if not self.brankas.sudah_ada(nomor):
                break
            nomor, uid = self._pencacah.berikutnya("BB")
        isi = []
        for nama, ket, ukuran in (ARTEFAK_TEMUAN.get(skenario, ARTEFAK["intrusi_log"]) if sumber_temuan
                                  else ARTEFAK[skenario]):
            data = f"SIMULASI|{nomor}|{layanan_id}|{nama}|".encode() + secrets.token_bytes(512)
            isi.append((nama, f"{ket} (SIMULASI)", f"perkiraan {ukuran} di lapangan", data))
        if log_asli:
            nama_asli = "log_impor_asli_" + "".join(c if c.isalnum() or c in "._-" else "_" for c in log_asli[0])[:60]
            isi.append((nama_asli, f"Berkas log yang diimpor Operator, persis seperti diterima (ASLI)",
                        _ukuran(len(log_asli[1])), log_asli[1]))
        try:
            barang = self.brankas.simpan(nomor, isi)
        except GagalBrankas as e:
            raise ValueError(f"Brankas Bukti menolak penyimpanan: {e}") from e
        for b, (_n, _k, _u, data) in zip(barang, isi):
            b["asli"] = not data.startswith(b"SIMULASI|")
        st = self.brankas.status()
        return self.buku.catat(petugas, BUKTI_DIAMANKAN, {
            "nomor": nomor, "uuid": uid, "insiden_id": insiden_id, "layanan": layanan_id, "skenario": skenario,
            "metode": metode, "susulan": susulan, "barang": barang, "sha256": _manifest(barang),
            "sha256_segel": sidik_manifest(barang),
            "brankas": {"mode": st["mode"], "kunci_penerima": st["sidik_kunci"], "asal_kunci": st["asal_kunci"],
                        "algoritme": st["algoritme"]},
            "lokasi": f"brankas-bukti/{nomor} ({st['mode']}, terenkripsi, hanya-baca)",
            "diambil": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        } | ({"sumber_temuan": sumber_temuan} if sumber_temuan else {}))

    def catat(self, petugas: str, aksi: str, detail: dict) -> dict:
        """Halaman berita acara lain: kegagalan pengambilan, isolasi darurat, hasil verifikasi."""
        return self.buku.catat(petugas, aksi, detail)

    # -- verifikasi -----------------------------------------------------------------
    def periksa(self, nomor: str, cepat: bool = True) -> tuple[bool, str]:
        """Halaman berita acara masih utuh, dan setiap amplop di Brankas Bukti menghasilkan sidik jari yang SAMA
        dengan yang tercatat. Tidak perlu membuka amplop (server memang tidak bisa membukanya).
        cepat=True untuk tampilan (cache selama berkas tidak berubah); pemulihan memakai cepat=False."""
        catatan = self.buku.cari(BUKTI_DIAMANKAN, nomor=nomor)
        if len(catatan) != 1:
            return False, f"berita acara {nomor} tidak ditemukan"
        e = catatan[0]
        if not self.buku.entri_utuh(e):
            return False, f"halaman berita acara {nomor} telah diubah"
        barang = e["detail"]["barang"]
        if _manifest(barang) != e["detail"]["sha256"]:
            return False, "sidik jari gabungan tidak cocok"
        if sidik_manifest(barang) != e["detail"].get("sha256_segel"):
            return False, "sidik jari segel gabungan tidak cocok"
        cocok, pesan = self.brankas.periksa(nomor, barang, cepat=cepat)
        if not cocok:
            return False, pesan
        return True, f"SHA-256 {e['detail']['sha256'][:12]}… cocok, amplop utuh"

    def verifikasi_penuh(self, nomor: str) -> tuple[bool, str]:
        """Sebelum pemulihan: periksa seluruh rantai buku dari halaman pertama DAN hitung ulang setiap amplop."""
        rantai = self.buku.verifikasi()
        if not rantai["utuh"]:
            return False, f"buku rantai bukti rusak ({rantai['pesan']})"
        return self.periksa(nomor, cepat=False)

    def berita_acara(self, nomor: str) -> dict | None:
        catatan = self.buku.cari(BUKTI_DIAMANKAN, nomor=nomor)
        return catatan[0] if len(catatan) == 1 else None

    def status_buku(self) -> dict:
        """Ringkasan untuk tampilan; verifikasi rantai di-cache selama jumlah halaman tidak berubah."""
        n = self.buku.jumlah
        if not self._cache_utuh or self._cache_utuh[0] != n:
            v = self.buku.verifikasi()
            self._cache_utuh = (n, {"jumlah": n, "utuh": v["utuh"], "pesan": v["pesan"]})
        return self._cache_utuh[1]

    def daftar(self, batas: int = 50) -> list[dict]:
        return self.buku.daftar(batas)

    # -- khusus pengujian -------------------------------------------------------------
    def _uji_rusak_brankas(self, nomor: str, nama: str) -> None:
        """Hanya untuk pengujian otomatis: sengaja mengubah satu bita amplop bukti."""
        self.brankas._uji_rusak(nomor, nama)


RANTAI = RantaiBukti(LogAudit("NS_BUKTI_FILE", "data/rantai_bukti.jsonl", "buku rantai bukti"),
                     PencacahIR(_berkas_nomor()))
