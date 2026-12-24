# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
Coba Jalan Pintas (v6): ruang uji bagi Dewan Juri dan petugas untuk mencoba melanggar doktrin, tanpa efek samping.

Analogi: simulator penerbangan. Pilot boleh mencoba mendarat tanpa roda; simulator menolak dengan aturan pesawat yang
sama, tetapi tidak ada pesawat sungguhan yang rusak.

Cara kerjanya:
- Setiap percobaan membangun LAB SEKALI PAKAI: mesin respons (Menara) baru dengan data layanan awal, buku rantai
  bukti di memori dengan kunci acak, Brankas Bukti mode demo, dan pencacah nomor sendiri. Keadaan posko (insiden,
  bukti, log audit, nomor BB/IR) tidak disentuh, dan percobaan TIDAK dicatat di log audit posko.
- Di lab itu, jalan pintas dijalankan memakai METODE YANG SAMA dengan tombol di dasbor (jalankan_soar,
  isolasi_darurat, tandai_manual, LogAudit.verifikasi, PERAN_IZIN). Alasan penolakan yang tampil adalah teks asli
  dari kode penegak, bukan jawaban yang ditulis untuk demo.
- Kolom "tanpa Nusantara Shield" adalah GAMBARAN alat yang tidak menegakkan urutan (bukan hasil hitung), dan
  ditandai demikian di layar.
"""

from __future__ import annotations

import secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .audit import LogAudit
from .brankas import Brankas
from .bukti import RantaiBukti
from .data_contoh import PLAYBOOK, SKENARIO, salin_layanan_awal
from .istilah import ISTILAH
from .keamanan import PERAN_IZIN
from .penomoran import PencacahIR
from .pengerasan import ManajerPengerasan
from .telemetri import SOAR, Menara, langkah_pemulihan

LAYANAN_LAB, SKENARIO_LAB = "kesehatan", "ransomware"

PERCOBAAN = {
    "putus_tanpa_bukti": {
        "judul": "Putus jaringan sebelum bukti disegel",
        "penyusup": "Menekan tombol pemutus langsung, melewati pengamanan bukti",
        "tanpa": "Jaringan terputus, memori dan koneksi aktif penyerang hilang. Penyelidik tidak punya bahan.",
        "ditegakkan_di": "app/telemetri.py: Menara.alasan_tolak_pemutusan()",
        "uji": "tests/test_rantai_bukti.py::test_aksi_pemutus_tunggal_ditolak_tanpa_bukti"},
    "pulih_tanpa_bukti": {
        "judul": "Isolasi darurat lalu langsung memulihkan",
        "penyusup": "Memutus dengan isolasi darurat (tanpa bukti), lalu menyalakan cadangan",
        "tanpa": "Layanan pulih dari cadangan dan menimpa jejak penyerang; tidak ada yang bisa diserahkan ke "
                 "satuan atasan.",
        "ditegakkan_di": "app/telemetri.py: Menara.syarat_pemulihan()",
        "uji": "tests/test_jalan_pintas.py::test_semua_jalan_pintas_ditolak_kode_penegak_tanpa_menyentuh_posko"},
    "bukti_diubah": {
        "judul": "Mengubah satu bita bukti, lalu memulihkan",
        "penyusup": "Mengubah satu bita amplop bukti di Brankas, lalu menekan Pulihkan",
        "tanpa": "Bukti palsu ikut diserahkan dan pemulihan berjalan; perubahan tidak pernah ketahuan.",
        "ditegakkan_di": "app/telemetri.py: Menara.verifikasi_untuk_pemulihan()",
        "uji": "tests/test_brankas.py"},
    "pengamat_memutus": {
        "judul": "Pengamat mencoba memutus jaringan",
        "penyusup": "Akun Pengamat (hanya lihat) meminta isolasi",
        "tanpa": "Siapa pun yang bisa membuka dasbor bisa memutus jaringan satuan.",
        "ditegakkan_di": "app/keamanan.py: butuh_izin(), PERAN_IZIN",
        "uji": "tests/test_komando.py"},
    "log_diubah": {
        "judul": "Menyunting satu entri log audit",
        "penyusup": "Mengubah isi entri ke-3 log audit (misalnya siapa yang memutus)",
        "tanpa": "Riwayat keputusan bisa ditulis ulang diam-diam; tidak ada yang bisa dimintai pertanggungjawaban.",
        "ditegakkan_di": "app/audit.py: LogAudit.verifikasi()",
        "uji": "tests/test_verifikasi_audit.py::test_isi_entri_diubah_tertangkap_beserta_nomornya"},
}


class _Lab:
    """Mesin respons sekali pakai. Tidak berbagi buku, brankas, pencacah, atau layanan dengan posko."""

    def __init__(self) -> None:
        self.jam = {"t": 1000.0}
        self.buku = _buku_lab("buku rantai bukti lab")
        self.pencacah = PencacahIR(None)
        self.menara = Menara(jam=lambda: self.jam["t"])
        self.menara.rantai = RantaiBukti(self.buku, self.pencacah, Brankas(None))
        self.menara._pencacah = self.pencacah
        self.menara.pengerasan = ManajerPengerasan(None)
        self.menara.saat_ir = self.menara.saat_bukti = self.menara.saat_ubah = None
        self.layanan = salin_layanan_awal()
        langkah = PLAYBOOK[SKENARIO_LAB]
        self.layanan[LAYANAN_LAB]["insiden"] = {
            "id": "LAB", "skenario": SKENARIO_LAB, "judul": SKENARIO[SKENARIO_LAB], "gangguan_bukti": False,
            "mulai": datetime.now(timezone.utc).isoformat(timespec="seconds"), "log_peringatan": [],
            "langkah": langkah, "langkah_selesai": [False] * len(langkah)}
        self.menara.insiden_dimulai(self.layanan, LAYANAN_LAB, SKENARIO_LAB, SKENARIO[SKENARIO_LAB], [])

    def maju(self, detik: float = 30.0) -> None:
        self.jam["t"] += detik
        self.menara._proses_antre_soar(self.layanan)

    def terputus(self) -> int:
        ins = self.layanan[LAYANAN_LAB]["insiden"]
        return sum(1 for a in SOAR[SKENARIO_LAB] if a["jenis"] == "pemutus" and ins["langkah_selesai"][a["langkah"]])

    def pulih(self) -> bool:
        ins = self.layanan[LAYANAN_LAB]["insiden"]
        return any(ins["langkah_selesai"][i] for i in langkah_pemulihan(SKENARIO_LAB))


def _buku_lab(nama: str) -> LogAudit:
    """LogAudit di memori dengan kunci acak sendiri: tidak membaca atau menulis berkas posko."""
    jalur = Path(tempfile.gettempdir()) / f"ns-lab-{secrets.token_hex(8)}.jsonl"   # tidak pernah dibuat
    buku = LogAudit("NS_LAB_TIDAK_DIPAKAI", str(jalur), nama)
    buku._berkas = None
    buku._entri = []
    buku._kunci = secrets.token_hex(32).encode()
    return buku


def _tolak(fungsi) -> tuple[bool, str]:
    """(ditolak, pesan asli kode penegak)."""
    try:
        fungsi()
    except ValueError as e:
        return True, str(e)
    return False, "Tidak ditolak"


def jalankan(percobaan: str) -> dict:
    """Menjalankan satu percobaan di lab sekali pakai. KeyError = nama percobaan tidak dikenal."""
    p = PERCOBAAN[percobaan]
    if percobaan == "pengamat_memutus":
        ditolak = "ubah" not in PERAN_IZIN.get("pengamat", set())
        alasan = "Peran Anda tidak diizinkan (HTTP 403)" if ditolak else "Tidak ditolak"
        akhir = "Akun Pengamat hanya memegang izin: " + ", ".join(sorted(PERAN_IZIN.get("pengamat", set())))
    elif percobaan == "log_diubah":
        buku = _buku_lab("log audit lab")
        for i, aksi in enumerate(("LOGIN", "SIMULASI_INSIDEN", "ISOLASI", "EKSPOR_LAPSIT", "LOGOUT"), start=1):
            buku.catat("operator", aksi, {"no": i})
        buku._entri[2]["aktor"] = "pengamat"                     # entri ke-3 disunting setelah ditulis
        hasil = buku.verifikasi()
        ditolak, alasan = not hasil["utuh"], hasil["pesan"]
        akhir = f"{hasil['jumlah']} entri diperiksa ulang dengan HMAC-SHA256"
    else:
        lab = _Lab()
        m, L = lab.menara, lab.layanan
        if percobaan == "putus_tanpa_bukti":
            pemutus = next(a["id"] for a in SOAR[SKENARIO_LAB] if a["jenis"] == "pemutus")
            ditolak, alasan = _tolak(lambda: m.jalankan_soar(L, LAYANAN_LAB, pemutus, "penyusup"))
            akhir = f"{lab.terputus()} jalur terputus · bukti tersegel: {'ya' if LAYANAN_LAB in m._bukti else 'belum'}"
        elif percobaan == "pulih_tanpa_bukti":
            m.isolasi_darurat(L, LAYANAN_LAB, "Uji coba jalan pintas: memutus tanpa bukti di lab", "penyusup")
            lab.maju()
            ditolak, alasan = _tolak(lambda: m.jalankan_soar(L, LAYANAN_LAB, "pulihkan", "penyusup"))
            akhir = f"{lab.terputus()} jalur terputus (darurat) · layanan pulih: {'ya' if lab.pulih() else 'tidak'}"
        else:   # bukti_diubah
            m.jalankan_soar(L, LAYANAN_LAB, "isolasi", "operator")
            lab.maju()
            ins = L[LAYANAN_LAB]["insiden"]
            for i in range(min(langkah_pemulihan(SKENARIO_LAB))):
                if not ins["langkah_selesai"][i]:
                    m.tandai_manual(L, LAYANAN_LAB, i, True, "operator")
            rekam = m._bukti[LAYANAN_LAB]
            m.rantai.brankas._uji_rusak(rekam["nomor"], rekam["barang"][0]["nama"])
            m.rantai._cache_utuh = None
            ditolak, alasan = _tolak(lambda: m.jalankan_soar(L, LAYANAN_LAB, "pulihkan", "penyusup"))
            akhir = (f"bukti {rekam['nomor']} di lab · layanan pulih: {'ya' if lab.pulih() else 'tidak'} · "
                     f"kegagalan dicatat di buku rantai bukti lab")
    return {"id": percobaan, "judul": p["judul"], "penyusup": p["penyusup"],
            "tanpa": {"hasil": "BERHASIL", "akibat": p["tanpa"], "sifat": "gambaran alat tanpa kunci urutan"},
            "dengan": {"hasil": "DITOLAK" if ditolak else "LOLOS", "alasan": alasan, "keadaan_akhir": akhir,
                       "ditegakkan_di": p["ditegakkan_di"], "uji": p["uji"]},
            "catatan": "Dijalankan di lab sekali pakai; keadaan posko dan log audit tidak berubah. "
                       f"Doktrin: {ISTILAH['langkah_bukti']} dulu, baru putus."}


def daftar() -> list[dict]:
    return [{"id": k, "judul": v["judul"], "penyusup": v["penyusup"]} for k, v in PERCOBAAN.items()]
