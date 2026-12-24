<p align="center">
  <img src="docs/gambar/banner.svg" alt="Nusantara Shield: perisai Merah Putih berisi radar dan peta Nusantara. Bukti dulu, baru putus. Kartika Cyber Hackathon 2026, Kategori 02 Penangkalan." width="100%">
</p>

<p align="center">
  <img alt="Kartika Cyber Hackathon 2026" src="https://img.shields.io/badge/hackathon-Kartika_Cyber_2026-3ef0a1?style=flat-square&labelColor=0b1424">
  <img alt="Kategori 02 Penangkalan" src="https://img.shields.io/badge/kategori-02_Penangkalan-f2c14e?style=flat-square&labelColor=0b1424">
  <a href="https://github.com/pisangsisir/Nusantara-Shield/releases/latest"><img alt="Rilis terbaru" src="https://img.shields.io/github/v/release/pisangsisir/Nusantara-Shield?style=flat-square&labelColor=0b1424&color=60a5fa&label=rilis"></a>
  <img alt="517 uji otomatis" src="https://img.shields.io/badge/uji_otomatis-517-38bdf8?style=flat-square&labelColor=0b1424">
  <img alt="Luring penuh" src="https://img.shields.io/badge/luring-penuh-a78bfa?style=flat-square&labelColor=0b1424">
  <img alt="Data sintetis" src="https://img.shields.io/badge/data-sintetis-fb923c?style=flat-square&labelColor=0b1424">
  <img alt="Lisensi GPL-3.0" src="https://img.shields.io/badge/lisensi-GPL--3.0-94a3b8?style=flat-square&labelColor=0b1424">
</p>

<p align="center"><b>Perisai pertahanan siber luring untuk aset IT dan OT satuan: memperingatkan lebih dulu, menyegel bukti, lalu memutus jalur yang diserang. Barang bukti tidak pernah dihapus.</b></p>

<p align="center">
  <a href="#-coba-sekarang">Coba</a> ·
  <a href="#-satu-insiden-enam-langkah">Alur</a> ·
  <a href="#-fitur">Fitur</a> ·
  <a href="#-tampilan">Tampilan</a> ·
  <a href="#-cara-kerja">Cara kerja</a> ·
  <a href="#-batas-dan-etika">Batas</a> ·
  <a href="#-english">English</a>
</p>

<p align="center">
  <a href="https://www.youtube.com/watch?v=kndayn4vALg"><img src="docs/gambar/hero-video.webp" alt="Dasbor Nusantara Shield saat insiden KRITIS: tombol Eksekusi Isolasi menunggu keputusan Operator. Klik untuk menonton video demo di YouTube." width="100%"></a>
  <br><sub>Dasbor saat insiden <b>KRITIS</b>. Tangkapan layar asli, data sintetis. Klik untuk menonton video demo.</sub>
</p>

> [!IMPORTANT]
> Karya tim Asa Nusantara pada Kartika Cyber Hackathon 2026 (Peserta, Kategori 02 Penangkalan). Statusnya **purwarupa**: data **sintetis**, perintah ke perangkat masih **simulasi**, dan yang belum ada ditandai **peta jalan** ([lihat batasnya](#-batas-dan-etika)).

## 🚀 Coba sekarang

| Jalur | Cara memakai |
|---|---|
| **Tonton** | [Video demo di YouTube](https://www.youtube.com/watch?v=kndayn4vALg). |
| **Unduh, klik dua kali** | [Windows](https://github.com/pisangsisir/Nusantara-Shield/releases/latest/download/Nusantara-Shield-Windows.exe) · [macOS Apple Silicon](https://github.com/pisangsisir/Nusantara-Shield/releases/latest/download/Nusantara-Shield-macOS-AppleSilicon.dmg) · [macOS Intel](https://github.com/pisangsisir/Nusantara-Shield/releases/latest/download/Nusantara-Shield-macOS-Intel.dmg) · [Linux x86-64](https://github.com/pisangsisir/Nusantara-Shield/releases/latest/download/Nusantara-Shield-Linux-x86_64.tar.gz). Python tidak perlu dipasang. Jendela terminal menyala sebagai tanda *server* hidup, lalu peramban membuka halaman **Masuk** dengan sandi acak untuk Operator dan Pengamat. Mode demo, luring, hanya di 127.0.0.1. |
| **Dari kode sumber** | Python 3.11 atau lebih baru. Perintahnya di bawah. |
| **Uji** | `./run_tests.sh` menjalankan 517 uji otomatis. |

<details>
<summary><b>Muncul peringatan saat pertama dibuka?</b></summary>

Wajar: berkas belum ditandatangani sertifikat pengembang berbayar. Berkas dibangun GitHub Actions dari kode ini; sidik jari SHA-256 ada di halaman rilis.

- **Windows:** "Windows protected your PC" → **More info** → **Run anyway**.
- **macOS:** **System Settings → Privacy & Security** → **Open Anyway**.
- **Linux:** ekstrak, lalu `./Nusantara-Shield`.

</details>

```bash
git clone https://github.com/pisangsisir/Nusantara-Shield.git && cd Nusantara-Shield
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log --no-server-header
```

Buka `http://127.0.0.1:8000`. Sandi sementara akun `operator` dan `pengamat` tercetak di terminal (awalan `[DEMO]`). Di Windows (PowerShell): `python -m venv .venv`, `.venv\Scripts\Activate.ps1`, lalu perintah yang sama. Peluncur satu klik: `Jalankan-Mac-Linux.command` dan `Jalankan-Windows.bat`.

> [!NOTE]
> Posko tanpa internet memakai paket pasang luring bertanda tangan Ed25519. Langkahnya ada di [README lengkap §1](docs/README-LENGKAP.md#1-cara-menjalankan).

## 🎬 Satu insiden, enam langkah

<p align="center">
  <img src="docs/gambar/alur-doktrin.svg" alt="Alur: Alarm, Bukti, Keputusan, Isolasi, LAPSIT, Pemulihan. Memutus tanpa bukti ditolak 409 di semua jalur." width="100%">
</p>

Mesin bekerja di **Alarm**, **Bukti**, **Isolasi**, dan **LAPSIT**. Manusia memutuskan di dua titik: sebelum memutus dan sebelum memulihkan. Memutus tanpa bukti ditolak **409** di semua jalur. Bila bukti gagal diamankan, ada jalur **darurat**: alasan tertulis, tombol ditahan 1,5 detik, tercatat permanen.

<p align="center">
  <img src="docs/gambar/layar-sebelum.webp" alt="Action Center sebelum isolasi: bukti belum ada, tombol Eksekusi Isolasi menunggu ditahan." width="49%">
  <img src="docs/gambar/layar-sesudah.webp" alt="Action Center sesudah isolasi: bukti BB-2026-001 tersegel, status TERISOLASI, LAPSIT IR-2026-001 terbit." width="49%">
  <br><sub>Kiri: sebelum. Kanan: sesudah satu tahanan 0,6 detik. Bukti BB-2026-001 tersegel, jalur <b>TERISOLASI</b>, LAPSIT IR-2026-001 terbit, MTTC 10 detik.</sub>
</p>

## ✨ Fitur

<p align="center">
  <img src="docs/gambar/fitur.svg" alt="Enam fitur: tiga lapis deteksi, bukti dulu baru putus, manusia yang memutuskan, rantai HMAC dan Ed25519, LAPSIT PDF otomatis, luring sampai demonya. Ditambah drill kesiapan, impor log asli, MITRE ATT&amp;CK, peta global dan radar, perketat, saksi berjenjang." width="100%">
</p>

Rincian tiap fitur ada di [Dokumentasi Teknis](docs/02-Dokumentasi-Teknis-Nusantara-Shield.md).

## 📸 Tampilan

<p align="center">
  <img src="docs/gambar/layar-audit.webp" alt="Tab Audit dan LAPSIT: rantai audit utuh, 6 catatan diperiksa, tombol Verifikasi rantai dan Ekspor LAPSIT (PDF)." width="100%">
  <br><sub><b>Audit dan LAPSIT.</b> Tiap catatan memuat sidik jari catatan sebelumnya. Satu catatan diubah, rantai langsung putus dan ketahuan.</sub>
</p>

<p align="center">
  <img src="docs/gambar/layar-peta.webp" alt="Peta Global: trayektori ancaman dari luar menuju markas, dengan status WASPADA." width="100%">
  <br><sub><b>Peta Global.</b> Wilayah asal serangan fiktif, bukan atribusi pelaku.</sub>
</p>

<p align="center">
  <img src="docs/gambar/layar-drill.webp" alt="Drill Kesiapan: nilai A, 90 dari 100, dirinci per komponen." width="49%">
  <img src="docs/gambar/layar-impor.webp" alt="Impor log asli Wazuh dan Suricata: peringatan berurut menurut keparahan dengan tag teknik MITRE ATT&amp;CK." width="49%">
  <br><sub><b>Drill Kesiapan</b> (kiri) dan <b>impor log asli</b> Wazuh dan Suricata (kanan). Kedua tangkapan dari build sebelum v5.4.4; fiturnya tetap ada.</sub>
</p>

## 🧭 Cara kerja

```mermaid
%%{init: {"flowchart": {"rankSpacing": 24, "nodeSpacing": 14, "padding": 6}}}%%
flowchart LR
    S["Sensor<br/>dan log"]:::hijau --> D["Deteksi<br/>aturan · AI"]:::biru
    D --> P["Dasbor<br/>langsung"]:::biru
    P --> O(["Operator<br/>tahan 0,6 dtk"]):::kuning
    O --> K{{"Kunci urutan<br/>409 bila langgar"}}:::kuning
    K -->|"1"| B[("Bukti<br/>SHA-256")]:::ungu
    K -->|"2"| I["Isolasi<br/>jalur"]:::merah
    K -->|"3"| L["LAPSIT<br/>PDF"]:::ungu
    B -.-> A[("Log audit<br/>HMAC")]:::ungu
    I -.-> A
    L -.-> A

    classDef hijau fill:#0c2a1a,stroke:#3ef0a1,color:#dcfce7
    classDef biru fill:#0b1b33,stroke:#60a5fa,color:#dbeafe
    classDef kuning fill:#33230a,stroke:#f2c14e,color:#fef3c7
    classDef ungu fill:#1f1637,stroke:#a78bfa,color:#ede9fe
    classDef merah fill:#3a1010,stroke:#ef4444,color:#fee2e2
    linkStyle default stroke:#94a3b8,stroke-width:1.5px
```

*Server* FastAPI memasak gambaran situasi sekali per detik dan menyiarkannya (SSE) ke semua layar. Masukan sensor di purwarupa ini sintetis. Perintah Operator melewati gerbang keamanan dan kunci urutan (kode 409 bila dilanggar); setiap tindakan tercatat di log audit berantai HMAC.

<p align="center">
  <img src="docs/gambar/denah-posko.png" alt="Denah posko siber satuan: server khusus Nusantara Shield di ruang posko bersama meja Operator dan Pengamat; log jaringan kantor masuk baca-saja, perintah putus jalur masih simulasi, hasil deteksi OT naik satu arah, tanpa internet, saksi diantar ke satuan atasan." width="100%">
  <br><sub>Di mana dipasang: satu <i>server</i> khusus di posko yang terkunci. Rancangan, belum diuji di jaringan satuan.</sub>
</p>

<table>
  <tr>
    <th align="left" width="34%">🟢 Sudah ada<br><sub>purwarupa v5.4.4</sub></th>
    <th align="left" width="33%">🟡 Peragaan atau simulasi<br><sub>tampil, tetapi bukan perangkat nyata</sub></th>
    <th align="left" width="33%">🔵 Peta jalan<br><sub>belum dibangun</sub></th>
  </tr>
  <tr valign="top">
    <td>
      <ul>
        <li><i>Server</i> FastAPI, dasbor, siaran langsung</li>
        <li>Aturan deteksi, AI lokal (<i>Isolation Forest</i>), korelasi kabar ancaman</li>
        <li>Impor log asli: <code>auth.log</code>, <i>firewall</i>, CSV, Wazuh, Suricata</li>
        <li>Bukti SHA-256, rantai HMAC, titik periksa Ed25519</li>
        <li>LAPSIT PDF, Drill Kesiapan, saksi berjenjang</li>
        <li>Aplikasi siap-klik, paket pasang luring</li>
      </ul>
    </td>
    <td>
      <ul>
        <li>Perintah ke perangkat (sakelar, genset)</li>
        <li>Pengambilan bukti forensik: isi berkas dibangkitkan acak</li>
        <li>Kabar ancaman dan ciri lalu lintas AI: sintetis</li>
        <li>Wilayah asal serangan di peta: fiktif</li>
        <li>Sensor jaringan dan topologi: sintetis</li>
      </ul>
    </td>
    <td>
      <ul>
        <li>LAPSIT berjenjang otomatis ke satuan atas</li>
        <li>Pemantauan lintas satuan</li>
        <li>Asisten Narasi (LLM lokal) untuk draf LAPSIT</li>
        <li>Aliran langsung dari Wazuh, Suricata, Zeek, dan Active Directory</li>
        <li>Respons bertingkat menurut kritikalitas aset</li>
        <li>Sakelar terkelola sungguhan</li>
      </ul>
    </td>
  </tr>
</table>

## 🔒 Batas dan etika

- **Hanya sisi bertahan.** Mendeteksi, mengamankan bukti, memutus jalur (simulasi di purwarupa), dan melapor. Isolasi tidak pernah otomatis: selalu didahului bukti tersegel dan keputusan Operator. Yang diputus jalurnya; genset tetap menyala.
- **Untuk aset TNI saja.** Insiden sipil tetap ranah BSSN, Komdigi, dan Polri. Kasus PDNS 2024 dipakai sebagai pelajaran, bukan wilayah tugas.
- **Data sintetis.** Alamat IP dari blok dokumentasi RFC 5737, domain `.example` dan `.test`, *hash* contoh dari berkas uji EICAR. Nama layanan di dasbor hanya label contoh.
- **Luring.** Tanpa CDN, font, atau gambar dari luar. Tidak menyimpan data pribadi; log audit tidak mencatat alamat IP pengunjung.
- **Bisa diperiksa.** [Batasan dan Bukti Uji](docs/04-Batasan-dan-Bukti-Uji.md) memetakan setiap batasan ke kode dan uji yang menegakkannya.

## 📚 Dokumen dan isi repositori

| Dokumen | Isi |
|---|---|
| [Proposal](docs/01-Proposal-Solusi-Nusantara-Shield.md) | Masalah, solusi, peta kriteria penilaian, dan asal angka |
| [Dokumentasi Teknis](docs/02-Dokumentasi-Teknis-Nusantara-Shield.md) | Arsitektur, API, keamanan |
| [Panduan Belajar](docs/03-Panduan-Belajar-Nusantara-Shield.pdf) | PDF |
| [Batasan dan Bukti Uji](docs/04-Batasan-dan-Bukti-Uji.md) | Setiap batasan dipetakan ke kode dan uji |
| [README lengkap](docs/README-LENGKAP.md) | README yang dikumpulkan untuk penjurian (versi panjang) |
| [Riwayat versi](CHANGELOG.md) | v1.0 (15 Okt 2026) sampai v5.4.4 (15 Nov 2026) |
| [Simulator 3D](https://github.com/pisangsisir/Nusantara-Shield-Simulator) | Ruang latihan di peramban. Dibuat sesudah karya dikumpulkan, tidak ikut dinilai |

```text
app/           server FastAPI, rantai bukti, LAPSIT, AI lokal
static/        dasbor: HTML, CSS, JavaScript polos, tanpa CDN
tests/         517 uji otomatis (pytest)
paket/         aplikasi siap-klik, dibangun GitHub Actions
tools/         kemas rilis, paket luring, verifikasi audit
installer/     pemasang dan layanan systemd (Ubuntu 24.04)
kunci/         kunci PUBLIK rilis (tanpa kunci privat)
docs/          dokumen, contoh LAPSIT dan log, gambar, logo
presentation/  dek presentasi, satu berkas HTML
situs/         sumber situs satu halaman
```

## 🇬🇧 English

**Nusantara Shield** is an offline, defensive *SOC* dashboard prototype for military-unit IT and OT assets, built for Kartika Cyber Hackathon 2026 (Category 02, Defensive Shield). Rules, a local Isolation Forest model, and threat-feed correlation raise the alarm. The system seals the evidence (SHA-256, with a chained HMAC audit log and Ed25519 checkpoints) *before* any network path is cut, an operator must hold a button for 0.6 s to isolate, and a PDF situation report (LAPSIT) follows. Everything runs without internet. All data is synthetic and device commands are simulated. Quick start: Python 3.11+, `pip install -r requirements.txt`, then the `uvicorn` command above.

<p align="center">
  <sub>© 2026 Nusantara Shield Team (Muhammad Isa Ananta, Hasan Basri, Melia Fajar Hasanah) · GPL-3.0-only, teks lengkap di <a href="LICENSE"><code>LICENSE</code></a> · pustaka pihak ketiga tunduk pada lisensinya masing-masing (Proposal §6.2) · nama dan logo Nusantara Shield mohon tidak dipakai sebagai merek produk lain</sub><br>
  <sub>Tampilan README dan gambar di <code>docs/gambar/</code> disusun dengan bantuan Claude (Anthropic).</sub>
</p>
