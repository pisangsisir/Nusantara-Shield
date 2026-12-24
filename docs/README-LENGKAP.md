# Nusantara Shield v6.0.0

> [!NOTE]
> **README lengkap (v6.0.0).** Versi panjang README, dipindahkan ke `docs/`. Isinya tidak diubah; hanya tautan relatif yang disesuaikan dengan lokasi baru. Salinan yang dikumpulkan untuk penjurian (v5.4.4) tetap utuh di tag `v5.4.4`. Ringkasan bergambar ada di [README](../README.md). Penyebutan "README §1" dan "README bagian 1" di peluncur dan paket pasang menunjuk bagian [1. Cara menjalankan](#1-cara-menjalankan) berkas ini.

<p align="center"><img src="logo/banner.png" width="100%" alt="Nusantara Shield: perisai berisi Merah Putih, radar dua cincin, peta Nusantara, dan titik ancaman yang terkunci di cincin luar. Mendeteksi, mencegah, membantu merespons. Kartika Cyber Hackathon 2026, Kategori 02 Penangkalan."></p>

> **Perisai pertahanan (_Defensive Shield_) luring yang mendeteksi, mencegah, dan membantu merespons serangan siber: memperingatkan lebih dulu, menyegel bukti sebelum memutus, dan tidak pernah menghapus barang bukti.**

Dasbor pusat operasi keamanan siber (SOC) **defensif** untuk Kartika Cyber Hackathon 2026, kategori 02 Penangkalan (*Defensive Shield*).
**Mendeteksi** (aturan deteksi, AI lokal, kabar ancaman) · **mencegah** (WASPADA dan paket pengerasan **Perketat** yang dilaporkan dari aset) · **membantu merespons**
(bukti → isolasi → LAPSIT, otomatis setelah satu keputusan Operator; perintah ke perangkat masih simulasi).
*Server* FastAPI + browser Vanilla JS, siaran langsung (SSE), dan jejak audit berantai HMAC.

Banyak sistem pertahanan berhenti di alarm. Nusantara Shield berlanjut sampai bukti tersegel, jalur terputus, dan LAPSIT terbit, dan otaknya (aturan deteksi, AI lokal, korelasi kabar ancaman) berjalan di *server* satuan sendiri, sehingga tidak ikut lumpuh saat koneksi internasional terganggu. Setiap klaim dikunci **567 uji** yang bisa dijalankan ulang siapa pun; sejak v6 dasbor tidak lagi memuat angka rekaan (beban jaringan, peta asal serangan, radar, nilai huruf), dan asal setiap angka serta peta lima kriteria penilaian ada di [Proposal §7](01-Proposal-Solusi-Nusantara-Shield.md#7-peta-kriteria-penilaian-dan-asal-angka).

- **Isolasi tidak pernah otomatis.** Isolasi otomatis terdengar cepat, sampai ia memutus segmen OT karena alarm keliru. Di sini isolasi selalu didahului bukti tersegel dan keputusan Operator; yang diputus jalurnya, genset tetap menyala.
- **"Tanpa awan" berlaku sampai ke demonya.** Aplikasi dipasang dari paket bersidik jari tanpa internet, lalu seluruh uji dijalankan di mesin itu juga.
- **Untuk aset TNI saja.** Insiden sipil tetap ranah BSSN, Komdigi, dan Polri; kasus PDNS 2024 dipakai sebagai pelajaran, bukan wilayah tugas (Proposal §5.3).
- **Membaca sensor yang sudah ada.** Keluaran Wazuh (`alerts.json`) dan Suricata (`eve.json`) bisa diimpor dan dinilai aturan yang sama; tidak ada *active response* atau IPS yang memutus tanpa keputusan Operator.
- Semua data **sintetis**: alamat IP dari blok dokumentasi RFC 5737, nama orang & instansi **fiktif**.
- Berjalan **luring** (tanpa internet): tidak ada CDN, font, atau gambar dari luar.
- Tidak menyimpan data pribadi; log audit tidak menyimpan alamat IP pengunjung.

**Video demo (YouTube):** https://www.youtube.com/watch?v=kndayn4vALg

<p align="center"><a href="https://www.youtube.com/watch?v=kndayn4vALg"><img src="../situs/gambar/thumbnail.jpg" width="70%" alt="Putar video demo Nusantara Shield di YouTube"></a></p>

**Coba tanpa memasang apa pun** (satu berkas, klik dua kali; Python dan semua pustaka sudah di dalamnya):

| Sistem | Unduh | Bila muncul peringatan |
| --- | --- | --- |
| Windows | [Nusantara-Shield-Windows.exe](https://github.com/pisangsisir/Nusantara-Shield/releases/latest/download/Nusantara-Shield-Windows.exe) | "Windows protected your PC" → **More info** → **Run anyway** |
| macOS Apple Silicon | [Nusantara-Shield-macOS-AppleSilicon.dmg](https://github.com/pisangsisir/Nusantara-Shield/releases/latest/download/Nusantara-Shield-macOS-AppleSilicon.dmg) | **System Settings → Privacy & Security** → **Open Anyway** |
| macOS Intel | [Nusantara-Shield-macOS-Intel.dmg](https://github.com/pisangsisir/Nusantara-Shield/releases/latest/download/Nusantara-Shield-macOS-Intel.dmg) | sama dengan Apple Silicon |
| Linux x86-64 | [Nusantara-Shield-Linux-x86_64.tar.gz](https://github.com/pisangsisir/Nusantara-Shield/releases/latest/download/Nusantara-Shield-Linux-x86_64.tar.gz) | ekstrak, lalu `./Nusantara-Shield` |

Jendela terminal terbuka sebagai tanda *server* menyala, lalu peramban membuka halaman **Masuk** berisi nama dan sandi Operator serta Pengamat (sandi acak, dibuat setiap kali dinyalakan). Mode demo, luring, hanya di 127.0.0.1. Peringatan muncul karena berkas belum ditandatangani sertifikat pengembang berbayar; berkas dibangun GitHub Actions dari kode ini dan diuji di mesin pembangunnya, dengan sidik jari di halaman rilis. Posko operasi tetap memakai paket pasang luring bertanda tangan Ed25519 (§1).

**Janji yang bisa diperiksa:** [`docs/04-Batasan-dan-Bukti-Uji.md`](04-Batasan-dan-Bukti-Uji.md) memetakan setiap batasan ke kode dan uji yang menegakkannya, ditambah angka terukur "tanpa vs dengan" dari contoh log (`python3 tools/ukur_banding.py`).

**Situs *all-in-one* untuk Dewan Juri:** https://pisangsisir.github.io/Nusantara-Shield/ (sumber di `situs/`). Satu halaman berisi cara kerja, Drill Kesiapan, perbandingan, batas yang kami akui, dan semua unduhan (Proposal, Dokumentasi Teknis, dek PDF/PPTX, Panduan Belajar, poster, contoh LAPSIT, contoh log) beserta sidik jari SHA-256-nya.

## Struktur Repositori

```
app/            kode server: FastAPI, dapur situasi, rantai bukti, LAPSIT, AI lokal
static/         dasbor (HTML, CSS, JavaScript polos; tanpa pustaka luar atau CDN)
tests/          567 uji otomatis (pytest), dijalankan dengan ./run_tests.sh
paket/          aplikasi siap-klik (pintu masuk, resep PyInstaller, uji asap); dibangun .github/workflows/paket-aplikasi.yml
tools/          alat bantu: pengemasan rilis, paket pasang luring, paket Ubuntu bertanda tangan, verifikasi audit tanpa server
installer/      pasang.sh, layanan systemd, dan pembungkus verifikasi audit untuk Ubuntu 24.04
kunci/          kunci PUBLIK rilis (kunci privat tidak pernah ada di repo)
docs/           Proposal, Dokumentasi Teknis, Panduan Belajar (PDF), Batasan dan Bukti Uji, contoh LAPSIT dan log, diagram alur, logo
presentation/   dek presentasi: index.html (satu berkas mandiri, bisa dibuka luring)
LICENSE         GNU GPL v3.0 (GPL-3.0-only)
CHANGELOG.md    riwayat versi v1.0 (15 Okt 2026) sampai v6.0.0 (16 Nov 2026)
```

> **Folder proyek dipindah lalu muncul `cannot execute: No such file or directory` atau `No module named 'numpy'`?**
> `.venv` mencatat jalur folder secara mutlak sehingga rusak bila dipindah. Jalankan `bash tools/perbaiki_venv.sh`, lalu `source .venv/bin/activate` dan `./run_tests.sh`.

## Daftar isi

1. [Cara menjalankan](#1-cara-menjalankan)
2. [Akun & peran](#2-akun--peran)
3. [Bagaimana data mengalir](#3-bagaimana-data-mengalir)
4. [Isi dasbor](#4-isi-dasbor)
5. [Doktrin penanganan insiden](#5-doktrin-penanganan-insiden)
6. [Menjalankan uji otomatis](#6-menjalankan-uji-otomatis)
7. [Loket API](#7-loket-api)
8. [Lapisan keamanan](#8-lapisan-keamanan)
9. [Struktur berkas](#9-struktur-berkas)
10. [Catatan data & langkah berikutnya](#10-catatan-data--langkah-berikutnya)

---

## 1. Cara menjalankan

**Prasyarat:** Python 3.11 atau lebih baru (teruji di 3.11, 3.12, dan 3.13 dengan pustaka versi terbaru pada 15 November 2026).

> **Penting — folder `.venv` tidak ikut repositori/zip.** `.venv` adalah "ruang kerja" Python yang
> dirakit khusus untuk satu komputer (berisi path dan versi Python komputer itu), sehingga pasti rusak
> bila disalin ke komputer lain. Setiap orang membuatnya sendiri dengan langkah 2 di bawah.
> `.venv/` sudah tercantum di `.gitignore`.

### Cara tercepat: klik dua kali

Tanpa Python sama sekali: unduh aplikasi siap-klik di bagian atas README (Windows `.exe`, macOS `.dmg`, Linux `.tar.gz`). Dari kode sumber, bila Python 3.11+ sudah terpasang:

| Sistem | Berkas | Catatan |
| --- | --- | --- |
| Windows | `Jalankan-Windows.bat` | Python 3.11+ dari python.org, dengan "Add python.exe to PATH" dicentang |
| macOS | `Jalankan-Mac-Linux.command` | Bila diblokir: klik kanan → **Buka** → **Buka** |
| Linux | `./Jalankan-Mac-Linux.command` | |

Peluncur membuat `.venv`, memasang perlengkapan bila belum ada (sekali, butuh internet), menyalakan *server*, lalu membuka peramban begitu siap. Sandi sementara `operator` dan `pengamat` tercetak di jendelanya dengan awalan `[DEMO]`. Langkah manual di bawah ini sama persis dengan isi peluncur.

### macOS / Linux

```bash
# 1. Masuk ke folder proyek
cd nusantara-shield-v6.0.0

# 2. Buat ruang kerja Python milik Anda sendiri (sekali saja)
python3 -m venv .venv
source .venv/bin/activate

# 3. Pasang perlengkapan
pip install -r requirements.txt

# 4. Nyalakan server
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log --no-server-header
```

### Windows (PowerShell)

```powershell
cd nusantara-shield-v6.0.0
python -m venv .venv
.venv\Scripts\Activate.ps1          # CMD: .venv\Scripts\activate.bat
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log --no-server-header
```

Buka **http://127.0.0.1:8000**. Sandi sementara akun bawaan `operator` dan `pengamat` tercetak di
terminal saat *server* menyala. Dua opsi pada perintah uvicorn sengaja dipakai:

- `--no-access-log` — alamat IP pengunjung tidak dicatat (minimisasi data).
- `--no-server-header` — *server* tidak mengumumkan mereknya kepada penyerang.

### Mode permanen (opsional)

Salin `.env.example` menjadi `.env`, isi nilainya, lalu jalankan uvicorn dengan `--env-file .env`
(perlu `pip install python-dotenv`). Dengan `NS_AUDIT_KEY` terisi, log audit, buku rantai bukti, akun
terdaftar, dan nomor laporan tersimpan di folder `data/` dan selamat dari restart.

### Verifikasi log audit tanpa menyalakan server

Auditor dapat memeriksa `data/audit_log.jsonl` dan `data/rantai_bukti.jsonl` dengan alat baris perintah yang
berdiri sendiri (hanya pustaka bawaan Python, tidak mengimpor kode aplikasi, tidak membuka jaringan):

```bash
NS_AUDIT_KEY=... python3 tools/verifikasi_audit.py                       # kedua buku di data/
python3 tools/verifikasi_audit.py --kunci-berkas kunci.txt --cocokkan <sidik jari dari LAPSIT>
python3 tools/verifikasi_titik_periksa.py --akar <sidik jari akar dari LAPSIT>  # tanpa rahasia apa pun (v5.3.0)
```

Setiap entri dihitung ulang: nomor urut, mata rantai (`hash_sebelumnya`), dan HMAC-SHA256. Kerusakan pertama
disebut letaknya (misalnya "Sidik jari entri #2 tidak cocok"). `--cocokkan` memastikan sidik jari yang tercetak
di LAPSIT ada di rantai, sehingga log yang dipotong di ujungnya juga ketahuan. Kode keluar: 0 utuh, 1 rusak
atau tidak cocok, 2 tidak bisa memeriksa. Kunci tidak diterima sebagai argumen dan tidak pernah dicetak.

### Apa yang berubah di v6.0.0: lebih ramping, lebih jujur

Hasil audit internal 16 November 2026 (sudut pandang CTO dan auditor forensik):
- **Dibuang dari dasbor**: Peta Global Makro (asal serangan fiktif), Radar Anomali, meteran Beban Jaringan (angka
  *throughput* dan paket/detik diturunkan dari angka acak), Radio CTI berjalan, *Quick Call* (simulasi yang hanya
  mencatat), Cek indikator (6 indikator contoh), dan nilai huruf kesiapan (bobot buatan sendiri). Yang tersisa:
  Ringkasan Posko + topologi, Pusat Keputusan, Peringatan Dini, papan aset, log, latihan, dan alat Operator.
- **Diberi label jujur**: peringatan dini memakai **tingkat** (rendah, sedang, tinggi, sangat tinggi) dari bobot
  heuristik terbuka, bukan persen; AI lokal ditandai **DATA LATIHAN** karena belum membaca log asli; status
  pengerasan **TERLAPOR** (laporan mandiri dari aset), bukan "terverifikasi".
- **Keamanan**: mode produksi menolak menyegel bukti tanpa kunci publik satuan atasan (tidak ada lagi kunci privat
  sementara di *server*); laporan pengerasan dicatat pengunggahnya dan **kedaluwarsa setelah 7 hari**; satu alamat
  satu paket aktif; paket pengerasan bertahan saat *server* dinyalakan ulang; PBKDF2 600.000 putaran (hash lama
  diaduk ulang otomatis); mode produksi menolak HTTP polos dari jaringan; CI memaku Action ke SHA dan pustaka ke
  SHA-256 (`persyaratan-ci.txt`).
- **Terukur lebih ringan**: 300 layar memakan 1,2% CPU satu inti saat tenang dan 1,37% saat serangan, lalu lintas
  siaran turun dari 0,27 ke 0,09 MB/detik (diukur 16 Nov 2026, alat dan mesin yang sama untuk v5.5 dan v6; §6).
- Mode Latihan dan Mode Operasi: dengan `NS_LATIHAN=0`, tombol latihan (skenario, kabar CTI sintetis, latihan AI)
  disembunyikan, bukan sekadar dinonaktifkan.
- **Dasar hukum doktrin**: Peraturan BSSN Nomor 1 Tahun 2024 tentang Pengelolaan Insiden Siber, Pasal 18 ayat (6) huruf
  b, mewajibkan Tim Tanggap Insiden Siber mengumpulkan dan memelihara bukti insiden. "Bukti dulu, baru putus" adalah
  cara menaati pasal itu di saat paling genting. LAPSIT kini memuat bagian **Pelaporan ke CSIRT** yang memeriksa isi
  wajib Pasal 15 ayat (4) (kontak pelapor, deskripsi, kronologi, dampak) dan tenggat 1 x 24 jam Pasal 15 ayat (5).
  Kontak pelapor diambil dari `NS_KONTAK_PELAPOR`, tidak pernah dikarang.
- **Coba Jalan Pintas** (tab di Alat Operator): lima percobaan melanggar doktrin (putus sebelum bukti, memulihkan
  setelah isolasi darurat, mengubah satu bita bukti, Pengamat memutus, menyunting log audit) dijalankan di **lab sekali
  pakai** dengan kode penegak yang sama dengan posko. Hasilnya dua kolom: gambaran tanpa sistem dan penolakan asli
  dari kode. Keadaan posko dan log audit tidak berubah. Di tab yang sama, **Pembagian hak akses** diturunkan dari
  rute *server* itu sendiri.
- **Naskah Demo** (tab, hanya Mode Latihan): urutan demo lima menit dalam tiga babak, setiap langkah dengan
  *Harapan* lebih dulu.
- **Diuji pada log publik**: `tools/uji_log_publik.py` menjalankan pengurai dan aturan deteksi pada 2.000 baris log SSH
  asli dari Loghub. Uji ini menemukan dua celah pengurai yang kini ditutup (nama pengguna berspasi yang juga bisa
  dipakai memalsukan alamat sumber, dan baris ringkasan rsyslog "message repeated"). Hasilnya di §6.
- **Catatan jeda log** (tingkat pengembangan): log yang ramai lalu diam lama ditandai sebagai catatan untuk dicocokkan
  dengan log di aset (bisa wajar, bisa log dihapus). Bukan temuan dan tidak menaikkan WASPADA.

### Brankas Bukti dan pengerasan nyata (v5.5.0, diperketat di v6)

**Brankas Bukti.** Setiap barang bukti disegel dalam amplop X25519 + AES-256-GCM untuk **kunci publik satuan
atasan**. *Server* posko bisa menyimpan dan menyerahkan bukti, tetapi tidak bisa membukanya; isi asli tidak pernah
ditulis ke disk. Pemulihan menghitung ulang sidik jari setiap amplop dari disk, jadi satu bita berubah, amplop ditukar,
atau berkas hilang langsung mengunci pemulihan. Berkas log yang diimpor Operator ikut disegel apa adanya sebagai
**bukti asli**.

```bash
# Di satuan atasan (sekali saja): kunci privat terenkripsi kata sandi tetap di sana
python3 tools/brankas.py buat-kunci                 # → kunci-publik-atasan.pem + sidik jari untuk berita acara
# Di posko: sudo sh pasang.sh --kunci-atasan kunci-publik-atasan.pem   (atau NS_KUNCI_ATASAN=...)
# v6: mode produksi MENOLAK menyegel bukti tanpa kunci ini; tidak ada kunci privat sementara di server.
# Tombol Serahkan di dasbor → BUKTI-BB-2026-001.zip; di satuan atasan:
python3 tools/brankas.py periksa BUKTI-BB-2026-001.zip          # tanpa kunci: amplop utuh?
python3 tools/brankas.py buka BUKTI-BB-2026-001.zip --keluar hasil/
```

**Perketat = paket pengerasan nyata.** Tombol **Perketat** menerbitkan paket untuk aset itu. Admin aset menjalankan
`sudo bash terapkan.sh` (nftables di tabel `inet nusantara_shield`; untuk SSH juga `PermitRootLogin no` dan
`MaxAuthTries 3`, diuji `sshd -t`), memastikan layanan normal, lalu `sudo bash konfirmasi.sh`. Tanpa konfirmasi,
semua perubahan **batal otomatis dalam 5 menit**. `sudo bash periksa.sh > laporan.json` diunggah di dasbor; bobot
paparan aset baru dikurangi setelah laporan itu **TERLAPOR**. Laporan ini laporan mandiri dari aset (kode paketnya ada
di `periksa.sh`), jadi pengunggahnya dicatat dan laporannya **kedaluwarsa setelah 7 hari** (`NS_PERKETAT_MASA_HARI`);
sesudah itu bobot paparan kembali sampai admin menjalankan periksa ulang. Pengendali OT tidak pernah diubah: paketnya hanya berisi
usulan aturan gerbang dan pemeriksa jalur. Skrip Windows (SMB, RDP) ditandai belum diuji di Windows sungguhan.
Sumber yang diizinkan diatur dengan `NS_PERKETAT_SUMBER` (bawaan jaringan privat RFC 1918).

### Latihan terpisah dari operasi, dan log yang tahan listrik padam (v5.4.4)

Hasil audit internal 15 November 2026, tanpa celah kritis atau tinggi:
- **Reset demo** dan mesin waktu ditolak (409) selama masih ada insiden dari log asli yang belum dipulihkan, atau temuan
  log asli yang belum dibuka maupun ditriase. Penolakannya tercatat di log audit. Data latihan dan Drill tetap bisa direset.
- `NS_LATIHAN=0` mematikan semua alat latihan untuk posko operasi; jalur operasi (impor log, insiden dari temuan) tetap jalan.
- Insiden dari log asli yang dipulihkan kini tercatat "Insiden dari temuan log asli ditutup", bukan "Insiden latihan".
- Bila listrik padam saat log ditulis, *server* menolak menyala dengan pesan yang jelas, lalu
  `tools/verifikasi_audit.py --karantina-ekor` (atau `sudo ns-verifikasi-audit --karantina-ekor`) memindahkan HANYA baris
  terakhir yang terpotong ke berkas karantina beserta SHA-256-nya. Kerusakan di tempat lain tetap ditolak.
- `NS_AUDIT_KEY` minimal 32 karakter, dan berkas log baru dibuat dengan izin 0600.
- **Akun terkendali.** Lima sandi salah untuk satu nama dalam 15 menit mengunci nama itu 15 menit, termasuk untuk sandi
  yang benar (`NS_KUNCI_GAGAL`, `NS_KUNCI_MENIT`); nama yang tidak terdaftar diperlakukan sama. Catatan `LOGIN_GAGAL`
  dari luar dibatasi 20 per 10 menit, dan yang dilewati dijumlahkan di catatan berikutnya. Jatah laju loket yang butuh
  login dihitung per akun; LAPSIT dan Berkas Saksi punya jatah sendiri.
- **Operator lahir dari administrator.** Akun Operator baru, termasuk yang dibuat dari tab **Akun**, wajib membawa kode
  undangan. Akun bisa **dinonaktifkan** (tidak dihapus): sesinya langsung putus dan jejaknya tetap di log audit. Akun
  Operator hanya bisa dinonaktifkan atau diaktifkan dengan kode undangan.

### Tindak lanjut yang disarankan di LAPSIT (v5.4.3)

LAPSIT kini memuat bagian **Tindak lanjut yang disarankan**: tabel berprioritas **SEGERA**, **HARI INI**, dan **RUTIN**,
masing-masing dengan dasar (data yang memicunya) dan pelaksananya. Butirnya dihitung dengan aturan tetap dari keadaan
yang sama dengan isi laporan, bukan oleh AI. Contoh: insiden tanpa bukti → amankan bukti dulu; bukti sudah disegel →
selesaikan pemutus; aset terisolasi → kontinjensi, uji pulih cadangan, serahkan berita acara bukti ke satuan atasan;
temuan log asli yang terbuka → triase; cadangan lewat 24 jam → buat dan uji ulang; belum ada Berkas Saksi → ekspor.
Rantai audit yang tidak utuh selalu di urutan pertama. Saran, bukan perintah: mengekspor LAPSIT tidak menjalankan apa pun
(Dokumentasi Teknis §3.8).

### Buka Insiden dari temuan log asli, dan tahan yang dijaga *server* (v5.4.2)

Temuan dari log asli (auth.log, UFW, CSV, Wazuh, Suricata) kini bisa dibuka **langsung** menjadi insiden. Baris
temuannya di tabel Peringatan memuat tombol **Buka Insiden**. *Server* mengusulkan layanan (pemilik aset) dan playbook
(aturan IT → **Intrusi dari log asli**, aturan OT → **Sabotase OT**), lalu Operator yang memutuskan. Insiden hanya
memuat aset, kronologi, dan label ATT&CK dari temuan itu; tidak ada perangkat atau alamat rekaan. Berita acara bukti
mencatat SHA-256 asli berkas log yang diimpor, dan LAPSIT menyebut asal insidennya. Doktrin sesudahnya sama: bukti dulu,
baru putus.

Tombol pemutus kini dijaga *server*: saat **Eksekusi Isolasi** (0,6 detik) atau **Isolasi Darurat** (1,5 detik) mulai
ditahan, peramban meminta token sekali pakai. Eksekusi tanpa token sah, atau yang datang terlalu cepat, ditolak 428,
termasuk tindakan pemutus satuan lewat API. Ini menegakkan doktrin dari klien mana pun, bukan pengaman terhadap skrip
yang sengaja menunggu (Dokumentasi Teknis §3.6–§3.7).

### Saksi Berjenjang Luring (v5.4.1)

Penyerang yang menguasai *server* posko bisa mengembalikan log **dan** berkas titik periksa ke keadaan lama; hasilnya
tetap sah secara kriptografi. Yang menangkapnya hanya salinan di luar posko. Operator menekan **Ekspor Saksi** (tab
Audit & LAPSIT) dan menyerahkan berkasnya lewat media fisik. Satuan atasan memeriksa dan mencatatnya dengan
`tools/saksi.py` di komputernya sendiri (hanya pustaka bawaan Python, tanpa jaringan):

```bash
python3 tools/saksi.py kunci  --dir SAKSI --label "Sansidam Jaya"       # sekali; catat sidik jari kuncinya
python3 tools/saksi.py terima SAKSI-NusantaraShield-titik12-….json --dir SAKSI --harap <sidik jari akar posko>
python3 tools/saksi.py status --dir SAKSI                               # kiriman terakhir per posko
python3 tools/saksi.py rekap  --dir SAKSI --keluar rekap.json           # untuk jenjang di atasnya (diterima dengan `terima`)
python3 tools/verifikasi_titik_periksa.py --akar <…> --saksi <saksi dari arsip atasan>   # pemeriksaan di posko
```

Kiriman baru harus memuat seluruh isi kiriman lama, sama persis. Lebih pendek → **digulung mundur**; isi lama berbeda →
**bercabang**; keduanya ditolak dan tidak dicatat. Setiap penerimaan masuk Buku Saksi (bernomor, berantai, bertanda
tangan kunci Ed25519 jenjang itu) dan menghasilkan Tanda Terima yang bisa diperiksa posko. Jenjang di atas yang
menerima rekap juga menangkap bila jenjang bawah menulis ulang Buku Saksinya sendiri.

### Mengemas zip untuk juri / repositori

```bash
python tools/kemas_rilis.py            # → dist/nusantara-shield-v6.0.0.zip (versi dari app/versi.py)
python tools/kemas_rilis.py --periksa  # hanya menampilkan daftar berkas
```

Alat ini membuang `.venv/`, `data/`, `.env`, cache, dan sampah sistem (`.DS_Store`, `__MACOSX`) —
aturan yang sama dengan `.gitignore`. Hasilnya ≈160 KB, bukan ≈28 MB.

### Paket pasang luring (jaringan *air-gapped*)

Untuk posko yang sama sekali tidak tersambung internet, kode dan seluruh pustaka (berkas `.whl`) dikemas menjadi satu zip beserta daftar sidik jari SHA-256 (`SHA256SUMS`). Pemasangan berhenti bila satu berkas saja berbeda.

```bash
# 1) Di komputer yang terhubung internet (sekali saja; pilih platform posko):
python tools/kemas_luring.py --platform win_amd64 --python 3.12           # posko Windows 64-bit
python tools/kemas_luring.py --platform macosx_14_0_arm64 --python 3.12   # posko Mac Apple Silicon
python tools/kemas_luring.py                                              # posko sama dengan komputer ini
#    → dist/nusantara-shield-v6.0.0-luring-<platform>.zip + dua sidik jari untuk berita acara

# 2) Di posko tanpa internet: ekstrak zip, masuk ke foldernya, lalu
python pasang_luring.py --periksa-saja    # cocokkan sidik jari SHA256SUMS dengan berita acara
python pasang_luring.py                   # buat .venv, pasang dari wheels/ (--no-index), jalankan uji
```

Batas: versi Python di posko harus sama dengan `--python`, dan ukuran paket ≈50–80 MB per platform.

### Paket pasang Ubuntu 24.04 bertanda tangan (sejak v5.2.0)

Nomor versi hanya diubah di `app/versi.py`; dasbor, kop LAPSIT, nama zip, dan paket membacanya dari sana.

Untuk *server* Ubuntu 24.04 LTS x86_64 tanpa internet ada paket `.tar` yang **ditandatangani digital (Ed25519)**.
Pemasang `pasang.sh` memeriksa keasliannya **sebelum satu berkas pun dari payload diekstrak atau dijalankan**:

```
sidik jari kunci (berita acara) → SHA256SUMS.sig (Ed25519) → SHA256SUMS → manifest.json + payload.tar.gz → SHA-256 setiap berkas
```

```bash
# Di Mac pembuat rilis (sekali saja): kunci privat terenkripsi di ~/.nusantara-shield, di luar repo
python3 tools/kunci_rilis.py buat
# Setiap rilis (pohon kerja git harus bersih):
python3 tools/kemas_installer.py susun                         # payload + manifest + SHA256SUMS
python3 tools/kunci_rilis.py tandatangani dist/nusantara-shield-6.0.0-ubuntu24.04-amd64/SHA256SUMS
python3 tools/kemas_installer.py bungkus dist/nusantara-shield-6.0.0-ubuntu24.04-amd64
#   → dist/nusantara-shield-6.0.0-ubuntu24.04-amd64.tar + SIDIK-JARI-PAKET-<tanggal>-v6.0.0.txt

# Di Ubuntu 24.04 tanpa internet (langkah lengkap ada di BACA-SAYA.txt dalam paket):
sha256sum nusantara-shield-6.0.0-ubuntu24.04-amd64.tar      # cocokkan dengan berita acara
tar -xf nusantara-shield-6.0.0-ubuntu24.04-amd64.tar && cd nusantara-shield-6.0.0-ubuntu24.04-amd64
openssl pkeyutl -verify -pubin -inkey kunci-publik-rilis.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
sudo sh pasang.sh            # --uji: jalankan seluruh uji dulu · --kembali · --hapus · --bantuan
```

- Wajib Python 3.12 **bawaan Ubuntu** (`/usr/bin/python3.12`) dan OpenSSL 3; paket tidak membawa Python. Bila syarat tidak terpenuhi, pemasang berhenti dengan kode 20 tanpa mengubah apa pun.
- Pustaka dipasang dengan `pip --no-index --require-hashes` dari wheel di paket; setiap wheel dipaku versi dan SHA-256-nya.
- Sandi awal Operator dan Pengamat dibuat acak dan **wajib diganti saat login pertama** (`NS_WAJIB_GANTI_SANDI=1`); sampai diganti, akun itu hanya bisa mengganti sandi atau keluar.
- Hasilnya: layanan systemd `nusantara-shield` (pengguna tanpa login `nshield`, 127.0.0.1:8000, dengan pengerasan systemd), kunci audit dan sandi acak di `/etc/nusantara-shield/env` (dibuat sekali, tidak pernah ditimpa), data di `/var/lib/nusantara-shield`, dan `sudo ns-verifikasi-audit`.
- Kode keluar: 10 tanda tangan/sidik jari, 11 isi payload terlarang, 12 berkas tidak cocok manifest, 13 venv/uji asap, 14 versi/pemasangan, 20 prasyarat.
- **Batas yang jujur:** `pasang.sh` tidak bisa membuktikan keaslian dirinya sendiri, jadi tiga pemeriksaan manual di atas tetap dilakukan Operator. Berkas layanan systemd belum diuji di mesin Ubuntu sungguhan (rencana QA di VM); pemasangan, uji asap, dan seluruh uji sudah diuji sebagai root di Ubuntu 24.04 (kontainer) dengan jaringan diputus.

---

### Di mana Nusantara Shield dipasang

<p align="center"><img src="gambar/denah-posko.png" width="100%" alt="Denah posko siber satuan: server khusus Nusantara Shield di ruang posko bersama meja Operator dan Pengamat; log jaringan kantor masuk baca-saja, perintah putus jalur masih simulasi, hasil deteksi OT naik satu arah, tanpa internet, saksi diantar ke satuan atasan."></p>

Satu *server* khusus di ruang posko yang terkunci: sensor yang sudah ada menjadi mata, mesin menandai WASPADA, Operator yang memutus. Rincian sambungan dan aturannya ada di Dokumentasi Teknis §4.5 (rancangan, belum diuji di jaringan satuan).

## 2. Akun & peran

| Peran | Boleh | Cara mendapatkan akun |
| --- | --- | --- |
| **Pengamat** | Melihat seluruh dasbor | Bawaan `pengamat`, **atau daftar sendiri** lewat "Buat akun" di halaman masuk |
| **Operator** | Melihat + memicu latihan, isolasi, pemulihan, mengelola akun | Bawaan `operator`, **atau** daftar sendiri dengan **kode undangan** (`NS_KODE_OPERATOR`), **atau** dibuatkan dari tab **Akun** dengan kode undangan yang sama |

- Nama akun 3–20 karakter (huruf kecil, angka, `_`, diawali huruf); kata sandi minimal 12 karakter dan
  tidak boleh memuat nama akun. Sandi disimpan sebagai hash PBKDF2 (200.000 putaran) + garam acak.
- Tanpa `NS_KODE_OPERATOR`, pendaftaran Operator mandiri **tertutup**: akun yang bisa memutus jaringan
  tidak boleh dicetak sendiri oleh siapa pun.
- Pendaftaran dibatasi 5 kali per 5 menit per alamat. `NS_DAFTAR_PENGAMAT=0` menutup pendaftaran Pengamat; pemasang produksi (`pasang.sh`) menulisnya bawaan sejak v5.4.1.
- Akun Operator selalu lahir dari kode undangan administrator, baik mendaftar sendiri maupun dibuatkan dari tab **Akun**, dan tercatat di log audit (`AKUN_DIBUAT`). Operator tidak bisa melahirkan Operator lain sendirian (v5.4.4).
- Akun terdaftar bisa dinonaktifkan dan diaktifkan kembali dari tab **Akun** (`AKUN_DINONAKTIFKAN`, `AKUN_DIAKTIFKAN`); akun Operator memerlukan kode undangan. Akun bawaan dikelola lewat berkas pengaturan *server*.
- Lima sandi salah untuk satu nama mengunci nama itu sementara (`AKUN_DIKUNCI_SEMENTARA`).
- `NS_LATIHAN=0` mematikan semua alat latihan (simulasi, kabar CTI sintetis, latihan deteksi dan AI, Drill, mesin waktu, **Reset demo**) untuk posko yang dipakai operasi sungguhan. Bawaan `1` (v5.4.4).
- Pengamat boleh mencetak LAPSIT (pimpinan memang pembaca LAPSIT).
- **Tab Akun (khusus Operator)** menampilkan jumlah Pengamat **terdaftar**, **sedang login**, dan
  **sedang memantau** dasbor (siaran terbuka), diperbarui otomatis tiap 5 detik, plus formulir tambah akun.

---

## 3. Bagaimana data mengalir

Gambar statis (untuk penampil yang tidak mendukung Mermaid): [`docs/alur-data.svg`](alur-data.svg),
[`docs/urutan-insiden.svg`](urutan-insiden.svg).

```mermaid
flowchart TB
    subgraph S1["① Sumber data"]
        direction LR
        SENSOR["📄 Impor log asli<br/>auth.log · firewall · Wazuh · Suricata"]
        OSINT["📻 Kabar CTI latihan<br/>berita ancaman sintetis"]
    end

    subgraph S2["② Server FastAPI"]
        KORELASI["🔎 Aturan deteksi + korelasi CTI<br/>tingkat risiko heuristik per aset"]
        DAPUR["🍳 Dapur tunggal<br/>masak gambaran situasi 1×/detik"]
        HUB["📢 Hub siaran SSE<br/>potret utuh sekali, lalu tambalan delta"]
        GERBANG["🛂 Gerbang keamanan<br/>login · peran · batas laju · maks 16 KB"]
        APPROVAL{"✅ Persetujuan & kunci urutan<br/>bukti → isolasi → pulihkan<br/>dilanggar = 409"}
    end

    subgraph S3["③ Browser"]
        DASBOR["🖥️ Dasbor Operator & Pengamat<br/>topologi · Pusat Keputusan"]
        OPERATOR(["👤 Operator<br/>tahan ⚡ 0,6 dtk<br/>atau darurat 1,5 dtk + alasan"])
    end

    subgraph S4["④ Jejak HMAC berantai"]
        BUKTI[("🔒 Buku Rantai Bukti<br/>SHA-256 barang bukti")]
        LAPSIT["📄 LAPSIT otomatis<br/>IR-2026-001 → manajemen"]
        AUDIT[("📒 Log audit<br/>siapa · apa · kapan")]
    end

    SENSOR --> DAPUR
    OSINT --> KORELASI --> DAPUR
    DAPUR --> HUB -->|"siaran langsung"| DASBOR
    DASBOR --> OPERATOR -->|"POST /api/soar/…"| GERBANG --> APPROVAL
    APPROVAL -->|"1 · amankan bukti"| BUKTI
    APPROVAL -->|"2 · putus jaringan"| DAPUR
    APPROVAL -->|"3 · semua pemutusan tuntas"| LAPSIT
    BUKTI -.->|"dicerminkan"| AUDIT
    LAPSIT -.->|"dicatat"| AUDIT
    APPROVAL -.->|"setiap tindakan"| AUDIT

    classDef sumber fill:#0f2a24,stroke:#3ef0a1,color:#d7e3f2
    classDef peladen fill:#101a2d,stroke:#7aa2d6,color:#d7e3f2
    classDef keputusan fill:#2a2208,stroke:#f2c14e,color:#f6dc9c
    classDef jejak fill:#1a1030,stroke:#b48cff,color:#e6dcff
    class SENSOR,OSINT sumber
    class KORELASI,DAPUR,HUB,GERBANG,DASBOR peladen
    class APPROVAL,OPERATOR keputusan
    class BUKTI,LAPSIT,AUDIT jejak
```

**Cara membacanya:** log yang diimpor dan kabar CTI latihan (①) dimasak SEKALI per detik oleh *server* (②) lalu
disiarkan ke semua layar (③). Ketika Operator menekan tombol, perintahnya melewati gerbang keamanan dan
kunci urutan; setiap keputusan meninggalkan jejak di buku-buku berantai HMAC (④) yang tidak bisa diubah
diam-diam.

### Urutan saat insiden ditangani

```mermaid
sequenceDiagram
    autonumber
    actor Op as Operator
    participant UI as Browser
    participant SV as Server
    participant BB as Buku Rantai Bukti
    participant LA as Log audit (HMAC)
    participant MJ as Manajemen

    Op->>UI: Tahan ⚡ EKSEKUSI ISOLASI 0,6 detik
    UI->>SV: POST /api/soar/jalankan (isolasi)
    SV->>BB: Salin bukti + SHA-256 + berita acara
    BB-->>LA: Dicerminkan
    alt Bukti berhasil diamankan
        SV->>SV: jeda terprogram 1,2 detik, lalu putus jaringan (perintah simulasi)
    else Agen forensik gagal
        SV-->>UI: 409 · gunakan isolasi darurat
        Op->>UI: Isi alasan + tahan ⚠ 1,5 detik
        UI->>SV: POST /api/soar/darurat (alasan)
        SV->>BB: Alasan dicatat permanen
        SV->>SV: Putus jaringan seketika
    end
    SV->>MJ: LAPSIT otomatis (rujukan bukti / alasan darurat)
    SV->>LA: Laporan dicatat
    Op->>UI: PULIHKAN
    UI->>SV: POST /api/soar/jalankan (pulihkan)
    SV->>BB: Cocokkan ulang SHA-256 semua barang bukti
    alt Sidik jari cocok
        SV-->>UI: 200 · layanan dipulihkan
    else Tidak cocok
        SV-->>UI: 409 · pemulihan dikunci
    end
```

---

## 4. Isi dasbor

| Bagian | Fungsinya | Analogi |
| --- | --- | --- |
| Ringkasan Posko | Postur AMAN/WASPADA/KRITIS, KPI (aset sehat, kepatuhan pencadangan, MTTC, insiden sejak posko aktif), dan **topologi internal**: pintu mana yang terkena | Denah markas |
| Peringatan Dini | Tiga sumber menaikkan aset ke WASPADA: temuan aturan deteksi dari log, kabar CTI latihan yang menyebut *port* di inventaris (IT **dan OT**), dan **AI lokal** (Isolation Forest, luring, **data latihan**). Tingkat risiko ditampilkan sebagai kata (rendah sampai sangat tinggi) dari bobot heuristik terbuka, bukan persen. Tombol **Latihan OT** menyiarkan kabar Modbus; tombol **Latihan AI** menyuntikkan lalu lintas Modbus tak wajar ke genset. **Tutup peringatan** (Operator): *False Positive* atau Selesai ditangani, wajib beralasan | Alarm rumah, radio satpam, & satpam yang hafal suasana normal |
| Pusat Keputusan | Satu kartu per insiden: status bukti, ⚡ isolasi, isolasi darurat, langkah playbook, ♻ pemulihan | Panel komando |
| Peringatan terbaru | **Tabel lebar penuh**: keparahan, peringatan, aset, status, waktu. Label dari data nyata (Operator dan nomor bukti), tag teknik **MITRE ATT&CK**, dan **sumber data** tiap peringatan (latihan sintetis atau log impor) | Papan pengumuman piket |
| Latihan | Satu bilah alat: target, 4 skenario, latihan deteksi (*login* gagal, pindai *port*, akses OT tanpa izin), **Impor log…** (log asli: auth.log, firewall, CSV, Wazuh `alerts.json`, Suricata `eve.json`; contoh di `docs/contoh-log/`), latih kegagalan forensik | Simulator latihan |
| Aset (triase) | Status 6 layanan contoh; klik untuk laci profil: status dan kontak PIC teknis cabang | Papan triase IGD |
| Log | Peristiwa dari *server* (ringkas 2 baris ⇄ semua) | Rekam gejala pasien |
| Alat Operator | **Drill Kesiapan** (latihan tanggap insiden bernilai: log sintetis, pertanyaan per fase, nilai 0–100 dari jejak tercatat), kepatuhan pencadangan, Audit & LAPSIT PDF, **Coba Jalan Pintas** (lab sekali pakai + pembagian hak akses), **Naskah Demo** (Mode Latihan), **Akun** (khusus Operator) | Pos satpam, lapangan latihan, simulator, & buku piket |

---

## 5. Doktrin penanganan insiden

| Aturan | Cara sistem menegakkannya |
| --- | --- |
| **Pre-authorized containment** | Isolasi tidak menunggu izin; tombol ⚡ cukup **ditahan 0,6 detik** (mencegah klik tak sengaja); sejak v5.4.2 dijaga *server* lewat token tahan sekali pakai |
| **Dasar hukum** | Peraturan BSSN 1/2024 Pasal 18 ayat (6) huruf b: bukti insiden wajib dikumpulkan dan dipelihara. Pasal 15 ayat (4) dan (5): isi wajib laporan dan tenggat 1 x 24 jam untuk IIV, diperiksa di bagian **Pelaporan ke CSIRT** LAPSIT |
| **Bukti sebelum pemutusan** | Setiap playbook diawali *Amankan bukti*: salinan (simulasi), SHA-256 tiap berkas, berita acara di Buku Rantai Bukti. Pemutusan tanpa bukti ditolak **409** di semua jalur |
| **Isolasi darurat** | Bila bukti gagal diamankan: alasan tertulis (min. 15 karakter) + tahan **1,5 detik**. Alasan tercatat di Buku Rantai Bukti, log audit, dan LAPSIT |
| **LAPSIT otomatis** | Terbit hanya setelah SEMUA tindakan pemutus tuntas; nomor `IR-2026-001` tidak pernah berulang (+ UUID) |
| **LAPSIT kapan saja** | *Ekspor LAPSIT (PDF)* di tab Audit & LAPSIT bisa dipakai kapan pun, termasuk saat kondisi normal sebagai **laporan rutin**: status layanan, insiden aktif (bila ada), peringatan terbaru dengan teknik ATT&CK, tindak lanjut yang disarankan (aturan tetap, bukan AI), integritas log audit, dan blok pengesahan dua tanda tangan. Bentuknya laporan insiden formal: ringkasan eksekutif naratif, dampak operasional, tindakan playbook bercap waktu dan beraktor dengan MTTC, tabel indikator kompromi (IoC), dan cara memverifikasi log audit. Setiap halaman berkop logo Nusantara Shield, bernomor laporan, dan bernomor halaman. Contoh hasilnya ada di [`docs/contoh-lapsit/`](contoh-lapsit/) |
| **Pemulihan terkunci** | Pintu terpisah; terbuka hanya bila aset terisolasi, playbook dicentang, dan SHA-256 bukti **cocok ulang** |
| **Isolasi OT** | Skenario *Sabotase OT*: bukti diamankan, lalu webhook (simulasi) ke sakelar terkelola memutus uplink kantor → zona kendali setelah jeda terprogram 1,2 detik. Genset **tidak dimatikan**; beralih ke kendali lokal (NIST SP 800-82) |
| **Kamus istilah** | Semua label dari `app/istilah.py` (kini istilah satuan: Dansat, Kasi Siber, TTIS Satuan); mengganti terminologi tidak memecahkan uji |

Latihan kegagalan forensik: centang **"Latih kegagalan agen forensik"** di panel Latihan sebelum memicu skenario.

**Drill Kesiapan** (tab di Alat Operator, atau tombol di panel Latihan) melatih doktrin ini secara bernilai: log sintetis satu cerita dibaca aturan deteksi yang sama dengan log asli, insiden latihan dimulai, Operator menanganinya di Pusat Keputusan sambil menjawab satu pertanyaan per fase, lalu *server* menghitung nilai 0–100 dari jejak yang tercatat (ketepatan 40 · bukti sebelum putus 30 · kecepatan penahanan 30). Dasarnya Perpres 82/2022 Pasal 15: simulasi tanggap insiden wajib bagi sektor kesehatan dan pertahanan. Rincian: Dokumentasi Teknis §3.5.

---

## 6. Menjalankan uji otomatis

```bash
./run_tests.sh              # macOS / Linux  (otomatis memakai .venv bila ada)
run_tests.bat               # Windows
python -m pytest            # cara langsung; pengaturan tampilan ada di pytest.ini
```

Setiap uji dicetak **satu baris beserta hasilnya** (`PASSED`/`FAILED`) dan persentase kemajuan; judul
kelompok muncul setiap kali pytest pindah bagian, dan di akhir tampil ringkasan + 5 uji paling lambat.
Contoh memilih sebagian: `./run_tests.sh -k akun`, `./run_tests.sh tests/test_rantai_bukti.py`,
`./run_tests.sh --lf` (ulangi yang gagal). **Jangan memakai `-q`** — opsi itu menyembunyikan nama uji.

**Total: 567 uji** dalam 32 kelompok; 6 di antaranya menjalankan skrip pengerasan sungguhan dan butuh *root* Linux dengan `nft` dan `unshare` (tanpa itu: 561 lulus, 6 dilewati). Di akhir `./run_tests.sh`, uji yang lulus juga diringkas **per aturan doktrin** (Tangkal lebih dulu 162, termasuk pengerasan nyata dan pengurai yang diperkeras dari uji log publik · Manusia memutuskan 173, termasuk drill kesiapan, tindak lanjut LAPSIT, pemisahan latihan dari operasi, akun terkendali, dan pembagian hak akses · Bukti dulu, baru putus 60, termasuk Brankas Bukti, Coba Jalan Pintas, dan pelaporan BSSN · Jejak tidak bisa ditulis ulang 67 · Luring dan paket tepercaya 32 · pendukung 73), karena jumlah uji sendiri bukan ukuran mutu.

**Beban terukur** (`python3 tools/ukur_beban.py --layar 300 --detik 60`, 16 Nov 2026, Linux 2 inti, Python 3.13; satu proses *server*, 300 siaran SSE dibagi ke 3 akun Pengamat):

| | v5.5.0 | v6.0.0 |
| --- | --- | --- |
| CPU *server*, tenang | 1,38% | 1,20% |
| CPU *server*, serangan latihan | 1,60% | 1,37% |
| Lalu lintas siaran, tenang | 0,27 MB/detik | 0,09 MB/detik |
| Lalu lintas siaran, serangan | 0,41 MB/detik | 0,16 MB/detik |
| Siaran yang tetap hidup | 300/300 | 300/300 |

Angka bergantung pada mesin; jalankan ulang alatnya untuk mesin Anda.

**Uji pada log publik** (`python3 tools/uji_log_publik.py OpenSSH_2k.log`, 16 Nov 2026). Data: 2.000 baris auth.log asli
dari [Loghub](https://github.com/logpai/loghub) (OpenSSH_2k.log, SHA-256 `1e491272…54264f`), bebas untuk riset dengan
menyebut sumbernya; berkasnya tidak disimpan di repositori karena memuat alamat IP pihak ketiga. Acuannya adalah
penghitung sederhana yang ditulis terpisah dari pengurai aplikasi.

| Ukuran | Hasil |
| --- | --- |
| Kegagalan *login* yang dibaca (acuan · mesin) | 532 · 532 (termasuk 2 baris ringkasan rsyslog yang dibuka) |
| Alamat yang mencapai ambang 8 kegagalan dalam 60 detik (acuan · mesin · cocok) | 5 · 5 · 5 |
| Temuan berlebih · terlewat | 0 · 0 |
| Waktu urai + deteksi | ≈12 milidetik |
| Sebelum perbaikan v6 | 1 kegagalan terlewat (nama pengguna berspasi) dan 2 baris ringkasan rsyslog tidak terbaca |

Yang diukur adalah **ketepatan penerapan aturan pada format dunia nyata**, bukan apakah setiap alamat benar-benar
penyerang: Loghub tidak menyertakan label serangan. Baris PAM (`authentication failure`, 507) dan `Invalid user` (113)
sengaja tidak dihitung: keduanya biasanya menyertai baris `Failed password` untuk upaya yang sama, jadi
menghitungnya akan menggandakan kegagalan.

**Keamanan & akses** — `tests/test_keamanan.py` (43 uji)
- Semua loket menolak permintaan tanpa login; token palsu & sandi salah ditolak; logout mencabut token
- Pengamat tidak bisa mengubah data; tebak sandi dibatasi 5×/menit
- Input aneh ditolak; kiriman > 16 KB ditolak sebelum mencapai router (termasuk *chunked*); pengecualian tunggal: impor log ≈2,6 MB, hanya dengan token sah
- Header keamanan terpasang (juga pada penolakan); dokumentasi API dimatikan; CORS menolak situs asing
- Log audit menyimpan data seminimal mungkin (sandi yang dicoba tidak pernah tersimpan) dan mendeteksi manipulasi; LAPSIT PDF terbentuk
- v6: PBKDF2 600.000 putaran, hash lama 200.000 putaran tetap bisa login lalu diaduk ulang; mode produksi menolak HTTP polos dari jaringan

**Manajemen akun** — `tests/test_akun.py` (27 uji)
- Pengamat bisa daftar sendiri lalu login, tetapi hanya bisa melihat
- Operator tanpa kode undangan / dengan kode salah ditolak; dengan kode sah bisa bertindak
- Validasi nama & sandi; nama ganda dan kolom asing ditolak; pendaftaran dibatasi laju
- Dasbor Operator menghitung Pengamat terdaftar / login / memantau; Pengamat tidak bisa melihatnya
- Pemasangan produksi: akun bawaan wajib mengganti sandi awal sebelum memakai dasbor (hanya ganti sandi atau keluar); syarat sandi baru, batas laju, sesi lain dicabut, hash pengganti bertahan setelah *server* menyala ulang
- Sandi tidak pernah tercatat di log maupun berkas; akun terdaftar bisa dimuat ulang setelah restart

**Telemetri & siaran** — `tests/test_telemetri.py` (19 uji)
- DDoS menggerakkan postur dan topologi; langkah playbook memutus kabel di topologi; kronologi diteteskan bertahap
- Siaran menutup diri saat logout; jumlah siaran per akun dibatasi
- Satu dapur: biaya tidak bertambah dengan jumlah layar; dapur tetap hidup walau satu masakan gagal
- Tambalan delta: layar yang merakit tambalan selalu identik dengan *server*, dan tambalan jauh lebih kecil

**Intelijen ancaman & SOAR** — `tests/test_cti_soar.py` (18 uji)
- Berita relevan menaikkan aset ke waspada sebelum serangan; berita tak relevan hanya dicatat; berita memudar
- Pengerasan menurunkan peluang; peringatan dini terbukti
- SOAR memutus kabel seketika; isolasi bertahap lalu pemulihan lewat pintu terpisah
- DDoS menandai gerbang dan portal di topologi; potret tidak lagi memuat peta asal serangan

**Sinergi IT/OT** — `tests/test_ot.py` (6 uji)
- Pengendali genset (Modbus/TCP, port 502) terdaftar di topologi (zona kendali) dan profil Kendali Fasilitas
- Kabar ancaman Modbus menaikkan genset ke WASPADA (tingkat heuristik "tinggi") sebelum ada serangan
- Perketat menurunkan peluang genset di bawah ambang
- Kabar OT tidak memicu aset IT, dan sebaliknya (tidak ada alarm palsu)
- Sabotase OT: bukti dulu, lalu webhook (simulasi) ke sakelar terkelola memutus uplink kantor → zona kendali setelah jeda terprogram 1,2 detik; genset tetap menyala (kendali lokal)
- Pemulihan jalur kendali terkunci bila sidik jari bukti tidak cocok

**AI lokal: deteksi anomali** — `tests/test_ai.py` (10 uji)
- Model Isolation Forest dilatih di server ini dengan benih tetap (hasil sama setiap menyala, dapat diaudit)
- Lalu lintas wajar tidak memicu alarm palsu; lalu lintas Modbus tak wajar menaikkan genset ke waspada tanpa kabar CTI
- Setiap deteksi disertai alasan ("perintah tulis Modbus 10× normal"); skor AI digabung dengan CTI: 1 − (1 − p_CTI)(1 − p_AI)
- Perketat menurunkan peluang AI di bawah ambang; latihan berakhir → lalu lintas dicatat kembali wajar
- Penilaian 9 aset dalam milidetik dan disimpan per keadaan; berjalan tanpa satu pun koneksi jaringan
- Hanya Operator yang boleh menjalankan latihan AI; aset dalam insiden tetap diurus playbook

**Rantai komando & laporan** — `tests/test_komando.py` (18 uji)
- Isolasi tanpa menunggu izin; LAPSIT terkirim otomatis dengan keparahan & nomor berurutan
- Laporan hanya terbit setelah SEMUA pemutus selesai, tepat satu kali (juga bila manual)
- Pemulihan terkunci sampai terisolasi & playbook dicentang; setiap aset punya kontak PIC; loket Quick Call sudah tidak ada
- Nomor laporan tidak berulang setelah reset maupun restart

**Brankas Bukti** — `tests/test_brankas.py` (17 uji)
- Amplop hanya dibuka kunci satuan atasan; terikat ke nomor dan nama; satu bita berubah ditolak
- Disk: isi asli tidak pernah tertulis, izin 0700/0500/0400, tidak pernah menimpa, tautan simbolik ditolak
- Amplop dirusak, ditukar, atau hilang → ketahuan tanpa dibuka, pemulihan dan serah terima ditolak
- Log impor disegel apa adanya; paket serah terima diperiksa dan dibuka `tools/brankas.py`; paket yang diubah ditolak
- v6: mode produksi tanpa kunci satuan atasan menolak menyegel dan tidak menulis kunci privat apa pun ke disk

**Pengerasan nyata** — `tests/test_pengerasan.py` (24 uji, 6 di antaranya menjalankan skrip sungguhan bila root + `nft`)
- Perketat menerbitkan paket tanpa menurunkan angka; bobot turun hanya setelah laporan TERLAPOR
- v6: pengunggah dan masa berlaku dicatat; KEDALUWARSA mengembalikan bobot; satu alamat satu paket aktif; paket bertahan saat *server* mulai ulang; berkas yang diubah diabaikan
- Laporan palsu, tidak lengkap, atau untuk paket lain ditolak; laporan gagal tidak menurunkan angka
- Skrip Linux dijalankan di *namespace* jaringan terpisah: terapkan → konfirmasi → periksa → batalkan, SSH diuji `sshd -t`,
  tanpa konfirmasi batal otomatis, paket yang diubah ditolak; jalur OT diperiksa tanpa mengirim perintah Modbus

**Rantai bukti forensik** — `tests/test_rantai_bukti.py` (37 uji, termasuk skenario Sabotase OT)
- Setiap playbook diawali *Amankan bukti*; isolasi standar mengamankan bukti sebelum memutus
- Semua jalan pintas (aksi tunggal, centang manual, antrean disusupkan) ditolak 409 tanpa bukti
- Isolasi darurat menolak alasan kosong; alasannya terikat ke buku bukti, log audit, dan LAPSIT
- Bukti atau berita acara yang dirusak → pemulihan dikunci di semua pintu

**Kamus istilah** — `tests/test_istilah.py` (41 uji)
- Tidak ada label yang tertanam di luar `app/istilah.py`; playbook dirakit dari kamus

**Mesin Deteksi Aturan** (_rule-based detection engine_) — `tests/test_deteksi.py` (24 uji)
- Ambang terbuka dikunci: 8 _login_ gagal dalam 60 dtk (ke-7 belum, ke-8 terdeteksi), _login_ tembus ≤ 120 dtk, 15 kombinasi aset:port dalam 10 dtk
- Di bawah ambang, di luar jendela, atau port yang sama berulang: tidak ada temuan; rentetan berlanjut tidak menggandakan temuan
- Temuan hanya menaikkan WASPADA (tanpa isolasi/SOAR); Perketat, triase, kedaluwarsa 300 dtk; label isolasi = Operator + nomor bukti sebenarnya

**Aturan OT, label MITRE ATT&CK, sumber data, dan pengesahan LAPSIT** — `tests/test_ot_mitre_lapsit.py` (23 uji)
- Koneksi ke zona kendali dari alamat yang tidak terdaftar → temuan; jalur resmi dan perintah baca Modbus → bukan temuan
- Perintah tulis Modbus di luar jendela pemeliharaan 22.00–02.00 → temuan kritis (diuji per jam); koneksi tanpa izin disusul tulis → rantai IT → OT
- Dua kunci utuh: latihan Akses OT hanya menaikkan genset ke WASPADA, tanpa insiden, bukti, atau isolasi; hanya Operator yang boleh memutarnya
- Setiap aturan dan skenario berlabel MITRE ATT&CK (AI sengaja tanpa label); setiap peringatan menulis sumber datanya
- LAPSIT PDF memuat teknik ATT&CK, label sumber data, dan blok pengesahan dua tanda tangan

**Impor log luring** — `tests/test_impor_log.py` (38 uji)
- auth.log OpenSSH, log firewall UFW/iptables, CSV, Wazuh `alerts.json`, dan Suricata `eve.json` dibaca menjadi peristiwa mentah; nama akun tidak disalin
- Wazuh: agregat *brute force* bawaan, `sudo`, dan FIM tidak dihitung; Suricata: aliran ke *port* 502 menjadi koneksi OT, jam Modbus dari stempel sensor
- Baris dengan IP, port, jenis, waktu, atau aset tidak sah dilewati dan dihitung; berkas tak dikenali ditolak 422
- Aturan yang sama dengan latihan: auth.log → *login* gagal + *login* tembus; CSV OT → tiga temuan OT; firewall → pemindaian *port*
- Dua kunci utuh: hanya WASPADA, tanpa insiden, bukti, atau isolasi; log audit hanya mencatat nama berkas dan jumlah
- Hanya jalur impor yang boleh ≈2,6 MB (berkas log ≈2 MB), dan body baru dibaca bila tokennya sah; jalur lain tetap 16 KB; dibatasi 6 kali per menit
- Berkas beracun (baris ribuan `SRC=1 DST=1`, JSON bersarang, sel CSV raksasa, tahun 0001) diurai < 1 detik atau ditolak 422; penguraian berjalan di luar kunci keadaan, jadi dasbor layar lain tidak membeku

**Verifikasi audit tanpa server** — `tests/test_verifikasi_audit.py` (12 uji)
- Log yang ditulis kelas server dinyatakan utuh, dan sidik jari terakhirnya sama dengan yang dicetak LAPSIT
- Isi entri diubah, entri dihapus di tengah, entri sah dari log lain disisipkan, baris rusak, kunci salah → tertangkap beserta letaknya
- `--cocokkan` menangkap log yang dipotong di ujung, yang tidak bisa dilihat rantai saja; Buku Rantai Bukti ikut diperiksa
- Tanpa kunci → kode 2 tanpa menebak; kunci tidak pernah dicetak; alat tidak mengimpor kode aplikasi dan tidak membuka jaringan

**Paket pasang Ubuntu 24.04** — `tests/test_paket_ubuntu.py` (24 uji)
- Payload deterministik, tanpa `.env`/`data/`; setiap wheel dipaku versi dan SHA-256; pembuat paket menolak kunci privat
- Kunci rilis: terenkripsi, izin 600, tidak pernah ditimpa, tidak boleh di dalam repo; sandi salah atau kunci bukan pasangan → tidak ada tanda tangan
- Payload diubah 1 bita, `SHA256SUMS` disunting, kunci lain, kunci publik ditukar, `pasang.sh` disunting → kode 10
- Anggota `../`, tautan simbolik, berkas tak tercatat → 11; berkas hilang atau isi beda → 12; tidak ada yang terpasang
- Versi sama/turun ditolak (14), naik dan `--kembali` berjalan; `--hapus` mempertahankan env dan data; bukan Ubuntu 24.04 → 20
- Langkah yang terlewat (paket belum disusun) memberi pesan jelas; kata sandi tidak ditanyakan untuk berkas yang tidak ada

**Titik periksa Ed25519** — `tests/test_titik_periksa.py` (16 uji)
- Auditor memeriksa dengan sidik jari kunci akar saja; Ed25519 di alat auditor (pustaka bawaan Python) sama dengan pustaka *cryptography*
- Entri sebelum titik periksa diubah, log dipotong, akar salah, titik periksa ditandatangani ulang dengan kunci curian → tertangkap; kunci periode lama tidak tersisa di disk
- Log **dan** berkas titik periksa digulung mundur bersama → tetap sah secara kriptografi, tetapi tertangkap dengan `--minimal-titik N` (nomor dari LAPSIT terakhir)
- Status kunci tidak cocok → titik periksa dinonaktifkan, akar baru tidak dibuat diam-diam
- Pemasangan baru (Buku Rantai Bukti belum berisi, berkasnya belum ada) tetap lolos; buku berisi yang berkasnya hilang ditolak

**Saksi Berjenjang Luring** — `tests/test_saksi.py` (34 uji)
- Tanda tangan Ed25519 Python murni di alat atasan identik dengan pustaka *cryptography*; alat hanya memakai pustaka bawaan
- Saksi posko diterima, dicatat, dan diberi Tanda Terima yang sah; Tanda Terima disunting atau dari kunci lain → ditolak
- Saksi lama sesudah saksi baru → **digulung mundur**, tidak dicatat; cabang bertanda tangan sah (kunci periode bocor) → **bercabang**
- Berkas disunting, bukan JSON, pengirim tidak sesuai `--harap`, Buku Saksi milik sendiri disunting → ditolak
- Rekap berjenjang: jenjang bawah menghapus entri lalu menandatangani ulang seluruh bukunya → tertangkap di jenjang atas
- Log dan titik periksa posko digulung mundur bersama: tanpa saksi tampak sah, dengan `--saksi` tertangkap
- `POST /api/saksi`: hanya Operator (Pengamat 403), mode demo 409, berkasnya diterima alat atasan dan tercatat di log audit
- Hasil tinjauan independen: patokan dari Buku Saksi bertanda tangan, jadi arsip hilang atau ditukar menghentikan penerimaan; arsip lebih baru yang belum tercatat tetap jadi patokan; label pengirim dibersihkan dari karakter kendali terminal; nama mirip dengan sidik jari lain butuh `--harap`; jumlah entri mundur atau buku hilang dari kepala titik periksa, kunci berorde kecil, berkas bersarang dalam, buku terpotong → ditolak dengan kode keluar, bukan *traceback*
- LAPSIT mencetak nomor dan waktu Berkas Saksi terakhir (bertahan saat *server* dinyalakan ulang) dan perintah `--saksi`

**Insiden dari temuan log asli** — `tests/test_insiden_temuan.py` (14 uji)
- Impor saja tidak membuka insiden; usulan layanan dan playbook dari aset dan aturan temuan
- Insiden hanya memuat aset, kronologi (waktu kejadian), label ATT&CK, dan SHA-256 berkas dari temuan; judul, teks LAPSIT, dan barang bukti tidak memakai templat
- Doktrin sama: bukti dulu, baru putus, tombol ditahan; siklus penuh sampai ditutup
- Ditolak: Pengamat, temuan tak dikenal, latihan, Drill, ditutup lewat triase, layanan sudah dalam insiden, temuan yang sudah pernah dibuka

**Tahan dijaga *server*** — `tests/test_tahan.py` (11 uji, batas waktu asli)
- Tanpa token, dilepas terlalu cepat, dipakai ulang, milik akun/layanan/tombol/insiden lain, kedaluwarsa → 428
- Semua jalur pemutus: aksi gabungan, tindakan pemutus satuan, centang manual langkah pemutus, isolasi darurat (1,5 detik)
- Lama tahan tercatat di log audit; token dibuang saat reset; batas 200 token

**Latihan terpisah dari operasi** — `tests/test_latihan_terpisah.py` (5 uji)
- Reset demo dan mesin waktu ditolak selama insiden atau temuan log asli belum ditangani; penolakan tercatat di log audit
- Data latihan dan Drill tetap boleh direset; `NS_LATIHAN=0` mematikan semua alat latihan tanpa mengganggu jalur operasi
- Insiden dari log asli yang dipulihkan tidak disebut "latihan"

**Akun terkendali** — `tests/test_akun_terkendali.py` (10 uji)
- Lima sandi salah mengunci nama itu, termasuk untuk sandi yang benar; nama tak terdaftar diperlakukan sama
- Banjir `LOGIN_GAGAL` dari luar diringkas, tidak ditulis satu per satu; jatah laju per akun; LAPSIT dan Saksi tidak berebut jatah
- Operator baru wajib kode undangan, juga dari dasbor; akun dinonaktifkan (tidak dihapus), sesinya langsung putus, status bertahan setelah *server* menyala ulang

**Batasan dan bukti uji** — `tests/test_bukti_terbuka.py` (5 uji)
- Setiap uji, berkas, dan fungsi yang dirujuk tabel `docs/04-Batasan-dan-Bukti-Uji.md` benar-benar ada
- Angka "tanpa vs dengan" diukur ulang dari contoh log; mesin tidak memutus apa pun
- Peluncur klik-ganda memakai perintah resmi README; pembuka peramban hanya membuka alamat lokal

**Tindak lanjut LAPSIT** — `tests/test_tindak_lanjut.py` (7 uji)
- Kondisi rutin: saran cadangan berdasar umur dan status uji pulih, tanpa butir SEGERA
- Doktrin: insiden baru → amankan bukti; bukti disegel → selesaikan pemutus; terisolasi → kontinjensi, uji pulih, serahkan bukti
- Isolasi darurat tanpa bukti → bukti susulan; temuan log asli terbuka → triase, hilang setelah ditutup
- Ekspor LAPSIT tidak menjalankan apa pun (satu-satunya jejak: `EKSPOR_LAPSIT`); audit tidak utuh selalu paling atas

**Drill Kesiapan** — `tests/test_drill.py` (36 uji)
- Dua skenario: cadangan dilepas (auth.log) dan perintah asing ke genset (Suricata eve.json; cerita selalu di luar jendela pemeliharaan)
- Log cerita sintetis (alamat RFC 5737) dinilai lewat jalur impor log yang sama dengan log asli; aturan yang seharusnya menangkap tetapi diam ikut dilaporkan
- Kunci jawaban tidak dikirim ke browser sebelum dijawab; tiap pertanyaan sekali jawab; log audit mencatat benar/salah, bukan isi pilihan
- Nilai dari jejak tercatat: bukti sebelum putus 30, bukti susulan 15, isolasi darurat tanpa bukti 0; ambang MTTC 180/420/900 detik; rumus berjumlah 100
- Hanya Operator yang memulai, menjawab, dan mengakhiri; hasil tercetak di LAPSIT sebagai LATIHAN; reset demo membatalkan drill aktif tanpa menghapus riwayat

**Satu sumber versi** — `tests/test_versi.py` (5 uji)
- Dasbor, kop LAPSIT, nama zip, dan paket Ubuntu memakai nomor dari `app/versi.py`; label versi yang ditulis langsung di kode tampilan → gagal
- Nama peran tampil sebagai **Operator** dan **Pengamat** (dari kamus istilah), bukan nilai teknis huruf kecil

**KPI posko & pemangkasan v6** — `tests/test_kpi_posko.py` (6 uji)
- Potret dasbor tidak lagi memuat peta, radar, beban, linimasa, atau nilai huruf; berkas skripnya tidak disajikan; Cek indikator sudah tidak ada
- KPI MTTC dan insiden dihitung dari kejadian nyata

**Triase peringatan** — `tests/test_triase.py` (13 uji)
- v6: potret tanpa nilai huruf kesiapan; log peringatan dini memakai tingkat heuristik, bukan persen
- Penutupan peringatan (Selesai ditangani atau Positif Palsu (*False Positive*)) wajib beralasan dan hanya untuk Operator
- Tidak ada yang dihapus: penutupan = halaman baru di Buku Rantai Bukti + log audit; bukti baru membuka peringatan lagi

---

## 7. Loket API

Semua loket di bawah `/api/` wajib login kecuali yang ditandai *publik*. Loket yang mengubah data
dibatasi lajunya dan dicatat di log audit.

| Loket | Peran | Fungsi |
| --- | --- | --- |
| `POST /api/login` · `POST /api/logout` | publik · semua | Masuk (token 8 jam) / keluar |
| `POST /api/akun/daftar` | publik | Daftar mandiri `{nama, sandi, peran, kode_operator?}` |
| `POST /api/akun` | Operator | Operator membuat akun `{nama, sandi, peran, kode_operator?}`; Operator baru wajib kode undangan |
| `POST /api/akun/status` | Operator | Menonaktifkan atau mengaktifkan akun terdaftar `{nama, aktif, kode_operator?}`; akun Operator wajib kode undangan |
| `GET /api/akun/ringkasan` | Operator | Jumlah & daftar akun (terdaftar / login / memantau) |
| `GET /api/telemetri` · `GET /api/telemetri/siaran` | semua | Potret situasi · siaran langsung SSE (tambalan delta) |
| `POST /api/simulasi` | Operator | Picu latihan `{layanan_id, skenario, gangguan_bukti?}` |
| `POST /api/soar/jalankan` | Operator | `aksi` = `isolasi` · `pulihkan` · `amankan_bukti` · id tindakan |
| `POST /api/soar/darurat` | Operator | Isolasi darurat `{layanan_id, alasan}` |
| `POST /api/soar/perketat` | Operator | Terbitkan paket pengerasan untuk aset `{aset_id}`; bobot paparan belum turun; satu alamat satu paket aktif |
| `GET /api/pengerasan/{nomor}/unduh` | Operator | Paket pengerasan (zip): terapkan, konfirmasi, periksa, batalkan, SHA256SUMS |
| `POST /api/pengerasan/{nomor}/laporan` | Operator | Laporan periksa dari aset `{laporan}`; semua cek lulus → TERLAPOR (berlaku 7 hari, pengunggah dicatat) → bobot paparan dikurangi |
| `POST /api/pengerasan/{nomor}/simulasi` · `/batal` | Operator | Alat latihan: TERLAPOR (SIMULASI) · catat bahwa admin menjalankan batalkan |
| `POST /api/peringatan/tutup` | Operator | Triase: tutup peringatan WASPADA `{aset_id, status: selesai \| false_positive, alasan}`; dicatat di Buku Rantai Bukti |
| `POST /api/ai/latihan` | Operator | Latihan AI lokal: suntik pola lalu lintas tak wajar `{aset_id, pola?}` (data sintetis) |
| `POST /api/deteksi/latihan` | Operator | Latihan deteksi: putar peristiwa mentah sintetis `{jenis: login_gagal \| login_tembus \| pindai_port \| akses_ot, aset_id?}` |
| `POST /api/deteksi/impor` | Operator | Impor log ASLI secara luring `{nama, isi, aset_id?}`: auth.log OpenSSH, log firewall UFW/iptables, CSV, Wazuh `alerts.json`, atau Suricata `eve.json` (maks. ≈2 MB; 6× per menit). Aturan sama dengan latihan; hanya menaikkan WASPADA |
| `POST /api/playbook/langkah` · `POST /api/pulihkan` | Operator | Centang langkah · tutup insiden |
| `GET /api/drill` | semua | Drill Kesiapan: katalog, drill aktif (tanpa kunci jawaban yang belum dijawab), riwayat nilai |
| `POST /api/drill/mulai` · `/jawab` · `/selesai` | Operator | Mulai `{kode}` · jawab `{no, pilihan}` · akhiri dan hitung nilai dari jejak tercatat |
| `POST /api/cti/siarkan` | Operator | Siarkan kabar CTI latihan sekarang (`NS_CTI_JEDA`, bawaan 30 dtk) |
| `GET /api/bukti` | semua | Buku Rantai Bukti + verifikasi rantai |
| `GET /api/brankas` | semua | Status Brankas Bukti: mode, sidik jari kunci satuan atasan, algoritme (tanpa isi bukti) |
| `POST /api/bukti/{nomor}/serahkan` | Operator | Paket serah terima bukti: amplop terenkripsi + MANIFEST + berita acara, tanpa isi asli (v5.5) |
| `GET /api/audit` · `GET /api/audit/verifikasi` | semua | Log audit + verifikasi rantai |
| `POST /api/lapsit` | semua | Ekspor LAPSIT PDF |
| `POST /api/saksi` | Operator | Berkas Saksi (rantai titik periksa) untuk satuan atasan; 409 di mode demo |
| `POST /api/insiden/dari-temuan` | Operator | Buka insiden dari temuan log asli (aset, kronologi, sidik jari berkas dari temuan) |
| `POST /api/tahan` | Operator | Token tahan sekali pakai saat tombol pemutus mulai ditahan; tanpanya pemutusan ditolak 428 |
| `POST /api/backup/catat` | Operator | Catat pencadangan dan uji pulih |
| `POST /api/demo/majukan-waktu`, `/api/reset-demo` | Operator | Alat latihan; mati bila `NS_LATIHAN=0`, dan ditolak 409 selama ada insiden atau temuan log asli yang belum ditangani (v5.4.4) |
| `GET /api/health` · `GET /api/istilah` | publik | Status minimal · kamus label |

---

## 8. Lapisan keamanan

| Syarat | Penerapan | Berkas |
| --- | --- | --- |
| Autentikasi | Token acak 8 jam; *server* hanya menyimpan hash token; sandi PBKDF2 200.000 putaran | `app/keamanan.py` |
| Otorisasi | Peran `pengamat` (lihat) dan `operator` (lihat, ubah, kelola akun) | `app/keamanan.py` |
| Pendaftaran aman | Operator hanya dengan kode undangan, juga bila dibuat dari dasbor; akun bisa dinonaktifkan; kunci sementara per nama setelah 5 sandi salah | `app/keamanan.py`, `app/main.py` |
| Batas laju | Login 5/menit dan daftar 5/5 menit per alamat; setelah login dihitung per akun: ubah 30/menit, LAPSIT 5/menit, Berkas Saksi 5/menit, baca 120/menit | `app/keamanan.py` |
| Batas ukuran | Kiriman > 16 KB ditolak di middleware ASGI sebelum router; impor log ≈2,6 MB hanya dengan token sah | `app/keamanan.py` |
| Header keamanan | CSP ketat, nosniff, anti-iframe, no-referrer, HSTS bila HTTPS | `app/keamanan.py` |
| Validasi input | Pydantic `extra="forbid"`, daftar nilai tetap, batas panjang | `app/main.py` |
| Anti-XSS | Semua teks dipasang via `textContent` | `static/app.js` |
| Jejak audit | Dua buku berantai HMAC-SHA256 (log audit & Buku Rantai Bukti); dapat diverifikasi auditor tanpa server | `app/audit.py`, `app/bukti.py`, `tools/verifikasi_audit.py` |
| Titik periksa Ed25519 | Kepala kedua buku ditandatangani kunci periode berjalan; kunci berikutnya disahkan, kunci lama dihapus; auditor cukup memegang sidik jari akar | `app/titik_periksa.py`, `tools/verifikasi_titik_periksa.py` |
| Saksi Berjenjang Luring | Rantai titik periksa disimpan satuan atasan dan direkap ke atas; riwayat mundur atau bercabang ditolak di setiap jenjang | `app/titik_periksa.py`, `tools/saksi.py` |
| Siaran aman | Token di header (bukan URL), diperiksa ulang tiap 2 detik; maks 4 siaran/akun | `app/main.py` |

Batas yang perlu diketahui: *server* berjalan sebagai **satu proses** (Hub siaran ada di memori proses itu).

Model ancaman terhadap posko itu sendiri beserta batasnya ada di Dokumentasi Teknis §2.7, dan pemetaan fitur ke NIST Cybersecurity Framework (CSF) 2.0 di §2.6.

---

## 9. Struktur berkas

```
app/main.py           loket-loket API
app/keamanan.py       akun, pendaftaran, token, peran, batas laju, middleware
app/audit.py          buku berantai HMAC (dipakai log audit & Buku Rantai Bukti)
app/bukti.py          rantai bukti: SHA-256 isi dan amplop, berita acara, kunci pemulihan
app/brankas.py        Brankas Bukti: amplop X25519 + AES-256-GCM ke kunci satuan atasan, disk tulis-sekali
app/pengerasan.py     paket pengerasan per aset (nftables, SSH, Windows, gerbang OT) dan validasi laporan periksa
app/telemetri.py      "dapur": topologi, dampak skenario, SOAR, CTI, kunci urutan
app/ai_anomali.py     AI lokal: Isolation Forest (scikit-learn), dilatih & dijalankan di server ini
app/siaran.py         Hub siaran tunggal
app/delta.py          tambalan delta untuk siaran
app/istilah.py        kamus label (satu-satunya sumber istilah)
app/penomoran.py      nomor laporan & berita acara yang tidak pernah berulang
app/data_contoh.py    data sintetis, skenario, playbook
app/lapsit.py         pembuat PDF
app/drill.py          Drill Kesiapan: log cerita sintetis, pertanyaan per fase IR, rumus nilai terbuka
app/jalan_pintas.py   Coba Jalan Pintas: lab sekali pakai yang memakai kode penegak posko
static/index.html     kerangka dasbor
static/app.js         login & pendaftaran, siaran, semua panel, alat operator
static/style.css      tema gelap + aksen hijau neon
docs/                 diagram alur (sumber Mermaid + SVG)
tests/                567 uji otomatis (lihat bagian 6)
persyaratan-ci.txt    pustaka CI dipaku versi + SHA-256 (dibuat dari persyaratan-ci.in)
tools/kemas_rilis.py  pembuat zip rilis bersih
tools/bangun_situs.py  membangun unduhan situs (PDF dari Markdown, dek PDF/PPTX) dan menulis sidik jarinya
situs/                situs statis (GitHub Pages): huruf disimpan sendiri, tanpa CDN
tools/verifikasi_audit.py  verifikasi rantai HMAC log audit & Buku Rantai Bukti tanpa server
tools/verifikasi_titik_periksa.py  verifikasi titik periksa Ed25519 dengan sidik jari akar saja (--saksi: dengan saksi atasan)
tools/saksi.py        Saksi Berjenjang Luring untuk satuan atasan: terima, Buku Saksi, Tanda Terima, rekap
tools/uji_log_publik.py  uji pengurai dan aturan deteksi pada log SSH publik Loghub (berkas diunduh sendiri)
tools/brankas.py      Brankas Bukti sisi satuan atasan: buat-kunci, periksa (tanpa kunci), buka (dengan kunci privat)
tools/kunci_rilis.py  kunci rilis Ed25519 (dibuat dan dipakai di komputer pembuat rilis)
tools/kemas_installer.py  pembuat paket pasang Ubuntu 24.04 bertanda tangan
installer/pasang.sh   pemasang luring Ubuntu 24.04 (verifikasi sebelum ekstraksi)
run_tests.sh / .bat   menjalankan uji dengan umpan balik per uji
pytest.ini            pengaturan tampilan pytest
```

---

## 10. Catatan data & langkah berikutnya

- IP memakai blok dokumentasi RFC 5737, domain `.example`/`.test` (RFC 2606); hash contoh = berkas uji **EICAR**.
- v6: peta asal serangan dibuang. Wilayah asal yang dulu tampil fiktif dan mudah dibaca sebagai atribusi pelaku.
- Isi barang bukti templat (memori, rekaman lalu lintas) masih **simulasi** dan berlabel SIMULASI. Yang sungguhan:
  enkripsi Brankas Bukti, penyimpanan tulis-sekali, sidik jari, penguncian pemulihan, dan **berkas log yang diimpor
  Operator**, yang disegel apa adanya sebagai bukti asli (v5.5).

**Status fitur — jujur dan tegas.**

| Sudah berjalan (purwarupa v6.0.0) | Belum dibangun (peta jalan: Mode Hybrid dan eskalasi) |
| --- | --- |
| Operasi luring penuh di 1 satuan/RS (*on-premise*) | Pengiriman LAPSIT otomatis berjenjang ke Sansidam (Kodam) dan Kartika CSIRT (Pussiberad) |
| Peran Pengamat dan Operator | Akses dan tampilan lintas satuan untuk pemantauan serentak di Mabes |
| Isolasi dengan tombol ditahan 0,6 detik, dijaga *server* | Mesin Asisten Narasi: LLM lokal berlisensi Apache 2.0 (misalnya Qwen2.5-7B-Instruct lewat Ollama) untuk draf LAPSIT; Llama tidak dipakai karena kebijakan pemakaiannya melarang penggunaan militer |
| Rantai bukti HMAC-SHA256 dan **Brankas Bukti terenkripsi ke kunci satuan atasan** (v5.5; wajib di mode produksi sejak v6) | Persistensi insiden aktif ke disk (kini hilang saat *server* dinyalakan ulang; bukti dan log tetap) |
| **Pengerasan nyata per aset** (nftables, SSH; bobot turun hanya setelah TERLAPOR, laporan kedaluwarsa 7 hari; v5.5, v6) | Pemeriksaan pengerasan dari luar aset (pemindai dari jaringan lain); skrip Windows diuji di Windows sungguhan |
| Korelasi CTI dan Mesin Deteksi Anomali (_anomaly detection engine_; Isolation Forest, luring; **masih menilai data latihan**) | **Respons bertingkat menurut kritikalitas aset:** aset vital tetap dua kunci; endpoint kantor berisiko rendah diisolasi otomatis dengan praotorisasi |
| Mesin Deteksi Aturan: login gagal berulang, login tembus, pemindaian port, aturan OT (atas peristiwa sintetis), dan **impor log asli** (auth.log, firewall, CSV, keluaran Wazuh dan Suricata) | Aliran langsung dari sensor (Wazuh, Suricata, Zeek) dan peristiwa identitas dari Active Directory |
| **Titik periksa Ed25519 dengan kunci berevolusi** (*forward security*; v5.3.0) | **Penguatan hasil studi banding** (Proposal §5.5): batas waktu *fail-safe* dan aturan dua orang, garis dasar Modbus, paket intelijen bertanda tangan; evolusi kunci HMAC |
| KPI MTTC dan insiden dari kejadian nyata | AI lokal membaca ciri dari log yang diimpor, bukan pola latihan |
| Simulasi OT genset (Modbus 502) | **Penugasan tim dan serah terima per giliran jaga:** Operator menugaskan Petugas Bukti, Teknisi OT, dan Perwira Penghubung dari posko, alih-alih mengerjakan semua langkah lapangan sendiri; serah terima bukti fisik digabung per giliran jaga (kasus berat tetap segera); satu LAPSIT gabungan per periode |
| Pembuatan LAPSIT dan ekspor PDF | |
| Paket pasang luring bersidik jari SHA-256 (tanpa internet sama sekali) | |

**Langkah berikutnya (setelah lomba):**
1. Ganti data contoh dengan umpan indikator resmi (misalnya dari BSSN atau komunitas MISP).
2. Simpan status di basis data; Hub siaran di perantara pesan bersama agar bisa lebih dari satu proses.
3. Login lewat sistem identitas instansi (SSO) dengan verifikasi dua langkah.
4. Jalankan di belakang HTTPS (`NS_HTTPS=1`). Sejak v6 mode produksi menolak HTTP polos dari alamat selain 127.0.0.1;
   pasang *reverse proxy* TLS di mesin yang sama (atau `NS_IZINKAN_HTTP_JARINGAN=1` dengan sadar risikonya).
5. **Mesin Deteksi Anomali (AI lokal) sudah berjalan** (`app/ai_anomali.py`). Yang masih **rencana**: Mesin Asisten
   Narasi (LLM lokal berlisensi Apache 2.0, misalnya Qwen2.5-7B-Instruct lewat Ollama; Llama dilarang untuk militer oleh kebijakan pemakaiannya) untuk draf LAPSIT, serta otomasi alur kerja (n8n).
   Ciri lalu lintas AI di purwarupa masih sintetis; penerapan nyata mengambilnya dari sensor satuan (Wazuh, Suricata, Zeek).
6. Perluasan OT: sensor protokol industri (Modbus/DNP3) dan webhook ke sakelar terkelola **sungguhan**
   (di purwarupa, perintah sakelar masih simulasi) — **rencana**.

## Lisensi dan Hak Cipta

Copyright (c) 2026 Nusantara Shield Team (Muhammad Isa Ananta, Hasan Basri, Melia Fajar Hasanah).
Dikembangkan untuk Kartika Cyber Hackathon 2026.

Kode sumber dilisensikan di bawah **GNU General Public License v3.0** (`GPL-3.0-only`); teks lengkapnya ada di
[`LICENSE`](../LICENSE), dan setiap berkas kode memuat penanda `SPDX-License-Identifier`. Artinya, siapa pun boleh
memakai, mempelajari, dan mengubah kode ini, asalkan turunannya yang disebarkan **tetap berlisensi GPLv3, terbuka
kode sumbernya, dan mencantumkan hak cipta tim**. Hak cipta atas karya tetap milik tim; lisensi non-eksklusif untuk
Penyelenggara diatur Rulebook bagian N.

Pustaka pihak ketiga (FastAPI, scikit-learn, ReportLab, ikon Lucide, dan lainnya) tetap tunduk pada lisensinya
masing-masing; daftarnya ada di Proposal §6.2. Nama dan logo Nusantara Shield (`docs/logo/`) dipakai untuk merujuk
proyek ini; mohon tidak dipakai sebagai merek produk lain.
