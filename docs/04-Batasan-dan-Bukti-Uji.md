# Batasan dan Bukti Uji — Nusantara Shield

Setiap janji di Proposal, situs, dan dek dipetakan ke kode yang menegakkannya dan ke uji yang gagal bila janji itu dilanggar. Dewan Juri bisa memeriksa satu baris tanpa membaca seluruh kode: buka berkasnya, cari nama fungsinya, lalu jalankan ujinya.

```bash
python -m pytest "tests/test_rantai_bukti.py::test_aksi_pemutus_tunggal_ditolak_tanpa_bukti" -v
```

Tabel ini sendiri dijaga uji: `tests/test_bukti_terbuka.py` gagal bila ada nama uji, berkas, atau fungsi yang dirujuk di sini tetapi tidak ada di repositori.

**Status:** **BERJALAN** = ada di purwarupa dan dikunci uji · **SIMULASI** = alurnya nyata, perangkat sasarannya tiruan · **PETA JALAN** = belum dibangun.

## 1. Bukti dulu, baru putus

| # | Batasan | Ditegakkan di | Bukti uji | Status |
| --- | --- | --- | --- | --- |
| 1.1 | Pemutusan ditolak sistem selama bukti belum diamankan, di semua jalur (aksi gabungan, aksi tunggal, centang manual, antrean) | `app/telemetri.py`: `alasan_tolak_pemutusan()`, `jalankan_soar()` | `tests/test_rantai_bukti.py::test_aksi_pemutus_tunggal_ditolak_tanpa_bukti`, `tests/test_rantai_bukti.py::test_centang_manual_pemutus_ditolak_tanpa_bukti`, `tests/test_rantai_bukti.py::test_antrean_yang_disusupkan_tetap_tidak_bisa_memutus_tanpa_bukti` | BERJALAN |
| 1.2 | Setiap *playbook* diawali pengamanan bukti cepat (memori, log, koneksi aktif), bukan salinan disk | `app/telemetri.py`: `amankan_bukti()` | `tests/test_rantai_bukti.py::test_setiap_playbook_diawali_amankan_bukti_sebelum_pemutusan`, `tests/test_rantai_bukti.py::test_isolasi_standar_mengamankan_bukti_sebelum_memutus` | BERJALAN (isi bukti templat: SIMULASI, berlabel; log impor: ASLI) |
| 1.3 | Isolasi darurat wajib alasan tertulis, lalu bukti susulan sebelum pemulihan | `app/telemetri.py`: `isolasi_darurat()` | `tests/test_rantai_bukti.py::test_isolasi_darurat_menolak_alasan_kosong_atau_asal`, `tests/test_rantai_bukti.py::test_setelah_darurat_pemulihan_tetap_terkunci_sampai_bukti_susulan` | BERJALAN |
| 1.4 | Pemulihan terkunci sampai sidik jari bukti cocok ulang | `app/telemetri.py`: `_alasan_bukti_pulih()` | `tests/test_rantai_bukti.py::test_bukti_dirusak_pemulihan_dikunci_di_semua_pintu`, `tests/test_rantai_bukti.py::test_halaman_berita_acara_diubah_terdeteksi_dan_pemulihan_dikunci` | BERJALAN |
| 1.5 | Sabotase OT: bukti dulu, yang diputus jalurnya, genset tetap menyala | `app/telemetri.py`: `langkah_pemutus()` | `tests/test_ot.py::test_sabotase_ot_bukti_dulu_lalu_jalur_it_ot_diputus_genset_tetap_menyala`, `tests/test_ot.py::test_sabotase_ot_pemulihan_jalur_kendali_terkunci_sampai_hash_cocok` | BERJALAN (perintah ke sakelar: SIMULASI) |
| 1.6 | Brankas Bukti terenkripsi ke kunci publik satuan atasan; server posko tidak bisa membukanya dan isi asli tidak pernah ditulis ke disk | `app/brankas.py`: `Brankas`, `segel()` | `tests/test_brankas.py::test_amplop_hanya_dibuka_kunci_atasan_dan_terikat_ke_nomor_dan_nama`, `tests/test_brankas.py::test_disk_tanpa_isi_asli_izin_dikeraskan_dan_tidak_pernah_menimpa` | BERJALAN |
| 1.7 | Amplop di disk diubah satu bita, ditukar antarbarang, atau hilang → pemulihan dan serah terima ditolak | `app/bukti.py`: `RantaiBukti` | `tests/test_brankas.py::test_amplop_di_disk_dirusak_pemulihan_dikunci_dan_serah_terima_ditolak`, `tests/test_brankas.py::test_amplop_ditukar_antarbarang_ketahuan`, `tests/test_brankas.py::test_disk_satu_bita_berubah_atau_berkas_hilang_ketahuan_tanpa_membuka` | BERJALAN |
| 1.8 | Brankas tulis-sekali dan dikeraskan: izin 0700/0500/0400, tidak pernah menimpa, tautan simbolik ditolak | `app/brankas.py`: `Brankas` | `tests/test_brankas.py::test_disk_tanpa_isi_asli_izin_dikeraskan_dan_tidak_pernah_menimpa`, `tests/test_brankas.py::test_folder_brankas_tautan_simbolik_ditolak` | BERJALAN |
| 1.9 | Log yang diimpor Operator disegel apa adanya; SHA-256-nya sama dengan saat impor | `app/telemetri.py`: `amankan_bukti()` | `tests/test_brankas.py::test_log_impor_disegel_apa_adanya_sebagai_bukti_asli` | BERJALAN |
| 1.10 | Serah terima: paket hanya berisi amplop; satuan atasan memeriksa tanpa kunci, membuka dengan kunci privat, dan paket yang diubah di perjalanan ditolak | `tools/brankas.py` | `tests/test_brankas.py::test_serah_terima_zip_hanya_amplop_lalu_diperiksa_dan_dibuka_satuan_atasan`, `tests/test_brankas.py::test_alat_menolak_kunci_lain_dan_jalur_zip_aneh` | BERJALAN |
| 1.11 | Mode produksi menolak menyegel bukti tanpa kunci publik satuan atasan, dan tidak pernah menulis kunci privat ke *server* (v6) | `app/brankas.py`: `Brankas`, `dari_lingkungan()` | `tests/test_brankas.py::test_produksi_tanpa_kunci_atasan_menolak_menyegel_dan_tidak_menulis_kunci_privat`, `tests/test_brankas.py::test_produksi_mode_memori_juga_menolak`, `tests/test_brankas.py::test_dari_lingkungan_mengikuti_ns_mode` | BERJALAN |
| 1.12 | LAPSIT memeriksa isi wajib laporan Peraturan BSSN 1/2024 Pasal 15 ayat (4), menghitung tenggat 1 x 24 jam Pasal 15 ayat (5), dan menyatakan BELUM lengkap bila bukti belum tersegel (Pasal 18 ayat (6) huruf b) (v6) | `app/lapsit.py`: `butir_pelaporan_bssn()` | `tests/test_pelaporan_bssn.py::test_insiden_tanpa_bukti_belum_lengkap_dan_tenggat_24_jam_dihitung_dari_mulai`, `tests/test_pelaporan_bssn.py::test_bukti_tersegel_dan_kontak_terisi_membuat_isi_wajib_lengkap` | BERJALAN (pengiriman ke TTIS sektoral: lewat kanal resmi satuan) |
| 1.13 | Coba Jalan Pintas: lima pelanggaran doktrin ditolak kode penegak asli di lab sekali pakai, tanpa mengubah keadaan posko atau log audit (v6) | `app/jalan_pintas.py`: `jalankan()` | `tests/test_jalan_pintas.py::test_semua_jalan_pintas_ditolak_kode_penegak_tanpa_menyentuh_posko`, `tests/test_jalan_pintas.py::test_lab_bukti_diubah_memakai_brankas_dan_buku_sendiri` | BERJALAN |

## 2. Manusia memutus; mesin hanya menaikkan WASPADA

| # | Batasan | Ditegakkan di | Bukti uji | Status |
| --- | --- | --- | --- | --- |
| 2.1 | Pengamat ditolak (403) untuk setiap tindakan yang mengubah data | `app/keamanan.py`: `butuh_izin()` | `tests/test_keamanan.py::test_pengamat_tidak_boleh_mengubah`, `tests/test_rantai_bukti.py::test_pengamat_tidak_bisa_memicu_isolasi_darurat` | BERJALAN |
| 2.2 | Tombol pemutus wajib ditahan; dijaga *server*, bukan hanya tampilan | `app/main.py`: `_pakai_tahan()` | `tests/test_tahan.py::test_tanpa_token_ditolak_428`, `tests/test_tahan.py::test_dilepas_terlalu_cepat_ditolak_lalu_ditahan_penuh_diterima_dan_tercatat`, `tests/test_tahan.py::test_centang_manual_langkah_pemutus_juga_wajib_ditahan` | BERJALAN |
| 2.3 | Aturan deteksi hanya menaikkan WASPADA, tidak memutus | `app/deteksi.py`: `MesinDeteksi` | `tests/test_deteksi.py::test_latihan_login_gagal_menaikkan_waspada_tanpa_memutus` | BERJALAN |
| 2.4 | AI lokal memberi alasan, status tetap ditentukan *playbook* dan Operator | `app/ai_anomali.py`: `DetektorAnomali` | `tests/test_ai.py::test_insiden_terbaca_ai_dengan_alasan_tetapi_status_tetap_ditentukan_playbook` | BERJALAN |
| 2.5 | Impor log tidak membuka insiden sendiri; Operator yang memutuskan | `app/main.py`: `buka_insiden_dari_temuan()` | `tests/test_insiden_temuan.py::test_impor_saja_tidak_membuka_insiden_tetapi_mengusulkannya` | BERJALAN |
| 2.6 | LAPSIT menyarankan, tidak menjalankan apa pun | `app/lapsit.py`: `tindak_lanjut()` | `tests/test_tindak_lanjut.py::test_ekspor_lapsit_tidak_menjalankan_saran_apa_pun` | BERJALAN |
| 2.7 | Akun Operator hanya lahir dari kode undangan administrator; akun bisa dinonaktifkan | `app/main.py`: `buat_akun_oleh_operator()`, `ubah_status()` | `tests/test_akun_terkendali.py::test_operator_tidak_bisa_melahirkan_operator_tanpa_kode`, `tests/test_akun_terkendali.py::test_nonaktifkan_pengamat_mencabut_sesi_dan_menolak_login` | BERJALAN |
| 2.8 | Lima sandi salah mengunci nama itu sementara, termasuk untuk sandi yang benar | `app/keamanan.py`: `PenguncianLogin` | `tests/test_akun_terkendali.py::test_lima_sandi_salah_mengunci_akun_termasuk_untuk_sandi_benar` | BERJALAN |
| 2.9 | **Perketat** menerbitkan paket pengerasan per aset; bobot paparan baru dikurangi setelah laporan periksa dari aset itu TERLAPOR | `app/pengerasan.py`: `ManajerPengerasan` | `tests/test_pengerasan.py::test_angka_turun_hanya_setelah_terlapor`, `tests/test_pengerasan.py::test_laporan_palsu_atau_tidak_lengkap_ditolak` | BERJALAN |
| 2.10 | Skrip pengerasan Linux dijalankan sungguhan: semua-atau-tidak, batal otomatis tanpa konfirmasi, paket yang diubah ditolak | `app/pengerasan.py`: `ManajerPengerasan` | `tests/test_pengerasan.py::test_nyata_linux_terapkan_konfirmasi_periksa_terlapor_lalu_batalkan`, `tests/test_pengerasan.py::test_nyata_ssh_konfigurasi_diuji_sshd_dan_dikembalikan`, `tests/test_pengerasan.py::test_nyata_tanpa_konfirmasi_batal_otomatis_dan_paket_diubah_ditolak` | BERJALAN (Linux diuji sungguhan; skrip Windows belum diuji di Windows) |
| 2.11 | Pengendali OT tidak pernah diubah; yang dibatasi dan diperiksa hanya jalur jaringannya | `app/pengerasan.py`: `ManajerPengerasan` | `tests/test_pengerasan.py::test_aset_ot_tidak_pernah_mendapat_skrip_untuk_pengendali`, `tests/test_pengerasan.py::test_nyata_periksa_jalur_ot_tertutup_dan_terbuka` | BERJALAN |
| 2.12 | Simulasi pengerasan hanya di mode latihan, berlabel SIMULASI, dan hilang saat reset | `app/main.py`: `simulasi_pengerasan()` | `tests/test_pengerasan.py::test_simulasi_hanya_latihan_berlabel_dan_hilang_saat_reset` | BERJALAN |
| 2.13 | TERLAPOR adalah laporan mandiri aset, bukan bukti kriptografis: pengunggah dicatat, laporan kedaluwarsa setelah 7 hari dan bobot paparan kembali sampai diperiksa ulang (v6) | `app/pengerasan.py`: `ManajerPengerasan` | `tests/test_pengerasan.py::test_laporan_mencatat_pengunggah_dan_masa_berlaku`, `tests/test_pengerasan.py::test_laporan_kedaluwarsa_mengembalikan_bobot_paparan_dan_bisa_dilapor_ulang` | BERJALAN (pemeriksaan dari luar aset: PETA JALAN) |
| 2.14 | Satu alamat satu paket aktif; paket dan kode paketnya bertahan saat *server* dinyalakan ulang, berkas yang diubah diabaikan (v6) | `app/pengerasan.py`: `ManajerPengerasan` | `tests/test_pengerasan.py::test_satu_alamat_satu_paket_aktif`, `tests/test_pengerasan.py::test_paket_dan_kode_paket_bertahan_saat_server_mulai_ulang`, `tests/test_pengerasan.py::test_berkas_pengerasan_yang_diubah_diabaikan` | BERJALAN |
| 2.15 | Sandi diaduk PBKDF2 600.000 putaran; hash lama tetap bisa login lalu diaduk ulang (v6) | `app/keamanan.py`: `periksa_sandi()` | `tests/test_keamanan.py::test_putaran_pbkdf2_mengikuti_anjuran_terkini`, `tests/test_keamanan.py::test_hash_lama_200rb_tetap_bisa_login_lalu_diaduk_ulang` | BERJALAN |
| 2.16 | Mode produksi menolak HTTP polos dari alamat selain 127.0.0.1; akses jaringan lewat *reverse proxy* TLS (v6) | `app/keamanan.py`: `WajibHTTPS` | `tests/test_keamanan.py::test_wajib_https_di_produksi` | BERJALAN (*proxy* TLS dipasang satuan) |
| 2.17 | Tabel pembagian hak akses diturunkan dari rute yang dijaga `butuh_izin()`; Pengamat ditolak 403 di server pada setiap tindakan berizin ubah (v6) | `app/main.py`: `hak_peran()` | `tests/test_hak_peran.py::test_setiap_baris_menunjuk_rute_yang_dijaga_dan_sesuai_peran_izin`, `tests/test_hak_peran.py::test_pengamat_ditolak_server_pada_setiap_baris_ubah` | BERJALAN |

## 3. Luring penuh

| # | Batasan | Ditegakkan di | Bukti uji | Status |
| --- | --- | --- | --- | --- |
| 3.1 | AI lokal dilatih dan menilai tanpa satu pun koneksi jaringan | `app/ai_anomali.py`: `DetektorAnomali` | `tests/test_ai.py::test_ai_berjalan_luring_tanpa_satu_pun_koneksi_jaringan` | BERJALAN |
| 3.2 | Mesin deteksi tidak menyentuh jaringan | `app/deteksi.py`: `MesinDeteksi` | `tests/test_deteksi.py::test_modul_deteksi_tidak_menyentuh_jaringan` | BERJALAN |
| 3.3 | Pemasangan luring dilarang menghubungi internet | `tools/pasang_luring.py` | `tests/test_paket_luring.py::test_pemasangan_dependensi_dilarang_menghubungi_internet` | BERJALAN |
| 3.4 | Dasbor hanya menjalankan skrip miliknya sendiri (tanpa CDN) | `app/keamanan.py`: `HeaderKeamanan` | `tests/test_keamanan.py::test_header_keamanan` | BERJALAN |
| 3.5 | Konektor waktu nyata ke Wazuh dan Suricata (baca-saja) | — | — | PETA JALAN (kini impor berkas) |

## 4. Jejak tidak bisa ditulis ulang

| # | Batasan | Ditegakkan di | Bukti uji | Status |
| --- | --- | --- | --- | --- |
| 4.1 | Isi log audit diubah atau dihapus → tertangkap beserta nomornya, tanpa *server* | `tools/verifikasi_audit.py` | `tests/test_verifikasi_audit.py::test_isi_entri_diubah_tertangkap_beserta_nomornya`, `tests/test_verifikasi_audit.py::test_entri_dihapus_di_tengah_tertangkap` | BERJALAN |
| 4.2 | Titik periksa Ed25519 diperiksa dengan kunci publik saja; pencuri kunci terkini tidak bisa menulis ulang masa lalu | `app/titik_periksa.py`: `TitikPeriksa` | `tests/test_titik_periksa.py::test_titik_periksa_berkala_dan_auditor_cukup_kunci_publik`, `tests/test_titik_periksa.py::test_pencuri_kunci_terkini_tidak_bisa_menulis_ulang_masa_lalu` | BERJALAN |
| 4.3 | Saksi Berjenjang: riwayat yang digulung mundur atau bercabang ditolak satuan atasan | `tools/saksi.py` | `tests/test_saksi.py::test_saksi_lama_sesudah_saksi_baru_ditolak_digulung_mundur`, `tests/test_saksi.py::test_riwayat_bercabang_dengan_tanda_tangan_sah_ditolak` | BERJALAN |
| 4.4 | Listrik padam: hanya baris terakhir yang terpotong boleh dikarantina, dengan sidik jari untuk berita acara | `tools/verifikasi_audit.py`: `karantina_ekor()` | `tests/test_verifikasi_audit.py::test_baris_terakhir_terpotong_menghentikan_server_dengan_pesan_jelas_lalu_dikarantina`, `tests/test_verifikasi_audit.py::test_karantina_menolak_bila_kerusakan_bukan_sekadar_ekor` | BERJALAN |
| 4.5 | Paket pasang bertanda tangan: satu bita berubah → pemasangan ditolak | `installer/pasang.sh` | `tests/test_paket_ubuntu.py::test_payload_diubah_satu_bita_ditolak_sebelum_ekstraksi`, `tests/test_paket_ubuntu.py::test_tanda_tangan_dari_kunci_lain_ditolak` | BERJALAN |
| 4.6 | Keadaan insiden di dasbor (aset terisolasi, tahap *playbook*, MTTC) bertahan saat *server* dimulai ulang. Kini yang bertahan: buku rantai bukti, Brankas, log audit, titik periksa, LAPSIT, dan paket pengerasan; keadaan insiden kembali siaga dan Operator membuka ulang insiden dari bukti yang tersimpan | — | — | PETA JALAN |

## 5. Tidak ada data rekaan yang disajikan sebagai data nyata

| # | Batasan | Ditegakkan di | Bukti uji | Status |
| --- | --- | --- | --- | --- |
| 5.1 | Log cerita Drill hanya memakai alamat dokumentasi (RFC 5737) | `app/drill.py` | `tests/test_drill.py::test_log_cerita_sintetis_hanya_memakai_alamat_dokumentasi` | BERJALAN |
| 5.2 | Alat latihan tidak menghapus kejadian dari log asli; insiden log asli tidak disebut latihan | `app/main.py`: `_tolak_bila_data_nyata()` | `tests/test_latihan_terpisah.py::test_reset_dan_mesin_waktu_ditolak_selama_insiden_log_asli`, `tests/test_latihan_terpisah.py::test_pulih_insiden_log_asli_tidak_disebut_latihan` | BERJALAN |
| 5.3 | Temuan Drill bukan log asli dan tidak bisa dibuka menjadi insiden | `app/main.py`: `buka_insiden_dari_temuan()` | `tests/test_insiden_temuan.py::test_temuan_drill_bukan_log_asli_dan_tidak_bisa_dibuka` | BERJALAN |
| 5.4 | Temuan pada aset yang sedang dalam insiden berlabel jujur | `app/deteksi.py`: `MesinDeteksi` | `tests/test_deteksi.py::test_temuan_pada_aset_dalam_insiden_berlabel_jujur` | BERJALAN |
| 5.5 | Dasbor tidak memuat angka rekaan yang tampak terukur: peta asal serangan, radar, beban jaringan, linimasa beban, nilai huruf kesiapan sudah dibuang (v6) | `app/telemetri.py`: `potret()` | `tests/test_kpi_posko.py::test_potret_tanpa_komponen_dekoratif`, `tests/test_kpi_posko.py::test_berkas_dekoratif_sudah_tidak_disajikan`, `tests/test_triase.py::test_potret_tanpa_nilai_huruf_kesiapan` | BERJALAN |
| 5.6 | Peringatan dini memakai tingkat heuristik (rendah sampai sangat tinggi), bukan persen yang tampak terukur (v6) | `app/telemetri.py`: `_umumkan()` | `tests/test_triase.py::test_peringatan_dini_memakai_tingkat_bukan_persen_di_log` | BERJALAN |
| 5.7 | AI lokal masih menilai pola latihan sintetis, belum ciri dari log asli; dasbor menandainya DATA LATIHAN | `app/telemetri.py`: `_ai()` | — | SIMULASI (berlabel di dasbor) |
| 5.8 | Kontak pelapor di LAPSIT tidak pernah dikarang: tanpa `NS_KONTAK_PELAPOR` tertulis "Belum diisi" (v6) | `app/lapsit.py`: `butir_pelaporan_bssn()` | `tests/test_pelaporan_bssn.py::test_tanpa_insiden_tidak_ada_yang_wajib_dilaporkan_dan_kontak_tidak_dikarang` | BERJALAN |
| 5.9 | Nama pengguna dari penyerang tidak bisa memalsukan alamat sumber di auth.log; baris ringkasan rsyslog dibuka menjadi kegagalan yang sebenarnya (v6, ditemukan saat uji log publik) | `app/impor_log.py`: `baca()` | `tests/test_impor_log.py::test_nama_pengguna_penyerang_tidak_bisa_memalsukan_alamat_sumber`, `tests/test_impor_log.py::test_baris_ringkasan_rsyslog_dibuka_menjadi_n_kegagalan_dan_dihitung_satu_baris` | BERJALAN |
| 5.10 | Jeda log tak wajar hanya CATATAN: bukan temuan, tidak menaikkan WASPADA (tingkat pengembangan, v6) | `app/impor_log.py`: `jeda_tak_wajar()` | `tests/test_impor_log.py::test_jeda_log_tak_wajar_dicatat_sebagai_catatan_bukan_temuan` | BERJALAN (purwarupa awal) |

## 6. Angka terukur: tanpa vs dengan

Diukur dari lima contoh log di `docs/contoh-log/` lewat loket impor yang sama dengan dasbor. Setiap berkas diukur dari keadaan bersih. Siapa pun bisa mengulangnya tanpa internet:

```bash
python3 tools/ukur_banding.py --markdown
```

| Berkas | Tanpa: baris dibaca manusia | Peristiwa dikenali | Dengan: temuan beralasan | Teknik ATT&CK | Aset naik WASPADA | Diputus otomatis | Waktu analisis |
| --- | ---: | ---: | ---: | --- | ---: | ---: | ---: |
| `auth.log` | 13 | 12 | **2** | T1078, T1110 | 1 | 0 | 5 ms |
| `ufw.log` | 20 | 20 | **1** | T1046 | 0 | 0 | 4 ms |
| `peristiwa-ot.csv` | 5 | 5 | **3** | T0855, T0886 | 1 | 0 | 4 ms |
| `wazuh-alerts.json` | 14 | 11 | **2** | T1078, T1110 | 1 | 0 | 4 ms |
| `suricata-eve.json` | 26 | 25 | **4** | T0855, T0886, T1046 | 1 | 0 | 5 ms |
| **Jumlah** | **78** | 73 | **12** | 5 teknik | — | **0** | 22 ms |

Cara membaca:

- **Tanpa** Nusantara Shield, petugas jaga membaca setiap baris. **Dengan** Nusantara Shield, ia menerima daftar pendek temuan, masing-masing dengan alasan dan kode teknik ATT&CK.
- **Diputus otomatis selalu 0.** Mesin hanya menaikkan WASPADA; memutus tetap keputusan Operator (doktrin 2).
- Contoh log sengaja pendek supaya mudah diperiksa, jadi perbandingan baris dan temuan di sini bukan janji untuk log satuan yang jauh lebih besar. Waktu analisis bergantung pada perangkat keras.
- Angka di tabel ini dikunci `tests/test_bukti_terbuka.py::test_ukur_banding_terukur_ulang_dan_mesin_tidak_memutus_apa_pun`: uji gagal bila hasil ukur berubah tetapi tabel tidak diperbarui.

### 6.1 Pada log publik (bukan data kita)

Pengurai dan aturan *login* gagal dijalankan pada 2.000 baris auth.log asli dari Loghub (`OpenSSH_2k.log`, SHA-256 `1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f`). Acuannya penghitung sederhana yang ditulis terpisah dari pengurai aplikasi. Berkas tidak disimpan di repositori (memuat alamat IP pihak ketiga); unduh lalu jalankan:

```bash
curl -sSLO https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log
python3 tools/uji_log_publik.py OpenSSH_2k.log
```

| Ukuran (16 Nov 2026) | Acuan | Mesin |
| --- | ---: | ---: |
| Kegagalan *login* dibaca | 532 | 532 |
| Alamat mencapai ambang 8 dalam 60 detik | 5 | 5 (semuanya cocok) |
| Temuan berlebih · terlewat | — | 0 · 0 |
| Waktu urai + deteksi | — | ≈12 ms |

- Sebelum perbaikan v6, mesin melewatkan 1 kegagalan (nama pengguna berspasi) dan 2 baris ringkasan rsyslog. Keduanya kini dikunci uji (baris 5.9).
- Yang diukur adalah ketepatan penerapan aturan pada format dunia nyata. Loghub tidak memberi label serangan, jadi angka ini **bukan** tingkat deteksi serangan.
- Karena berkasnya di luar repositori, angka ini tidak dikunci uji otomatis; alatnya bisa dijalankan ulang siapa pun.

## Yang sengaja tidak dibangun

- **Aturan dua orang.** Dua orang bisa bersekongkol, sehingga aturan ini bisa dipolitisasi tergantung atasannya. Sebagai gantinya, setiap keputusan tidak bisa disangkal (baris 4.1–4.3) dan disaksikan satuan atasan di luar posko.
- **Pemutusan otomatis oleh mesin**, termasuk mode IPS yang memutus sendiri. Bertentangan dengan doktrin 2.
- **LLM awan** untuk ringkasan atau triase. Bertentangan dengan doktrin 3 dan 5.
- **Pengerasan yang didorong otomatis dari *server* ke semua aset.** Alat yang bisa mengubah semua aset bisa juga merusak semua aset bila dibobol (pola Kaseya VSA, Juli 2021), dan pengerasan yang salah bisa mematikan layanan. Nusantara Shield menerbitkan paket; admin aset yang menerapkannya.
- **Salinan disk utuh saat insiden.** Disk tidak hilang karena jaringan diputus; yang diamankan lebih dulu adalah bukti cepat (memori, log, koneksi). Salinan disk dikerjakan sesudah isolasi dengan alat forensik satuan.
