---
name: verify
description: "Periksa perubahan Nusantara Shield dengan menjalankan aplikasinya dan mencoba mematahkannya. Pakai sebelum menyatakan selesai untuk perubahan di app/, static/, tools/, paket/, atau installer/. Tidak perlu untuk perubahan dokumen saja."
user-invocable: true
---

Semua perintah dijalankan dari akar repo.

## 0. Siapkan (sekali per mesin, ±1 menit)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

## 1. Uji otomatis (±1,5-2 menit)

```bash
./run_tests.sh
```

Patokan 26 Des 2026: sebagai root 566 lulus, 1 dilewati (butuh `sshd`); bukan root 561 lulus, 6 dilewati.
Saat iterasi boleh `./run_tests.sh -k <kata>`, tetapi jalankan penuh sebelum menyatakan selesai.

## 2. Uji asap dari kode sumber (±10 detik)

```bash
bash .claude/skills/verify/uji_asap_sumber.sh
```

Masuk, telemetri, AI lokal, impor `docs/contoh-log/auth.log`, lalu LAPSIT PDF.

## 3. Cek tampilan ujung-ke-ujung (bila `static/`, `app/main.py`, atau alur isolasi berubah)

```bash
node .claude/skills/verify/cek_ui.js /tmp/ns-ui
```

Skrip memicu insiden latihan, memastikan tekan singkat **tidak** mengisolasi, lalu menahan tombol sampai bukti tersegel.
**Buka dan lihat** kedua tangkapan layar (`1-sebelum.png`, `2-sesudah.png`).
Butuh Node dan Playwright (sudah ada di sesi cloud Claude Code). Bila tidak ada, katakan langkah ini dilewati.

## 4. Coba patahkan perubahanmu

Pilih sesuai bagian yang disentuh:

| Bagian | Serangan uji | Hasil yang benar |
|---|---|---|
| Impor log / parser | berkas kosong, baris rusak, bita non-UTF-8, di atas 2,6 MB | ditolak 4xx atau baris dilewati, tidak pernah 500 |
| Hak akses | ulangi sebagai Pengamat; ulangi tanpa token | 403; 401 |
| Formulir | kolom asing, nilai aneh atau sangat panjang | 422 atau 413 |
| Isolasi / pemulihan | tanpa bukti; tanpa tahan; ubah satu bita bukti | 409; 428; pemulihan ditolak |
| Server | nyalakan ulang di tengah insiden | bukti dan log audit yang tersimpan tetap utuh |

Server untuk dicoba dengan tangan:

```bash
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log --no-server-header
```

## 5. Laporkan

Tulis apa yang dijalankan dan apa hasilnya. Bila gagal, tempel galatnya. Langkah yang tidak dijalankan ditulis "tidak dijalankan", bukan "lulus".
