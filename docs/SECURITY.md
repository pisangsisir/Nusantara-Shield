# Keamanan dan Model Ancaman

## Melaporkan celah

Pakai tab **Security → Report a vulnerability** di GitHub bila tersedia. Jangan menulis rincian celah di issue publik.

## Status

Purwarupa hackathon: data sintetis, perintah perangkat simulasi. Belum diaudit pihak luar.

## Yang dilindungi

1. **Tombol isolasi**: siapa pun yang menguasainya bisa memutus atau membuka jaringan.
2. **Barang bukti** dan rantai bukti.
3. **Log audit**.
4. **Akun Operator**.

## Lawan yang diperhitungkan

- Orang di jaringan posko tanpa akun.
- Pengamat yang mencoba bertindak sebagai Operator.
- Berkas log yang dibawa masuk (dianggap tidak tepercaya).
- Paket pasang yang diubah di perjalanan.
- Pembobol server posko yang ingin menulis ulang riwayat.

## Yang dipercaya

- Administrator yang memasang server dan memegang kode undangan.
- Satuan atasan pemegang kunci privat brankas (kunci itu tidak pernah ada di server).

## Garis pertahanan (jangan dilemahkan)

| Ancaman | Pengaman | Dikunci uji |
|---|---|---|
| Tebak atau curi sandi | PBKDF2 600.000 putaran, batas laju login, kunci sementara | `tests/test_keamanan.py`, `tests/test_akun_terkendali.py` |
| Salah wewenang | Pengamat 403 di server; akun Operator hanya lewat kode undangan atau dibuatkan Operator lain | `tests/test_hak_peran.py`, `tests/test_akun.py` |
| Skrip disusupkan | CSP hanya sumber sendiri, tanpa CDN | `tests/test_keamanan.py` |
| Kiriman raksasa atau aneh | Batas 16 KB (impor ±2,6 MB hanya dengan token sah), validasi ketat | `tests/test_keamanan.py`, `tests/test_impor_log.py` |
| Memutus tanpa bukti | Kunci urutan di server | `tests/test_rantai_bukti.py`, `tests/test_tahan.py` |
| Bukti diubah atau ditukar | SHA-256, amplop terenkripsi, tulis-sekali | `tests/test_brankas.py` |
| Jejak dihapus atau ditulis ulang | Rantai HMAC, titik periksa Ed25519, saksi berjenjang | `tests/test_verifikasi_audit.py`, `tests/test_titik_periksa.py`, `tests/test_saksi.py` |
| Paket pasang dipalsukan | Manifest SHA-256 dan tanda tangan Ed25519 | `tests/test_paket_ubuntu.py`, `tests/test_paket_luring.py` |

## Bukan celah dalam konteks ini

Jangan "diperbaiki" tanpa diminta:

- TLS tidak dipasang di dalam aplikasi; disediakan *reverse proxy*. Mode produksi menolak HTTP polos dari luar 127.0.0.1.
- Demo berjalan di 127.0.0.1 tanpa HTTPS.
- Data sintetis dan perintah perangkat simulasi.

Batas yang diakui dan rinciannya: [Dokumentasi Teknis §2.7](02-Dokumentasi-Teknis-Nusantara-Shield.md) dan [Batasan dan Bukti Uji](04-Batasan-dan-Bukti-Uji.md).
