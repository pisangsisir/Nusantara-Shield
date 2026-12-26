# Prinsip Produk

Dipakai tim dan Claude untuk memutuskan apa yang dibangun dan apa yang tidak. Rincian fitur ada di [Dokumentasi Teknis](02-Dokumentasi-Teknis-Nusantara-Shield.md).

## Untuk siapa

- **Operator** posko siber satuan, termasuk yang bukan ahli siber: mendeteksi, memutuskan, melapor.
- **Pengamat / pimpinan**: melihat keadaan dan mencetak LAPSIT, tanpa bisa mengubah apa pun.

## Masalah

Saat insiden ada dua kesalahan mahal: **memutus terlalu cepat** sehingga jejak hilang, atau **memutus terlalu lambat** sehingga serangan menyebar.
Analoginya TKP: amankan barang bukti dulu, baru pasang garis polisi, dan lakukan keduanya cepat.

## Prinsip

1. **Bukti dulu, baru putus.**
2. **Manusia memutus.** Mesin hanya menaikkan tingkat waspada dan memberi alasan.
3. **Satu insiden, satu titik keputusan** (Pusat Keputusan).
4. **Jujur soal batas.** Simulasi diberi label; tidak ada angka rekaan.
5. **Luring penuh.** Posko tanpa internet adalah kasus utama.
6. **Laporan siap kirim.** LAPSIT memeriksa isi wajib dan tenggat Peraturan BSSN 1/2024.

## Di luar cakupan

- Tindakan ofensif dalam bentuk apa pun.
- Isolasi otomatis.
- Insiden sipil (ranah BSSN, Komdigi, Polri).

## Ukuran keberhasilan

Patokan diukur 26 Des 2026 di kontainer cloud. Kolom target adalah **usulan**; ubah sesuai kebutuhan tim.

| Ukuran | Patokan | Target usulan |
|---|---|---|
| Uji penuh | 566 lulus, 92 detik | 0 gagal, ≤ 120 detik |
| Muat halaman (lokal) | 91 ms | < 500 ms |
| Masuk sampai dasbor tampil | 229 ms | < 500 ms |
| Server siap sejak dinyalakan (uji asap) | ±2 detik | ≤ 5 detik |
