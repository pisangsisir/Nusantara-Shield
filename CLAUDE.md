# Nusantara Shield

Dasbor SOC defensif **luring** untuk aset IT dan OT satuan. Purwarupa: data sintetis, perintah perangkat masih simulasi.
Doktrin: **bukti dulu, baru putus**, dan **manusia yang memutuskan**.

Sebelum merancang atau mengubah perilaku, baca `docs/PRODUCT.md`, `docs/DESIGN.md`, `docs/SECURITY.md`.

## Perintah

| Tujuan | Perintah |
|---|---|
| Pasang | `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt` |
| Jalankan | `.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log --no-server-header` |
| Uji | `./run_tests.sh` |
| Verifikasi | skill `verify` |

## Aturan yang tidak boleh dilanggar

1. Tidak ada pemutusan tanpa bukti tersegel, kecuali jalur darurat beralasan. Server yang menegakkan, bukan hanya UI.
2. Isolasi tidak pernah otomatis.
3. Luring: tanpa CDN, font luar, atau permintaan keluar.
4. Tanpa angka rekaan. Yang simulasi diberi label.
5. Label UI hanya dari `app/istilah.py`; nomor versi hanya dari `app/versi.py`.
6. Setiap janji di `docs/04-Batasan-dan-Bukti-Uji.md` menunjuk kode dan uji yang ada.
7. Tag dan rilis `v5.4.4` (yang dinilai juri) tidak diubah.
8. Bila `requirements.txt` berubah, buat ulang `persyaratan-ci.txt`. Action di CI dipaku ke SHA.
9. Push ke `master` yang menyentuh `situs/` langsung menerbitkan GitHub Pages.

## Cara kerja

- Repo ini **publik** dan milik tim. Jangan commit rahasia, `data/`, atau data pribadi. Kerjakan di cabang, gabung lewat PR.
- Bahasa UI, komentar, dan dokumen: Indonesia, mengikuti gaya berkas di sekitarnya.
- Selesaikan bug sampai akar masalahnya, dengan perubahan sekecil mungkin.
- Tanya dulu hanya untuk keputusan arsitektur besar atau tindakan yang tidak bisa dibatalkan.
- Sebelum merge: `/code-review medium`.
