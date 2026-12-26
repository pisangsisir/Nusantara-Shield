# Prinsip Rancangan

## Arsitektur dalam satu gambar

Analogi restoran: **satu dapur, satu pengeras suara**. Server memasak seluruh keadaan; peramban hanya menyajikan.

```mermaid
flowchart LR
    S["Log asli / data latihan"] --> D["deteksi.py<br/>ai_anomali.py"]
    D --> T["telemetri.py<br/>(dapur: keadaan, SOAR)"]
    T --> H["siaran.py<br/>SSE + tambalan"]
    H --> U["static/<br/>HTML, CSS, JS polos"]
    U -->|"perintah"| M["main.py<br/>loket + keamanan.py"]
    M --> T
    T --> B["bukti.py → brankas.py"]
    T --> A["audit.py → titik_periksa.py"]
    T --> L["lapsit.py (PDF)"]
```

| Modul | Tugas |
|---|---|
| `app/main.py` | Rute HTTP; rute API memasang batas laju, dan selain yang publik memeriksa izin |
| `app/keamanan.py` | Login, sesi, peran, batas laju, header, batas ukuran, wajib HTTPS |
| `app/telemetri.py` | Keadaan posko, playbook, isolasi, pemulihan |
| `app/bukti.py`, `app/brankas.py` | Rantai bukti dan brankas terenkripsi tulis-sekali |
| `app/audit.py`, `app/titik_periksa.py` | Log audit berantai HMAC dan titik periksa Ed25519 |
| `app/impor_log.py`, `app/deteksi.py` | Membaca log asli, menilai dengan aturan |
| `app/pengerasan.py` | Paket pengerasan per aset |
| `app/istilah.py`, `app/versi.py` | Satu-satunya sumber label dan nomor versi |

## Aturan rancangan

1. **Tegakkan di server.** UI hanya mencerminkan: 409 (urutan dilanggar), 428 (tanpa tahan), 403 (tanpa izin).
2. **Tindakan berbahaya wajib ditahan** (0,6 detik; jalur darurat 1,5 detik dan alasan tertulis).
3. **Browser tidak menghitung hash** dan tidak memutuskan keadaan.
4. **Tanpa langkah build** dan tanpa pustaka frontend.
5. **Dependensi sesedikit mungkin.** Setiap tambahan harus bisa dipasang luring (`tools/kemas_luring.py`).
6. **Komentar menjelaskan dengan analogi**, mengikuti gaya modul yang ada.
