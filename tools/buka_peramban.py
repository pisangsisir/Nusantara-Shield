#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""Dipakai peluncur klik-ganda: menunggu server menjawab /api/health (paling lama 60 detik), lalu membuka peramban.
Hanya menghubungi alamat lokal yang diberikan; tidak ada koneksi ke luar.  Pemakaian: buka_peramban.py [alamat]"""
import sys
import time
import urllib.request
import webbrowser

ALAMAT = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
if not ALAMAT.startswith(("http://127.0.0.1", "http://localhost")):
    sys.exit("Hanya alamat lokal yang dibuka")
for _ in range(120):
    try:
        if urllib.request.urlopen(f"{ALAMAT}/api/health", timeout=1).status == 200:
            webbrowser.open(ALAMAT)
            sys.exit(0)
    except Exception:
        time.sleep(0.5)
sys.exit(1)
