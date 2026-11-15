#!/usr/bin/env bash
# ---------------------------------------------------------------------------------------------------------------
# Nusantara Shield — peluncur klik-ganda untuk macOS (dan Linux).
#   macOS : klik dua kali berkas ini di Finder. Bila diblokir, klik kanan → Buka → Buka.
#   Linux : ./Jalankan-Mac-Linux.command
# Yang dilakukan, sama persis dengan README §1:
#   1. mencari Python 3.11 atau lebih baru;
#   2. membuat ruang kerja .venv bila belum ada (atau rusak karena disalin dari komputer lain);
#   3. memasang perlengkapan dari requirements.txt bila belum lengkap (satu-satunya langkah yang butuh internet);
#   4. menyalakan server di 127.0.0.1:8000 dan membuka peramban begitu server siap.
# Sandi sementara akun operator dan pengamat tercetak di jendela ini dengan awalan [DEMO].
# Posko tanpa internet memakai paket pasang luring (README §1), bukan peluncur ini.
# ---------------------------------------------------------------------------------------------------------------
set -u
cd "$(dirname "$0")" || exit 1
ALAMAT="http://127.0.0.1:8000"

berhenti() { echo; echo "✖ $1"; echo; read -r -p "Tekan Enter untuk menutup jendela ini." _; exit 1; }

buka_peramban() {
  if command -v open >/dev/null 2>&1; then open "$ALAMAT"
  elif command -v xdg-open >/dev/null 2>&1; then xdg-open "$ALAMAT" >/dev/null 2>&1
  else echo "Buka $ALAMAT di peramban."; fi
}

server_siap() { python_ok=$1; "$python_ok" - <<'PY' 2>/dev/null
import sys, urllib.request
try:
    sys.exit(0 if urllib.request.urlopen("http://127.0.0.1:8000/api/health", timeout=1).status == 200 else 1)
except Exception:
    sys.exit(1)
PY
}

echo "Nusantara Shield · peluncur"

PY=""
for kandidat in python3.13 python3.12 python3.11 python3; do
  if command -v "$kandidat" >/dev/null 2>&1 &&
     "$kandidat" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
    PY=$(command -v "$kandidat"); break
  fi
done
[ -n "$PY" ] || berhenti "Python 3.11 atau lebih baru belum terpasang. Pasang dari https://www.python.org/downloads/ lalu jalankan berkas ini lagi."

if server_siap "$PY"; then
  echo "Server sudah menyala. Membuka $ALAMAT ..."; buka_peramban; exit 0
fi

if ! .venv/bin/python -c 'import sys' >/dev/null 2>&1; then
  echo "[1/3] Membuat ruang kerja Python (.venv) dengan $("$PY" --version) ..."
  rm -rf .venv
  "$PY" -m venv .venv || berhenti "Gagal membuat .venv."
else
  echo "[1/3] Ruang kerja Python (.venv) sudah ada."
fi

if ! .venv/bin/python -c 'import fastapi, uvicorn, reportlab, sklearn, cryptography' >/dev/null 2>&1; then
  echo "[2/3] Memasang perlengkapan (sekali saja, butuh internet) ..."
  .venv/bin/python -m pip install --disable-pip-version-check -q -r requirements.txt ||
    berhenti "Gagal memasang perlengkapan. Periksa koneksi internet, lalu jalankan berkas ini lagi."
else
  echo "[2/3] Perlengkapan sudah lengkap."
fi

echo "[3/3] Menyalakan server di $ALAMAT (tutup jendela ini atau tekan Ctrl+C untuk mematikan) ..."
.venv/bin/python tools/buka_peramban.py "$ALAMAT" &
exec .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log --no-server-header
