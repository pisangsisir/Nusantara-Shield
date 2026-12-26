#!/usr/bin/env bash
# Menjalankan paket/uji_asap.py (uji asap aplikasi siap-klik) terhadap KODE SUMBER, bukan biner:
# masuk, dasbor, telemetri, AI lokal, impor log contoh, LAPSIT PDF. Pemakaian, dari akar repo:
#   bash .claude/skills/verify/uji_asap_sumber.sh
set -euo pipefail
# NS_* dari shell dibuang supaya uji tidak pernah menulis ke log, bukti, atau akun asli.
unset ${!NS_@}
akar="$(cd "$(dirname "$0")/../../.." && pwd)"
py="${PYTHON:-$akar/.venv/bin/python}"
pembungkus="$(mktemp)"
trap 'rm -f "$pembungkus"' EXIT
printf '#!/bin/sh\nPYTHONPATH="%s" exec "%s" "%s/paket/peluncur.py"\n' "$akar" "$py" "$akar" > "$pembungkus"
chmod +x "$pembungkus"
"$py" "$akar/paket/uji_asap.py" "$pembungkus"
