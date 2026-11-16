# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2026 Nusantara Shield Team. Dikembangkan untuk Kartika Cyber Hackathon 2026.
# Dilisensikan di bawah GNU General Public License v3.0; lihat berkas LICENSE.
"""
pengerasan.py — Pengerasan nyata: tombol Perketat menerbitkan PAKET per aset, admin aset menerapkannya,
dan paparan baru turun setelah laporan periksa membuktikan pengerasan benar-benar terpasang.

Analogi: resep dokter dan apoteker. Nusantara Shield menulis resep yang tepat untuk tiap aset (aturan nftables,
konfigurasi SSH, aturan firewall Windows, aturan gerbang untuk jalur OT). Yang menebus dan memberikannya adalah admin
aset itu sendiri. Pasien dinyatakan sembuh bukan karena resep ditulis, tetapi karena hasil periksa menunjukkannya.

Kenapa tidak dijalankan otomatis dari server:
  - alat yang bisa mengubah semua aset bisa juga merusak semua aset bila dibobol (pola Kaseya VSA, Juli 2021);
  - pengerasan yang salah bisa mematikan layanan (SIMRS, alat medis), jadi admin aset tetap memutuskan;
  - aset OT (pengendali genset) TIDAK PERNAH diubah: yang dibatasi hanya jalur jaringan ke sana, di gerbang.

Jaring pengaman di setiap paket Linux:
  - isi paket diperiksa SHA256SUMS sebelum apa pun diubah; aturan diuji `nft -c` dulu;
  - hanya tabel `inet nusantara_shield` yang disentuh, tidak pernah aturan lain di server;
  - konfigurasi SSH diuji `sshd -t`; gagal = dikembalikan;
  - BATAL OTOMATIS setelah 5 menit kecuali admin menjalankan konfirmasi.sh (pola "commit confirmed"), supaya admin
    yang terkunci di luar tidak perlu datang ke ruang server;
  - batalkan.sh mengembalikan keadaan semula kapan saja.

Status paket: DIRENCANAKAN → (admin menerapkan dan menjalankan periksa) → TERLAPOR, atau GAGAL bila laporan
periksa menunjukkan ada yang belum terpasang. Bobot paparan aset dikurangi HANYA saat TERLAPOR. Mode latihan boleh
menandai paket "TERLAPOR (SIMULASI)" untuk aset contoh yang tidak ada di dunia nyata; label itu tidak pernah
hilang dari layar dan log.

v6 — batas yang jujur dan pengamannya:
  - TERLAPOR berarti "aset MELAPORKAN dirinya terpasang", bukan bukti kriptografis. Kode paket (nonce) ada di dalam
    periksa.sh, jadi siapa pun yang memegang paket bisa menulis laporan lulus. Laporan hanya membuktikan bahwa ia
    berasal dari paket ini. Karena itu: pengunggah laporan dicatat, dan laporan punya MASA BERLAKU (bawaan 7 hari,
    NS_PERKETAT_MASA_HARI); setelah itu status menjadi KEDALUWARSA, bobot paparan kembali, dan admin menjalankan
    periksa ulang. Pemeriksaan dari luar aset (pemindai port dari jaringan lain) adalah rencana pengembangan.
  - Satu alamat IP hanya boleh punya satu paket aktif: paket kedua untuk host yang sama akan mengganti tabel
    nftables yang sama, jadi ditolak sampai paket pertama dibatalkan.
  - Paket dan kode paketnya disimpan ke disk (0600, tulis atomik) bila log posko disimpan, sehingga laporan periksa
    tetap bisa dicocokkan setelah server dinyalakan ulang.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

JENIS_LAPORAN = "nusantara-shield/laporan-pengerasan/1"
BATAS_LAPORAN = 64 * 1024
MASA_LAPORAN_DETIK = int(float(os.getenv("NS_PERKETAT_MASA_HARI", "7")) * 86400)   # v6: laporan periksa kedaluwarsa
AKTIF = ("DIRENCANAKAN", "TERLAPOR", "TERLAPOR_SIMULASI", "KEDALUWARSA")          # status yang "memegang" aset

# aset → (platform, profil). Platform menentukan skrip; profil menentukan aturan dan daftar cek wajib.
PROFIL: dict[str, tuple[str, str]] = {
    "portal": ("linux", "dmz"), "api": ("linux", "dmz"),
    "dns": ("linux", "internal_udp"), "db": ("linux", "internal"), "backup": ("linux", "internal"),
    "ssh": ("linux", "ssh"),
    "smb": ("windows", "smb"), "rdp": ("windows", "rdp"),
    "genset": ("ot", "ot"),
}
CEK: dict[str, list[tuple[str, str]]] = {
    "dmz": [("tabel", "Tabel nftables Nusantara Shield untuk paket ini terpasang"),
            ("aturan_ioc", "Alamat indikator ancaman (IOC) diblokir"),
            ("aturan_batas", "Koneksi baru ke port layanan dibatasi lajunya per alamat"),
            ("permanen", "Dikonfirmasi admin dan dimuat ulang saat boot")],
    "internal": [("tabel", "Tabel nftables Nusantara Shield untuk paket ini terpasang"),
                 ("aturan_port", "Port layanan hanya menerima alamat jaringan internal yang diizinkan"),
                 ("permanen", "Dikonfirmasi admin dan dimuat ulang saat boot")],
    "ssh": [("tabel", "Tabel nftables Nusantara Shield untuk paket ini terpasang"),
            ("aturan_port", "Port SSH hanya menerima alamat jaringan internal yang diizinkan"),
            ("permanen", "Dikonfirmasi admin dan dimuat ulang saat boot"),
            ("sshd_root", "Login SSH langsung sebagai root ditolak (PermitRootLogin no)"),
            ("sshd_coba", "Percobaan sandi per sambungan dibatasi (MaxAuthTries 3)")],
    "smb": [("smb1_mati", "Protokol SMBv1 dimatikan"),
            ("aturan_port", "Port 445 hanya menerima alamat jaringan internal yang diizinkan")],
    "rdp": [("nla_aktif", "Network Level Authentication (NLA) wajib untuk RDP"),
            ("aturan_port", "Port 3389 hanya menerima alamat jaringan internal yang diizinkan")],
    "ot": [("jalur_tertutup", "Port Modbus pengendali tidak bisa dijangkau dari jaringan kantor")],
}
CEK["internal_udp"] = CEK["internal"]

SUMBER_BAWAAN = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
_ID = re.compile(r"^PK-\d{4}-\d{3,6}$")


def sumber_izin() -> tuple[list[str], list[str]]:
    """NS_PERKETAT_SUMBER: daftar CIDR yang boleh menjangkau layanan internal (dipisah koma)."""
    v4, v6 = [], []
    for bagian in (os.getenv("NS_PERKETAT_SUMBER") or SUMBER_BAWAAN).split(","):
        bagian = bagian.strip()
        if not bagian:
            continue
        jaringan = ipaddress.ip_network(bagian, strict=False)       # ValueError bila tidak sah → konfigurasi salah
        (v4 if jaringan.version == 4 else v6).append(str(jaringan))
    if not v4 and not v6:
        raise ValueError("NS_PERKETAT_SUMBER kosong")
    return v4, v6


def _alamat(teks: str) -> str:
    return str(ipaddress.ip_address(teks))                         # nilai yang masuk skrip selalu tervalidasi


def _port(p) -> int:
    p = int(p)
    if not 1 <= p <= 65535:
        raise ValueError("port tidak sah")
    return p


# ---------------------------------------------------------------------------------------------------------------
# Templat skrip (token @@NAMA@@ diganti nilai yang sudah divalidasi; tidak ada teks bebas dari pengguna)
# ---------------------------------------------------------------------------------------------------------------
_KEPALA_SH = """#!/bin/bash
# shellcheck disable=SC2034  # kepala bersama: tidak semua skrip memakai semua variabel
# Nusantara Shield — paket pengerasan @@PAKET@@ untuk @@NAMA@@ (@@IP@@, port @@PORT@@).
# Dibuat @@WAKTU@@ oleh akun @@OLEH@@. Lihat BACA-SAYA.txt sebelum menjalankan.
set -euo pipefail
PAKET="@@PAKET@@"
TABEL="nusantara_shield"
AKAR="${NS_PENGERASAN_AKAR:-}"
SIMPAN="$AKAR/var/lib/nusantara-shield-pengerasan/$PAKET"
TETAP="$AKAR/etc/nusantara-shield-pengerasan"
SSHD_D="$AKAR/etc/ssh/sshd_config.d"
SSHD_DROPIN="$SSHD_D/10-nusantara-shield.conf"
UNIT="$AKAR/etc/systemd/system/nusantara-shield-pengerasan.service"
DIR="$(cd "$(dirname "$0")" && pwd)"
ada_systemd() { [ -z "$AKAR" ] && [ -d /run/systemd/system ]; }
"""

_TERAPKAN_SH = _KEPALA_SH + """BATAS_DETIK="${NS_BATAS_KONFIRMASI:-300}"
[ "$(id -u)" -eq 0 ] || { echo "Jalankan sebagai root: sudo bash terapkan.sh" >&2; exit 2; }
command -v nft >/dev/null || { echo "nftables (nft) tidak ada: sudo apt install nftables" >&2; exit 2; }
cd "$DIR"
sha256sum -c --quiet SHA256SUMS || { echo "Isi paket berubah (SHA256SUMS tidak cocok). Tidak ada yang diubah." >&2; exit 3; }
nft -c -f aturan.nft || { echo "Aturan ditolak nft. Tidak ada yang diubah." >&2; exit 4; }
install -d -m 0700 "$SIMPAN"
install -m 0700 batalkan.sh "$SIMPAN/batalkan.sh"
install -m 0600 aturan.nft "$SIMPAN/aturan.nft"
rm -f "$SIMPAN/dikonfirmasi"
pulihkan_ssh() { :; }
@@SSH_TERAPKAN@@
if nft list table inet "$TABEL" >/dev/null 2>&1; then nft delete table inet "$TABEL"; fi
if ! nft -f aturan.nft; then
	pulihkan_ssh
	echo "✖ Aturan gagal dimuat: semua perubahan dikembalikan." >&2
	exit 4
fi
echo "✔ Aturan nftables terpasang (hanya tabel inet $TABEL)."
if [ -n "${MUAT_ULANG_SSH:-}" ] && ada_systemd; then systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true; fi
if ada_systemd && command -v systemd-run >/dev/null; then
	systemctl stop "ns-batal-$PAKET.timer" >/dev/null 2>&1 || true
	systemd-run --quiet --unit "ns-batal-$PAKET" --on-active="${BATAS_DETIK}s" /bin/bash "$SIMPAN/batalkan.sh" --otomatis
else
	nohup bash -c "sleep $BATAS_DETIK; [ -f '$SIMPAN/dikonfirmasi' ] || bash '$SIMPAN/batalkan.sh' --otomatis" >/dev/null 2>&1 &
fi
echo "⏳ BATAL OTOMATIS dalam $BATAS_DETIK detik. Pastikan layanan dan akses admin masih normal, lalu jalankan:"
echo "   sudo bash konfirmasi.sh"
"""

_SSH_TERAPKAN = """if command -v sshd >/dev/null; then
	install -d -m 0755 "$SSHD_D"
	rm -f "$SIMPAN/sshd-lama.conf"
	if [ -f "$SSHD_DROPIN" ]; then cp -p "$SSHD_DROPIN" "$SIMPAN/sshd-lama.conf"; fi
	pulihkan_ssh() {
		if [ -f "$SIMPAN/sshd-lama.conf" ]; then cp -p "$SIMPAN/sshd-lama.conf" "$SSHD_DROPIN"; else rm -f "$SSHD_DROPIN"; fi
	}
	install -m 0644 sshd-nusantara-shield.conf "$SSHD_DROPIN"
	if ! sshd -t ${NS_SSHD_CONFIG:+-f "$NS_SSHD_CONFIG"}; then
		pulihkan_ssh
		echo "✖ Konfigurasi SSH ditolak sshd -t: tidak ada yang diubah." >&2
		exit 5
	fi
	MUAT_ULANG_SSH=1
	echo "✔ SSH: PermitRootLogin no, MaxAuthTries 3, LoginGraceTime 30, X11Forwarding no."
else
	echo "! sshd tidak ditemukan di mesin ini: bagian SSH dilewati." >&2
fi"""

_KONFIRMASI_SH = _KEPALA_SH + """[ "$(id -u)" -eq 0 ] || { echo "Jalankan sebagai root: sudo bash konfirmasi.sh" >&2; exit 2; }
[ -f "$SIMPAN/aturan.nft" ] || { echo "Paket $PAKET belum diterapkan (jalankan terapkan.sh dulu)." >&2; exit 2; }
TERPASANG="$(nft list table inet "$TABEL" 2>/dev/null || true)"
grep -q "nusantara-shield $PAKET" <<<"$TERPASANG" \\
	|| { echo "Aturan paket $PAKET tidak terpasang lagi (mungkin sudah batal otomatis). Jalankan terapkan.sh." >&2; exit 3; }
touch "$SIMPAN/dikonfirmasi"
if ada_systemd; then systemctl stop "ns-batal-$PAKET.timer" >/dev/null 2>&1 || true; fi
install -d -m 0755 "$TETAP"
install -m 0644 "$SIMPAN/aturan.nft" "$TETAP/aturan.nft"
install -d -m 0755 "$(dirname "$UNIT")"
cat > "$UNIT" <<'UNIT'
[Unit]
Description=Nusantara Shield - aturan pengerasan aset (nftables, tabel inet nusantara_shield)
After=nftables.service network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=-/usr/sbin/nft delete table inet nusantara_shield
ExecStart=/usr/sbin/nft -f /etc/nusantara-shield-pengerasan/aturan.nft
[Install]
WantedBy=multi-user.target
UNIT
if ada_systemd; then systemctl daemon-reload && systemctl enable --quiet nusantara-shield-pengerasan.service; fi
echo "✔ Dikonfirmasi: batal otomatis dihentikan, aturan dimuat ulang setiap boot."
echo "  Berikutnya: sudo bash periksa.sh > laporan-$PAKET.json, lalu unggah laporan itu di dasbor."
"""

_BATALKAN_SH = _KEPALA_SH + """[ "$(id -u)" -eq 0 ] || { echo "Jalankan sebagai root: sudo bash batalkan.sh" >&2; exit 2; }
TERPASANG="$(nft list table inet "$TABEL" 2>/dev/null || true)"
if grep -q "nusantara-shield $PAKET" <<<"$TERPASANG"; then nft delete table inet "$TABEL"; fi
if [ -f "$SSHD_DROPIN" ] && grep -q "$PAKET" "$SSHD_DROPIN"; then
	if [ -f "$SIMPAN/sshd-lama.conf" ]; then cp -p "$SIMPAN/sshd-lama.conf" "$SSHD_DROPIN"; else rm -f "$SSHD_DROPIN"; fi
	if ada_systemd; then systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true; fi
fi
if [ -f "$TETAP/aturan.nft" ] && grep -q "nusantara-shield $PAKET" "$TETAP/aturan.nft"; then
	rm -f "$TETAP/aturan.nft"
	if ada_systemd; then systemctl disable --quiet nusantara-shield-pengerasan.service 2>/dev/null || true; fi
	rm -f "$UNIT"
fi
if ada_systemd; then systemctl stop "ns-batal-$PAKET.timer" >/dev/null 2>&1 || true; fi
rm -f "$SIMPAN/dikonfirmasi"
if [ "${1:-}" = "--otomatis" ]; then
	echo "$(date -u +%FT%TZ) batal otomatis: tidak dikonfirmasi" >> "$SIMPAN/riwayat.log"
else
	echo "✔ Paket $PAKET dibatalkan: keadaan dikembalikan seperti sebelum terapkan.sh."
fi
"""

_PERIKSA_SH = _KEPALA_SH + """[ "$(id -u)" -eq 0 ] || { echo "Jalankan sebagai root: sudo bash periksa.sh" >&2; exit 2; }
HOST="$(hostname 2>/dev/null | tr -cd 'A-Za-z0-9.-' | cut -c1-63)"
ATURAN="$(nft list table inet "$TABEL" 2>/dev/null || true)"
hasil=()
cek() { # id lulus(0/1)
	if [ "$2" -eq 1 ]; then hasil+=("{\\"id\\": \\"$1\\", \\"lulus\\": true}"); else hasil+=("{\\"id\\": \\"$1\\", \\"lulus\\": false}"); fi
}
ya() { if "$@"; then echo 1; else echo 0; fi; }
cek tabel "$(ya grep -q "nusantara-shield $PAKET" <<<"$ATURAN")"
@@CEK_SH@@
gabung="$(IFS=,; echo "${hasil[*]}")"
printf '{"jenis": "%s", "paket": "%s", "nonce": "%s", "aset": "%s", "host": "%s", "waktu": "%s", "cek": [%s]}\\n' \\
	"@@JENIS@@" "$PAKET" "@@NONCE@@" "@@ASET@@" "$HOST" "$(date -u +%FT%TZ)" "$gabung"
"""

_CEK_PERMANEN = """permanen=0
if [ -f "$SIMPAN/dikonfirmasi" ] && [ -f "$TETAP/aturan.nft" ] && cmp -s "$TETAP/aturan.nft" "$DIR/aturan.nft"; then
	if ada_systemd; then [ "$(systemctl is-enabled nusantara-shield-pengerasan.service 2>/dev/null)" = "enabled" ] && permanen=1
	else permanen=1; fi
fi
cek permanen "$permanen\""""

_CEK_SSH = """EFEKTIF="$(sshd -T ${NS_SSHD_CONFIG:+-f "$NS_SSHD_CONFIG"} 2>/dev/null || true)"
cek sshd_root "$(ya grep -qix 'permitrootlogin no' <<<"$EFEKTIF")"
cek sshd_coba "$(ya grep -qix 'maxauthtries 3' <<<"$EFEKTIF")\""""

_SSHD_CONF = """# Nusantara Shield — paket @@PAKET@@. Dipasang terapkan.sh, dicabut batalkan.sh.
# Nama berawalan 10- supaya dibaca lebih dulu dari berkas lain di sshd_config.d (nilai pertama yang berlaku).
PermitRootLogin no
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
"""

# --- Windows (PowerShell). BELUM DIUJI di Windows sungguhan; ditulis menurut dokumentasi modul NetSecurity,
# SmbShare, dan ScheduledTasks. Ditandai jelas di BACA-SAYA dan di dasbor. ---------------------------------------
_KEPALA_PS = """# Nusantara Shield — paket pengerasan @@PAKET@@ untuk @@NAMA@@ (@@IP@@, port @@PORT@@). Lihat BACA-SAYA.txt.
# CATATAN: skrip Windows ini BELUM DIUJI di Windows sungguhan. Uji dulu di mesin latihan.
$ErrorActionPreference = "Stop"
$Paket = "@@PAKET@@"
$Port = @@PORT@@
$Izin = @(@@IZIN_PS@@)
$Grup = "Nusantara Shield $Paket"
$Simpan = Join-Path $env:ProgramData "NusantaraShield\\$Paket"
"""

_TERAPKAN_PS = "#Requires -RunAsAdministrator\n" + _KEPALA_PS + """Set-Location $PSScriptRoot
foreach ($baris in Get-Content SHA256SUMS) {
  $h, $n = $baris -split '\\s+', 2
  $n = $n.TrimStart('*')
  if ((Get-FileHash -Algorithm SHA256 $n).Hash.ToLower() -ne $h) { throw "Isi paket berubah: $n. Tidak ada yang diubah." }
}
New-Item -ItemType Directory -Force -Path $Simpan | Out-Null
Copy-Item batalkan.ps1 (Join-Path $Simpan "batalkan.ps1") -Force
$asli = Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow |
  Where-Object { (($_ | Get-NetFirewallPortFilter).LocalPort) -contains "$Port" }
$asli | ForEach-Object { $_.Name } | Set-Content (Join-Path $Simpan "aturan-asli.txt")
New-NetFirewallRule -DisplayName "$Grup izin port $Port" -Group $Grup -Direction Inbound -Protocol TCP `
  -LocalPort $Port -RemoteAddress $Izin -Action Allow | Out-Null
$asli | Disable-NetFirewallRule
@@PS_TERAPKAN@@
$picu = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5)
$aksi = New-ScheduledTaskAction -Execute "powershell.exe" `
  -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Simpan 'batalkan.ps1')`" -Otomatis"
Register-ScheduledTask -TaskName "NS-batal-$Paket" -Trigger $picu -Action $aksi -User "SYSTEM" -Force | Out-Null
Write-Host "BATAL OTOMATIS dalam 5 menit. Bila layanan dan akses admin normal, jalankan: .\\konfirmasi.ps1"
"""

_KONFIRMASI_PS = "#Requires -RunAsAdministrator\n" + _KEPALA_PS + """Unregister-ScheduledTask -TaskName "NS-batal-$Paket" -Confirm:$false -ErrorAction SilentlyContinue
New-Item -ItemType File -Force -Path (Join-Path $Simpan "dikonfirmasi") | Out-Null
Write-Host "Dikonfirmasi. Berikutnya: .\\periksa.ps1 > laporan-$Paket.json, lalu unggah laporan itu di dasbor."
"""

_BATALKAN_PS = "#Requires -RunAsAdministrator\nparam([switch]$Otomatis)\n" + _KEPALA_PS + """Get-NetFirewallRule -Group $Grup -ErrorAction SilentlyContinue | Remove-NetFirewallRule
$daftar = Join-Path $Simpan "aturan-asli.txt"
if (Test-Path $daftar) { Get-Content $daftar | ForEach-Object { Enable-NetFirewallRule -Name $_ } }
@@PS_BATALKAN@@
Unregister-ScheduledTask -TaskName "NS-batal-$Paket" -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item (Join-Path $Simpan "dikonfirmasi") -ErrorAction SilentlyContinue
Write-Host "Paket $Paket dibatalkan."
"""

_PERIKSA_PS = "#Requires -RunAsAdministrator\n" + _KEPALA_PS + """$cek = @()
$aturan = Get-NetFirewallRule -Group $Grup -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq "True" }
$terbuka = Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow |
  Where-Object { $_.Group -ne $Grup -and (($_ | Get-NetFirewallPortFilter).LocalPort) -contains "$Port" }
$cek += @{ id = "aturan_port"; lulus = [bool]($aturan -and -not $terbuka -and (Test-Path (Join-Path $Simpan "dikonfirmasi"))) }
@@PS_CEK@@
@{ jenis = "@@JENIS@@"; paket = $Paket; nonce = "@@NONCE@@"; aset = "@@ASET@@"; host = $env:COMPUTERNAME;
   waktu = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); cek = $cek } | ConvertTo-Json -Depth 4 -Compress
"""

_PS = {
    "smb": ("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\nWrite-Host \"SMBv1 dimatikan.\"",
            "# SMBv1 sengaja TIDAK dinyalakan kembali (protokol usang, sasaran WannaCry).",
            '$cek += @{ id = "smb1_mati"; lulus = -not (Get-SmbServerConfiguration).EnableSMB1Protocol }'),
    "rdp": ("$rdp = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp'\n"
            "(Get-ItemProperty $rdp).UserAuthentication | Set-Content (Join-Path $Simpan 'nla-asli.txt')\n"
            "Set-ItemProperty $rdp -Name UserAuthentication -Value 1\nWrite-Host \"NLA wajib untuk RDP.\"",
            "$rdp = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp'\n"
            "$f = Join-Path $Simpan 'nla-asli.txt'\n"
            "if (Test-Path $f) { Set-ItemProperty $rdp -Name UserAuthentication -Value ([int](Get-Content $f)) }",
            "$rdp = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp'\n"
            '$cek += @{ id = "nla_aktif"; lulus = ((Get-ItemProperty $rdp).UserAuthentication -eq 1) }'),
}

# --- OT: tidak ada skrip untuk pengendali. Yang diperiksa hanya apakah jalurnya tertutup dari jaringan kantor. ---
_PERIKSA_JALUR_SH = """#!/bin/bash
# Nusantara Shield — periksa jalur @@PAKET@@: jalankan dari komputer di JARINGAN KANTOR (bukan zona kendali).
# Tidak mengirim perintah Modbus apa pun: hanya mencoba membuka sambungan TCP lalu menutupnya.
set -uo pipefail
HOST="$(hostname 2>/dev/null | tr -cd 'A-Za-z0-9.-' | cut -c1-63)"
if timeout 3 bash -c 'exec 3<>/dev/tcp/@@IP@@/@@PORT@@' 2>/dev/null; then lulus=false; else lulus=true; fi
printf '{"jenis": "%s", "paket": "%s", "nonce": "%s", "aset": "%s", "host": "%s", "waktu": "%s", "cek": [{"id": "jalur_tertutup", "lulus": %s}]}\\n' \\
	"@@JENIS@@" "@@PAKET@@" "@@NONCE@@" "@@ASET@@" "$HOST" "$(date -u +%FT%TZ)" "$lulus"
"""

_ATURAN_GERBANG = """# Nusantara Shield — usulan aturan GERBANG untuk paket @@PAKET@@ (@@NAMA@@ @@IP@@:@@PORT@@).
# Dipasang oleh admin jaringan DI GERBANG/FIREWALL, bukan di pengendali. Pengendali OT tidak pernah diubah.
# Uji dulu: nft -c -f aturan-gerbang.nft. Contoh ini memakai hook forward (lalu lintas yang melewati gerbang).
table inet nusantara_shield_gerbang {
	comment "nusantara-shield @@PAKET@@ jalur OT"
@@SET_KENDALI@@	chain teruskan {
		type filter hook forward priority -10; policy accept;
		ip daddr @@IP@@ tcp dport @@PORT@@ @@SYARAT_KENDALI@@counter drop comment "jalur kantor ke kendali ditutup"
	}
}
"""


def _aturan_nft(paket: str, aset: dict, profil: str, v4: list[str], v6: list[str], ioc: list[str]) -> str:
    port = _port(aset["port"])
    baris = [f"table inet nusantara_shield {{", f'\tcomment "nusantara-shield {paket} aset {aset["id"]}"']
    if v4:
        baris.append(f"\tset izin4 {{ type ipv4_addr; flags interval; elements = {{ {', '.join(v4)} }} }}")
    if v6:
        baris.append(f"\tset izin6 {{ type ipv6_addr; flags interval; elements = {{ {', '.join(v6)} }} }}")
    if profil == "dmz":
        baris.append(f"\tset blokir4 {{ type ipv4_addr; flags interval; elements = {{ {', '.join(ioc)} }} }}")
        baris.append("\tset batas4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1m; }")
    baris += ["\tchain masuk {", "\t\ttype filter hook input priority -10; policy accept;", '\t\tiif "lo" accept']
    cocok = "meta l4proto { tcp, udp } th dport" if profil == "internal_udp" else "tcp dport"
    if profil == "dmz":
        baris.append('\t\tip saddr @blokir4 counter drop comment "IOC dari kabar ancaman"')
        baris.append(f"\t\ttcp dport {port} ct state new add @batas4 {{ ip saddr limit rate over 30/second burst 60 packets }}"
                     ' counter drop comment "batas laju koneksi baru per alamat"')
    else:
        baris.append(f"\t\t{cocok} {port} ip saddr != @izin4 counter drop comment \"hanya jaringan internal\""
                     if v4 else f"\t\tmeta nfproto ipv4 {cocok} {port} counter drop")
        baris.append(f"\t\t{cocok} {port} ip6 saddr != @izin6 counter drop comment \"hanya jaringan internal\""
                     if v6 else f"\t\tmeta nfproto ipv6 {cocok} {port} counter drop")
    baris += ["\t}", "}", ""]
    return "\n".join(baris)


def _ganti(teks: str, nilai: dict[str, str]) -> str:
    for k, v in nilai.items():
        teks = teks.replace(f"@@{k}@@", v)
    if "@@" in teks:
        raise RuntimeError("templat belum lengkap")
    return teks


class ManajerPengerasan:
    """Paket per aset. Status: DIRENCANAKAN, TERLAPOR, TERLAPOR_SIMULASI, KEDALUWARSA, GAGAL, DIBATALKAN."""

    def __init__(self, berkas: Path | None = None, jam=time.time) -> None:
        self.paket: dict[str, dict] = {}            # nomor paket → rekam (tanpa isi berkas)
        self._berkas: dict[str, bytes] = {}         # nomor paket → zip (dibuat sekali, tidak berubah)
        self._jalur = berkas
        self._jam = jam
        self.galat: str | None = None
        if berkas is not None:
            self._muat()

    @classmethod
    def dari_lingkungan(cls) -> "ManajerPengerasan":
        """NS_PENGERASAN_FILE; bila tidak diatur tetapi log posko disimpan (NS_AUDIT_KEY), pengerasan.json di
        sebelah buku rantai bukti. Tanpa keduanya: memori saja (mode demo)."""
        jalur = os.getenv("NS_PENGERASAN_FILE")
        if not jalur and os.getenv("NS_AUDIT_KEY"):
            jalur = str(Path(os.getenv("NS_BUKTI_FILE") or "data/rantai_bukti.jsonl").parent / "pengerasan.json")
        return cls(Path(jalur) if jalur else None)

    # -- penyimpanan -------------------------------------------------------------------------------------------
    def _muat(self) -> None:
        try:
            data = json.loads(self._jalur.read_text("utf-8"))
        except FileNotFoundError:
            return
        except (OSError, ValueError) as e:
            self.galat = f"berkas pengerasan tidak terbaca: {e}"
            return
        for nomor, rekam in (data.get("paket") or {}).items():
            z = (data.get("zip") or {}).get(nomor)
            if not _ID.match(nomor) or not isinstance(rekam, dict) or not z:
                continue
            isi = base64.b64decode(z)
            if hashlib.sha256(isi).hexdigest() != rekam.get("sha256_paket"):
                continue                                      # zip tidak cocok dengan sidik jarinya: abaikan
            self.paket[nomor], self._berkas[nomor] = rekam, isi

    def _simpan(self) -> None:
        if self._jalur is None:
            return
        isi = json.dumps({"paket": self.paket,
                          "zip": {n: base64.b64encode(z).decode() for n, z in self._berkas.items()}},
                         ensure_ascii=False).encode()
        self._jalur.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._jalur.with_name(f".{self._jalur.name}.{secrets.token_hex(4)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(isi)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self._jalur)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    # -- masa berlaku ------------------------------------------------------------------------------------------
    def _segarkan(self, p: dict) -> dict:
        """TERLAPOR yang melewati masa berlaku menjadi KEDALUWARSA (laporan mandiri harus diperbarui berkala)."""
        if p["status"] == "TERLAPOR" and self._jam() - p.get("_diterima_t", 0) > MASA_LAPORAN_DETIK:
            p["status"] = "KEDALUWARSA"
            self._simpan()
        return p

    # -- buat --------------------------------------------------------------------------------------------------
    def buat(self, nomor: str, aset: dict, oleh: str, ioc: list[str]) -> dict:
        if aset["id"] not in PROFIL:
            raise ValueError("Aset ini tidak punya profil pengerasan")
        if not _ID.match(nomor):
            raise ValueError("nomor paket tidak sah")
        aktif = self.aktif(aset["id"])
        if aktif and aktif["status"] in AKTIF:
            raise ValueError(f"Aset ini sudah punya paket {aktif['nomor']} ({aktif['status']})")
        sama = [q for q in self.paket.values() if q["ip"] == _alamat(aset["ip"]) and q["aset"] != aset["id"]
                and self._segarkan(q)["status"] in AKTIF]
        if sama:     # satu host = satu tabel nftables Nusantara Shield; paket kedua akan menimpa yang pertama
            raise ValueError(f"Alamat {aset['ip']} sudah punya paket aktif {sama[-1]['nomor']}; batalkan dulu")
        platform, profil = PROFIL[aset["id"]]
        v4, v6 = sumber_izin()
        ioc = [_alamat(x) for x in ioc] or ["192.0.2.255"]
        nonce = secrets.token_hex(16)
        waktu = datetime.now(timezone.utc).isoformat(timespec="seconds")
        nilai = {"PAKET": nomor, "NAMA": re.sub(r"[^A-Za-z0-9 /().-]", "", aset["nama"]), "IP": _alamat(aset["ip"]),
                 "PORT": str(_port(aset["port"])), "WAKTU": waktu, "OLEH": re.sub(r"[^A-Za-z0-9._-]", "", oleh),
                 "NONCE": nonce, "JENIS": JENIS_LAPORAN, "ASET": aset["id"]}
        berkas: dict[str, tuple[bytes, int]] = {}
        if platform == "linux":
            cek_sh = [_CEK_PERMANEN]
            if profil == "dmz":
                cek_sh.insert(0, 'cek aturan_ioc "$(ya grep -q "@blokir4" <<<"$ATURAN")"\n'
                                 f'cek aturan_batas "$(ya grep -q "dport {nilai["PORT"]} ct state new add @batas4" <<<"$ATURAN")"')
            else:
                cek_sh.insert(0, f'cek aturan_port "$(ya grep -q "dport {nilai["PORT"]} ip6\\{{0,1\\}} saddr != @izin" '
                                 '<<<"$ATURAN")"')
            if profil == "ssh":
                cek_sh.append(_CEK_SSH)
            sh = {**nilai, "SSH_TERAPKAN": _SSH_TERAPKAN if profil == "ssh" else "", "CEK_SH": "\n".join(cek_sh)}
            berkas["aturan.nft"] = (_aturan_nft(nomor, aset, profil, v4, v6, ioc).encode(), 0o644)
            for nama, t in (("terapkan.sh", _TERAPKAN_SH), ("konfirmasi.sh", _KONFIRMASI_SH),
                            ("batalkan.sh", _BATALKAN_SH), ("periksa.sh", _PERIKSA_SH)):
                berkas[nama] = (_ganti(t, sh).encode(), 0o755)
            if profil == "ssh":
                berkas["sshd-nusantara-shield.conf"] = (_ganti(_SSHD_CONF, nilai).encode(), 0o644)
        elif platform == "windows":
            terapkan, batalkan, cek = _PS[profil]
            ps = {**nilai, "IZIN_PS": ", ".join(f'"{x}"' for x in v4 + v6), "PS_TERAPKAN": terapkan,
                  "PS_BATALKAN": batalkan, "PS_CEK": cek}
            for nama, t in (("terapkan.ps1", _TERAPKAN_PS), ("konfirmasi.ps1", _KONFIRMASI_PS),
                            ("batalkan.ps1", _BATALKAN_PS), ("periksa.ps1", _PERIKSA_PS)):
                berkas[nama] = (_ganti(t, ps).replace("\n", "\r\n").encode("utf-8-sig"), 0o644)
        else:
            kendali = [x for x in (os.getenv("NS_PERKETAT_KENDALI") or "").split(",") if x.strip()]
            kendali = [str(ipaddress.ip_network(x.strip(), strict=False)) for x in kendali]
            ot = {**nilai,
                  "SET_KENDALI": (f"\tset izin_kendali {{ type ipv4_addr; flags interval; elements = {{ "
                                  f"{', '.join(kendali)} }} }}\n") if kendali else "",
                  "SYARAT_KENDALI": "ip saddr != @izin_kendali " if kendali else ""}
            berkas["aturan-gerbang.nft"] = (_ganti(_ATURAN_GERBANG, ot).encode(), 0o644)
            berkas["periksa-jalur.sh"] = (_ganti(_PERIKSA_JALUR_SH, nilai).encode(), 0o755)
        berkas["BACA-SAYA.txt"] = (self._baca_saya(nilai, platform, profil, v4 + v6).encode(), 0o644)
        sums = "".join(f"{hashlib.sha256(isi).hexdigest()}  {n}\n" for n, (isi, _m) in sorted(berkas.items())
                       if n != "BACA-SAYA.txt")
        berkas["SHA256SUMS"] = (sums.encode(), 0o644)
        zip_ = self._zip(f"{nomor}-{aset['id']}", berkas)
        rekam = {"nomor": nomor, "aset": aset["id"], "nama_aset": aset["nama"], "ip": nilai["IP"],
                 "port": int(nilai["PORT"]), "platform": platform, "profil": profil, "status": "DIRENCANAKAN",
                 "dibuat": waktu, "oleh": oleh, "sha256_paket": hashlib.sha256(zip_).hexdigest(),
                 "cek": [{"id": i, "ket": k, "lulus": None} for i, k in CEK[profil]],
                 "diuji_nyata": platform != "windows", "_nonce": nonce}
        self.paket[nomor] = rekam
        self._berkas[nomor] = zip_
        self._simpan()
        return self.publik(rekam)

    @staticmethod
    def _zip(folder: str, berkas: dict[str, tuple[bytes, int]]) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for nama, (isi, mode) in sorted(berkas.items()):
                info = zipfile.ZipInfo(f"{folder}/{nama}", date_time=(2026, 1, 1, 0, 0, 0))
                info.external_attr = (0o100000 | mode) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(info, isi)
        return buf.getvalue()

    @staticmethod
    def _baca_saya(n: dict, platform: str, profil: str, izin: list[str]) -> str:
        kepala = (f"PAKET PENGERASAN {n['PAKET']} — {n['NAMA']} ({n['IP']}, port {n['PORT']})\n"
                  f"Dibuat {n['WAKTU']} oleh akun {n['OLEH']}. Sumber yang diizinkan: {', '.join(izin)}\n\n")
        if platform == "linux":
            return kepala + (
                "Jalankan DI ASET ITU SENDIRI (Ubuntu/Debian dengan nftables), sebagai root:\n"
                "  1. sudo bash terapkan.sh     → memeriksa SHA256SUMS, menguji aturan (nft -c), lalu memasang.\n"
                "                                 BATAL OTOMATIS dalam 5 menit bila tidak dikonfirmasi.\n"
                "  2. Pastikan layanan dan akses admin masih normal.\n"
                "  3. sudo bash konfirmasi.sh   → menghentikan batal otomatis, aturan dimuat ulang saat boot.\n"
                "  4. sudo bash periksa.sh > laporan.json   → unggah laporan.json di dasbor (Unggah laporan).\n"
                "  Kapan saja: sudo bash batalkan.sh → mengembalikan keadaan semula.\n\n"
                "Yang diubah: hanya tabel nftables `inet nusantara_shield`"
                + (" dan berkas /etc/ssh/sshd_config.d/10-nusantara-shield.conf (diuji sshd -t)" if profil == "ssh"
                   else "") + ".\nAturan lain di server tidak disentuh.\n")
        if platform == "windows":
            return kepala + (
                "PERHATIAN: skrip Windows ini BELUM DIUJI di Windows sungguhan. Uji dulu di mesin latihan.\n"
                "Jalankan di PowerShell sebagai Administrator, dari konsol atau dari alamat yang diizinkan:\n"
                "  1. .\\terapkan.ps1   → BATAL OTOMATIS dalam 5 menit (Task Scheduler) bila tidak dikonfirmasi.\n"
                "  2. .\\konfirmasi.ps1\n"
                "  3. .\\periksa.ps1 > laporan.json   → unggah di dasbor.\n"
                "  Kapan saja: .\\batalkan.ps1\n")
        return kepala + (
            "ASET OT: Nusantara Shield TIDAK PERNAH mengubah pengendali. Yang dibatasi hanya jalur jaringan ke sana.\n"
            "  1. Admin jaringan memasang aturan-gerbang.nft (atau padanannya) DI GERBANG/FIREWALL.\n"
            "  2. Dari komputer di JARINGAN KANTOR: bash periksa-jalur.sh > laporan.json\n"
            "     (hanya mencoba membuka sambungan TCP; tidak mengirim perintah Modbus apa pun).\n"
            "  3. Unggah laporan.json di dasbor.\n")

    # -- laporan -----------------------------------------------------------------------------------------------
    def terima_laporan(self, nomor: str, teks: str, oleh: str = "") -> dict:
        """Validasi laporan periksa. ValueError dengan alasan bila ditolak; GAGAL bila ada cek yang tidak lulus.
        KEDALUWARSA boleh dilapor ulang (periksa berkala) dengan kode paket yang sama."""
        p = self.paket.get(nomor)
        if not p:
            raise KeyError(nomor)
        self._segarkan(p)
        if p["status"] not in ("DIRENCANAKAN", "GAGAL", "KEDALUWARSA"):
            raise ValueError(f"Paket {nomor} berstatus {p['status']}; laporan tidak diterima")
        if len(teks.encode()) > BATAS_LAPORAN:
            raise ValueError("Laporan terlalu besar")
        try:
            lap = json.loads(teks)
        except ValueError as e:
            raise ValueError("Laporan bukan JSON keluaran periksa") from e
        if not isinstance(lap, dict) or lap.get("jenis") != JENIS_LAPORAN:
            raise ValueError("Laporan bukan keluaran skrip periksa Nusantara Shield")
        if lap.get("paket") != nomor or lap.get("aset") != p["aset"]:
            raise ValueError("Laporan ini untuk paket atau aset lain")
        if not isinstance(lap.get("nonce"), str) or not hmac.compare_digest(lap["nonce"], p["_nonce"]):
            raise ValueError("Kode paket di laporan tidak cocok: laporan tidak berasal dari paket ini")
        cek = lap.get("cek")
        if not isinstance(cek, list) or not all(isinstance(c, dict) and isinstance(c.get("id"), str)
                                                and isinstance(c.get("lulus"), bool) for c in cek):
            raise ValueError("Daftar cek di laporan rusak")
        hasil = {c["id"]: c["lulus"] for c in cek}
        wajib = [i for i, _k in CEK[p["profil"]]]
        if sorted(hasil) != sorted(wajib):
            raise ValueError("Daftar cek tidak lengkap atau berbeda dari paket")
        for c in p["cek"]:
            c["lulus"] = hasil[c["id"]]
        p["host"] = re.sub(r"[^A-Za-z0-9.-]", "", str(lap.get("host", "")))[:63]
        p["waktu_periksa"] = re.sub(r"[^0-9TZ:.-]", "", str(lap.get("waktu", "")))[:25]
        p["sha256_laporan"] = hashlib.sha256(teks.encode()).hexdigest()
        p["status"] = "TERLAPOR" if all(hasil.values()) else "GAGAL"
        p["diunggah_oleh"] = re.sub(r"[^a-z0-9_]", "", oleh)[:20]
        p["_diterima_t"] = self._jam()
        p["diterima"] = datetime.fromtimestamp(p["_diterima_t"], timezone.utc).isoformat(timespec="seconds")
        p["berlaku_sampai"] = (datetime.fromtimestamp(p["_diterima_t"], timezone.utc)
                               + timedelta(seconds=MASA_LAPORAN_DETIK)).isoformat(timespec="seconds")
        self._simpan()
        return self.publik(p)

    def simulasikan(self, nomor: str) -> dict:
        p = self.paket.get(nomor)
        if not p:
            raise KeyError(nomor)
        if p["status"] != "DIRENCANAKAN":
            raise ValueError(f"Paket {nomor} berstatus {p['status']}")
        p["status"] = "TERLAPOR_SIMULASI"
        for c in p["cek"]:
            c["lulus"] = None
        self._simpan()
        return self.publik(p)

    def batalkan(self, nomor: str) -> dict:
        p = self.paket.get(nomor)
        if not p:
            raise KeyError(nomor)
        if p["status"] == "DIBATALKAN":
            raise ValueError(f"Paket {nomor} sudah dibatalkan")
        p["status"] = "DIBATALKAN"
        self._simpan()
        return self.publik(p)

    # -- baca --------------------------------------------------------------------------------------------------
    def aktif(self, aset_id: str) -> dict | None:
        """Paket terbaru untuk aset ini (apa pun statusnya)."""
        calon = [p for p in self.paket.values() if p["aset"] == aset_id]
        return self._segarkan(calon[-1]) if calon else None

    def berlaku(self, aset_id: str) -> bool:
        """Bobot paparan aset dikurangi? Ya hanya bila laporan terbarunya lulus dan belum kedaluwarsa."""
        p = self.aktif(aset_id)
        return bool(p) and p["status"] in ("TERLAPOR", "TERLAPOR_SIMULASI")

    def zip(self, nomor: str) -> bytes:
        if nomor not in self._berkas:
            raise KeyError(nomor)
        return self._berkas[nomor]

    def buang_simulasi(self) -> None:
        """Reset latihan: paket simulasi dan rencana yang belum diterapkan dibuang; yang dilaporkan dari aset nyata
        (TERLAPOR, KEDALUWARSA) tetap."""
        for n in [n for n, p in self.paket.items() if p["status"] not in ("TERLAPOR", "KEDALUWARSA")]:
            self.paket.pop(n)
            self._berkas.pop(n, None)
        self._simpan()

    @staticmethod
    def publik(p: dict) -> dict:
        return {k: v for k, v in p.items() if not k.startswith("_")}

    def ringkasan(self) -> dict[str, dict]:
        return {p["aset"]: self.publik(self._segarkan(p)) for p in self.paket.values()}
