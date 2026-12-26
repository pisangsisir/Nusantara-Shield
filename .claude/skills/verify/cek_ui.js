#!/usr/bin/env node
// Cek ujung-ke-ujung lewat tampilan asli: masuk, picu latihan insiden, tahan tombol isolasi,
// lalu pastikan bukti tersegel. Server dinyalakan di folder sementara (data/ asli tidak tersentuh)
// dan dimatikan lagi di akhir. Pemakaian, dari akar repo:
//   node .claude/skills/verify/cek_ui.js [folder-tangkapan-layar]
const { spawn } = require('child_process');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const { chromium } = require('playwright');

const AKAR = path.resolve(__dirname, '../../..');
const PY = process.env.PYTHON || path.join(AKAR, '.venv', 'bin', 'python');
const KELUAR = path.resolve(process.argv[2] || fs.mkdtempSync(path.join(os.tmpdir(), 'ns-ui-')));
const SANDI = 'sandi-operator-verify-1';

const tidur = (ms) => new Promise((r) => setTimeout(r, ms));
const portBebas = () => new Promise((ok) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => ok(port)); });
});

(async () => {
  fs.mkdirSync(KELUAR, { recursive: true });
  const port = await portBebas();
  const alamat = `http://127.0.0.1:${port}`;
  const kerja = fs.mkdtempSync(path.join(os.tmpdir(), 'ns-kerja-'));
  // NS_* dari shell dibuang supaya latihan tidak pernah menulis ke log, bukti, atau akun asli.
  const bersih = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('NS_')));
  const env = { ...bersih, NS_OPERATOR_PASSWORD: SANDI, NS_VIEWER_PASSWORD: 'sandi-pengamat-verify-1',
    NS_ALLOWED_ORIGINS: alamat };
  const server = spawn(PY, ['-m', 'uvicorn', 'app.main:app', '--app-dir', AKAR, '--host', '127.0.0.1',
    '--port', String(port), '--no-access-log', '--no-server-header'], { cwd: kerja, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let logServer = '';
  server.stdout.on('data', (d) => { logServer += d; });
  server.stderr.on('data', (d) => { logServer += d; });
  server.on('error', (e) => { logServer += String(e); });

  let peramban;
  const galat = [];
  try {
    let siap = false;
    for (let i = 0; i < 120 && !siap && server.exitCode === null; i++) {
      await tidur(500);
      siap = await fetch(`${alamat}/api/health`).then((r) => r.ok).catch(() => false);
    }
    if (!siap) throw new Error('server tidak siap dalam 60 detik');

    peramban = await chromium.launch();
    const hal = await peramban.newPage({ viewport: { width: 1440, height: 900 } });
    hal.on('pageerror', (e) => galat.push(`pageerror: ${e.message}`));
    hal.on('console', (m) => { if (m.type() === 'error') galat.push(`console: ${m.text()}`); });
    hal.on('request', (r) => { if (!r.url().startsWith(alamat) && !r.url().startsWith('data:')) galat.push(`keluar jaringan: ${r.url()}`); });

    const t0 = Date.now();
    await hal.goto(`${alamat}/`);
    const msMuat = Date.now() - t0;
    await hal.fill('#login-nama', 'operator');
    await hal.fill('#login-sandi', SANDI);
    const t1 = Date.now();
    await hal.click('#tombol-masuk');
    await hal.waitForSelector('#aplikasi', { state: 'visible', timeout: 15000 });
    const msMasuk = Date.now() - t1;

    await hal.waitForSelector('#sim-layanan option', { state: 'attached', timeout: 15000 });
    await hal.click('[data-skenario="ransomware"]');
    const isolasi = hal.locator('#daftar-playbook button.tombol-eksekusi:not(.tombol-darurat)').first();
    await isolasi.waitFor({ state: 'visible', timeout: 15000 });

    // Coba patahkan: tekan sebentar (200 ms) tidak boleh mengisolasi.
    await isolasi.focus();
    await hal.keyboard.down('Enter'); await tidur(200); await hal.keyboard.up('Enter');
    await tidur(1500);
    if (await hal.locator('.status-bukti.aman').count()) throw new Error('tekan singkat sudah menyegel/mengisolasi');
    await hal.screenshot({ path: path.join(KELUAR, '1-sebelum.png') });

    // Jalur sah: tahan penuh, bukti tersegel.
    await isolasi.focus();
    await hal.keyboard.down('Enter'); await tidur(1200); await hal.keyboard.up('Enter');
    await hal.waitForSelector('.status-bukti.aman', { timeout: 20000 });
    await tidur(2500);
    await hal.screenshot({ path: path.join(KELUAR, '2-sesudah.png') });
    const bukti = (await hal.locator('.status-bukti.aman').first().innerText()).replace(/\s+/g, ' ');

    console.log(`muat halaman ${msMuat} ms · masuk→dasbor ${msMasuk} ms`);
    console.log(`bukti: ${bukti}`);
    console.log(`tangkapan layar: ${KELUAR}`);
    if (galat.length) throw new Error(`ada galat di peramban:\n  ${galat.join('\n  ')}`);
    console.log('LULUS: tekan singkat ditolak, tahan penuh menyegel bukti, tanpa galat konsol, tanpa permintaan keluar.');
  } catch (e) {
    console.error(`GAGAL: ${e.message}`);
    if (galat.length) console.error(galat.join('\n'));
    console.error(logServer.slice(-3000));
    process.exitCode = 1;
  } finally {
    if (peramban) await peramban.close();
    server.kill();
    fs.rmSync(kerja, { recursive: true, force: true });
  }
})();
