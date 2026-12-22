# Sandbox terminal MAGNUM (TRAKTOR)

Mesin terminal belakang layar untuk MAGNUM, terisolasi:

- API job queue di modul `sandbox` TRAKTOR: MAGNUM kirim job
  (alat whitelist + target), worker menjalankan, hasil JSON rapi kembali.
- Whitelist perintah dari adapter Kali (`src/kali.rs`): pasif/publik
  terbatas, ffuf/dirsearch/sqlmap hanya target berizin tertulis,
  hydra/john/hashcat tidak untuk sistem orang lain.
- Batas bawaan: 1 CPU, RAM 512 MB, timeout 120 detik, rate-limit
  30/menit, jaringan egress hanya ke target, tanpa port masuk.
- Log audit tiap submit/selesai: alat, target, pemberi izin, waktu.
- Container read-only, cap_drop ALL, no-new-privileges, tmpfs terbatas.

## Deploy privat

1. Bangun image worker lokal berisi hanya adapter terpilih
   (nmap, whatweb, wafw00f, nikto, testssl.sh, sslyze, nuclei,
   subfinder/amass, httpx, katana; ffuf/dirsearch/sqlmap opsional).
2. `docker compose -f deploy/sandbox/docker-compose.yml up -d`
3. Ikat ke localhost/VPN saja. Jangan deploy publik tanpa token,
   rate-limit, dan izin Jono.
4. MAGNUM app/server tidak diubah oleh paket ini; integrasi MAGNUM
   menunggu perintah terpisah.
