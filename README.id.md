# TRAKTOR

Mesin pencari gabungan dan alat riset web untuk AI, dipasang di server
sendiri. Fork Magnum Lab dari RustXNG (berbasis SearXNG), lisensi
AGPL-3.0-or-later.

TRAKTOR adalah **tangan pencarian MAGNUM**: MAGNUM memanggil TRAKTOR lewat
MCP atau HTTP API untuk mencari web, membaca halaman, dan riset bersumber,
bukan menjawab dari ingatan model saja.

## Jalankan

```sh
cargo install --path . --locked
rustxng --profile indonesia
```

Profil:

- `indonesia` — bahasa Indonesia, safe-search moderat, rate-limit aktif.
- `lite` / `hemat` — sama, tetapi pool, timeout, dan cache lebih kecil
  untuk HP lama atau mini PC.
- `standard`, `clean`, `full` — profil bawaan upstream.

Secara bawaan server hanya mendengarkan `127.0.0.1:29483`. Kalau dibuka ke
jaringan, wajib pasang token MCP dan rate-limit; jangan buka tanpa pengaman.

## Google Dork

Operator gaya Google didukung dan disaring lokal, jadi tetap bekerja walau
engine tidak memahaminya. TRAKTOR tidak men-scrape Google dan tidak
mengakali CAPTCHA.

Contoh:

- `"cctv jalan" -pemerintah` — frasa persis, kecualikan kata pemerintah.
- `cctv site:go.id` — hanya domain pemerintah Indonesia.
- `cctv -site:go.id` — kecualikan pemerintah, hanya bila pengguna meminta.
- `site:surabaya.go.id/cctv intitle:cctv inurl:live`
- `allintitle:laporan cctv filetype:pdf after:2026-01-01`
- `(cctv OR webcam) online | streaming`
- `harga kamera 1000000..2000000`
- `cctv AROUND(3) surabaya`
- `imagesize:800x600 src:example.com`

Operator yang sudah pensiun di Google (`cache:`, `link:`, `info:`,
`related:`, `~`, `+`) tidak dijanjikan; TRAKTOR memberi peringatan
`query_warnings` bahwa operator itu tidak didukung.

Semua hasil boleh termasuk pemerintah. Filter pemerintah/non-pemerintah
hanya diterapkan bila pengguna memerintahkannya, misalnya `-site:go.id`.

## Integrasi MAGNUM

Lihat [docs/id/TRAKTOR-MAGNUM.md](docs/id/TRAKTOR-MAGNUM.md).

CI TRAKTOR: profil indonesia dan lite dicek otomatis.
Terminal Live MAGNUM disiapkan sebagai panel rapi, bukan terminal mentah.
Job macOS di CI bisa `cancelled` bila runner GitHub penuh
(antre ±15 menit tanpa satu step pun jalan); itu bukan error
kode, jalankan ulang job macOS-nya.
