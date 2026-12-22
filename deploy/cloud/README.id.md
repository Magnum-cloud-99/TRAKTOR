# TRAKTOR on-demand gratis tanpa kartu (Railway utama, Render cadangan)

Konsep Jono: **tidur saat tidak dipakai, hidup saat dibutuhkan, bangun cepat.**
TRAKTOR di sini hanya mesin belakang layar MAGNUM — bukan aplikasi baru,
tidak menyentuh Monggo, dan tidak membawa data Monggo sama sekali.

## Rekomendasi jujur (dicek 22 Des 2026 dari docs resmi)

| | **Railway Free (utama)** | Render Free (cadangan) |
|---|---|---|
| Harga / kartu | $0, kredit pemakaian **$5/bulan**, tanpa kartu | $0, 750 jam instance/bulan, tanpa kartu |
| CPU / RAM | sampai **1 vCPU / 0,5 GB** | ±0,1 CPU / 512 MB |
| Tidur | 5–10 menit tanpa trafik keluar | 15 menit tanpa trafik masuk |
| Bangun | request pertama membangunkan (serverless) | ±1 menit, ada halaman loading Render |
| Batas lain | kredit habis = berhenti sampai siklus berikut | bandwidth workspace kecil (5 GB/bulan saat ini); lewat batas tanpa kartu = disuspend sampai bulan berikut, bukan ditagih |
| Jebakan | akun baru mulai **Trial 30 hari** ($5 sekali, **tidak tidur**); sesudahnya wajib pindah ke Free + redeploy. GitHub harus terverifikasi, kalau tidak outbound dibatasi (Limited Trial) — mesin pencari tidak bisa hidup begitu | CPU sangat kecil untuk agregasi banyak mesin + TLS; bangun paling lambat |

Perkiraan pemakaian Railway untuk MAGNUM pribadi: bangun misalnya 2 jam/hari,
RAM nyata ±0,2 GB, CPU rata-rata kecil → jauh di bawah $5/bulan. Yang membuat
boros adalah **trafik keluar terus-menerus** (polling/websocket): jangan pernah
ping berkala untuk "menjaga tetap bangun" — itu membunuh konsep on-demand dan
menghabiskan kredit. Bangunkan hanya saat Jono benar-benar minta cari.

Sumber: https://docs.railway.com/pricing/free-plan ·
https://render.com/docs/your-first-deploy

## Keamanan: tidak pernah publik tanpa token

- Image cloud (`deploy/cloud/Dockerfile`) menyetel `TRAKTOR_REQUIRE_TOKEN=1`:
  proses **menolak start** kalau `TRAKTOR_TOKEN` tidak ada / < 32 karakter.
  Jadi tidak ada skenario "lupa token lalu jadi proxy pencarian publik".
- Kalau token terpasang, **semua rute kecuali `/healthz`** wajib
  `Authorization: Bearer <token>` (atau `X-Traktor-Token: <token>`).
  `/healthz` terbuka hanya untuk probe platform dan isinya cuma `OK`.
  `/readyz`, `/prewarm`, `/search`, `/config`, `/metrics`, `/mcp` semua terkunci.
- Token dibuat platform (Render `generateValue`, Railway `secret(64)` sealed),
  tidak pernah masuk Git. Salin token dari dashboard platform **langsung** ke
  secret server MAGNUM. Jangan kirim token lewat chat.
- Akibat yang disengaja: UI web TRAKTOR tidak bisa dibuka dari browser biasa
  (browser tidak bisa menyisipkan header Bearer). Ini backend privat MAGNUM,
  bukan situs pencarian publik.
- Profil `lite`: limiter 20 request/menit, cache memory 8 MB TTL 600 detik,
  timeout pendek. Cache **hilang setiap tidur** (filesystem/memory ephemeral) —
  itu harga on-demand; pencarian pertama sesudah bangun selalu dingin.
- Image cloud tanpa poppler dan tanpa binary index: lebih kecil/cepat bangun,
  tapi ekstraksi teks PDF yang butuh poppler tidak tersedia. Pencarian dan
  ekstraksi HTML normal.

## Endpoint

- `GET /healthz` → `200 OK` (tanpa token, untuk platform).
- `GET|POST /prewarm` (token) → `{"status":"warm","ready":true,"engines":N,
  "cache":{...},"auth":"token"}`. Tidak menghubungi provider mana pun:
  murah, tidak membakar kuota provider, dan tidak membuat Railway tetap
  bangun oleh trafik keluar. Fungsinya jabat tangan bangun: MAGNUM memanggil
  ini dulu dengan timeout longgar, baru pencarian sungguhan.
- `GET /search?q=...&format=json` (token) seperti biasa.

Pola klien MAGNUM yang disarankan:

1. Saat Jono minta cari: `GET /prewarm` (Bearer, timeout 20 detik Railway /
   75 detik Render). 502/503 saat bangun → tunggu 2 detik, ulangi sekali.
2. Baru `GET /search...` (timeout 30 detik).
3. Railway gagal total → coba Render (bila dideploy) dengan tokennya sendiri;
   keduanya gagal → MAGNUM pakai tangan pencari lamanya dan bilang jujur
   TRAKTOR sedang tidak bisa dibangunkan. Jangan retry membabi buta.

## Deploy Railway (utama) — langkah tap Jono

Belum ada akun/akses Railway atau Render di mesin asisten, jadi pendaftaran
dan izin GitHub memang harus Jono sendiri. Tidak ada kartu, tidak ada password
yang perlu diberikan ke asisten.

1. Buka https://railway.com → **Login** → **Login with GitHub** (akun
   Magnum-cloud-99). Ini juga jalur verifikasi trial; jangan daftar pakai
   email saja kalau bisa, supaya tidak kena Limited Trial.
2. **New Project** → **Deploy from GitHub repo** → pilih
   `Magnum-cloud-99/TRAKTOR`. Kalau repo tidak muncul: **Configure GitHub App**
   → beri akses hanya ke repo TRAKTOR.
3. Service yang terbentuk → **Settings** → **Source**: branch
   `upgrade-traktor-semua` (sesudah merge nanti ganti `main`).
4. Tab **Variables** → **New Variable**, isi satu-satu:
   - `RAILWAY_DOCKERFILE_PATH` = `deploy/cloud/Dockerfile`
   - `TRAKTOR_TOKEN` = `${{secret(64)}}` lalu tandai **Sealed** bila ditawari
   - `SEARXNG_SECRET` = `${{secret(64)}}` (sealed)
   - `TRAKTOR_REQUIRE_TOKEN` = `1`
   - `RUSTXNG_PROFILE` = `lite`
   - `SEARXNG_BIND_ADDRESS` = `0.0.0.0`
   - `SEARXNG_ENABLE_METRICS` = `0`
   - `RUST_LOG` = `warn`
5. **Settings → Deploy → Healthcheck Path** = `/healthz`.
6. **Settings → Networking → Generate Domain** → dapat URL
   `https://....up.railway.app`.
7. **Deploy** (atau tunggu auto-deploy). Build Rust pertama lama (±beberapa
   menit); itu sekali per deploy, bukan per bangun.
8. Cek dari HP: buka `https://URL/healthz` → harus `OK`. Buka
   `https://URL/search?q=tes&format=json` tanpa token → harus **401**.
   Kalau 200, berhenti dan lapor — jangan dipakai.
9. Salin nilai `TRAKTOR_TOKEN` dari Variables langsung ke secret server
   MAGNUM (bukan chat). URL + nama variabelnya saja yang dilaporkan.
10. **Sesudah 30 hari / trial habis:** dashboard → workspace **Plans** →
    pilih **Free** → redeploy service. Tanpa langkah ini service berhenti
    (bukan ditagih). Di Free, tidur 5–10 menit berlaku otomatis.

Alternatif untuk agen/CLI nanti: `.railway/railway.ts` sudah berisi definisi
yang sama (Infrastructure as Code); `railway login`, `railway link`,
`railway config plan`, `railway config apply`. File `railway.toml` sengaja
tidak dipakai: config-as-code lama deprecated dan berhenti dibaca
1 Jan 2027, dan service baru tidak bisa opt-in.

## Deploy Render (cadangan) — langkah tap Jono

`render.yaml` di root repo sudah lengkap (free, region Singapore, healthcheck,
token generate otomatis, auto-deploy mati supaya push tidak membakar build
minutes).

1. Buka https://dashboard.render.com → daftar/login pakai GitHub
   Magnum-cloud-99. Tanpa kartu.
2. **New +** → **Blueprint** → connect repo `Magnum-cloud-99/TRAKTOR`
   (beri akses GitHub App hanya ke repo itu bila diminta).
3. Render membaca `render.yaml`, service `traktor-magnum` plan **Free** →
   **Apply / Deploy Blueprint**.
4. Tunggu build; URL `https://traktor-magnum.onrender.com` (atau variannya).
5. Cek sama seperti Railway: `/healthz` = `OK`, `/search` tanpa token = 401.
6. Token ada di service → **Environment** → `TRAKTOR_TOKEN`; salin langsung ke
   secret MAGNUM, jangan lewat chat.
7. Deploy berikutnya manual: **Manual Deploy → Deploy latest commit**
   (auto-deploy sengaja mati).

Render hanya cadangan: jangan jalankan dua-duanya terus-menerus tanpa alasan;
satu utama yang terbukti cukup, yang kedua dideploy bila Jono mau fallback
nyata. Token tiap platform berbeda; MAGNUM menyimpan keduanya terpisah.

## Tes lokal (sebelum deploy apa pun)

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo test --test cloud_on_demand
TRAKTOR_REQUIRE_TOKEN=1 cargo run -- --profile lite --check-config   # harus GAGAL tanpa token
TRAKTOR_TOKEN="$(openssl rand -hex 32)" TRAKTOR_REQUIRE_TOKEN=1 \
  PORT=18080 cargo run -- --profile lite --bind 127.0.0.1 &
curl -s localhost:18080/healthz                       # OK
curl -s -o /dev/null -w '%{http_code}\n' 'localhost:18080/search?q=tes&format=json'  # 401
curl -s -H "Authorization: Bearer $TRAKTOR_TOKEN" localhost:18080/prewarm
```

## Yang belum terbukti sampai deploy nyata

- Waktu bangun Railway/Render untuk image ini dan RAM nyata saat pencarian.
- Apakah akun GitHub Magnum lolos verifikasi Full Trial Railway.
- Bandwidth Render 5 GB cukup atau tidak untuk pola pakai Jono.
- Token tersalin benar ke MAGNUM dan router MAGNUM memanggil `/prewarm`
  (pekerjaan sisi MAGNUM, bukan repo ini).
