//! Sandbox alat audit MAGNUM (23 Des 2026, perintah Jono).
//!
//! Endpoint token-terlindungi (middleware token yang sama dengan
//! /search): menjalankan binary ASLI di container TRAKTOR sebagai
//! user tak berprivilege. Bukan shell: argv tetap per alat, target
//! satu host publik yang divalidasi + di-resolve dulu dan semua
//! alamatnya harus IPv4 publik (anti DNS-rebinding ke internal;
//! untuk nmap yang discan IP hasil resolve). Target
//! privat/reserved/CIDR/range ditolak. Satu alat jalan pada satu
//! waktu + jeda minimum 10 detik antar jalan (rate-limit global).
//! Timeout per alat maks 110 detik, output dipotong 12000 char.
//!
//! Alat bebas (audit permukaan publik): nmap, whatweb, wafw00f,
//! testssl, sslyze, subfinder, amass, httpx, katana, nikto, nuclei.
//! Alat intrusif (ffuf, dirsearch, sqlmap) HANYA bila
//! authorized=true (pemilik target memberi izin); tanpa itu 403.
//! Alat tebak password (hydra, john, hashcat) selalu ditolak 403.
//! Audit etis: temuan untuk dilaporkan ke pemilik agar diperbaiki.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct NmapRequest {
    pub target: String,
}

#[derive(Debug, Deserialize)]
pub struct RunRequest {
    pub tool: String,
    pub target: String,
    #[serde(default)]
    pub authorized: bool,
}

struct GateState {
    running: bool,
    last_start: Option<Instant>,
}

static GATE: Mutex<GateState> = Mutex::new(GateState {
    running: false,
    last_start: None,
});
const MIN_INTERVAL: Duration = Duration::from_secs(10);
const OUTPUT_MAX: usize = 12000;
const STDERR_MAX: usize = 1000;

/// Penjaga satu-jalan: dibebaskan saat drop (termasuk cancel).
struct GateGuard;

impl Drop for GateGuard {
    fn drop(&mut self) {
        let mut gate = GATE.lock().unwrap_or_else(|e| e.into_inner());
        gate.running = false;
    }
}

fn acquire_gate() -> Result<GateGuard, Response> {
    let mut gate = GATE.lock().unwrap_or_else(|e| e.into_inner());
    if gate.running {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "sandbox sedang menjalankan alat lain; tunggu selesai (satu jalan)",
        ));
    }
    if let Some(last) = gate.last_start {
        if last.elapsed() < MIN_INTERVAL {
            return Err(err(
                StatusCode::TOO_MANY_REQUESTS,
                "sandbox baru saja jalan; tunggu sebentar (rate-limit jeda min 10 detik)",
            ));
        }
    }
    gate.running = true;
    gate.last_start = Some(Instant::now());
    Ok(GateGuard)
}

fn err(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(serde_json::json!({ "ok": false, "error": msg })),
    )
        .into_response()
}

/// Hostname polos atau IPv4 publik tunggal. Tolak skema, path,
/// port, CIDR, range, wildcard, dan karakter shell apa pun.
pub fn valid_target(raw: &str) -> Option<String> {
    let t = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if t.is_empty() || t.len() > 253 {
        return None;
    }
    if let Ok(ip) = t.parse::<Ipv4Addr>() {
        return ip_publik(ip).then(|| t);
    }
    if t.contains(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '.')) {
        return None;
    }
    let labels: Vec<&str> = t.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for l in &labels {
        if l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-') {
            return None;
        }
    }
    // TLD harus huruf (menolak bentuk IP rusak seperti 999.1.1.1).
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    Some(t)
}

pub fn ip_publik(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 0
        || o[0] == 10
        || o[0] == 127
        || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT
        || (o[0] == 169 && o[1] == 254) // link-local
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmark
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || o[0] >= 224) // multicast/reserved
}

/// Kelas alat: bebas, butuh izin pemilik, atau selalu ditolak.
#[derive(Debug, PartialEq, Eq)]
pub enum ToolClass {
    Free,
    AuthorizedOnly,
    Denied,
    Unknown,
}

pub fn tool_class(tool: &str) -> ToolClass {
    match tool {
        "nmap" | "whatweb" | "wafw00f" | "testssl" | "sslyze" | "subfinder" | "amass" | "httpx"
        | "katana" | "nikto" | "nuclei" => ToolClass::Free,
        "ffuf" | "dirsearch" | "sqlmap" => ToolClass::AuthorizedOnly,
        "hydra" | "john" | "hashcat" => ToolClass::Denied,
        _ => ToolClass::Unknown,
    }
}

/// Rencana jalan satu alat: binary absolut, argv tetap (argv[0]
/// nama polos untuk ditampilkan), timeout.
pub struct ToolPlan {
    pub bin: &'static str,
    pub argv: Vec<String>,
    pub timeout: Duration,
}

/// Bangun argv aman terbatas. Alat web menerima https://<host>,
/// alat host menerima host polos, nmap menerima IP hasil resolve.
pub fn tool_plan(tool: &str, target: &str, ip: Ipv4Addr) -> Option<ToolPlan> {
    let url = format!("https://{target}");
    let (bin, args, secs): (&'static str, Vec<String>, u64) = match tool {
        "nmap" => (
            "/usr/bin/nmap",
            vec![
                "-Pn".into(),
                "-sT".into(),
                "-sV".into(),
                "--version-intensity".into(),
                "2".into(),
                "--top-ports".into(),
                "100".into(),
                "--max-rate".into(),
                "10".into(),
                "-T3".into(),
                "--host-timeout".into(),
                "90s".into(),
                "-oN".into(),
                "-".into(),
                ip.to_string(),
            ],
            100,
        ),
        "whatweb" => (
            "/usr/bin/whatweb",
            vec![
                "--max-threads".into(),
                "2".into(),
                "--no-errors".into(),
                "--color=never".into(),
                url,
            ],
            60,
        ),
        "wafw00f" => ("/opt/tools/bin/wafw00f", vec![url], 60),
        "testssl" => {
            // --ip one ditolak testssl bila target IP literal.
            let mut args: Vec<String> = vec![
                "--quiet".into(),
                "--warnings".into(),
                "off".into(),
                "--color".into(),
                "0".into(),
            ];
            if target.parse::<Ipv4Addr>().is_err() {
                args.extend(["--ip".into(), "one".into(), "--nodns".into(), "min".into()]);
            }
            args.extend([
                "--connect-timeout".into(),
                "10".into(),
                "--openssl-timeout".into(),
                "10".into(),
                "--fast".into(),
                "--parallel".into(),
                target.into(),
            ]);
            ("/usr/local/bin/testssl", args, 110)
        }
        "sslyze" => ("/opt/tools/bin/sslyze", vec![format!("{target}:443")], 90),
        "subfinder" => (
            "/usr/local/bin/subfinder",
            vec![
                "-d".into(),
                target.into(),
                "-silent".into(),
                "-timeout".into(),
                "20".into(),
                "-max-time".into(),
                "2".into(),
            ],
            90,
        ),
        "amass" => (
            "/usr/local/bin/amass",
            vec![
                "enum".into(),
                "-passive".into(),
                "-nocolor".into(),
                "-d".into(),
                target.into(),
                "-timeout".into(),
                "1".into(),
            ],
            90,
        ),
        "httpx" => (
            "/usr/local/bin/httpx",
            vec![
                "-u".into(),
                url,
                "-silent".into(),
                "-no-color".into(),
                "-rate-limit".into(),
                "10".into(),
                "-timeout".into(),
                "10".into(),
                "-status-code".into(),
                "-title".into(),
                "-tech-detect".into(),
            ],
            30,
        ),
        // Katana lebih lengkap (23 Des, screenshot Jono hasil
        // kurang parsial 60 dtk di ppalanwar.com): depth 3 +
        // known-files (robots.txt + sitemap.xml, butuh depth
        // >= 3) supaya peta URL cepat lengkap, concurrency 20,
        // rate 30/dtk (default katana 150, tetap sopan),
        // retry 0 + timeout per request 8 dtk supaya tidak
        // membuang waktu, aset statis disaring dari output,
        // crawl-duration 100 dtk di bawah timeout keras 110.
        "katana" => (
            "/usr/local/bin/katana",
            vec![
                "-u".into(),
                url,
                "-depth".into(),
                "3".into(),
                "-kf".into(),
                "all".into(),
                // Breadth-first: halaman dangkal/penting dulu,
                // bukan tenggelam di artikel dalam. iqp: path
                // sama beda query tidak di-crawl berulang.
                // fs fqdn: hanya host persis target.
                "-s".into(),
                "breadth-first".into(),
                "-iqp".into(),
                "-fs".into(),
                "fqdn".into(),
                "-mrs".into(),
                "1048576".into(),
                "-c".into(),
                "25".into(),
                "-rate-limit".into(),
                "40".into(),
                "-timeout".into(),
                "8".into(),
                "-retry".into(),
                "0".into(),
                "-ct".into(),
                "100s".into(),
                "-ef".into(),
                "png,jpg,jpeg,gif,svg,webp,ico,css,js,map,woff,woff2,ttf,eot,mp4,mp3,avi,mov"
                    .into(),
                "-silent".into(),
                "-no-color".into(),
            ],
            110,
        ),
        // Tuning 123b: interesting file, misconfiguration, info
        // disclosure, software ID. Tanpa injection/SQLi/DoS.
        "nikto" => (
            "/usr/local/bin/nikto",
            vec![
                "-h".into(),
                url,
                "-Tuning".into(),
                "123b".into(),
                "-maxtime".into(),
                "60s".into(),
                "-nointeractive".into(),
                "-ask".into(),
                "no".into(),
            ],
            90,
        ),
        "nuclei" => (
            "/usr/local/bin/nuclei",
            vec![
                "-u".into(),
                url,
                "-t".into(),
                "/opt/nuclei-templates".into(),
                "-severity".into(),
                "info,low".into(),
                "-rate-limit".into(),
                "20".into(),
                "-timeout".into(),
                "5".into(),
                "-retries".into(),
                "0".into(),
                "-silent".into(),
                "-no-color".into(),
                "-disable-update-check".into(),
                "-no-interactsh".into(),
            ],
            110,
        ),
        "ffuf" => (
            "/usr/local/bin/ffuf",
            vec![
                "-u".into(),
                format!("{url}/FUZZ"),
                "-w".into(),
                "/opt/wordlists/common.txt".into(),
                "-rate".into(),
                "10".into(),
                "-t".into(),
                "10".into(),
                "-timeout".into(),
                "5".into(),
                "-mc".into(),
                "200,204,301,302,307,401,403".into(),
                "-s".into(),
            ],
            90,
        ),
        "dirsearch" => (
            "/opt/tools/bin/dirsearch",
            vec![
                "-u".into(),
                url,
                "-w".into(),
                "/opt/wordlists/common.txt".into(),
                "-e".into(),
                "php,html".into(),
                "-t".into(),
                "10".into(),
                "--timeout".into(),
                "5".into(),
                "--max-rate".into(),
                "10".into(),
            ],
            110,
        ),
        "sqlmap" => (
            "/usr/bin/sqlmap",
            vec![
                "-u".into(),
                url,
                "--batch".into(),
                "--level".into(),
                "1".into(),
                "--risk".into(),
                "1".into(),
                "--threads".into(),
                "1".into(),
                "--timeout".into(),
                "10".into(),
                "--retries".into(),
                "0".into(),
                "--output-dir".into(),
                "/tmp/sqlmap".into(),
                "--flush-session".into(),
                "--disable-coloring".into(),
            ],
            110,
        ),
        _ => return None,
    };
    let mut argv = vec![tool.to_string()];
    argv.extend(args);
    Some(ToolPlan {
        bin,
        argv,
        timeout: Duration::from_secs(secs.min(110)),
    })
}

/// Resolve target; semua alamat IPv4 harus publik. Kembalikan
/// IPv4 publik pertama.
async fn resolve_publik(target: &str) -> Result<Ipv4Addr, Response> {
    let addrs: Vec<IpAddr> = match tokio::net::lookup_host((target, 80)).await {
        Ok(it) => it.map(|a| a.ip()).collect(),
        Err(_) => {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "target tidak ter-resolve DNS dari server",
            ));
        }
    };
    let mut ip_scan: Option<Ipv4Addr> = None;
    for ip in &addrs {
        match ip {
            IpAddr::V4(v4) if ip_publik(*v4) => {
                if ip_scan.is_none() {
                    ip_scan = Some(*v4);
                }
            }
            IpAddr::V4(_) => {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    "target mengarah ke alamat non-publik; ditolak",
                ));
            }
            // IPv6 diabaikan: IPv4 publiknya saja yang dipakai.
            IpAddr::V6(_) => {}
        }
    }
    ip_scan.ok_or_else(|| err(StatusCode::BAD_REQUEST, "target tanpa alamat IPv4 publik"))
}

async fn run_tool(tool: &str, target_raw: &str) -> Response {
    let Some(target) = valid_target(target_raw) else {
        return err(
            StatusCode::BAD_REQUEST,
            "target harus satu hostname/IP publik (tanpa skema, path, CIDR, atau range)",
        );
    };
    let _guard = match acquire_gate() {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    // Resolve dulu; alat berbasis nama tetap memakai nama (TLS
    // SNI/Host benar), tapi nama yang mengarah ke internal
    // ditolak di sini sebelum alat apa pun jalan.
    let ip = match resolve_publik(&target).await {
        Ok(ip) => ip,
        Err(resp) => return resp,
    };
    let Some(plan) = tool_plan(tool, &target, ip) else {
        return err(StatusCode::BAD_REQUEST, "alat tidak dikenal");
    };
    let mulai = Instant::now();
    let mut cmd = tokio::process::Command::new(plan.bin);
    cmd.args(&plan.argv[1..])
        .env_clear()
        .env("PATH", "/opt/tools/bin:/usr/local/bin:/usr/bin:/bin")
        .env("HOME", "/tmp")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    // Spawn + baca stdout/stderr bertahap (bukan cmd.output()):
    // bila alat melewati batas waktu, output yang sudah terbaca
    // dikembalikan sebagai hasil PARSIAL, bukan dibuang jadi
    // error kosong (screenshot Jono 23 Des: katana timeout).
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!("binary {tool} tidak bisa dijalankan di sandbox: {e}"),
            );
        }
    };
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let baca_out = tokio::spawn(async move {
        use tokio::io::AsyncReadExt as _;
        let mut buf = Vec::new();
        if let Some(pipe) = out_pipe.as_mut() {
            let mut potong = [0u8; 8192];
            loop {
                match pipe.read(&mut potong).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if buf.len() < OUTPUT_MAX * 8 {
                            buf.extend_from_slice(&potong[..n]);
                        }
                    }
                }
            }
        }
        buf
    });
    let baca_err = tokio::spawn(async move {
        use tokio::io::AsyncReadExt as _;
        let mut buf = Vec::new();
        if let Some(pipe) = err_pipe.as_mut() {
            let mut potong = [0u8; 4096];
            loop {
                match pipe.read(&mut potong).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if buf.len() < STDERR_MAX * 4 {
                            buf.extend_from_slice(&potong[..n]);
                        }
                    }
                }
            }
        }
        buf
    });
    let (status, mut parsial) = match tokio::time::timeout(plan.timeout, child.wait()).await {
        Ok(Ok(st)) => (Some(st), false),
        Ok(Err(_)) => (None, false),
        Err(_) => {
            let _ = child.kill().await;
            (None, true)
        }
    };
    // Katana berhenti sendiri di -ct 100s dengan exit normal;
    // itu tetap hasil terpotong waktu, bukan crawl tuntas.
    if tool == "katana" && !parsial && mulai.elapsed() >= Duration::from_secs(98) {
        parsial = true;
    }
    // Beri pembaca pipa kesempatan menguras sisa output.
    let out_bytes = tokio::time::timeout(Duration::from_secs(3), baca_out)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
    let err_bytes = tokio::time::timeout(Duration::from_secs(3), baca_err)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
    let durasi_ms = mulai.elapsed().as_millis() as u64;
    // Katana menghasilkan daftar URL panjang; batas umum
    // 12000 char memotong peta URL situs besar.
    let output_max = if tool == "katana" {
        30_000
    } else {
        OUTPUT_MAX
    };
    let output = String::from_utf8_lossy(&out_bytes)
        .chars()
        .take(output_max)
        .collect::<String>();
    let stderr = String::from_utf8_lossy(&err_bytes)
        .chars()
        .take(STDERR_MAX)
        .collect::<String>();
    // Nuclei: laporkan jumlah template info/low yang
    // benar-benar ada di image (dihitung saat build image),
    // supaya laporan tidak terbaca "tidak ada template"
    // saat tidak ada template yang cocok di target.
    let templates_loaded: Option<u64> = if tool == "nuclei" {
        std::fs::read_to_string("/opt/nuclei-templates/.traktor-info-low-count")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
    } else {
        None
    };
    let sukses = status.map(|st| st.success()).unwrap_or(false);
    let note = if parsial {
        format!(
            "{tool} dihentikan batas {} detik; hasil di atas PARSIAL (sebagian), bukan hasil lengkap. Audit etis permukaan publik: tanpa eksploitasi/login paksa; temuan untuk dilaporkan ke pemilik.",
            if tool == "katana" {
                100
            } else {
                plan.timeout.as_secs()
            }
        )
    } else {
        "Audit etis permukaan publik: tanpa eksploitasi/login paksa; temuan untuk dilaporkan ke pemilik."
            .to_string()
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": sukses && !parsial,
            "partial": parsial,
            "tool": tool,
            "target": target,
            "ip": ip.to_string(),
            "argv": plan.argv,
            "exit_code": status.and_then(|st| st.code()),
            "duration_ms": durasi_ms,
            "output": output,
            "stderr": stderr,
            "templates_loaded": templates_loaded,
            "templates_severity": if tool == "nuclei" {
                Some("info,low (misconfiguration + technologies)")
            } else {
                None
            },
            "note": note,
        })),
    )
        .into_response()
}

/// POST /sandbox/nmap {target} -> output nmap asli (JSON).
pub async fn nmap(Json(req): Json<NmapRequest>) -> Response {
    run_tool("nmap", &req.target).await
}

/// POST /sandbox/run {tool, target, authorized?} -> output alat
/// asli (JSON, kontrak sama dengan /sandbox/nmap).
pub async fn run(Json(req): Json<RunRequest>) -> Response {
    let tool = req.tool.trim().to_ascii_lowercase();
    match tool_class(&tool) {
        ToolClass::Denied => err(
            StatusCode::FORBIDDEN,
            "alat tebak password/cracking (hydra/john/hashcat) ditolak di sandbox",
        ),
        ToolClass::Unknown => err(
            StatusCode::BAD_REQUEST,
            "alat tidak dikenal; pilihan: nmap, whatweb, wafw00f, testssl, sslyze, subfinder, amass, httpx, katana, nikto, nuclei, ffuf, dirsearch, sqlmap",
        ),
        ToolClass::AuthorizedOnly if !req.authorized => err(
            StatusCode::FORBIDDEN,
            "alat intrusif (ffuf/dirsearch/sqlmap) hanya jalan bila authorized=true (izin pemilik target)",
        ),
        _ => run_tool(&tool, &req.target).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_gate() {
        assert_eq!(
            valid_target("scanme.nmap.org").as_deref(),
            Some("scanme.nmap.org")
        );
        assert_eq!(valid_target("8.8.8.8").as_deref(), Some("8.8.8.8"));
        for bad in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "100.64.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "https://scanme.nmap.org",
            "scanme.nmap.org/admin",
            "scanme.nmap.org:22",
            "8.8.8.0/24",
            "8.8.8.1-10",
            "*.nmap.org",
            "localhost",
            "999.1.1.1",
            "a b.com",
            "x.com;id",
            "-sV",
            "",
        ] {
            assert!(valid_target(bad).is_none(), "harus ditolak: {bad}");
        }
    }

    #[test]
    fn tool_classes() {
        for free in [
            "nmap",
            "whatweb",
            "wafw00f",
            "testssl",
            "sslyze",
            "subfinder",
            "amass",
            "httpx",
            "katana",
            "nikto",
            "nuclei",
        ] {
            assert_eq!(tool_class(free), ToolClass::Free, "{free}");
        }
        for auth in ["ffuf", "dirsearch", "sqlmap"] {
            assert_eq!(tool_class(auth), ToolClass::AuthorizedOnly, "{auth}");
        }
        for denied in ["hydra", "john", "hashcat"] {
            assert_eq!(tool_class(denied), ToolClass::Denied, "{denied}");
        }
        assert_eq!(tool_class("bash"), ToolClass::Unknown);
        assert_eq!(tool_class(""), ToolClass::Unknown);
    }

    #[test]
    fn argv_shapes() {
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        // Alat web menerima URL https, alat host menerima host polos.
        let p = tool_plan("httpx", "example.com", ip).unwrap();
        assert!(p.argv.contains(&"https://example.com".to_string()));
        let p = tool_plan("subfinder", "example.com", ip).unwrap();
        assert!(p.argv.contains(&"example.com".to_string()));
        assert!(!p.argv.iter().any(|a| a.contains("https://")));
        let p = tool_plan("sslyze", "example.com", ip).unwrap();
        assert!(p.argv.contains(&"example.com:443".to_string()));
        // nmap memindai IP hasil resolve, bukan nama.
        let p = tool_plan("nmap", "example.com", ip).unwrap();
        assert_eq!(p.argv.last().unwrap(), "93.184.216.34");
        // Semua alat dikenal punya rencana, timeout <= 110 detik,
        // dan tidak ada argumen shell.
        for tool in [
            "nmap",
            "whatweb",
            "wafw00f",
            "testssl",
            "sslyze",
            "subfinder",
            "amass",
            "httpx",
            "katana",
            "nikto",
            "nuclei",
            "ffuf",
            "dirsearch",
            "sqlmap",
        ] {
            let p = tool_plan(tool, "example.com", ip).unwrap();
            assert!(p.timeout <= Duration::from_secs(110), "{tool}");
            assert_eq!(p.argv[0], tool);
            assert!(
                !p.argv.iter().any(|a| a.contains(';') || a.contains('|')),
                "{tool}"
            );
        }
        // Katana lengkap: depth 3 + known-files + concurrency
        // + filter aset statis + batas crawl 100 dtk.
        let p = tool_plan("katana", "example.com", ip).unwrap();
        for wajib in ["3", "all", "25", "40", "100s", "breadth-first", "fqdn"] {
            assert!(p.argv.contains(&wajib.to_string()), "katana {wajib}");
        }
        assert!(p.argv.iter().any(|a| a.contains("png,jpg")));
        assert_eq!(p.timeout, Duration::from_secs(110));
        assert!(tool_plan("hydra", "example.com", ip).is_none());
    }
}
