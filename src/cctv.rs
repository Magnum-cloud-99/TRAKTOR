//! Public CCTV finder helpers for MAGNUM.
//!
//! This only classifies and formats *public search results*. It never
//! guesses or brute-forces passwords and never probes private cameras.
//! A result is only "TERBUKA" when the public page itself shows an open
//! stream/viewer; a login page is "BERPASSWORD", a dead link is "MATI",
//! and everything else is honestly "TIDAK PASTI".

use crate::results::SearchResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CctvStatus {
    Terbuka,
    Berpassword,
    Mati,
    TidakPasti,
}

impl CctvStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Terbuka => "TERBUKA",
            Self::Berpassword => "BERPASSWORD",
            Self::Mati => "MATI",
            Self::TidakPasti => "TIDAK PASTI",
        }
    }
}

/// Suggested lawful dork queries for finding public CCTV pages in a place.
/// Government sources are included by default; append `-site:go.id` only
/// when the user asks for non-government results.
pub fn cctv_queries(place: &str, exclude_government: bool) -> Vec<String> {
    let place = place.trim();
    let suffix = if exclude_government {
        " -site:go.id"
    } else {
        ""
    };
    vec![
        format!("cctv {place} online{suffix}"),
        format!("\"cctv {place}\" (live OR streaming OR pantau){suffix}"),
        format!("intitle:cctv {place}{suffix}"),
        format!("inurl:cctv {place}{suffix}"),
    ]
}

pub fn classify(result: &SearchResult) -> CctvStatus {
    let text = format!("{} {} {}", result.title, result.content, result.url).to_lowercase();
    let meta: String = result
        .metadata
        .values()
        .cloned()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let all = format!("{text} {meta}");
    if [
        "404",
        "not found",
        "offline",
        "tidak aktif",
        "connection refused",
    ]
    .iter()
    .any(|w| all.contains(w))
    {
        return CctvStatus::Mati;
    }
    if [
        "login",
        "password",
        "kata sandi",
        "sign in",
        "unauthorized",
        "401",
    ]
    .iter()
    .any(|w| all.contains(w))
    {
        return CctvStatus::Berpassword;
    }
    if [
        "live",
        "streaming",
        "pantau",
        "mjpeg",
        "hls",
        ".m3u8",
        "snapshot",
        "viewer",
    ]
    .iter()
    .any(|w| all.contains(w))
    {
        return CctvStatus::Terbuka;
    }
    CctvStatus::TidakPasti
}

fn public_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host = rest.split('/').next()?.split(':').next()?;
    // Only report a host/IP that is already public in the result URL.
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

fn detected<'a>(result: &SearchResult, words: &[&'a str]) -> Option<&'a str> {
    let text = format!("{} {}", result.title, result.content).to_lowercase();
    words.iter().copied().find(|w| text.contains(w))
}

/// One tidy MAGNUM answer row. Unknown fields say so; nothing is invented.
pub fn format_cctv_answer(results: &[SearchResult], checked_at: &str) -> String {
    let mut out = String::from("Ringkasan: hasil CCTV publik dari sumber terbuka.\n\n");
    for (i, result) in results.iter().enumerate() {
        let status = classify(result);
        let host = public_host(&result.url).unwrap_or_else(|| "tidak diketahui".into());
        let system = detected(result, &["hls", "mjpeg", "rtsp", "snapshot", "webrtc"])
            .unwrap_or("tidak diketahui");
        let brand = detected(result, &["hikvision", "dahua", "axis", "uniview", "hanwha"])
            .unwrap_or("tidak diketahui");
        out.push_str(&format!(
            "{}. {}\n   - Status: {}\n   - Link: {}\n   - Host publik: {}\n   - Sistem/stream: {}\n   - Merek/model: {}\n   - Waktu cek: {}\n",
            i + 1,
            if result.title.is_empty() {
                "Tanpa judul"
            } else {
                &result.title
            },
            status.label(),
            result.url,
            host,
            system,
            brand,
            checked_at,
        ));
        if let Some(thumb) = &result.thumbnail {
            out.push_str(&format!("   - Thumbnail: {thumb}\n"));
        }
    }
    out.push_str(
        "\nCatatan: status dari halaman publik saat dicek; kamera berpassword \
         tidak dicoba dibuka dan password tidak ditebak.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(url: &str, title: &str, content: &str) -> SearchResult {
        SearchResult {
            url: url.into(),
            title: title.into(),
            content: content.into(),
            ..Default::default()
        }
    }

    #[test]
    fn classifies_honestly() {
        assert_eq!(
            classify(&result("https://a.test/cctv", "CCTV Live", "streaming")),
            CctvStatus::Terbuka
        );
        assert_eq!(
            classify(&result("https://a.test/login", "Login", "password")),
            CctvStatus::Berpassword
        );
        assert_eq!(
            classify(&result("https://a.test/x", "404 Not Found", "")),
            CctvStatus::Mati
        );
        assert_eq!(
            classify(&result("https://a.test/x", "Kamera", "halaman")),
            CctvStatus::TidakPasti
        );
    }

    #[test]
    fn government_filter_only_on_request() {
        assert!(
            cctv_queries("Surabaya", false)
                .iter()
                .all(|q| !q.contains("-site:go.id"))
        );
        assert!(
            cctv_queries("Surabaya", true)
                .iter()
                .all(|q| q.contains("-site:go.id"))
        );
    }

    #[test]
    fn ethical_audit_disclosure() {
        let r = result("https://a.test/cctv", "CCTV Live", "streaming");
        assert_eq!(risk_level(classify(&r)), RiskLevel::Tinggi);
        let report = disclosure_template(&r, "2026-12-22 12:00 WIB");
        assert!(report.contains("TINGGI"));
        assert!(report.contains("tanpa login"));
        assert!(report.contains("password kuat"));
    }

    #[test]
    fn format_never_invents() {
        let out = format_cctv_answer(
            &[result("https://a.test/cctv", "CCTV Kota", "live")],
            "2026-12-22 12:00 WIB",
        );
        assert!(out.contains("TERBUKA"));
        assert!(out.contains("Merek/model: tidak diketahui"));
        assert!(out.contains("Waktu cek: 2026-12-22 12:00 WIB"));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskLevel {
    Tinggi,
    Sedang,
    Rendah,
    TidakDiketahui,
}

impl RiskLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tinggi => "TINGGI",
            Self::Sedang => "SEDANG",
            Self::Rendah => "RENDAH",
            Self::TidakDiketahui => "TIDAK DIKETAHUI",
        }
    }
}

/// Ethical-audit risk from public evidence only. No exploitation, no login
/// attempts, no recording or personal-data collection.
pub fn risk_level(status: CctvStatus) -> RiskLevel {
    match status {
        CctvStatus::Terbuka => RiskLevel::Tinggi,
        CctvStatus::TidakPasti => RiskLevel::Sedang,
        CctvStatus::Berpassword => RiskLevel::Rendah,
        CctvStatus::Mati => RiskLevel::TidakDiketahui,
    }
}

pub fn remediation(status: CctvStatus) -> &'static str {
    match status {
        CctvStatus::Terbuka => {
            "Segera beri password kuat unik, matikan akses publik/port forwarding, \
             perbarui firmware, dan batasi akses lewat VPN."
        }
        CctvStatus::Berpassword => {
            "Pertahankan password kuat unik, aktifkan 2FA bila ada, perbarui firmware."
        }
        CctvStatus::Mati => "Periksa perangkat/jaringan; pastikan tidak terekspos saat hidup lagi.",
        CctvStatus::TidakPasti => {
            "Pemilik perlu memeriksa apakah halaman/stream memang sengaja publik."
        }
    }
}

/// Responsible-disclosure template for the owner. Evidence is limited to
/// the public URL/status/time; no recordings or personal data are attached.
pub fn disclosure_template(result: &SearchResult, checked_at: &str) -> String {
    let status = classify(result);
    format!(
        "Subjek: Laporan celah keamanan CCTV publik\n\n\
         Halo, saya menemukan halaman CCTV yang tampak dapat diakses publik \
         dan melaporkannya agar dapat diperbaiki.\n\n\
         - URL publik: {}\n\
         - Status saat dicek: {}\n\
         - Tingkat risiko: {}\n\
         - Waktu cek: {}\n\
         - Bukti: status halaman publik di atas (tanpa login, tanpa rekaman, \
         tanpa data pribadi).\n\
         - Rekomendasi: {}\n\n\
         Saya tidak mencoba masuk, menebak password, atau mengambil rekaman. \
         Mohon konfirmasi setelah diperbaiki. Terima kasih.\n",
        result.url,
        status.label(),
        risk_level(status).label(),
        checked_at,
        remediation(status),
    )
}
