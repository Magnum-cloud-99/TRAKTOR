//! Ethical audit of public internet services for MAGNUM/TRAKTOR.
//!
//! Scope: websites, web apps, public APIs, public servers and other
//! internet services. This module only classifies *public evidence*
//! (search results, public pages, response headers a caller already
//! fetched lawfully). It never exploits, never force-logins, never guesses
//! passwords and never collects personal data or recordings. Findings are
//! for responsible disclosure to the owner.

use crate::results::SearchResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    AdminExposed,
    LoginExposed,
    OpenDirectory,
    SensitiveFileIndexed,
    MissingSecurityHeaders,
    WeakOrExpiredTls,
    OutdatedTechnology,
    PublicServicePort,
    LooseSharingConfig,
    CctvOpen,
    None,
}

impl FindingKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::AdminExposed => "HALAMAN ADMIN TEREKSPOS",
            Self::LoginExposed => "HALAMAN LOGIN TEREKSPOS",
            Self::OpenDirectory => "DIREKTORI TERBUKA",
            Self::SensitiveFileIndexed => "FILE SENSITIF TERINDEKS",
            Self::MissingSecurityHeaders => "HEADER KEAMANAN HILANG",
            Self::WeakOrExpiredTls => "TLS LEMAH/KEDALUWARSA",
            Self::OutdatedTechnology => "TEKNOLOGI/FIRMWARE LAMA",
            Self::PublicServicePort => "PORT LAYANAN PUBLIK",
            Self::LooseSharingConfig => "KONFIGURASI BERBAGI LONGGAR",
            Self::CctvOpen => "CCTV TERBUKA",
            Self::None => "TIDAK ADA TEMUAN JELAS",
        }
    }
    pub fn risk(self) -> &'static str {
        match self {
            Self::SensitiveFileIndexed | Self::CctvOpen | Self::OpenDirectory => "TINGGI",
            Self::AdminExposed
            | Self::WeakOrExpiredTls
            | Self::OutdatedTechnology
            | Self::LooseSharingConfig => "SEDANG",
            Self::LoginExposed | Self::MissingSecurityHeaders | Self::PublicServicePort => "RENDAH",
            Self::None => "TIDAK DIKETAHUI",
        }
    }
    pub fn remediation(self) -> &'static str {
        match self {
            Self::AdminExposed => {
                "Batasi admin ke jaringan privat/VPN, password kuat unik, 2FA, perbarui aplikasi."
            }
            Self::LoginExposed => "Password kuat unik, 2FA, rate-limit login, perbarui aplikasi.",
            Self::OpenDirectory => {
                "Matikan directory listing dan pindahkan file dari folder publik."
            }
            Self::SensitiveFileIndexed => {
                "Hapus file dari publik, rotasi secret yang mungkin bocor, minta penghapusan dari indeks."
            }
            Self::MissingSecurityHeaders => {
                "Tambahkan HSTS, X-Content-Type-Options, frame protection, dan CSP yang sesuai."
            }
            Self::WeakOrExpiredTls => "Perbarui sertifikat dan nonaktifkan TLS lama.",
            Self::OutdatedTechnology => "Perbarui teknologi/firmware ke versi yang masih didukung.",
            Self::PublicServicePort => {
                "Tutup port yang tidak perlu; batasi layanan ke VPN/IP tepercaya."
            }
            Self::LooseSharingConfig => {
                "Ubah berbagi publik menjadi privat/terbatas dan tinjau izin akses."
            }
            Self::CctvOpen => {
                "Beri password kuat unik, matikan akses publik/port forwarding, perbarui firmware."
            }
            Self::None => "Tidak ada tindakan dari bukti publik ini.",
        }
    }
}

/// Classify one public result. `headers` are response headers the caller
/// already obtained lawfully (may be empty).
pub fn classify(result: &SearchResult, headers: &[(String, String)]) -> Vec<FindingKind> {
    let url = result.url.to_lowercase();
    let text = format!("{} {}", result.title, result.content).to_lowercase();
    let mut out = Vec::new();
    let mut push = |kind: FindingKind| {
        if !out.contains(&kind) {
            out.push(kind);
        }
    };
    if url.contains("/admin") || text.contains("admin panel") || text.contains("dashboard admin") {
        push(FindingKind::AdminExposed);
    }
    if url.contains("/login") || text.contains("sign in") || text.contains("kata sandi") {
        push(FindingKind::LoginExposed);
    }
    if text.contains("index of /") || text.contains("parent directory") {
        push(FindingKind::OpenDirectory);
    }
    if [
        ".env",
        ".git/config",
        "backup.sql",
        ".sql",
        "credentials",
        "id_rsa",
        ".pem",
    ]
    .iter()
    .any(|w| url.contains(w))
    {
        push(FindingKind::SensitiveFileIndexed);
    }
    if !headers.is_empty() {
        let names: Vec<String> = headers.iter().map(|(k, _)| k.to_lowercase()).collect();
        if !names.iter().any(|n| n == "strict-transport-security")
            || !names.iter().any(|n| n == "x-content-type-options")
        {
            push(FindingKind::MissingSecurityHeaders);
        }
    }
    if text.contains("certificate expired")
        || text.contains("sertifikat kedaluwarsa")
        || text.contains("tls 1.0")
        || text.contains("sslv3")
    {
        push(FindingKind::WeakOrExpiredTls);
    }
    if text.contains("end of life")
        || text.contains("unsupported version")
        || text.contains("firmware lama")
    {
        push(FindingKind::OutdatedTechnology);
    }
    if [":21/", ":23/", ":3389/", ":5900/", ":6379/", ":27017/"]
        .iter()
        .any(|w| url.contains(w))
    {
        push(FindingKind::PublicServicePort);
    }
    if text.contains("anyone with the link")
        || text.contains("siapa saja yang memiliki link")
        || text.contains("public bucket")
    {
        push(FindingKind::LooseSharingConfig);
    }
    if crate::cctv::classify(result) == crate::cctv::CctvStatus::Terbuka {
        push(FindingKind::CctvOpen);
    }
    if out.is_empty() {
        out.push(FindingKind::None);
    }
    out
}

/// Tidy MAGNUM report + owner disclosure template. Evidence is limited to
/// the public URL/finding/time; no exploitation or personal data.
pub fn format_audit_answer(results: &[SearchResult], checked_at: &str) -> String {
    let mut out =
        String::from("Ringkasan: audit etis dari bukti publik, tanpa eksploitasi/login paksa.\n\n");
    for (i, result) in results.iter().enumerate() {
        for kind in classify(result, &[]) {
            out.push_str(&format!(
                "{}. {}\n   - Target: {}\n   - Celah: {}\n   - Risiko: {}\n   - Bukti publik: URL dan halaman publik di atas\n   - Rekomendasi: {}\n   - Waktu cek: {}\n",
                i + 1,
                if result.title.is_empty() { "Tanpa judul" } else { &result.title },
                result.url,
                kind.label(),
                kind.risk(),
                kind.remediation(),
                checked_at,
            ));
        }
    }
    out.push_str(
        "\nTemplate laporan pemilik: \"Halo, saya menemukan tanda celah pada \
         layanan publik Anda dan melaporkannya agar diperbaiki. Bukti hanya \
         URL/status publik dan waktu cek; saya tidak mencoba masuk, \
         mengeksploitasi, atau mengambil data pribadi. Rekomendasi ada pada \
         daftar di atas. Mohon konfirmasi setelah diperbaiki.\"\n\
         Catatan: temuan dari bukti publik; kepastian akhir perlu pemeriksaan pemilik.\n",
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
    fn classifies_public_findings() {
        assert!(
            classify(&result("https://a.test/admin", "Admin Panel", ""), &[])
                .contains(&FindingKind::AdminExposed)
        );
        assert!(
            classify(
                &result(
                    "https://a.test/files/",
                    "Index of /files",
                    "Parent Directory"
                ),
                &[]
            )
            .contains(&FindingKind::OpenDirectory)
        );
        assert!(
            classify(&result("https://a.test/.env", "env", ""), &[])
                .contains(&FindingKind::SensitiveFileIndexed)
        );
        assert!(
            classify(
                &result("https://a.test/", "Situs", ""),
                &[("content-type".into(), "text/html".into())]
            )
            .contains(&FindingKind::MissingSecurityHeaders)
        );
        assert!(
            classify(
                &result("https://a.test/", "Situs", "certificate expired"),
                &[]
            )
            .contains(&FindingKind::WeakOrExpiredTls)
        );
        assert_eq!(
            classify(&result("https://a.test/", "Situs biasa", "halo"), &[]),
            vec![FindingKind::None]
        );
    }

    #[test]
    fn report_is_tidy_and_honest() {
        let out = format_audit_answer(
            &[result("https://a.test/admin", "Admin", "")],
            "2026-12-22 12:00 WIB",
        );
        assert!(out.contains("HALAMAN ADMIN TEREKSPOS"));
        assert!(out.contains("tanpa eksploitasi"));
        assert!(out.contains("Waktu cek: 2026-12-22 12:00 WIB"));
    }
}
