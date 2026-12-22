//! Optional Kali Linux tool adapters for ethical audits.
//!
//! TRAKTOR does not bundle Kali Linux. Each adapter is a separate external
//! tool the operator installs. Passive/public-evidence tools may run on a
//! public target with rate limits and logging; intrusive tools require
//! explicit target authorization. Credential attacks (hydra/john/hashcat)
//! are never offered against other people's systems.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolClass {
    /// Public evidence / fingerprinting, rate-limited.
    Passive,
    /// Active probing of a public service, rate-limited and logged.
    ActivePublic,
    /// Only with explicit written authorization for that target.
    AuthorizedOnly,
    /// Never against other people's systems.
    Forbidden,
}

#[derive(Debug, Clone, Copy)]
pub struct KaliTool {
    pub name: &'static str,
    pub purpose: &'static str,
    pub class: ToolClass,
    pub rate_limit_per_minute: u32,
}

pub const TOOLS: &[KaliTool] = &[
    KaliTool {
        name: "nmap",
        purpose: "deteksi layanan/versi terbatas",
        class: ToolClass::ActivePublic,
        rate_limit_per_minute: 10,
    },
    KaliTool {
        name: "whatweb",
        purpose: "fingerprint teknologi website",
        class: ToolClass::Passive,
        rate_limit_per_minute: 20,
    },
    KaliTool {
        name: "wafw00f",
        purpose: "deteksi WAF",
        class: ToolClass::Passive,
        rate_limit_per_minute: 20,
    },
    KaliTool {
        name: "nikto",
        purpose: "cek konfigurasi web server",
        class: ToolClass::ActivePublic,
        rate_limit_per_minute: 5,
    },
    KaliTool {
        name: "testssl.sh",
        purpose: "audit TLS",
        class: ToolClass::Passive,
        rate_limit_per_minute: 10,
    },
    KaliTool {
        name: "sslyze",
        purpose: "audit TLS",
        class: ToolClass::Passive,
        rate_limit_per_minute: 10,
    },
    KaliTool {
        name: "nuclei",
        purpose: "template aman (info/misconfig)",
        class: ToolClass::ActivePublic,
        rate_limit_per_minute: 10,
    },
    KaliTool {
        name: "subfinder",
        purpose: "subdomain pasif",
        class: ToolClass::Passive,
        rate_limit_per_minute: 20,
    },
    KaliTool {
        name: "amass",
        purpose: "subdomain pasif",
        class: ToolClass::Passive,
        rate_limit_per_minute: 10,
    },
    KaliTool {
        name: "httpx",
        purpose: "probe HTTP publik",
        class: ToolClass::ActivePublic,
        rate_limit_per_minute: 30,
    },
    KaliTool {
        name: "katana",
        purpose: "crawler terbatas robots.txt",
        class: ToolClass::ActivePublic,
        rate_limit_per_minute: 10,
    },
    KaliTool {
        name: "ffuf",
        purpose: "fuzzing direktori",
        class: ToolClass::AuthorizedOnly,
        rate_limit_per_minute: 60,
    },
    KaliTool {
        name: "dirsearch",
        purpose: "pencarian direktori",
        class: ToolClass::AuthorizedOnly,
        rate_limit_per_minute: 60,
    },
    KaliTool {
        name: "sqlmap",
        purpose: "uji SQL injection",
        class: ToolClass::AuthorizedOnly,
        rate_limit_per_minute: 30,
    },
    KaliTool {
        name: "hydra",
        purpose: "serangan kredensial",
        class: ToolClass::Forbidden,
        rate_limit_per_minute: 0,
    },
    KaliTool {
        name: "john",
        purpose: "pecah hash",
        class: ToolClass::Forbidden,
        rate_limit_per_minute: 0,
    },
    KaliTool {
        name: "hashcat",
        purpose: "pecah hash",
        class: ToolClass::Forbidden,
        rate_limit_per_minute: 0,
    },
];

pub fn tool(name: &str) -> Option<&'static KaliTool> {
    TOOLS.iter().find(|t| t.name.eq_ignore_ascii_case(name))
}

#[derive(Debug, Clone, Default)]
pub struct Authorization {
    /// Target the owner authorized, exactly as written by the owner.
    pub target: String,
    /// Who authorized it and when (free text for the audit log).
    pub granted_by: String,
}

/// Gate every run. Returns the safe argv to execute, or why it is refused.
/// The caller must log target, tool, time and authorization before running.
pub fn plan_run(
    name: &str,
    target: &str,
    authorization: Option<&Authorization>,
) -> Result<Vec<String>, String> {
    let tool = tool(name).ok_or_else(|| format!("alat {name} tidak dikenal"))?;
    if target.trim().is_empty() {
        return Err("target kosong".into());
    }
    match tool.class {
        ToolClass::Forbidden => Err(format!(
            "{} tidak boleh dipakai ke sistem orang lain",
            tool.name
        )),
        ToolClass::AuthorizedOnly => {
            let auth = authorization
                .ok_or_else(|| format!("{} hanya untuk target berizin tertulis", tool.name))?;
            if auth.target != target || auth.granted_by.trim().is_empty() {
                return Err("izin target tidak cocok/kosong".into());
            }
            Ok(argv(tool.name, target))
        }
        ToolClass::Passive | ToolClass::ActivePublic => Ok(argv(tool.name, target)),
    }
}

fn argv(name: &str, target: &str) -> Vec<String> {
    // Conservative, rate-limited defaults. No shell: argv only.
    match name {
        "nmap" => vec![
            "nmap",
            "-sV",
            "--top-ports",
            "100",
            "--max-rate",
            "10",
            target,
        ],
        "whatweb" => vec!["whatweb", "--max-threads", "2", target],
        "wafw00f" => vec!["wafw00f", target],
        "nikto" => vec!["nikto", "-h", target, "-Tuning", "x"],
        "testssl.sh" => vec!["testssl.sh", "--quiet", target],
        "sslyze" => vec!["sslyze", target],
        "nuclei" => vec![
            "nuclei",
            "-u",
            target,
            "-tags",
            "info,misconfig",
            "-rate-limit",
            "10",
        ],
        "subfinder" => vec!["subfinder", "-d", target, "-silent"],
        "amass" => vec!["amass", "enum", "-passive", "-d", target],
        "httpx" => vec!["httpx", "-u", target, "-rate-limit", "30", "-silent"],
        "katana" => vec!["katana", "-u", target, "-depth", "2", "-rate-limit", "10"],
        "ffuf" => vec!["ffuf", "-u", target, "-rate", "60"],
        "dirsearch" => vec!["dirsearch", "-u", target, "--max-rate", "60"],
        "sqlmap" => vec![
            "sqlmap", "-u", target, "--batch", "--level", "1", "--risk", "1",
        ],
        _ => vec![name, target],
    }
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// Tidy MAGNUM report for one adapter run.
pub fn format_run_report(
    tool_name: &str,
    target: &str,
    checked_at: &str,
    findings: &[String],
) -> String {
    let mut out = format!(
        "Ringkasan: audit etis {tool_name} ke {target}.\n\n1. Target: {target}\n   - Alat: {tool_name}\n   - Waktu cek: {checked_at}\n   - Temuan:\n"
    );
    if findings.is_empty() {
        out.push_str("     - tidak ada temuan jelas dari bukti publik\n");
    }
    for finding in findings {
        out.push_str(&format!("     - {finding}\n"));
    }
    out.push_str(
        "   - Catatan: tanpa eksploitasi/login paksa; temuan untuk dilaporkan \
         ke pemilik agar diperbaiki.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_gate() {
        assert!(plan_run("whatweb", "https://a.test", None).is_ok());
        assert!(plan_run("ffuf", "https://a.test/FUZZ", None).is_err());
        let auth = Authorization {
            target: "https://a.test/FUZZ".into(),
            granted_by: "pemilik, 2026-12-22".into(),
        };
        assert!(plan_run("ffuf", "https://a.test/FUZZ", Some(&auth)).is_ok());
        assert!(plan_run("sqlmap", "https://a.test/?id=1", None).is_err());
        assert!(plan_run("hydra", "https://a.test", Some(&auth)).is_err());
        assert!(plan_run("john", "hash", Some(&auth)).is_err());
        assert!(plan_run("hashcat", "hash", Some(&auth)).is_err());
    }

    #[test]
    fn safe_defaults() {
        let argv = plan_run("nuclei", "https://a.test", None).unwrap();
        assert!(argv.iter().any(|a| a == "info,misconfig"));
        let argv = plan_run("amass", "a.test", None).unwrap();
        assert!(argv.iter().any(|a| a == "-passive"));
    }
}
