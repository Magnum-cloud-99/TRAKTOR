//! MAGNUM background terminal: isolated sandbox job queue.
//!
//! MAGNUM submits a job (one whitelisted Kali adapter + target), a worker
//! runs it in an isolated container with CPU/RAM/time/network limits, and
//! the result comes back as tidy JSON. This module is the queue, limits,
//! whitelist gate and audit log; `deploy/sandbox/` holds Docker Compose.
//! Nothing here deploys publicly and MAGNUM itself is not modified.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::kali::{Authorization, plan_run};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxLimits {
    pub cpu_cores: f64,
    pub memory_mb: u64,
    pub timeout_secs: u64,
    /// Outbound requests per minute cap handed to the tool adapter.
    pub rate_limit_per_minute: u32,
    /// Network is egress-only to the job target; no inbound ports.
    pub network: String,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            cpu_cores: 1.0,
            memory_mb: 512,
            timeout_secs: 120,
            rate_limit_per_minute: 30,
            network: "egress-target-only".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Running,
    Done,
    Failed,
    Refused,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxJob {
    pub id: u64,
    pub tool: String,
    pub target: String,
    pub status: JobStatus,
    pub limits: SandboxLimits,
    /// Safe argv from the whitelist gate; empty when refused.
    pub argv: Vec<String>,
    pub findings: Vec<String>,
    pub error: Option<String>,
    pub queued_at: String,
    pub finished_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub job_id: u64,
    pub tool: String,
    pub target: String,
    pub authorized_by: Option<String>,
    pub event: String,
    pub at: String,
}

#[derive(Debug, Default)]
pub struct JobQueue {
    next_id: u64,
    queue: VecDeque<SandboxJob>,
    pub audit_log: Vec<AuditEntry>,
    pub max_queued: usize,
}

impl JobQueue {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            queue: VecDeque::new(),
            audit_log: Vec::new(),
            max_queued: 32,
        }
    }

    /// Enqueue after the whitelist/authorization gate. Refused jobs are
    /// recorded (status Refused) so MAGNUM can explain honestly.
    pub fn submit(
        &mut self,
        tool: &str,
        target: &str,
        authorization: Option<&Authorization>,
        now: &str,
    ) -> Result<SandboxJob, String> {
        if self.queue.len() >= self.max_queued {
            return Err("antrean sandbox penuh".into());
        }
        let id = self.next_id;
        self.next_id += 1;
        let (status, argv, error) = match plan_run(tool, target, authorization) {
            Ok(argv) => (JobStatus::Queued, argv, None),
            Err(reason) => (JobStatus::Refused, Vec::new(), Some(reason)),
        };
        let job = SandboxJob {
            id,
            tool: tool.to_string(),
            target: target.to_string(),
            status,
            limits: SandboxLimits::default(),
            argv,
            findings: Vec::new(),
            error,
            queued_at: now.to_string(),
            finished_at: None,
        };
        self.audit_log.push(AuditEntry {
            job_id: id,
            tool: tool.to_string(),
            target: target.to_string(),
            authorized_by: authorization.map(|a| a.granted_by.clone()),
            event: format!("submit:{status:?}"),
            at: now.to_string(),
        });
        self.queue.push_back(job.clone());
        Ok(job)
    }

    pub fn next_job(&mut self) -> Option<SandboxJob> {
        while let Some(mut job) = self.queue.pop_front() {
            if job.status == JobStatus::Queued {
                job.status = JobStatus::Running;
                return Some(job);
            }
        }
        None
    }

    pub fn complete(
        &mut self,
        mut job: SandboxJob,
        findings: Vec<String>,
        error: Option<String>,
        now: &str,
    ) -> SandboxJob {
        job.status = if error.is_some() {
            JobStatus::Failed
        } else {
            JobStatus::Done
        };
        job.findings = findings;
        job.error = error;
        job.finished_at = Some(now.to_string());
        self.audit_log.push(AuditEntry {
            job_id: job.id,
            tool: job.tool.clone(),
            target: job.target.clone(),
            authorized_by: None,
            event: format!("finish:{:?}", job.status),
            at: now.to_string(),
        });
        job
    }
}

/// Tidy JSON result for MAGNUM.
pub fn job_json(job: &SandboxJob) -> serde_json::Value {
    serde_json::json!({
        "id": job.id,
        "tool": job.tool,
        "target": job.target,
        "status": job.status,
        "findings": job.findings,
        "error": job.error,
        "queued_at": job.queued_at,
        "finished_at": job.finished_at,
        "limits": job.limits,
        "note": "Audit etis: tanpa eksploitasi/login paksa; temuan untuk dilaporkan ke pemilik.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_gate_and_audit() {
        let mut q = JobQueue::new();
        let ok = q
            .submit("whatweb", "https://a.test", None, "2026-12-22T12:00:00Z")
            .unwrap();
        assert_eq!(ok.status, JobStatus::Queued);
        let refused = q
            .submit("hydra", "https://a.test", None, "2026-12-22T12:00:00Z")
            .unwrap();
        assert_eq!(refused.status, JobStatus::Refused);
        let job = q.next_job().unwrap();
        assert_eq!(job.id, ok.id);
        let done = q.complete(job, vec!["nginx".into()], None, "2026-12-22T12:01:00Z");
        assert_eq!(done.status, JobStatus::Done);
        assert_eq!(q.audit_log.len(), 3);
        let json = job_json(&done);
        assert_eq!(json["status"], "done");
        assert_eq!(json["findings"][0], "nginx");
    }

    #[test]
    fn live_view_redacts_secrets() {
        let mut q = JobQueue::new();
        let job = q.submit("whatweb", "https://a.test", None, "t").unwrap();
        let html = live_view_html(
            &job,
            &[LiveEvent {
                job_id: job.id,
                at: "12:00".into(),
                kind: "output".into(),
                text: "token=abc123 password=rahasia ok".into(),
            }],
        );
        assert!(!html.contains("abc123"));
        assert!(!html.contains("rahasia"));
        assert!(html.contains("Stop job"));
        assert!(html.contains("read-only"));
    }

    #[test]
    fn authorized_only_needs_permission() {
        let mut q = JobQueue::new();
        let refused = q
            .submit("sqlmap", "https://a.test/?id=1", None, "t")
            .unwrap();
        assert_eq!(refused.status, JobStatus::Refused);
    }
}

/// Redact secrets from any log/output before display or storage.
pub fn redact_secrets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for word in text.split_inclusive(|c: char| c.is_whitespace()) {
        let lower = word.to_lowercase();
        let secret_key = [
            "token=",
            "password=",
            "passwd=",
            "secret=",
            "api_key=",
            "apikey=",
            "authorization:",
            "bearer ",
        ]
        .iter()
        .any(|k| lower.contains(k));
        if secret_key {
            if let Some(pos) = word.find(['=', ':']) {
                out.push_str(&word[..=pos]);
                out.push_str(" [DISEMBUNYIKAN]");
                if word.ends_with(char::is_whitespace) {
                    out.push(' ');
                }
                continue;
            }
            out.push_str("[DISEMBUNYIKAN] ");
            continue;
        }
        out.push_str(word);
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveEvent {
    pub job_id: u64,
    pub at: String,
    pub kind: String,
    pub text: String,
}

/// Read-only live terminal view for learning: command, streamed output,
/// tool status, time, final result and a stop button. Jono never has to
/// type terminal commands; the page only observes and can stop a job.
pub fn live_view_html(job: &SandboxJob, events: &[LiveEvent]) -> String {
    let command = redact_secrets(&job.argv.join(" "));
    let mut rows = String::new();
    for event in events {
        rows.push_str(&format!(
            "<div class=\"row\"><span class=\"time\">{}</span> <span class=\"kind\">{}</span> <pre>{}</pre></div>",
            html_escape(&event.at),
            html_escape(&event.kind),
            html_escape(&redact_secrets(&event.text)),
        ));
    }
    format!(
        "<!doctype html><html lang=\"id\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>TRAKTOR Live</title><style>\
         body{{font-family:system-ui;background:#0b1220;color:#e6edf3;margin:16px}}\
         pre{{white-space:pre-wrap;word-break:break-word;background:#111a2e;padding:8px;border-radius:8px}}\
         .time{{color:#8b9bb4}} .kind{{color:#7ee787}} button{{padding:10px 16px;border-radius:8px}}\
         </style></head><body>\
         <h1>TRAKTOR — terminal live (read-only)</h1>\
         <p>Alat: <b>{}</b> · Target: {} · Status: {:?}</p>\
         <p>Perintah:</p><pre>{}</pre>\
         <form method=\"post\" action=\"/sandbox/jobs/{}/stop\">\
         <button type=\"submit\">Stop job</button></form>\
         <h2>Output bertahap</h2>{}\
         <h2>Hasil akhir</h2><pre>{}</pre>\
         <p>Secret/token/password disembunyikan dari log.</p>\
         </body></html>",
        html_escape(&job.tool),
        html_escape(&job.target),
        job.status,
        html_escape(&command),
        job.id,
        rows,
        html_escape(&redact_secrets(&job.findings.join("\n"))),
    )
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
