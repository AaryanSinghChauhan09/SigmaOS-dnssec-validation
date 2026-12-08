#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-dnssec-validation: real DNSSEC validation via `dig`/`delv`.
//!
//! Runs `dig @server NAME TYPE +dnssec` and inspects the reply:
//! the `ad` (authentic data) flag in the header flags line, the
//! `status:` rcode, and RRSIG records in the answer section.
//! `delv` is used for full chain validation diagnostics.
//! Binaries are env-overridable (`SIGMAOS_DIG`, `SIGMAOS_DELV`).

use std::fmt;
use std::process::Command;

#[derive(Debug)]
pub enum DnssecError {
    Backend { tool: &'static str, stderr: String },
    InvalidName(String),
    InvalidType(String),
    Parse(String),
}

impl fmt::Display for DnssecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend { tool, stderr } => write!(f, "{tool}: {}", stderr.trim()),
            Self::InvalidName(n) => write!(f, "invalid domain name {n:?}"),
            Self::InvalidType(t) => write!(f, "invalid query type {t:?}"),
            Self::Parse(m) => write!(f, "parse error: {m}"),
        }
    }
}

impl std::error::Error for DnssecError {}

/// Result of a DNSSEC-aware query.
#[derive(Debug, Clone, PartialEq)]
pub struct DnssecResult {
    /// Domain queried.
    pub name: String,
    /// Query type (`A`, `AAAA`, `MX`, ...).
    pub qtype: String,
    /// Resolver rcode (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, ...).
    pub status: String,
    /// `ad` flag present — resolver validated the chain.
    pub ad_bit: bool,
    /// Number of RRSIG records in the answer.
    pub rrsig_count: usize,
    /// `cd` flag was set in query (checking disabled) — we never set it.
    pub raw: String,
}

impl DnssecResult {
    /// DNSSEC-validated: AD bit set and answer carries RRSIGs.
    pub fn validated(&self) -> bool {
        self.ad_bit && self.rrsig_count > 0 && self.status == "NOERROR"
    }
}

/// Loose domain-name validation.
pub fn validate_name(name: &str) -> Result<(), DnssecError> {
    let n = name.trim().trim_end_matches('.');
    if n.is_empty()
        || n.len() > 253
        || n.chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
        || n.split('.').any(|l| l.is_empty() || l.len() > 63)
    {
        return Err(DnssecError::InvalidName(name.to_string()));
    }
    Ok(())
}

/// Common query types allowed.
const QTYPES: &[&str] = &[
    "A", "AAAA", "MX", "NS", "TXT", "SOA", "SRV", "CNAME", "PTR", "CAA", "DS", "DNSKEY",
];

pub fn validate_qtype(t: &str) -> Result<String, DnssecError> {
    let u = t.trim().to_ascii_uppercase();
    if QTYPES.contains(&u.as_str()) {
        Ok(u)
    } else {
        Err(DnssecError::InvalidType(t.to_string()))
    }
}

/// DNSSEC validator backend.
pub struct Dnssec {
    dig_bin: String,
    delv_bin: String,
}

impl Dnssec {
    pub fn new() -> Self {
        Self {
            dig_bin: std::env::var("SIGMAOS_DIG").unwrap_or_else(|_| "dig".into()),
            delv_bin: std::env::var("SIGMAOS_DELV").unwrap_or_else(|_| "delv".into()),
        }
    }

    /// `dig [@server] NAME TYPE +dnssec` → parsed result.
    pub fn query(
        &self,
        name: &str,
        qtype: &str,
        server: Option<&str>,
    ) -> Result<DnssecResult, DnssecError> {
        validate_name(name)?;
        let qtype = validate_qtype(qtype)?;
        let mut args: Vec<String> = Vec::new();
        if let Some(s) = server {
            args.push(format!("@{s}"));
        }
        args.push(name.trim_end_matches('.').to_string());
        args.push(qtype.clone());
        args.extend([
            "+dnssec".into(),
            "+noall".into(),
            "+answer".into(),
            "+comments".into(),
        ]);
        let out = Command::new(&self.dig_bin)
            .args(&args)
            .output()
            .map_err(|_| DnssecError::Backend {
                tool: "dig",
                stderr: "not found".into(),
            })?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        // dig exits 0 even for NXDOMAIN/SERVFAIL; only hard failures
        // (usage error, no server) are nonzero with empty stdout.
        if stdout.is_empty() && !out.status.success() {
            return Err(DnssecError::Backend {
                tool: "dig",
                stderr: if stderr.is_empty() {
                    "query failed".into()
                } else {
                    stderr
                },
            });
        }
        parse_dig_output(name, &qtype, &stdout)
    }

    /// `delv NAME` — full DNSSEC chain validation output (verbatim).
    pub fn delv(&self, name: &str, server: Option<&str>) -> Result<String, DnssecError> {
        validate_name(name)?;
        let mut args: Vec<String> = Vec::new();
        if let Some(s) = server {
            args.push(format!("@{s}"));
        }
        args.push(name.trim_end_matches('.').to_string());
        let out = Command::new(&self.delv_bin)
            .args(&args)
            .output()
            .map_err(|_| DnssecError::Backend {
                tool: "delv",
                stderr: "not found".into(),
            })?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if !out.status.success() && stdout.is_empty() {
            return Err(DnssecError::Backend {
                tool: "delv",
                stderr: if stderr.is_empty() {
                    "query failed".into()
                } else {
                    stderr
                },
            });
        }
        Ok(if stdout.is_empty() { stderr } else { stdout })
    }
}

impl Default for Dnssec {
    fn default() -> Self {
        Self::new()
    }
}

/// Parse `dig +dnssec +noall +answer +comments` output.
pub fn parse_dig_output(name: &str, qtype: &str, out: &str) -> Result<DnssecResult, DnssecError> {
    let mut status = "NOERROR".to_string();
    let mut ad_bit = false;
    let mut rrsig_count = 0usize;
    let mut in_answer = false;
    for line in out.lines() {
        let t = line.trim();
        if t.starts_with(";; flags:") {
            // flags: qr rd ra ad; QUERY: 1, ANSWER: 2, ...
            if let Some(flags) = t.strip_prefix(";; flags:") {
                let flag_str = flags.split(';').next().unwrap_or("");
                ad_bit = flag_str.split_whitespace().any(|f| f == "ad");
            }
        } else if t.starts_with(";; ->>HEADER<<- opcode:") {
            // status appears on the ->>HEADER<<- line or STATUS line
        } else if let Some(rest) = t.strip_prefix(";; ->>HEADER<<-") {
            // rcode may appear as "status: NOERROR," inside header line
            if let Some(pos) = rest.find("status:") {
                let after = &rest[pos + 7..];
                let code: String = after
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphabetic())
                    .collect();
                if !code.is_empty() {
                    status = code;
                }
            }
        }
        if t == ";; ANSWER SECTION:" {
            in_answer = true;
            continue;
        }
        if t.starts_with(";;") && in_answer {
            in_answer = false;
        }
        if in_answer {
            // RRSIG records have type RRSIG in the answer line.
            if t.split_whitespace().any(|tok| tok == "RRSIG") {
                rrsig_count += 1;
            }
        }
    }
    // dig prints "status:" on the OPT pseudo-section too; also check
    // standalone ";; ->>HEADER<<- ... status: X," format variants.
    if status == "NOERROR" {
        for line in out.lines() {
            let t = line.trim();
            if t.contains("status:") {
                if let Some(pos) = t.find("status:") {
                    let after = &t[pos + 7..];
                    let code: String = after
                        .trim_start()
                        .chars()
                        .take_while(|c| c.is_ascii_alphabetic())
                        .collect();
                    if !code.is_empty() {
                        status = code;
                        break;
                    }
                }
            }
        }
    }
    Ok(DnssecResult {
        name: name.to_string(),
        qtype: qtype.to_string(),
        status,
        ad_bit,
        rrsig_count,
        raw: out.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 12345\n;; flags: qr rd ra ad; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1\n\n;; ANSWER SECTION:\nexample.com.\t300\tIN\tA\t93.184.216.34\nexample.com.\t300\tIN\tRRSIG\tA 8 2 300 20240101000000 20231201000000 12345 example.com. abcdef==\n";

    #[test]
    fn test_parse_secure() {
        let r = parse_dig_output("example.com", "A", SAMPLE).unwrap();
        assert_eq!(r.status, "NOERROR");
        assert!(r.ad_bit);
        assert_eq!(r.rrsig_count, 1);
        assert!(r.validated());
    }

    #[test]
    fn test_parse_unsigned() {
        let out = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr rd ra; QUERY: 1, ANSWER: 1\n\n;; ANSWER SECTION:\nfoo.local.\t120\tIN\tA\t192.168.1.1\n";
        let r = parse_dig_output("foo.local", "A", out).unwrap();
        assert!(!r.ad_bit);
        assert_eq!(r.rrsig_count, 0);
        assert!(!r.validated());
    }

    #[test]
    fn test_validate() {
        assert!(validate_name("example.com").is_ok());
        assert!(validate_name("a.b.c.d.example.org.").is_ok());
        assert!(validate_name("bad name!").is_err());
        assert!(validate_name("..double..dot..").is_err());
        assert!(validate_qtype("a").is_ok());
        assert!(validate_qtype("dnskey").is_ok());
        assert!(validate_qtype("BOGUS").is_err());
    }

    #[test]
    fn test_query_with_stub_dig() {
        let dir = std::env::temp_dir().join(format!("sigmaos-dnssec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let stub = dir.join("dig");
        std::fs::write(&stub, format!("#!/bin/sh\ncat <<'EOF'\n{SAMPLE}\nEOF\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let d = Dnssec {
            dig_bin: stub.to_string_lossy().into_owned(),
            delv_bin: "/bin/true".into(),
        };
        let r = d.query("example.com", "A", Some("1.1.1.1")).unwrap();
        assert!(r.validated());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
