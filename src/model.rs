//! Result types shared by the scanner, the reports and the CLI.

use serde::Serialize;

/// How much a single signal matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Review,
    Exposed,
}

/// What breaks if the underlying curve is broken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Label {
    /// Signatures the program checks itself can be forged.
    #[serde(rename = "forgeable authority")]
    ForgeableAuthority,
    /// Proofs the program verifies can be forged.
    #[serde(rename = "forgeable proof")]
    ForgeableProof,
    /// Data encrypted under the curve can be decrypted, including data recorded today.
    #[serde(rename = "broken privacy")]
    BrokenPrivacy,
    /// Curve cryptography is present; what it protects needs a human look.
    #[serde(rename = "needs review")]
    Review,
    /// Context, not a finding.
    #[serde(rename = "info")]
    Info,
}

impl Label {
    pub fn as_str(&self) -> &'static str {
        match self {
            Label::ForgeableAuthority => "forgeable authority",
            Label::ForgeableProof => "forgeable proof",
            Label::BrokenPrivacy => "broken privacy",
            Label::Review => "needs review",
            Label::Info => "info",
        }
    }
}

/// Overall rating of one program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Rating {
    #[serde(rename = "none detected")]
    NoneDetected,
    #[serde(rename = "review")]
    Review,
    #[serde(rename = "exposed")]
    Exposed,
    #[serde(rename = "error")]
    Error,
}

impl Rating {
    pub fn as_str(&self) -> &'static str {
        match self {
            Rating::NoneDetected => "none detected",
            Rating::Review => "review",
            Rating::Exposed => "exposed",
            Rating::Error => "error",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    /// Short machine-friendly name, e.g. `syscall:sol_secp256k1_recover`.
    pub signal: String,
    pub severity: Severity,
    pub label: Label,
    /// One sentence: what was seen and where.
    pub detail: String,
    /// Call sites or occurrences, when countable.
    pub count: usize,
}

/// A 32-byte constant assembled in code that is not a well-known address.
#[derive(Clone, Debug, Serialize)]
pub struct EmbeddedKey {
    pub address: String,
    /// True if the bytes are a valid Ed25519 point, so a private key can exist.
    /// False means a program-derived address, which nobody can sign for.
    pub on_curve: bool,
    /// Filled in by an RPC lookup: `wallet`, `program`, `data account`, `not found`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program_id: Option<String>,
    pub rating: Rating,
    pub findings: Vec<Finding>,
    pub embedded_keys: Vec<EmbeddedKey>,
    /// `upgradeable loader`, `loader v2`, `loader v4`, `local file`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loader: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgradeable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade_authority: Option<String>,
    /// `single key`, `program-controlled`, `none`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_deploy_slot: Option<u64>,
    pub elf_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub notes: Vec<String>,
}

impl Report {
    pub fn error(name: &str, program_id: Option<&str>, msg: impl Into<String>) -> Report {
        Report {
            name: name.to_string(),
            program_id: program_id.map(str::to_string),
            rating: Rating::Error,
            findings: vec![],
            embedded_keys: vec![],
            loader: None,
            upgradeable: None,
            upgrade_authority: None,
            authority_kind: None,
            last_deploy_slot: None,
            elf_size: 0,
            error: Some(msg.into()),
            notes: vec![],
        }
    }

    /// The labels that drive the rating, de-duplicated, most severe first.
    pub fn labels(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        let mut fs: Vec<&Finding> = self.findings.iter().filter(|f| f.severity > Severity::Info).collect();
        fs.sort_by_key(|f| std::cmp::Reverse(f.severity));
        for f in fs {
            let s = f.label.as_str();
            if !out.contains(&s) {
                out.push(s);
            }
        }
        out
    }
}
