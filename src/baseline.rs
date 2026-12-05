//! Comparing a scan with an earlier one.
//!
//! A bridge is exposed by design, so `--fail-on exposed` would fail its build
//! forever. A baseline lets CI accept what is already there and fail only
//! when a change adds a signal.

use std::collections::HashSet;

use serde_json::Value;

use crate::model::{Report, Severity};

/// A program is matched by its id when it has one, otherwise by name.
fn key_of(program_id: Option<&str>, name: &str) -> String {
    program_id.map(str::to_string).unwrap_or_else(|| name.to_string())
}

/// Signals (other than context-only ones) present now but absent from the
/// baseline, per program. A program the baseline does not contain counts as
/// entirely new. `baseline` is a `results.json` written by an earlier scan.
pub fn new_signals(baseline: &Value, reports: &[Report]) -> Result<Vec<(String, Vec<String>)>, String> {
    let programs = baseline["programs"].as_array().ok_or("baseline is not a pqscan results.json")?;
    let mut known: Vec<(String, HashSet<String>)> = Vec::new();
    for p in programs {
        let name = p["name"].as_str().ok_or("baseline entry has no name")?;
        let signals = p["findings"]
            .as_array()
            .map(|fs| {
                fs.iter()
                    .filter(|f| f["severity"].as_str() != Some("info"))
                    .filter_map(|f| f["signal"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        known.push((key_of(p["program_id"].as_str(), name), signals));
    }
    let mut out = Vec::new();
    for r in reports {
        let key = key_of(r.program_id.as_deref(), &r.name);
        let before = known.iter().find(|(k, _)| *k == key).map(|(_, s)| s);
        let added: Vec<String> = r
            .findings
            .iter()
            .filter(|f| f.severity > Severity::Info)
            .filter(|f| before.is_none_or(|s| !s.contains(&f.signal)))
            .map(|f| f.signal.clone())
            .collect();
        if !added.is_empty() {
            out.push((r.name.clone(), added));
        }
    }
    Ok(out)
}
