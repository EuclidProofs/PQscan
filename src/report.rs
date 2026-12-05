//! Markdown, JSON and CSV output.

use crate::graph::Reach;
use crate::model::{Rating, Report, Severity};

fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn control(r: &Report) -> String {
    match (r.upgradeable, r.authority_kind.as_deref(), r.loader.as_deref()) {
        (Some(true), Some(kind), _) => format!("upgradeable, {kind}"),
        (Some(false), _, _) => "no upgrade key".into(),
        (_, _, Some(l)) => l.to_string(),
        _ => "unknown".into(),
    }
}

fn what_breaks(r: &Report) -> String {
    let l = r.labels();
    if l.is_empty() {
        "—".into()
    } else {
        l.join(", ")
    }
}

fn reach_word(r: Option<Reach>) -> &'static str {
    match r {
        Some(Reach::Direct) => "yes",
        Some(Reach::Indirect) => "indirect only",
        Some(Reach::NoPath) => "no path found",
        None => "—",
    }
}

fn signals(r: &Report) -> String {
    let s: Vec<String> = r
        .findings
        .iter()
        .filter(|f| f.severity > Severity::Info)
        .map(|f| f.signal.rsplit(':').next().unwrap_or(&f.signal).to_string())
        .collect();
    if s.is_empty() {
        "—".into()
    } else {
        s.join(", ")
    }
}

pub fn markdown(reports: &[Report], meta: &str) -> String {
    let count = |x: Rating| reports.iter().filter(|r| r.rating == x).count();
    let mut sorted: Vec<&Report> = reports.iter().collect();
    sorted.sort_by(|a, b| b.rating.cmp(&a.rating).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));

    let mut o = String::new();
    o.push_str("# pqscan report\n\n");
    o.push_str(meta);
    o.push_str("\n\n");
    o.push_str("What each program relies on that the network's post-quantum migration does not replace. ");
    o.push_str("This is static analysis of the deployed binary: a signal shows that the cryptography is present and whether the entrypoint can reach it, not what the program uses it for.\n\n");
    o.push_str("## Summary\n\n");
    o.push_str("| Rating | Programs |\n|---|---|\n");
    o.push_str(&format!("| Exposed | {} |\n", count(Rating::Exposed)));
    o.push_str(&format!("| Review | {} |\n", count(Rating::Review)));
    o.push_str(&format!("| None detected | {} |\n", count(Rating::NoneDetected)));
    if count(Rating::Error) > 0 {
        o.push_str(&format!("| Could not scan | {} |\n", count(Rating::Error)));
    }
    let stuck: Vec<&&Report> =
        sorted.iter().filter(|r| r.rating == Rating::Exposed && r.upgradeable == Some(false)).collect();
    if !stuck.is_empty() {
        o.push_str(&format!(
            "\n**{} exposed with no upgrade key:** {}. Their teams cannot fix these in place. A fix means a new deployment that users move to, or, for programs maintained by the core developers, a network upgrade.\n",
            stuck.len(),
            stuck.iter().map(|r| r.name.as_str()).collect::<Vec<_>>().join(", ")
        ));
    }
    let inherited: Vec<&&Report> =
        sorted.iter().filter(|r| r.rating != Rating::Exposed && !r.depends_on_exposed.is_empty()).collect();
    if !inherited.is_empty() {
        o.push_str(&format!(
            "\n**{} not exposed themselves but refer to a program that is.** See Inherited exposure below.\n",
            inherited.len()
        ));
    }

    o.push_str("\n## Programs\n\n");
    o.push_str("| Program | Rating | What breaks | Reachable | Control | Signals |\n|---|---|---|---|---|---|\n");
    for r in &sorted {
        o.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            cell(&r.name),
            r.rating.as_str(),
            cell(&what_breaks(r)),
            reach_word(r.reach()),
            cell(&control(r)),
            cell(&signals(r))
        ));
    }

    let dependents: Vec<&&Report> = sorted.iter().filter(|r| !r.depends_on_exposed.is_empty()).collect();
    if !dependents.is_empty() {
        o.push_str("\n## Inherited exposure\n\n");
        o.push_str("Programs whose binary contains the address of a program rated exposed. If they act on what that program verifies, they inherit its exposure. A reference alone does not show how much they rely on it.\n\n");
        o.push_str("| Program | Own rating | Refers to |\n|---|---|---|\n");
        for r in dependents {
            o.push_str(&format!(
                "| {} | {} | {} |\n",
                cell(&r.name),
                r.rating.as_str(),
                cell(&r.depends_on_exposed.join(", "))
            ));
        }
    }

    o.push_str("\n## Details\n");
    for r in &sorted {
        o.push_str(&format!("\n### {}\n\n", r.name));
        if let Some(id) = &r.program_id {
            o.push_str(&format!("- Program id: `{id}`\n"));
        }
        o.push_str(&format!("- Rating: **{}**\n", r.rating.as_str()));
        if let Some(e) = &r.error {
            o.push_str(&format!("- Error: {e}\n"));
            continue;
        }
        o.push_str(&format!("- Control: {}\n", control(r)));
        if let Some(a) = &r.upgrade_authority {
            o.push_str(&format!("- Upgrade authority: `{a}`\n"));
        }
        if let Some(s) = r.last_deploy_slot {
            o.push_str(&format!("- Last deployed at slot: {s}\n"));
        }
        o.push_str(&format!("- Binary size: {} bytes\n", r.elf_size));
        if let Some(g) = &r.graph {
            o.push_str(&format!(
                "- Call graph: {} functions, {} reachable from the entrypoint by direct calls, {} only through indirect calls, {} with no path found\n",
                g.functions, g.direct, g.indirect, g.no_path
            ));
        }
        if !r.depends_on_exposed.is_empty() {
            o.push_str(&format!("- Refers to exposed programs: {}\n", r.depends_on_exposed.join(", ")));
        }
        for n in &r.notes {
            o.push_str(&format!("- Note: {n}\n"));
        }
        if r.findings.is_empty() {
            o.push_str("\nNo curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.\n");
        } else {
            o.push_str("\n| Severity | What breaks | Reachable | Finding |\n|---|---|---|---|\n");
            for f in &r.findings {
                let sev = match f.severity {
                    Severity::Exposed => "exposed",
                    Severity::Review => "review",
                    Severity::Info => "info",
                };
                o.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    sev,
                    f.label.as_str(),
                    reach_word(f.reach),
                    cell(&f.detail)
                ));
            }
        }
        let shown: Vec<_> = r.embedded_keys.iter().filter(|k| k.on_curve).take(12).collect();
        if !shown.is_empty() {
            o.push_str("\nEmbedded addresses that are valid keys:\n\n");
            for k in &shown {
                match &k.resolved {
                    Some(w) => o.push_str(&format!("- `{}`: {}, {}\n", k.address, w, k.usage)),
                    None => o.push_str(&format!("- `{}`: {}\n", k.address, k.usage)),
                }
            }
            let total = r.embedded_keys.iter().filter(|k| k.on_curve).count();
            if total > shown.len() {
                o.push_str(&format!("- and {} more (see results.json)\n", total - shown.len()));
            }
        }
    }
    o
}

pub fn json(reports: &[Report], meta: &str) -> String {
    serde_json::to_string_pretty(&serde_json::json!({ "meta": meta, "programs": reports })).expect("serialisable")
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn csv(reports: &[Report]) -> String {
    let mut o = String::from(
        "name,program_id,rating,what_breaks,reachable,control,upgrade_authority,signals,refers_to_exposed,error\n",
    );
    for r in reports {
        let row = [
            r.name.clone(),
            r.program_id.clone().unwrap_or_default(),
            r.rating.as_str().to_string(),
            r.labels().join("; "),
            r.reach().map(|x| x.as_str().to_string()).unwrap_or_default(),
            control(r),
            r.upgrade_authority.clone().unwrap_or_default(),
            r.findings
                .iter()
                .filter(|f| f.severity > Severity::Info)
                .map(|f| f.signal.clone())
                .collect::<Vec<_>>()
                .join("; "),
            r.depends_on_exposed.join("; "),
            r.error.clone().unwrap_or_default(),
        ];
        o.push_str(&row.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(","));
        o.push('\n');
    }
    o
}

/// One line per program for the terminal.
pub fn summary_line(r: &Report) -> String {
    let mut extra = match &r.error {
        Some(e) => e.clone(),
        None => what_breaks(r),
    };
    match r.reach() {
        Some(Reach::Indirect) => extra.push_str(" (indirect only)"),
        Some(Reach::NoPath) => extra.push_str(" (no path found)"),
        _ => {}
    }
    if !r.depends_on_exposed.is_empty() {
        extra.push_str(&format!("  [refers to: {}]", r.depends_on_exposed.join(", ")));
    }
    format!("{:<14} {:<34} {}", r.rating.as_str(), r.name, extra)
}
