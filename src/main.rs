use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use pqscan::model::{Rating, Report};
use pqscan::{baseline, detect, known, report, rpc};

const USAGE: &str = "\
pqscan: post-quantum exposure scanner for Solana programs

USAGE:
    pqscan [OPTIONS] <TARGET>...
    pqscan [OPTIONS] --list <FILE>

TARGETS:
    A path to a program binary (.so), a directory of them, or a program id.
    Program ids are fetched from the RPC endpoint. A file named <program id>.so
    is scanned as that program.

OPTIONS:
    --list <FILE>       JSON list of programs: [{\"name\": \"...\", \"id\": \"...\"}, ...]
    --rpc <URL>         RPC endpoint [env: SOLANA_RPC_URL] [default: https://api.mainnet-beta.solana.com]
    --out <DIR>         Write report.md, results.json and results.csv to DIR
    --fail-on <LEVEL>   Exit with status 2 if any program is rated LEVEL or worse: exposed | review
    --baseline <FILE>   A results.json from an earlier scan. Exit with status 2 if any
                        program has a signal the baseline does not
    --resolve-keys      Look up embedded addresses over RPC (wallet, program, ...)
    --save-elf          With --out, save fetched binaries and their loader state to DIR/elf
    --elf-dir <DIR>     Read programs from DIR/<id>.so (as written by --save-elf)
                        instead of fetching them, so a scan can be repeated offline
    --delay <SECONDS>   Pause between RPC calls [default: 0.4]
    --json              Print results as JSON instead of the summary table
    -h, --help          Show this help
    -V, --version       Show the version

EXIT STATUS:
    0  scan finished, nothing at or above --fail-on and nothing new against --baseline
    1  at least one program could not be scanned, or bad arguments
    2  at least one program at or above --fail-on, or new against --baseline
";

struct Args {
    targets: Vec<String>,
    list: Option<String>,
    rpc: String,
    out: Option<PathBuf>,
    fail_on: Option<Rating>,
    baseline: Option<String>,
    resolve_keys: bool,
    save_elf: bool,
    elf_dir: Option<PathBuf>,
    delay: f64,
    json: bool,
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut a = Args {
        targets: vec![],
        list: None,
        rpc: std::env::var("SOLANA_RPC_URL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "https://api.mainnet-beta.solana.com".into()),
        out: None,
        fail_on: None,
        baseline: None,
        resolve_keys: false,
        save_elf: false,
        elf_dir: None,
        delay: 0.4,
        json: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = |name: &str| it.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("pqscan {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--list" => a.list = Some(value("--list")?),
            "--rpc" => a.rpc = value("--rpc")?,
            "--out" => a.out = Some(PathBuf::from(value("--out")?)),
            "--baseline" => a.baseline = Some(value("--baseline")?),
            "--elf-dir" => a.elf_dir = Some(PathBuf::from(value("--elf-dir")?)),
            "--fail-on" => {
                a.fail_on = Some(match value("--fail-on")?.as_str() {
                    "exposed" => Rating::Exposed,
                    "review" => Rating::Review,
                    other => return Err(format!("--fail-on takes exposed or review, not {other}")),
                })
            }
            "--delay" => {
                a.delay = value("--delay")?.parse().map_err(|_| "--delay takes a number of seconds".to_string())?;
                if !(0.0..=60.0).contains(&a.delay) {
                    return Err("--delay must be between 0 and 60".into());
                }
            }
            "--resolve-keys" => a.resolve_keys = true,
            "--save-elf" => a.save_elf = true,
            "--json" => a.json = true,
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            _ => a.targets.push(arg),
        }
    }
    if a.targets.is_empty() && a.list.is_none() {
        return Err("nothing to scan: give program ids, .so paths, or --list".into());
    }
    if a.save_elf && a.out.is_none() {
        return Err("--save-elf needs --out".into());
    }
    Ok(Some(a))
}

enum Job {
    File { name: String, id: Option<String>, path: PathBuf },
    Id { name: String, id: String },
}

fn file_job(path: PathBuf) -> Job {
    let stem = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    // A file saved as <program id>.so keeps its identity.
    let id = known::decode_b58(&stem).map(|_| stem.clone());
    Job::File { name: stem, id, path }
}

fn jobs(a: &Args) -> Result<Vec<Job>, String> {
    let mut out = Vec::new();
    if let Some(list) = &a.list {
        let text = std::fs::read_to_string(list).map_err(|e| format!("{list}: {e}"))?;
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("{list}: {e}"))?;
        for e in v.as_array().ok_or(format!("{list}: expected a JSON list"))? {
            let id = e["id"].as_str().ok_or(format!("{list}: an entry has no id"))?.to_string();
            let name = e["name"].as_str().unwrap_or(&id).to_string();
            out.push(Job::Id { name, id });
        }
    }
    for t in &a.targets {
        let p = Path::new(t);
        if p.is_dir() {
            let mut files: Vec<PathBuf> = std::fs::read_dir(p)
                .map_err(|e| format!("{t}: {e}"))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|f| f.extension().is_some_and(|x| x == "so"))
                .collect();
            files.sort();
            out.extend(files.into_iter().map(file_job));
        } else if p.is_file() {
            out.push(file_job(p.to_path_buf()));
        } else {
            out.push(Job::Id { name: t.clone(), id: t.clone() });
        }
    }
    Ok(out)
}

/// Loader state saved next to the binaries by `--save-elf`.
fn load_index(dir: &Path) -> serde_json::Value {
    std::fs::read_to_string(dir.join("index.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(serde_json::Value::Null)
}

fn apply_loader(r: &mut Report, v: &serde_json::Value) {
    if let Some(l) = v["loader"].as_str() {
        r.loader = Some(l.to_string());
        r.upgradeable = v["upgradeable"].as_bool();
        r.upgrade_authority = v["upgrade_authority"].as_str().map(str::to_string);
        r.authority_kind = v["authority_kind"].as_str().map(str::to_string);
        r.last_deploy_slot = v["last_deploy_slot"].as_u64();
    }
}

fn run(a: Args) -> Result<ExitCode, String> {
    let jobs = jobs(&a)?;
    if jobs.is_empty() {
        return Err("nothing to scan: no .so files found".into());
    }
    let baseline_json: Option<serde_json::Value> = match &a.baseline {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            Some(serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?)
        }
        None => None,
    };
    if let Some(out) = &a.out {
        std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    }

    // Every program in the scan, so references between them can be found.
    let watch: Vec<([u8; 32], String)> = jobs
        .iter()
        .filter_map(|j| match j {
            Job::File { name, id: Some(id), .. } | Job::Id { name, id } => {
                known::decode_b58(id).map(|b| (b, name.clone()))
            }
            _ => None,
        })
        .collect();
    let opts = detect::Options { watch: &watch };

    let client = rpc::Rpc::new(&a.rpc, rpc::Http::new(), Duration::from_secs_f64(a.delay));
    let saved = a.elf_dir.as_deref().map(load_index).unwrap_or(serde_json::Value::Null);
    let mut index = serde_json::Map::new();
    let total = jobs.len();
    let mut reports: Vec<Report> = Vec::with_capacity(total);
    for (i, job) in jobs.into_iter().enumerate() {
        let rep = match job {
            Job::File { name, id, path } => match std::fs::read(&path) {
                Ok(bytes) => {
                    let mut r = detect::analyze_elf_with(&bytes, &name, id.as_deref(), &opts);
                    r.loader = Some("local file".into());
                    if let (Some(id), Some(dir)) = (&id, path.parent()) {
                        apply_loader(&mut r, &load_index(dir)[id.as_str()]);
                    }
                    r
                }
                Err(e) => Report::error(&name, id.as_deref(), format!("{}: {e}", path.display())),
            },
            Job::Id { name, id } => {
                if known::decode_b58(&id).is_none() {
                    Report::error(&name, Some(&id), "not a file and not a valid program id")
                } else if let Some(dir) = &a.elf_dir {
                    let path = dir.join(format!("{id}.so"));
                    match std::fs::read(&path) {
                        Ok(bytes) => {
                            let mut r = detect::analyze_elf_with(&bytes, &name, Some(&id), &opts);
                            r.loader = Some("local file".into());
                            apply_loader(&mut r, &saved[id.as_str()]);
                            r
                        }
                        Err(e) => Report::error(&name, Some(&id), format!("{}: {e}", path.display())),
                    }
                } else {
                    match rpc::fetch_program(&client, &id) {
                        Ok(info) => {
                            let mut r = detect::analyze_elf_with(&info.elf, &name, Some(&id), &opts);
                            let meta = serde_json::json!({
                                "loader": info.loader,
                                "upgradeable": info.upgradeable,
                                "upgrade_authority": info.upgrade_authority,
                                "authority_kind": info.authority_kind,
                                "last_deploy_slot": info.last_deploy_slot,
                            });
                            apply_loader(&mut r, &meta);
                            if a.save_elf {
                                if let Some(out) = &a.out {
                                    let dir = out.join("elf");
                                    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                                    std::fs::write(dir.join(format!("{id}.so")), &info.elf)
                                        .map_err(|e| format!("{}: {e}", dir.display()))?;
                                    index.insert(id.clone(), meta);
                                }
                            }
                            r
                        }
                        Err(e) => Report::error(&name, Some(&id), e),
                    }
                }
            }
        };
        match &rep.error {
            Some(e) => eprintln!("[{}/{}] {}: {}", i + 1, total, rep.name, e),
            None => eprintln!("[{}/{}] scanned {}", i + 1, total, rep.name),
        }
        reports.push(rep);
    }
    if !index.is_empty() {
        if let Some(out) = &a.out {
            let path = out.join("elf").join("index.json");
            let body = serde_json::to_string_pretty(&serde_json::Value::Object(index)).expect("serialisable");
            std::fs::write(&path, body).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }

    if a.resolve_keys {
        if let Err(e) = rpc::resolve_embedded_keys(&client, &mut reports) {
            eprintln!("warning: could not resolve embedded addresses: {e}");
        }
    }
    // After key resolution, which can raise a rating.
    detect::link_dependencies(&mut reports);

    let meta = format!("Scanned with pqscan {} (Euclid Research).", env!("CARGO_PKG_VERSION"));
    if let Some(out) = &a.out {
        let write = |name: &str, body: String| {
            std::fs::write(out.join(name), body).map_err(|e| format!("{}: {e}", out.join(name).display()))
        };
        write("report.md", report::markdown(&reports, &meta))?;
        write("results.json", report::json(&reports, &meta))?;
        write("results.csv", report::csv(&reports))?;
        eprintln!("wrote {}/report.md, results.json, results.csv", out.display());
    }
    if a.json {
        println!("{}", report::json(&reports, &meta));
    } else {
        for r in &reports {
            println!("{}", report::summary_line(r));
        }
    }

    let mut tripped = a.fail_on.is_some_and(|level| {
        reports.iter().any(|r| r.rating != Rating::Error && r.rating >= level)
    });
    if let Some(b) = &baseline_json {
        let added = baseline::new_signals(b, &reports)?;
        for (name, signals) in &added {
            eprintln!("new against baseline: {name}: {}", signals.join(", "));
        }
        if added.is_empty() {
            eprintln!("nothing new against the baseline");
        } else {
            tripped = true;
        }
    }
    let errors = reports.iter().any(|r| r.rating == Rating::Error);
    Ok(if tripped {
        ExitCode::from(2)
    } else if errors {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn main() -> ExitCode {
    match parse_args() {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(a)) => match run(a) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },
        Err(e) => {
            eprintln!("error: {e}\n\nRun pqscan --help for usage.");
            ExitCode::from(1)
        }
    }
}
