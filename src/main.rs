use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use pqscan::model::{Rating, Report};
use pqscan::{detect, known, report, rpc};

const USAGE: &str = "\
pqscan: post-quantum exposure scanner for Solana programs

USAGE:
    pqscan [OPTIONS] <TARGET>...
    pqscan [OPTIONS] --list <FILE>

TARGETS:
    A path to a program binary (.so), a directory of them, or a program id.
    Program ids are fetched from the RPC endpoint.

OPTIONS:
    --list <FILE>       JSON list of programs: [{\"name\": \"...\", \"id\": \"...\"}, ...]
    --rpc <URL>         RPC endpoint [env: SOLANA_RPC_URL] [default: https://api.mainnet-beta.solana.com]
    --out <DIR>         Write report.md, results.json and results.csv to DIR
    --fail-on <LEVEL>   Exit with status 2 if any program is rated LEVEL or worse: exposed | review
    --resolve-keys      Look up embedded addresses over RPC (wallet, program, ...)
    --save-elf          With --out, also save fetched binaries to DIR/elf
    --delay <SECONDS>   Pause between RPC calls [default: 0.4]
    --json              Print results as JSON instead of the summary table
    -h, --help          Show this help
    -V, --version       Show the version

EXIT STATUS:
    0  scan finished, nothing at or above --fail-on
    1  at least one program could not be scanned, or bad arguments
    2  at least one program at or above --fail-on
";

struct Args {
    targets: Vec<String>,
    list: Option<String>,
    rpc: String,
    out: Option<PathBuf>,
    fail_on: Option<Rating>,
    resolve_keys: bool,
    save_elf: bool,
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
        resolve_keys: false,
        save_elf: false,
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
    Ok(Some(a))
}

enum Job {
    File { name: String, path: PathBuf },
    Id { name: String, id: String },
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
            for f in files {
                let name = f.file_stem().unwrap_or_default().to_string_lossy().into_owned();
                out.push(Job::File { name, path: f });
            }
        } else if p.is_file() {
            let name = p.file_stem().unwrap_or_default().to_string_lossy().into_owned();
            out.push(Job::File { name, path: p.to_path_buf() });
        } else {
            out.push(Job::Id { name: t.clone(), id: t.clone() });
        }
    }
    Ok(out)
}

fn run(a: Args) -> Result<ExitCode, String> {
    let jobs = jobs(&a)?;
    if jobs.is_empty() {
        return Err("nothing to scan: no .so files found".into());
    }
    if let Some(out) = &a.out {
        std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    }
    let client = rpc::Rpc::new(&a.rpc, rpc::Http::new(), Duration::from_secs_f64(a.delay));
    let total = jobs.len();
    let mut reports: Vec<Report> = Vec::with_capacity(total);
    for (i, job) in jobs.into_iter().enumerate() {
        let rep = match job {
            Job::File { name, path } => match std::fs::read(&path) {
                Ok(bytes) => {
                    let mut r = detect::analyze_elf(&bytes, &name, None);
                    r.loader = Some("local file".into());
                    r
                }
                Err(e) => Report::error(&name, None, format!("{}: {e}", path.display())),
            },
            Job::Id { name, id } => {
                if known::decode_b58(&id).is_none() {
                    Report::error(&name, Some(&id), "not a file and not a valid program id")
                } else {
                    match rpc::fetch_program(&client, &id) {
                        Ok(info) => {
                            let mut r = detect::analyze_elf(&info.elf, &name, Some(&id));
                            r.loader = Some(info.loader);
                            r.upgradeable = Some(info.upgradeable);
                            r.upgrade_authority = info.upgrade_authority;
                            r.authority_kind = Some(info.authority_kind);
                            r.last_deploy_slot = info.last_deploy_slot;
                            if a.save_elf {
                                if let Some(out) = &a.out {
                                    let dir = out.join("elf");
                                    let _ = std::fs::create_dir_all(&dir);
                                    let _ = std::fs::write(dir.join(format!("{id}.so")), &info.elf);
                                }
                            }
                            r
                        }
                        Err(e) => Report::error(&name, Some(&id), e),
                    }
                }
            }
        };
        eprintln!("[{}/{}] {}", i + 1, total, report::summary_line(&rep));
        reports.push(rep);
    }

    if a.resolve_keys {
        if let Err(e) = rpc::resolve_embedded_keys(&client, &mut reports) {
            eprintln!("warning: could not resolve embedded addresses: {e}");
        }
    }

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

    let errors = reports.iter().any(|r| r.rating == Rating::Error);
    let tripped = a.fail_on.is_some_and(|level| {
        reports.iter().any(|r| r.rating != Rating::Error && r.rating >= level)
    });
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
