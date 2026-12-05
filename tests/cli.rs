//! The command-line tool end to end, on local files.

mod common;

use std::path::PathBuf;
use std::process::Command;

use common::*;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pqscan"))
}

fn workdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pqscan-cli-{}-{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn exposed() -> Vec<u8> {
    let mut p = Program::new();
    p.call_import("sol_secp256k1_recover");
    p.build()
}

fn review() -> Vec<u8> {
    let mut p = Program::new();
    p.call_import("sol_curve_group_op");
    p.build()
}

fn clean() -> Vec<u8> {
    Program::new().build()
}

#[test]
fn exit_status_follows_fail_on() {
    let d = workdir("exit");
    std::fs::write(d.join("a_exposed.so"), exposed()).unwrap();
    std::fs::write(d.join("b_review.so"), review()).unwrap();
    std::fs::write(d.join("c_clean.so"), clean()).unwrap();
    let code = |args: &[&str]| bin().args(args).output().unwrap().status.code().unwrap();
    let p = |f: &str| d.join(f).to_string_lossy().into_owned();

    // Without --fail-on a finished scan is a success, whatever it found.
    assert_eq!(code(&[&p("a_exposed.so")]), 0);
    assert_eq!(code(&[&p("a_exposed.so"), "--fail-on", "exposed"]), 2);
    assert_eq!(code(&[&p("b_review.so"), "--fail-on", "exposed"]), 0);
    assert_eq!(code(&[&p("b_review.so"), "--fail-on", "review"]), 2);
    assert_eq!(code(&[&p("c_clean.so"), "--fail-on", "review"]), 0);
    // A directory scans every .so in it.
    assert_eq!(code(&[&d.to_string_lossy(), "--fail-on", "exposed"]), 2);
}

#[test]
fn unreadable_input_is_exit_1() {
    let d = workdir("bad");
    std::fs::write(d.join("junk.so"), b"not a program").unwrap();
    let out = bin().arg(d.join("junk.so")).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("error"));

    // Neither a file nor a valid program id: reported without touching the network.
    let out = bin().arg("definitely-not-a-program").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("not a valid program id"));
}

#[test]
fn bad_arguments_are_rejected() {
    for args in [vec![], vec!["--fail-on", "maybe", "x.so"], vec!["--nope"], vec!["--out"], vec!["--delay", "-1", "x.so"]] {
        let out = bin().args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(!out.stderr.is_empty());
    }
    assert_eq!(bin().arg("--help").output().unwrap().status.code(), Some(0));
    let v = bin().arg("--version").output().unwrap();
    assert!(String::from_utf8_lossy(&v.stdout).starts_with("pqscan "));
}

#[test]
fn out_dir_gets_three_reports_and_json_goes_to_stdout() {
    let d = workdir("out");
    std::fs::write(d.join("bridge.so"), exposed()).unwrap();
    let out_dir = d.join("results");
    let out = bin().arg(d.join("bridge.so")).arg("--out").arg(&out_dir).arg("--json").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout["programs"][0]["name"], "bridge");
    assert_eq!(stdout["programs"][0]["rating"], "exposed");
    for f in ["report.md", "results.json", "results.csv"] {
        assert!(out_dir.join(f).metadata().unwrap().len() > 0, "{f}");
    }
    let md = std::fs::read_to_string(out_dir.join("report.md")).unwrap();
    assert!(md.contains("| bridge | exposed | forgeable authority | yes | local file |"), "{md}");
}

#[test]
fn list_file_must_be_well_formed() {
    let d = workdir("list");
    std::fs::write(d.join("bad.json"), "{\"not\": \"a list\"}").unwrap();
    let out = bin().arg("--list").arg(d.join("bad.json")).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("expected a JSON list"));
}

#[test]
fn bundled_program_list_is_well_formed() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/programs.json")).unwrap();
    let list: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut seen = std::collections::HashSet::new();
    for e in list.as_array().unwrap() {
        let id = e["id"].as_str().unwrap();
        assert!(!e["name"].as_str().unwrap().is_empty());
        assert!(pqscan::known::decode_b58(id).is_some(), "{id} is not a 32-byte address");
        assert!(seen.insert(id.to_string()), "{id} listed twice");
    }
    assert!(seen.len() >= 30);
}

#[test]
fn baseline_fails_only_on_new_signals() {
    let d = workdir("baseline");
    let file = d.join("bridge.so");
    std::fs::write(&file, exposed()).unwrap();
    let base = d.join("base");
    assert_eq!(bin().arg(&file).arg("--out").arg(&base).output().unwrap().status.code(), Some(0));
    let baseline = base.join("results.json");

    // Unchanged program: nothing new, even though it is exposed.
    let same = bin().arg(&file).arg("--baseline").arg(&baseline).output().unwrap();
    assert_eq!(same.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&same.stderr).contains("nothing new against the baseline"));

    // The program gains a pairing check: that is new.
    let mut p = Program::new();
    p.call_import("sol_secp256k1_recover").call_import("sol_alt_bn128_group_op");
    std::fs::write(&file, p.build()).unwrap();
    let grown = bin().arg(&file).arg("--baseline").arg(&baseline).output().unwrap();
    assert_eq!(grown.status.code(), Some(2));
    let err = String::from_utf8_lossy(&grown.stderr);
    assert!(err.contains("new against baseline: bridge: syscall:sol_alt_bn128_group_op"), "{err}");
    assert!(!err.contains("sol_secp256k1_recover"), "an existing signal must not be reported as new");

    // A program the baseline has never seen is new in full.
    let other = d.join("other.so");
    std::fs::write(&other, exposed()).unwrap();
    assert_eq!(bin().arg(&other).arg("--baseline").arg(&baseline).output().unwrap().status.code(), Some(2));

    // A baseline that is not a results file is an error, not a pass.
    let junk = d.join("junk.json");
    std::fs::write(&junk, "{}").unwrap();
    assert_eq!(bin().arg(&file).arg("--baseline").arg(&junk).output().unwrap().status.code(), Some(1));
}

#[test]
fn saved_binaries_keep_their_identity_and_loader_state() {
    let d = workdir("saved");
    let id = "worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth";
    std::fs::write(d.join(format!("{id}.so")), exposed()).unwrap();
    std::fs::write(
        d.join("index.json"),
        format!(
            "{{\"{id}\": {{\"loader\": \"upgradeable loader\", \"upgradeable\": true, \"upgrade_authority\": \"G6EoTTTgpkNBtVXo96EQp2m6uwwVh2Kt6YidjkmQqoha\", \"authority_kind\": \"single key\", \"last_deploy_slot\": 7}}}}"
        ),
    )
    .unwrap();
    let list = d.join("list.json");
    std::fs::write(&list, format!("[{{\"name\": \"Bridge\", \"id\": \"{id}\"}}]")).unwrap();

    // By list, reading from the directory instead of the network.
    let out = bin().arg("--list").arg(&list).arg("--elf-dir").arg(&d).arg("--json").output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let p = &v["programs"][0];
    assert_eq!(p["name"], "Bridge");
    assert_eq!(p["program_id"], id);
    assert_eq!(p["rating"], "exposed");
    assert_eq!(p["upgradeable"], true);
    assert_eq!(p["authority_kind"], "single key");
    assert_eq!(p["last_deploy_slot"], 7);

    // By directory: the file name is the program id.
    let out = bin().arg(&d).arg("--json").output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["programs"][0]["program_id"], id);
    assert_eq!(v["programs"][0]["authority_kind"], "single key");

    // A listed program with no saved binary is an error for that program.
    std::fs::write(&list, "[{\"name\": \"Missing\", \"id\": \"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA\"}]").unwrap();
    let out = bin().arg("--list").arg(&list).arg("--elf-dir").arg(&d).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn save_elf_needs_an_output_directory() {
    let out = bin().args(["--save-elf", "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--save-elf needs --out"));
}

/// The scanner links curve25519-dalek and a TLS library, so its own
/// executable is a real compiled binary that embeds curve libraries. It is
/// not a Solana program, but the constants are stored the same way.
#[cfg(target_os = "linux")]
#[test]
fn a_real_compiled_curve_library_is_recognised_in_limb_form() {
    let bytes = std::fs::read(env!("CARGO_BIN_EXE_pqscan")).unwrap();
    let r = pqscan::detect::analyze_elf(&bytes, "pqscan", None);
    let detail = |signal: &str| {
        r.findings
            .iter()
            .find(|f| f.signal == signal)
            .unwrap_or_else(|| panic!("{signal} not found in {:?}", r.findings))
            .detail
            .clone()
    };
    // curve25519-dalek keeps field elements in 51-bit limbs.
    assert!(detail("curve-constant:Ed25519 curve constant d").contains("in 51-bit limbs"));
    // The TLS library carries P-256 for certificate signatures.
    let _ = detail("curve-constant:P-256 group order");
}
