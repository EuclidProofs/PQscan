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
    assert!(md.contains("| bridge | exposed | forgeable authority | local file |"), "{md}");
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
