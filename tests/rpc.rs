//! Loader layouts and RPC handling, against canned responses (no network).

mod common;

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Duration;

use base64::Engine;
use common::*;
use pqscan::detect::analyze_elf;
use pqscan::known::{decode_b58, encode_b58};
use pqscan::model::Rating;
use pqscan::rpc::{fetch_program, resolve_embedded_keys, Rpc, Transport};
use serde_json::{json, Value};

const UPGRADEABLE: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
const LOADER_V2: &str = "BPFLoader2111111111111111111111111111111111";
const LOADER_V4: &str = "LoaderV411111111111111111111111111111111111";
const SYSTEM: &str = "11111111111111111111111111111111";
const PROGRAM: &str = "worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth";
const PROGRAM_DATA: &str = "9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP";
const WALLET: &str = "G6EoTTTgpkNBtVXo96EQp2m6uwwVh2Kt6YidjkmQqoha";

/// A fake RPC node holding a fixed set of accounts.
#[derive(Default)]
struct Fake {
    accounts: HashMap<String, Value>,
    calls: RefCell<Vec<String>>,
    fail_with: Option<String>,
}

impl Fake {
    fn add(&mut self, address: &str, owner: &str, executable: bool, data: &[u8]) {
        let b64 = base64::engine::general_purpose::STANDARD.encode(data);
        self.accounts.insert(
            address.to_string(),
            json!({"owner": owner, "executable": executable, "lamports": 1, "data": [b64, "base64"]}),
        );
    }
}

impl Transport for Fake {
    fn post(&self, _url: &str, body: &str) -> Result<String, String> {
        let req: Value = serde_json::from_str(body).unwrap();
        let method = req["method"].as_str().unwrap().to_string();
        self.calls.borrow_mut().push(method.clone());
        if let Some(msg) = &self.fail_with {
            return Ok(json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": msg}}).to_string());
        }
        let get = |a: &Value| self.accounts.get(a.as_str().unwrap()).cloned().unwrap_or(Value::Null);
        let value = match method.as_str() {
            "getAccountInfo" => get(&req["params"][0]),
            "getMultipleAccounts" => {
                assert_eq!(req["params"][1]["dataSlice"]["length"], 0, "owner lookups must not download data");
                Value::Array(req["params"][0].as_array().unwrap().iter().map(get).collect())
            }
            other => panic!("unexpected RPC method {other}"),
        };
        Ok(json!({"jsonrpc": "2.0", "id": 1, "result": {"context": {"slot": 1}, "value": value}}).to_string())
    }
}

fn rpc(fake: Fake) -> Rpc<Fake> {
    Rpc::new("http://fake", fake, Duration::ZERO)
}

fn key(s: &str) -> [u8; 32] {
    decode_b58(s).unwrap()
}

fn sample_elf() -> Vec<u8> {
    let mut p = Program::new();
    p.call_import("sol_secp256k1_recover");
    p.build()
}

fn program_account() -> Vec<u8> {
    let mut d = vec![2, 0, 0, 0];
    d.extend_from_slice(&key(PROGRAM_DATA));
    d
}

fn program_data(authority: Option<&str>, elf: &[u8]) -> Vec<u8> {
    let mut d = vec![3, 0, 0, 0];
    d.extend_from_slice(&123_456_789u64.to_le_bytes());
    match authority {
        Some(a) => {
            d.push(1);
            d.extend_from_slice(&key(a));
        }
        None => {
            d.push(0);
            d.extend_from_slice(&[0u8; 32]);
        }
    }
    assert_eq!(d.len(), 45);
    d.extend_from_slice(elf);
    d
}

fn upgradeable(authority: Option<&str>) -> Fake {
    let mut f = Fake::default();
    f.add(PROGRAM, UPGRADEABLE, true, &program_account());
    f.add(PROGRAM_DATA, UPGRADEABLE, false, &program_data(authority, &sample_elf()));
    f
}

#[test]
fn upgradeable_program_with_a_single_key_authority() {
    let info = fetch_program(&rpc(upgradeable(Some(WALLET))), PROGRAM).unwrap();
    assert_eq!(info.elf, sample_elf());
    assert!(info.upgradeable);
    assert_eq!(info.upgrade_authority.as_deref(), Some(WALLET));
    assert_eq!(info.authority_kind, "single key");
    assert_eq!(info.last_deploy_slot, Some(123_456_789));
    assert_eq!(analyze_elf(&info.elf, "p", Some(PROGRAM)).rating, Rating::Exposed);
}

#[test]
fn upgradeable_program_controlled_by_a_derived_address() {
    // A derived address (multisig vault, governance) is not a point on the curve.
    let info = fetch_program(&rpc(upgradeable(Some(PROGRAM_DATA))), PROGRAM).unwrap();
    assert!(info.upgradeable);
    assert_eq!(info.authority_kind, "program-controlled");
}

#[test]
fn upgradeable_program_with_no_authority_is_immutable() {
    let info = fetch_program(&rpc(upgradeable(None)), PROGRAM).unwrap();
    assert!(!info.upgradeable);
    assert_eq!(info.upgrade_authority, None);
    assert_eq!(info.authority_kind, "none");
    assert_eq!(info.elf, sample_elf());
}

#[test]
fn loader_v2_program_is_immutable_and_the_account_is_the_binary() {
    let mut f = Fake::default();
    f.add(PROGRAM, LOADER_V2, true, &sample_elf());
    let info = fetch_program(&rpc(f), PROGRAM).unwrap();
    assert!(!info.upgradeable);
    assert_eq!(info.loader, "loader v2");
    assert_eq!(info.elf, sample_elf());
}

fn loader_v4(status: u64) -> Fake {
    let mut d = Vec::new();
    d.extend_from_slice(&77u64.to_le_bytes());
    d.extend_from_slice(&key(WALLET));
    d.extend_from_slice(&status.to_le_bytes());
    assert_eq!(d.len(), 48);
    d.extend_from_slice(&sample_elf());
    let mut f = Fake::default();
    f.add(PROGRAM, LOADER_V4, true, &d);
    f
}

#[test]
fn loader_v4_deployed_and_finalized() {
    let deployed = fetch_program(&rpc(loader_v4(1)), PROGRAM).unwrap();
    assert!(deployed.upgradeable);
    assert_eq!(deployed.upgrade_authority.as_deref(), Some(WALLET));
    assert_eq!(deployed.elf, sample_elf());
    assert_eq!(deployed.last_deploy_slot, Some(77));

    let finalized = fetch_program(&rpc(loader_v4(2)), PROGRAM).unwrap();
    assert!(!finalized.upgradeable);
    assert_eq!(finalized.upgrade_authority, None);
}

#[test]
fn errors_are_reported_not_guessed() {
    let missing = fetch_program(&rpc(Fake::default()), PROGRAM).err().unwrap();
    assert!(missing.contains("not found"), "{missing}");

    let mut f = Fake::default();
    f.add(PROGRAM, SYSTEM, false, &[]);
    let wallet = fetch_program(&rpc(f), PROGRAM).err().unwrap();
    assert!(wallet.contains("not a program"), "{wallet}");

    let mut f = Fake::default();
    f.add(PROGRAM, WALLET, true, &sample_elf());
    let odd = fetch_program(&rpc(f), PROGRAM).err().unwrap();
    assert!(odd.contains("not a known program loader"), "{odd}");

    let mut f = Fake::default();
    f.add(PROGRAM, UPGRADEABLE, true, &program_account());
    let no_data = fetch_program(&rpc(f), PROGRAM).err().unwrap();
    assert!(no_data.contains("program data account not found"), "{no_data}");

    let mut f = Fake::default();
    f.add(PROGRAM, UPGRADEABLE, true, &[2, 0, 0]);
    assert!(fetch_program(&rpc(f), PROGRAM).is_err(), "short account must not panic");

    let f = Fake { fail_with: Some("Too many requests".into()), ..Fake::default() };
    let limited = fetch_program(&rpc(f), PROGRAM).err().unwrap();
    assert!(limited.contains("Too many requests"), "{limited}");
}

#[test]
fn embedded_addresses_are_resolved_and_a_wallet_becomes_a_finding() {
    // Three on-curve addresses: a wallet, a program, and one that does not exist.
    let wallet = key(WALLET);
    let program = key("PhoeNiXZ8ByJGLkxNfZRnkUfjvmuYqLR89jjFHGqdXY");
    let ghost = key("opnb2LAfJYbRMAHHvqjCwQxanZn7ReEHp1k81EohpZb");
    let mut p = Program::new();
    p.code(store_key(&wallet, [0, 1, 2, 3]));
    p.code(store_key(&program, [0, 1, 2, 3]));
    p.code(store_key(&ghost, [0, 1, 2, 3]));
    let mut reports = vec![analyze_elf(&p.build(), "p", None), analyze_elf(&Program::new().build(), "clean", None)];
    assert_eq!(reports[0].rating, Rating::NoneDetected);
    assert_eq!(reports[0].embedded_keys.len(), 3);

    let mut f = Fake::default();
    f.add(WALLET, SYSTEM, false, &[]);
    f.add(&encode_b58(&program), UPGRADEABLE, true, &[]);
    let client = rpc(f);
    resolve_embedded_keys(&client, &mut reports).unwrap();

    let what = |addr: &str| {
        reports[0].embedded_keys.iter().find(|k| k.address == addr).unwrap().resolved.clone().unwrap()
    };
    assert_eq!(what(WALLET), "wallet");
    assert_eq!(what(&encode_b58(&program)), "program");
    assert_eq!(what(&encode_b58(&ghost)), "not found");
    assert_eq!(reports[0].rating, Rating::Review);
    let f = reports[0].findings.iter().find(|f| f.signal == "embedded-wallet-key").unwrap();
    assert_eq!(f.count, 1);
    // The test program writes the address out; it never compares against it.
    assert!(f.detail.contains("(stored)"), "{}", f.detail);
    assert!(f.detail.contains("less likely to be an authority"), "{}", f.detail);
    assert_eq!(reports[1].rating, Rating::NoneDetected);
    assert_eq!(client.transport.calls.borrow().as_slice(), ["getMultipleAccounts"]);
}

#[test]
fn nothing_to_resolve_makes_no_rpc_call() {
    let mut reports = vec![analyze_elf(&Program::new().build(), "clean", None)];
    let client = rpc(Fake::default());
    resolve_embedded_keys(&client, &mut reports).unwrap();
    assert!(client.transport.calls.borrow().is_empty());
}

#[test]
fn a_wallet_the_program_checks_against_is_called_an_authority_check() {
    let mut p = Program::new();
    p.code(compare_key(&key(WALLET)));
    let mut reports = vec![analyze_elf(&p.build(), "p", None)];
    let mut f = Fake::default();
    f.add(WALLET, SYSTEM, false, &[]);
    resolve_embedded_keys(&rpc(f), &mut reports).unwrap();
    let finding = reports[0].findings.iter().find(|f| f.signal == "embedded-wallet-key").unwrap();
    assert!(finding.detail.contains("(compared)"), "{}", finding.detail);
    assert!(finding.detail.contains("shape of an authority check"), "{}", finding.detail);
    assert_eq!(finding.reach, Some(pqscan::graph::Reach::Direct));
}
