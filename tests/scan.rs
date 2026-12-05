//! Each detection path, on small synthetic programs.

mod common;

use common::*;
use pqscan::detect::analyze_elf;
use pqscan::elf::murmur3_32;
use pqscan::known::decode_b58;
use pqscan::model::{Label, Rating, Report, Severity};

fn scan(p: &Program) -> Report {
    analyze_elf(&p.build(), "test", None)
}

fn key(s: &str) -> [u8; 32] {
    decode_b58(s).expect("valid address")
}

/// A real wallet-style address: a valid Ed25519 point.
const ON_CURVE: &str = "G6EoTTTgpkNBtVXo96EQp2m6uwwVh2Kt6YidjkmQqoha";
/// A real derived address: not a point on the curve.
const OFF_CURVE: &str = "9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP";

fn has(r: &Report, signal: &str) -> bool {
    r.findings.iter().any(|f| f.signal == signal)
}

#[test]
fn clean_program_has_nothing_to_report() {
    let mut p = Program::new();
    p.call_import("sol_log_").call_import("sol_sha256").call_import("sol_keccak256");
    let r = scan(&p);
    assert_eq!(r.rating, Rating::NoneDetected);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(r.error.is_none());
}

#[test]
fn imported_secp256k1_recover_is_exposed_and_counts_call_sites() {
    let mut p = Program::new();
    p.call_import("sol_secp256k1_recover").call_import("sol_log_").call_import("sol_secp256k1_recover");
    let r = scan(&p);
    assert_eq!(r.rating, Rating::Exposed);
    let f = r.findings.iter().find(|f| f.signal == "syscall:sol_secp256k1_recover").unwrap();
    assert_eq!(f.count, 2);
    assert_eq!(f.label, Label::ForgeableAuthority);
    assert_eq!(r.labels(), vec!["forgeable authority"]);
}

#[test]
fn syscall_called_by_hash_is_found_without_a_symbol_table() {
    let mut p = Program::new();
    p.code(call(murmur3_32(b"sol_secp256k1_recover", 0) as i32));
    let r = scan(&p);
    assert_eq!(r.rating, Rating::Exposed);
    assert_eq!(r.findings[0].count, 1);
}

#[test]
fn a_call_to_an_unrelated_hash_is_ignored() {
    let mut p = Program::new();
    p.code(call(murmur3_32(b"sol_log_", 0) as i32)).code(call(0x1234_5678));
    assert_eq!(scan(&p).rating, Rating::NoneDetected);
}

#[test]
fn pairing_syscalls_are_forgeable_proofs() {
    let mut p = Program::new();
    p.call_import("sol_alt_bn128_group_op").call_import("sol_alt_bn128_compression");
    let r = scan(&p);
    assert_eq!(r.rating, Rating::Exposed);
    assert_eq!(r.labels(), vec!["forgeable proof"]);
    assert_eq!(r.findings.len(), 2);
}

#[test]
fn curve_and_modexp_syscalls_are_review() {
    for name in ["sol_curve_group_op", "sol_curve_validate_point", "sol_curve_multiscalar_mul", "sol_big_mod_exp"] {
        let mut p = Program::new();
        p.call_import(name);
        let r = scan(&p);
        assert_eq!(r.rating, Rating::Review, "{name}");
        assert_eq!(r.findings[0].severity, Severity::Review);
    }
}

#[test]
fn poseidon_is_context_only() {
    let mut p = Program::new();
    p.call_import("sol_poseidon");
    let r = scan(&p);
    assert_eq!(r.rating, Rating::NoneDetected);
    assert!(has(&r, "syscall:sol_poseidon"));
}

#[test]
fn precompile_address_in_data_is_exposed() {
    for id in [
        "Ed25519SigVerify111111111111111111111111111",
        "KeccakSecp256k11111111111111111111111111111",
        "Secp256r1SigVerify1111111111111111111111111",
    ] {
        let mut p = Program::new();
        p.data(b"padding").data(&key(id)).data(b"more");
        let r = scan(&p);
        assert_eq!(r.rating, Rating::Exposed, "{id}");
        assert!(has(&r, &format!("address:{id}")));
        assert_eq!(r.labels(), vec!["forgeable authority"]);
    }
}

#[test]
fn precompile_address_built_in_code_is_exposed() {
    let id = "Secp256r1SigVerify1111111111111111111111111";
    let mut p = Program::new();
    p.code(store_key(&key(id), [0, 1, 2, 3]));
    let r = scan(&p);
    assert_eq!(r.rating, Rating::Exposed);
    assert!(has(&r, &format!("address:{id}")));
    // A precompile is a finding, not an "embedded address".
    assert!(r.embedded_keys.is_empty());
}

#[test]
fn half_of_a_precompile_address_is_not_a_match() {
    let w = words(&key("Ed25519SigVerify111111111111111111111111111"));
    let mut p = Program::new();
    p.code(lddw(1, w[0])).code(lddw(1, w[1])).code(lddw(1, 0xdead_beef_0000_0001));
    assert_eq!(scan(&p).rating, Rating::NoneDetected);
}

#[test]
fn zk_elgamal_reference_is_broken_privacy() {
    let mut p = Program::new();
    p.data(&key("ZkE1Gama1Proof11111111111111111111111111111"));
    let r = scan(&p);
    assert_eq!(r.rating, Rating::Review);
    assert_eq!(r.labels(), vec!["broken privacy"]);
}

#[test]
fn instructions_sysvar_alone_is_not_a_finding() {
    let mut p = Program::new();
    p.data(&key("Sysvar1nstructions1111111111111111111111111"));
    let r = scan(&p);
    assert_eq!(r.rating, Rating::NoneDetected);
    assert!(has(&r, "address:Sysvar1nstructions1111111111111111111111111"));
}

#[test]
fn curve_constants_are_found_in_either_byte_order() {
    let be = pqscan::known::hex32("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
    let mut le = be;
    le.reverse();
    for bytes in [be, le] {
        let mut p = Program::new();
        p.data(&[7u8; 5]).data(&bytes);
        let r = scan(&p);
        assert_eq!(r.rating, Rating::Review);
        assert!(has(&r, "curve-constant:secp256k1 group order"));
    }
}

#[test]
fn stored_key_is_reported_with_its_curve_status() {
    let mut p = Program::new();
    p.code(store_key(&key(ON_CURVE), [0, 1, 2, 3])).code(store_key(&key(OFF_CURVE), [0, 1, 2, 3]));
    let r = scan(&p);
    // Embedded addresses are context until an RPC lookup says what they are.
    assert_eq!(r.rating, Rating::NoneDetected);
    assert_eq!(r.embedded_keys.len(), 2);
    let on = r.embedded_keys.iter().find(|k| k.address == ON_CURVE).unwrap();
    let off = r.embedded_keys.iter().find(|k| k.address == OFF_CURVE).unwrap();
    assert!(on.on_curve);
    assert!(!off.on_curve);
}

#[test]
fn key_stored_in_any_word_order_is_reassembled_correctly() {
    let mut p = Program::new();
    p.code(store_key(&key(ON_CURVE), [3, 1, 0, 2]));
    let r = scan(&p);
    assert_eq!(r.embedded_keys.len(), 1);
    assert_eq!(r.embedded_keys[0].address, ON_CURVE);
}

#[test]
fn compared_key_is_reported() {
    let mut p = Program::new();
    p.code(compare_key(&key(ON_CURVE)));
    let r = scan(&p);
    assert_eq!(r.embedded_keys.len(), 1);
    assert_eq!(r.embedded_keys[0].address, ON_CURVE);
}

#[test]
fn key_loaded_with_sbpf_v2_instructions_is_reported() {
    let w = words(&key(ON_CURVE));
    let mut p = Program::new();
    for (i, v) in w.iter().enumerate() {
        p.code(mov32_hor64(1, *v)).code(stxdw(10, -32 + 8 * i as i16, 1));
    }
    let r = scan(&p);
    assert_eq!(r.embedded_keys.len(), 1);
    assert_eq!(r.embedded_keys[0].address, ON_CURVE);
}

#[test]
fn well_known_and_own_addresses_are_not_embedded_keys() {
    let token = key("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
    let mut p = Program::new();
    p.code(store_key(&token, [0, 1, 2, 3])).code(store_key(&key(ON_CURVE), [0, 1, 2, 3]));
    let own = analyze_elf(&p.build(), "test", Some(ON_CURVE));
    assert!(own.embedded_keys.is_empty(), "{:?}", own.embedded_keys);
    let other = analyze_elf(&p.build(), "test", None);
    assert_eq!(other.embedded_keys.len(), 1);
}

#[test]
fn wide_constants_that_are_not_an_address_are_ignored() {
    let w = words(&key(ON_CURVE));
    let mut p = Program::new();
    // Loaded but never stored or compared as four consecutive words.
    for v in w {
        p.code(lddw(1, v)).code(ins(0x0f, 2, 1, 0, 0));
    }
    // Stored, but to scattered offsets.
    for (i, v) in w.iter().enumerate() {
        p.code(lddw(1, *v)).code(stxdw(10, -200 + 40 * i as i16, 1));
    }
    assert!(scan(&p).embedded_keys.is_empty());
}

#[test]
fn worst_signal_sets_the_rating_and_labels_are_ordered() {
    let mut p = Program::new();
    p.call_import("sol_curve_group_op").call_import("sol_alt_bn128_group_op");
    p.data(&key("ZkE1Gama1Proof11111111111111111111111111111"));
    let r = scan(&p);
    assert_eq!(r.rating, Rating::Exposed);
    assert_eq!(r.labels()[0], "forgeable proof");
    assert!(r.labels().contains(&"broken privacy"));
    assert_eq!(r.findings[0].severity, Severity::Exposed);
}

#[test]
fn not_an_elf_is_an_error_not_a_panic() {
    for bytes in [&b""[..], &b"hello world"[..], &[0u8; 4096][..]] {
        let r = analyze_elf(bytes, "junk", None);
        assert_eq!(r.rating, Rating::Error);
        assert!(r.error.is_some());
    }
}

#[test]
fn corrupted_binaries_never_panic() {
    let mut p = Program::new();
    p.call_import("sol_secp256k1_recover").code(store_key(&key(ON_CURVE), [0, 1, 2, 3]));
    p.data(&key("Ed25519SigVerify111111111111111111111111111"));
    let good = p.build();
    // Deterministic pseudo-random corruption: flip bytes, truncate, both.
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..4000 {
        let mut b = good.clone();
        for _ in 0..1 + round % 8 {
            let i = (next() as usize) % b.len();
            b[i] = next() as u8;
        }
        if round % 3 == 0 {
            b.truncate((next() as usize) % (b.len() + 1));
        }
        let _ = analyze_elf(&b, "fuzz", None);
    }
}

#[test]
fn reports_render_in_all_three_formats() {
    let mut p = Program::new();
    p.call_import("sol_secp256k1_recover");
    let mut exposed = analyze_elf(&p.build(), "bridge, \"v2\" | main", Some(ON_CURVE));
    exposed.upgradeable = Some(false);
    exposed.loader = Some("loader v2".into());
    let clean = scan(&Program::new());
    let broken = analyze_elf(b"nope", "broken", None);
    let all = vec![exposed, clean, broken];

    let md = pqscan::report::markdown(&all, "meta line");
    assert!(md.contains("| Exposed | 1 |"));
    assert!(md.contains("| None detected | 1 |"));
    assert!(md.contains("| Could not scan | 1 |"));
    assert!(md.contains("exposed and immutable"));
    assert!(md.contains("bridge, \"v2\" \\| main"), "pipes in names must be escaped");

    let json: serde_json::Value = serde_json::from_str(&pqscan::report::json(&all, "meta line")).unwrap();
    assert_eq!(json["programs"].as_array().unwrap().len(), 3);
    assert_eq!(json["programs"][0]["rating"], "exposed");
    assert_eq!(json["programs"][0]["findings"][0]["label"], "forgeable authority");
    assert_eq!(json["programs"][2]["rating"], "error");

    let csv = pqscan::report::csv(&all);
    assert_eq!(csv.lines().count(), 4);
    assert!(csv.contains("\"bridge, \"\"v2\"\" | main\""), "commas and quotes must be quoted: {csv}");
}
