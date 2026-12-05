//! Reachability, inherited exposure, key usage and curve-library detection.

mod common;

use common::*;
use pqscan::detect::{analyze_elf, analyze_elf_with, link_dependencies, Options};
use pqscan::elf::murmur3_32;
use pqscan::graph::Reach;
use pqscan::known::decode_b58;
use pqscan::model::{Finding, Rating, Report};

const RECOVER: &str = "syscall:sol_secp256k1_recover";

fn scan(p: &Program) -> Report {
    analyze_elf(&p.build(), "test", None)
}

fn finding<'a>(r: &'a Report, signal: &str) -> &'a Finding {
    r.findings.iter().find(|f| f.signal == signal).unwrap_or_else(|| panic!("no {signal} in {:?}", r.findings))
}

fn key(s: &str) -> [u8; 32] {
    decode_b58(s).unwrap()
}

#[test]
fn a_signal_in_the_entrypoint_function_is_depth_zero() {
    let mut p = Program::new();
    p.call_import("sol_secp256k1_recover").exit();
    let r = scan(&p);
    let f = finding(&r, RECOVER);
    assert_eq!(f.reach, Some(Reach::Direct));
    assert_eq!(f.depth, Some(0));
    assert!(f.detail.contains("sits in the entrypoint function"), "{}", f.detail);
}

#[test]
fn a_signal_behind_direct_calls_reports_its_depth() {
    // entry -> a -> b -> syscall
    let mut p = Program::new();
    let call_a = p.here();
    p.code(ins(0, 0, 0, 0, 0)).exit(); // placeholder for the call to a
    let a = p.here();
    let call_b = p.here();
    p.code(ins(0, 0, 0, 0, 0)).exit();
    let b = p.here();
    p.call_import("sol_secp256k1_recover").exit();
    let patch = |p: &mut Program, at: usize, target: usize| {
        let imm = target as i64 - (at as i64 + 1);
        p.text[at * 8..at * 8 + 8].copy_from_slice(&ins(0x85, 0, 1, 0, imm as i32));
    };
    patch(&mut p, call_a, a);
    patch(&mut p, call_b, b);
    let r = scan(&p);
    let f = finding(&r, RECOVER);
    assert_eq!(f.reach, Some(Reach::Direct));
    assert_eq!(f.depth, Some(2));
    assert!(f.detail.contains("2 calls deep"), "{}", f.detail);
    assert_eq!(r.reach(), Some(Reach::Direct));
    let g = r.graph.unwrap();
    assert_eq!((g.functions, g.direct, g.indirect, g.no_path), (3, 3, 0, 0));
}

/// Entry function followed by a second function that makes the syscall.
/// `link` decides how, if at all, the entry function refers to the second.
fn two_functions(link: impl Fn(&mut Program, usize)) -> Report {
    let mut p = Program::new();
    // The second function starts after: lddw (2 slots), callx, exit.
    let second = 4;
    link(&mut p, second);
    while p.here() < second - 1 {
        p.code(ins(0xb7, 0, 0, 0, 0)); // mov r0, 0
    }
    p.exit();
    assert_eq!(p.here(), second);
    p.function("handler");
    p.call_import("sol_secp256k1_recover").exit();
    scan(&p)
}

#[test]
fn a_function_called_through_a_pointer_is_indirect() {
    let r = two_functions(|p, second| {
        p.load_fn_address(1, second).code(callx(1));
    });
    let f = finding(&r, RECOVER);
    assert_eq!(f.reach, Some(Reach::Indirect));
    assert_eq!(f.depth, None);
    assert!(f.detail.contains("only through an indirect call"), "{}", f.detail);
    assert_eq!(r.rating, Rating::Exposed, "reachability never lowers a rating");
}

#[test]
fn a_function_in_a_vtable_is_indirect() {
    let r = two_functions(|p, second| {
        p.data_fn_pointer(second).code(callx(1));
    });
    assert_eq!(finding(&r, RECOVER).reach, Some(Reach::Indirect));
}

#[test]
fn a_pointer_with_no_indirect_call_anywhere_reaches_nothing() {
    // The address is taken but the program never makes an indirect call.
    let r = two_functions(|p, second| {
        p.load_fn_address(1, second);
    });
    assert_eq!(finding(&r, RECOVER).reach, Some(Reach::NoPath));
}

#[test]
fn a_function_nothing_refers_to_has_no_path() {
    let r = two_functions(|_, _| {});
    let f = finding(&r, RECOVER);
    assert_eq!(f.reach, Some(Reach::NoPath));
    assert!(f.detail.contains("No path from the entrypoint was found"), "{}", f.detail);
    assert_eq!(r.rating, Rating::Exposed);
    assert_eq!(r.graph.unwrap().no_path, 1);
    let md = pqscan::report::markdown(std::slice::from_ref(&r), "meta");
    assert!(md.contains("| no path found |"), "{md}");
    assert!(pqscan::report::summary_line(&r).contains("(no path found)"));
}

#[test]
fn without_an_entrypoint_reachability_is_left_blank() {
    let mut p = Program::new();
    p.entry = None;
    p.call_import("sol_secp256k1_recover");
    let r = scan(&p);
    let f = finding(&r, RECOVER);
    assert_eq!(f.reach, None);
    assert!(r.graph.is_none());
    assert!(r.notes.iter().any(|n| n.contains("entrypoint not found")));
    assert_eq!(r.rating, Rating::Exposed);
}

#[test]
fn precompile_reference_in_data_takes_the_reach_of_the_code_that_points_at_it() {
    // entry: lddw r1, <address of the precompile id in data>; exit
    let id = key("Ed25519SigVerify111111111111111111111111111");
    let mut p = Program::new();
    p.data(&[0u8; 16]).data(&id);
    // Data follows the code: 2 slots of lddw + exit + the builder's final exit.
    let data_addr = TEXT_ADDR + 4 * 8 + 16;
    p.code(lddw(1, data_addr)).exit();
    let r = scan(&p);
    let f = finding(&r, "address:Ed25519SigVerify111111111111111111111111111");
    assert_eq!(f.reach, Some(Reach::Direct), "{}", f.detail);
}

#[test]
fn precompile_address_kept_as_text_is_found() {
    let mut p = Program::new();
    p.data(b"some log line").data(b"KeccakSecp256k11111111111111111111111111111").data(b"\0");
    let r = scan(&p);
    assert_eq!(r.rating, Rating::Exposed);
    let f = finding(&r, "address:KeccakSecp256k11111111111111111111111111111");
    assert!(f.detail.contains("1 copy as text"), "{}", f.detail);
}

#[test]
fn pairing_and_decompress_syscalls_are_rated() {
    let mut p = Program::new();
    p.call_import("sol_curve_pairing_map");
    let r = scan(&p);
    assert_eq!(r.rating, Rating::Exposed);
    assert_eq!(r.labels(), vec!["forgeable proof"]);

    let mut p = Program::new();
    p.call_import("sol_curve_decompress");
    assert_eq!(scan(&p).rating, Rating::Review);
}

#[test]
fn key_usage_tells_a_check_from_a_destination() {
    let checked = key("G6EoTTTgpkNBtVXo96EQp2m6uwwVh2Kt6YidjkmQqoha");
    let written = key("9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP");
    let both = key("PhoeNiXZ8ByJGLkxNfZRnkUfjvmuYqLR89jjFHGqdXY");
    let mut p = Program::new();
    p.code(compare_key(&checked));
    p.code(store_key(&written, [0, 1, 2, 3]));
    p.code(compare_key(&both)).code(store_key(&both, [0, 1, 2, 3]));
    let r = scan(&p);
    let usage = |a: &[u8; 32]| {
        let b58 = pqscan::known::encode_b58(a);
        r.embedded_keys.iter().find(|k| k.address == b58).unwrap().usage.clone()
    };
    assert_eq!(usage(&checked), "compared");
    assert_eq!(usage(&written), "stored");
    assert_eq!(usage(&both), "compared and stored");
    assert!(r.embedded_keys.iter().all(|k| k.reach == Some(Reach::Direct)));
}

const BRIDGE: &str = "worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth";
const TOKEN_BRIDGE: &str = "wormDTUJ6AWPNvk59vGQbDvGJmqbDTdgWgAqcLBCgUb";
const ORACLE: &str = "pythWSnswVUd12oZpeFP8e9CVaEqJg25g1Vtc2biRsT";
const QUIET: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";

fn scan_set(programs: &[(&str, &str, Program)]) -> Vec<Report> {
    let watch: Vec<([u8; 32], String)> = programs.iter().map(|(n, id, _)| (key(id), n.to_string())).collect();
    let opts = Options { watch: &watch };
    let mut reports: Vec<Report> =
        programs.iter().map(|(n, id, p)| analyze_elf_with(&p.build(), n, Some(id), &opts)).collect();
    link_dependencies(&mut reports);
    reports
}

#[test]
fn a_clean_program_that_refers_to_an_exposed_one_inherits_its_exposure() {
    let mut bridge = Program::new();
    bridge.call_import("sol_secp256k1_recover");
    // Three ways a binary can carry another program's address.
    let mut in_data = Program::new();
    in_data.data(&key(BRIDGE));
    let mut as_text = Program::new();
    as_text.data(BRIDGE.as_bytes());
    let mut in_code = Program::new();
    in_code.code(compare_key(&key(BRIDGE)));
    // Refers only to a program that is not exposed.
    let mut unrelated = Program::new();
    unrelated.data(&key(QUIET));
    let quiet = Program::new();

    let reports = scan_set(&[
        ("Bridge", BRIDGE, bridge),
        ("Token bridge", TOKEN_BRIDGE, in_data),
        ("Oracle", ORACLE, as_text),
        ("In code", "PhoeNiXZ8ByJGLkxNfZRnkUfjvmuYqLR89jjFHGqdXY", in_code),
        ("Unrelated", "opnb2LAfJYbRMAHHvqjCwQxanZn7ReEHp1k81EohpZb", unrelated),
        ("Quiet", QUIET, quiet),
    ]);
    let by = |n: &str| reports.iter().find(|r| r.name == n).unwrap();
    for name in ["Token bridge", "Oracle", "In code"] {
        assert_eq!(by(name).depends_on_exposed, ["Bridge"], "{name}");
        assert_eq!(by(name).rating, Rating::NoneDetected, "inherited exposure does not change a rating");
    }
    assert!(by("Bridge").depends_on_exposed.is_empty(), "a program does not depend on itself");
    assert!(by("Unrelated").depends_on_exposed.is_empty());
    assert_eq!(by("Unrelated").references.len(), 1);
    // The address in code is a program in the scan, so it is a reference too.
    assert_eq!(by("In code").references[0].name, "Bridge");

    let md = pqscan::report::markdown(&reports, "meta");
    assert!(md.contains("## Inherited exposure"));
    assert!(md.contains("| Token bridge | none detected | Bridge |"), "{md}");
    assert!(md.contains("**3 not exposed themselves but refer to a program that is.**"), "{md}");
    assert!(pqscan::report::summary_line(by("Oracle")).contains("[refers to: Bridge]"));
    let csv = pqscan::report::csv(&reports);
    assert!(csv.lines().next().unwrap().contains("refers_to_exposed"));
}

#[test]
fn an_exposed_program_can_also_depend_on_another() {
    let mut bridge = Program::new();
    bridge.call_import("sol_secp256k1_recover");
    let mut receiver = Program::new();
    receiver.call_import("sol_secp256k1_recover").data(&key(BRIDGE));
    let reports = scan_set(&[("Bridge", BRIDGE, bridge), ("Receiver", ORACLE, receiver)]);
    assert_eq!(reports[1].depends_on_exposed, ["Bridge"]);
    assert!(reports[0].depends_on_exposed.is_empty());
}

/// 51- or 52-bit limbs of a 256-bit value, least significant first.
fn limbs(be_hex: &str, bits: u32) -> Vec<u64> {
    let be = pqscan::known::hex32(be_hex);
    let mut n = [0u64; 4];
    for (i, c) in be.as_chunks::<8>().0.iter().enumerate() {
        n[3 - i] = u64::from_be_bytes(*c);
    }
    let bit = |k: u32| if k >= 256 { 0 } else { (n[(k / 64) as usize] >> (k % 64)) & 1 };
    (0..5).map(|l| (0..bits).fold(0u64, |acc, b| acc | (bit(l * bits + b) << b))).collect()
}

const ED25519_D: &str = "52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3";
const ED25519_ORDER: &str = "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED";

#[test]
fn curve_library_constants_in_limb_form_are_found_in_data() {
    for (hex, bits, name) in
        [(ED25519_D, 51, "Ed25519 curve constant d"), (ED25519_ORDER, 52, "Ed25519 group order")]
    {
        let mut p = Program::new();
        p.data(&[9u8; 8]);
        for w in limbs(hex, bits) {
            p.data(&w.to_le_bytes());
        }
        let r = scan(&p);
        assert_eq!(r.rating, Rating::Review, "{name}");
        let f = finding(&r, &format!("curve-constant:{name}"));
        assert!(f.detail.contains(&format!("in {bits}-bit limbs")), "{}", f.detail);
    }
}

#[test]
fn curve_library_constants_loaded_as_immediates_are_found_in_code() {
    let mut p = Program::new();
    for (i, w) in limbs(ED25519_D, 51).into_iter().enumerate() {
        p.code(lddw(1, w)).code(stxdw(10, -40 + 8 * i as i16, 1));
    }
    let r = scan(&p);
    let f = finding(&r, "curve-constant:Ed25519 curve constant d");
    assert_eq!(f.reach, Some(Reach::Direct));
    assert_eq!(r.rating, Rating::Review);
}

#[test]
fn part_of_a_limb_constant_is_not_a_match() {
    let l = limbs(ED25519_D, 51);
    let mut p = Program::new();
    for w in &l[..4] {
        p.code(lddw(1, *w));
        p.data(&w.to_le_bytes());
    }
    assert_eq!(scan(&p).rating, Rating::NoneDetected);
}

#[test]
fn a_curve_order_folded_into_code_is_found_by_its_distinctive_limbs() {
    // How a compiler inlines arithmetic modulo the P-256 group order: the two
    // random-looking 64-bit limbs are loaded as constants, far apart, and the
    // other two (all ones, and 0xffffffff00000000) never appear as such.
    let mut p = Program::new();
    p.code(lddw(1, 0xf3b9_cac2_fc63_2551));
    for _ in 0..150 {
        p.code(ins(0xb7, 0, 0, 0, 0));
    }
    p.code(lddw(2, 0xbce6_faad_a717_9e84));
    let r = scan(&p);
    let f = finding(&r, "curve-constant:P-256 group order");
    assert!(f.detail.contains("in 64-bit limbs"), "{}", f.detail);
    assert_eq!(r.rating, Rating::Review);
}

#[test]
fn a_curve_order_that_is_only_subtracted_is_found_negated() {
    // `x - n` is compiled as `x + (-n)`: the low limb negated, the next inverted.
    let mut p = Program::new();
    p.code(lddw(1, 0xf3b9_cac2_fc63_2551u64.wrapping_neg())).code(lddw(2, !0xbce6_faad_a717_9e84u64));
    let r = scan(&p);
    assert_eq!(finding(&r, "curve-constant:P-256 group order").reach, Some(Reach::Direct));
}

#[test]
fn one_distinctive_limb_is_not_a_curve_constant() {
    let mut p = Program::new();
    p.code(lddw(1, 0xf3b9_cac2_fc63_2551)).code(lddw(2, u64::MAX)).code(lddw(3, 0xffff_ffff_0000_0000));
    assert_eq!(scan(&p).rating, Rating::NoneDetected);
}

/// A `call` to the secp256k1 recovery syscall by hash, with no relocation.
fn recover_by_hash() -> Vec<u8> {
    call(murmur3_32(b"sol_secp256k1_recover", 0) as i32)
}

#[test]
fn without_relocations_a_code_address_in_data_marks_a_function() {
    // The newest format has no relocations: a function pointer is a plain
    // data word. Without it the handler would be read as part of the entry
    // function and its syscall reported as directly reachable.
    let mut p = Program::new();
    p.code(callx(1)).exit();
    let handler = p.here();
    p.code(recover_by_hash()).exit();
    p.data(&(TEXT_ADDR + handler as u64 * 8).to_le_bytes());
    let r = scan(&p);
    assert_eq!(finding(&r, RECOVER).reach, Some(Reach::Indirect));
    assert_eq!(r.graph.unwrap().functions, 2);
}

#[test]
fn a_number_that_only_looks_like_a_code_address_does_not_split_a_function() {
    // The data word equals the address of the second instruction, which
    // follows an ordinary instruction: no function can begin there.
    let mut p = Program::new();
    p.code(ins(0xb7, 0, 0, 0, 0)).code(recover_by_hash()).exit();
    p.data(&(TEXT_ADDR + 8).to_le_bytes());
    let r = scan(&p);
    assert_eq!(r.graph.unwrap().functions, 1);
    assert_eq!(finding(&r, RECOVER).reach, Some(Reach::Direct));
}
