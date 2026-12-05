//! Real program binaries. The expected results follow from what each
//! program is known to do (a bridge that verifies guardian signatures, a token
//! program with confidential transfers, programs with no cryptography of their own).
//!
//! The binaries are not kept in this repository. Run `scripts/fetch-fixtures.sh`
//! to download them from the projects' own public repositories; without them
//! these tests are skipped.

use std::path::Path;

use pqscan::detect::{analyze_elf, assembled_addresses};
use pqscan::known::encode_b58;
use pqscan::model::Rating;

fn load(name: &str) -> Option<Vec<u8>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures-real").join(name);
    match std::fs::read(&path) {
        Ok(b) => Some(b),
        Err(_) => {
            eprintln!("skipped: {} not present (run scripts/fetch-fixtures.sh)", path.display());
            None
        }
    }
}

fn signals(name: &str) -> Option<(Rating, Vec<String>)> {
    let r = analyze_elf(&load(name)?, name, None);
    assert!(r.error.is_none(), "{name}: {:?}", r.error);
    let s = r.findings.iter().filter(|f| f.severity > pqscan::model::Severity::Info).map(|f| f.signal.clone()).collect();
    Some((r.rating, s))
}

#[test]
fn wormhole_core_bridge_verifies_guardian_signatures_through_the_secp256k1_precompile() {
    let Some((rating, s)) = signals("wormhole_core_bridge_mainnet.so") else { return };
    assert_eq!(rating, Rating::Exposed);
    assert_eq!(s, ["address:KeccakSecp256k11111111111111111111111111111"]);
}

#[test]
fn wormhole_verify_vaa_shim_recovers_secp256k1_keys() {
    let Some((rating, s)) = signals("wormhole_verify_vaa_shim.so") else { return };
    assert_eq!(rating, Rating::Exposed);
    assert_eq!(s, ["syscall:sol_secp256k1_recover"]);
}

#[test]
fn pyth_receiver_recovers_secp256k1_keys() {
    let Some((rating, s)) = signals("pyth_solana_receiver.so") else { return };
    assert_eq!(rating, Rating::Exposed);
    assert_eq!(s, ["syscall:sol_secp256k1_recover"]);
}

#[test]
fn token_2022_uses_the_zk_elgamal_proof_program() {
    for name in ["spl_token_2022_11_0_0.so", "token_2022_mollusk.so"] {
        let Some((rating, s)) = signals(name) else { return };
        assert_eq!(rating, Rating::Review, "{name}");
        assert!(s.contains(&"address:ZkE1Gama1Proof11111111111111111111111111111".to_string()), "{name}: {s:?}");
    }
}

#[test]
fn programs_without_their_own_cryptography_come_back_clean() {
    for name in [
        "spl_token_3_5_0.so",
        "p_token_mollusk.so",
        "pinocchio_token_program.so",
        "associated_token.so",
        "memo.so",
        "memo_v1.so",
        "spl_noop.so",
        "core_bpf_stake_5_0_0.so",
        "address_lookup_table.so",
        "mpl_token_metadata.so",
        "wormhole_post_message_shim.so",
        "spl_transfer_hook_example.so",
        "serum_dex.so",
        "openbook_v2.so",
        "phoenix_dex.so",
    ] {
        let Some((rating, s)) = signals(name) else { continue };
        assert_eq!(rating, Rating::NoneDetected, "{name}: {s:?}");
    }
}

#[test]
fn addresses_assembled_in_code_are_recovered_exactly() {
    let has = |file: &str, addr: &str| {
        let Some(bytes) = load(file) else { return };
        let found: Vec<String> = assembled_addresses(&bytes).iter().map(encode_b58).collect();
        assert!(found.iter().any(|a| a == addr), "{file}: {addr} not in {found:?}");
    };
    has("associated_token.so", "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
    has("wormhole_core_bridge_mainnet.so", "KeccakSecp256k11111111111111111111111111111");
    has("wormhole_core_bridge_mainnet.so", "BPFLoaderUpgradeab1e11111111111111111111111");
    has("spl_token_2022_11_0_0.so", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
    has("phoenix_dex.so", "PhoeNiXZ8ByJGLkxNfZRnkUfjvmuYqLR89jjFHGqdXY");
    has("openbook_v2.so", "opnb2LAfJYbRMAHHvqjCwQxanZn7ReEHp1k81EohpZb");
    // The Pyth receiver embeds the Wormhole receiver program it reads from.
    has("pyth_solana_receiver.so", "HDwcJBJXjL9FpJ7UBsYBtaDjsBUhuLCUYoz3zr8SWWaQ");
}

#[test]
fn corrupted_real_binary_never_panics() {
    let Some(good) = load("wormhole_verify_vaa_shim.so") else { return };
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..600 {
        let mut b = good.clone();
        // Corrupt the headers and section table as well as the body.
        for _ in 0..1 + round % 16 {
            let i = match round % 3 {
                0 => (next() as usize) % 64,
                1 => b.len() - 1 - (next() as usize) % 1024,
                _ => (next() as usize) % b.len(),
            };
            b[i] = next() as u8;
        }
        if round % 5 == 0 {
            b.truncate((next() as usize) % (b.len() + 1));
        }
        let _ = analyze_elf(&b, "fuzz", None);
    }
}

/// Addresses the scanner reports for a binary, well-known ones excluded.
fn unknown_addresses(file: &str) -> Option<Vec<String>> {
    let r = analyze_elf(&load(file)?, file, None);
    let mut a: Vec<String> = r.embedded_keys.into_iter().map(|k| k.address).collect();
    a.sort();
    Some(a)
}

#[test]
fn orca_whirlpool_yields_only_real_addresses() {
    // This binary used to produce seven false candidates: program strings
    // loaded eight characters at a time ("reward_emissions_super_authority")
    // and the Token and Token-2022 ids spliced together.
    let Some(found) = unknown_addresses("orca_whirlpool.so") else { return };
    assert_eq!(
        found,
        ["3axbTs2z5GBy6usVbNVoqEgZMng3vZvMnAoX29BFfwhr", "iwhrLHdsgrvmnwU8GF2FSmyabSMjfHwFGJAX2ufJ3ZN"]
    );
}

#[test]
fn meteora_dlmm_addresses_include_the_mints_it_compares_against() {
    let Some(found) = unknown_addresses("meteora_dlmm.so") else { return };
    // USDC mint: compared after being copied to the stack.
    assert!(found.contains(&"EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".to_string()), "{found:?}");
    assert!(found.contains(&"5unTfT2kssBuNvHPY6LbJfJpLqEcdMxGYLWHwShaeTLi".to_string()), "{found:?}");
    for a in &found {
        let bytes = pqscan::known::decode_b58(a).unwrap();
        let printable = bytes.iter().filter(|c| (0x20..0x7f).contains(*c)).count();
        assert!(printable < 24, "{a} is text, not an address");
    }
}

#[test]
fn token_2022_no_longer_reports_a_spliced_token_id() {
    for name in ["spl_token_2022_11_0_0.so", "token_2022_mollusk.so"] {
        let Some(found) = unknown_addresses(name) else { return };
        assert!(!found.iter().any(|a| a.starts_with("TokenzQdBNt")), "{name}: {found:?}");
    }
}

#[test]
fn every_function_in_every_real_binary_is_accounted_for() {
    // Linkers drop functions nothing refers to, so in a deployed program every
    // function should be reachable from the entrypoint, directly or through a
    // function pointer. A function left with no path would mean the call
    // graph is missing edges, and its "no path" verdicts could not be trusted.
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures-real");
    let Ok(entries) = std::fs::read_dir(&dir) else { return };
    let mut checked = 0;
    for e in entries.flatten() {
        let path = e.path();
        if path.extension().is_none_or(|x| x != "so") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let r = analyze_elf(&std::fs::read(&path).unwrap(), &name, None);
        let g = r.graph.unwrap_or_else(|| panic!("{name}: no call graph"));
        assert!(g.functions > 10, "{name}: only {} functions found", g.functions);
        assert_eq!(g.no_path, 0, "{name}: {} of {} functions have no path", g.no_path, g.functions);
        assert!(g.direct > 0, "{name}");
        checked += 1;
    }
    assert!(checked == 0 || checked >= 20, "only {checked} fixtures present");
}

#[test]
fn exposed_signals_in_real_binaries_are_reachable_from_the_entrypoint() {
    for (file, signal) in [
        ("wormhole_core_bridge_mainnet.so", "address:KeccakSecp256k11111111111111111111111111111"),
        ("wormhole_verify_vaa_shim.so", "syscall:sol_secp256k1_recover"),
        ("pyth_solana_receiver.so", "syscall:sol_secp256k1_recover"),
    ] {
        let Some(bytes) = load(file) else { continue };
        let r = analyze_elf(&bytes, file, None);
        let f = r.findings.iter().find(|f| f.signal == signal).unwrap_or_else(|| panic!("{file}: no {signal}"));
        assert_eq!(f.reach, Some(pqscan::graph::Reach::Direct), "{file}");
        assert!(f.depth.is_some_and(|d| (1..=10).contains(&d)), "{file}: depth {:?}", f.depth);
    }
}

#[test]
fn meteora_wallet_addresses_are_compared_not_just_stored() {
    let Some(bytes) = load("meteora_dlmm.so") else { return };
    let r = analyze_elf(&bytes, "meteora", None);
    for addr in ["5unTfT2kssBuNvHPY6LbJfJpLqEcdMxGYLWHwShaeTLi", "DHLXnJdACTY83yKwnUkeoDjqi4QBbsYGa1v8tJL76ViX"] {
        let k = r.embedded_keys.iter().find(|k| k.address == addr).unwrap_or_else(|| panic!("{addr} missing"));
        assert!(k.usage.starts_with("compared"), "{addr}: {}", k.usage);
    }
}

#[test]
fn drift_verifies_signed_orders_through_the_ed25519_precompile() {
    // The only real binary in the set that uses the Ed25519 precompile.
    let Some(bytes) = load("drift_v2.so") else { return };
    let r = analyze_elf(&bytes, "drift", None);
    assert_eq!(r.rating, Rating::Exposed);
    let f = r
        .findings
        .iter()
        .find(|f| f.signal == "address:Ed25519SigVerify111111111111111111111111111")
        .expect("Ed25519 precompile reference");
    assert_eq!(f.reach, Some(pqscan::graph::Reach::Direct));
    assert!(f.depth.is_some_and(|d| (1..=10).contains(&d)), "depth {:?}", f.depth);
    assert_eq!(r.labels(), vec!["forgeable authority"]);
    let g = r.graph.unwrap();
    assert!(g.functions > 2000, "the full Drift program has thousands of functions, found {}", g.functions);
}

#[test]
fn sbpf_v3_program_is_read_correctly() {
    // Built by the validator's own test suite in the newest program format:
    // no relocations, no symbol table, syscalls called by hash, code mapped
    // at 0x100000000 and function pointers stored as plain data words.
    let Some(bytes) = load("agave_alt_bn128_sbpfv3.so") else { return };
    let elf = pqscan::elf::Elf::parse(&bytes).unwrap();
    assert_eq!(elf.flags, 3, "this fixture should be SBPFv3");
    assert!(elf.relocations().is_empty() && elf.dyn_syms().is_empty());

    let r = analyze_elf(&bytes, "alt_bn128", None);
    assert_eq!(r.rating, Rating::Exposed);
    assert_eq!(r.labels(), vec!["forgeable proof"]);
    let f = r.findings.iter().find(|f| f.signal == "syscall:sol_alt_bn128_group_op").unwrap();
    assert_eq!(f.count, 37, "call sites are found by syscall hash");
    assert_eq!(f.reach, Some(pqscan::graph::Reach::Direct));
    // Eight functions here are reached only through pointers kept in data.
    let g = r.graph.unwrap();
    assert_eq!(g.no_path, 0, "{g:?}");
    assert!(g.indirect >= 8, "{g:?}");
}

#[test]
fn elgamal_registry_refers_to_the_zk_proof_program() {
    let Some((rating, s)) = signals("spl_elgamal_registry.so") else { return };
    assert_eq!(rating, Rating::Review);
    assert_eq!(s, ["address:ZkE1Gama1Proof11111111111111111111111111111"]);
}

#[test]
fn swig_wallet_checks_passkeys_through_the_secp256r1_precompile() {
    // A real binary for the passkey path. Swig picks the check for each kind
    // of key through a table of function pointers, so the path is indirect.
    let Some(bytes) = load("swig_wallet.so") else { return };
    let r = analyze_elf(&bytes, "swig", None);
    assert_eq!(r.rating, Rating::Exposed);
    assert_eq!(r.labels(), vec!["forgeable authority"]);
    for signal in ["address:Secp256r1SigVerify1111111111111111111111111", "syscall:sol_secp256k1_recover"] {
        let f = r.findings.iter().find(|f| f.signal == signal).unwrap_or_else(|| panic!("no {signal}"));
        assert_eq!(f.reach, Some(pqscan::graph::Reach::Indirect), "{signal}");
    }
}

#[test]
fn no_jump_in_any_real_binary_crosses_a_function_boundary() {
    // Compiled code never jumps from one function into another. If the call
    // graph put a boundary in the wrong place, some jump would cross it.
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures-real");
    let Ok(entries) = std::fs::read_dir(&dir) else { return };
    for e in entries.flatten() {
        let path = e.path();
        if path.extension().is_none_or(|x| x != "so") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let elf = pqscan::elf::Elf::parse(&bytes).unwrap();
        let text = elf.code()[0];
        let insns: Vec<_> = text.as_chunks::<8>().0.iter().map(pqscan::elf::decode).collect();
        let graph = pqscan::graph::CallGraph::build(&elf, &insns);
        assert_eq!(graph.crossing_jumps(&insns), 0, "{}", path.display());
    }
}
