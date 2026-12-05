//! Programs from `testdata/programs`, built with the Solana toolchain.
//!
//! No deployed program calls the BLS12-381 syscalls yet, and none scanned so
//! far embeds a curve library. These programs put both in front of the
//! scanner as real compiler and linker output, in both program formats.
//!
//! `scripts/build-testdata.sh` builds them; without its output these tests
//! are skipped, unless PQSCAN_REQUIRE_BUILT is set (as it is in CI).

use std::path::Path;

use pqscan::detect::analyze_elf;
use pqscan::elf::Elf;
use pqscan::graph::Reach;
use pqscan::model::{Rating, Report, Severity};

/// Directory name and the format number the ELF header should carry.
const FORMATS: [(&str, u32); 2] = [("v0", 0), ("v3", 3)];

fn scan(format: &str, flags: u32, file: &str) -> Option<Report> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures-built").join(format).join(file);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(_) if std::env::var_os("PQSCAN_REQUIRE_BUILT").is_some() => panic!("{} is missing", path.display()),
        Err(_) => {
            eprintln!("skipped: {} not present (run scripts/build-testdata.sh)", path.display());
            return None;
        }
    };
    assert_eq!(Elf::parse(&bytes).unwrap().flags, flags, "{format}/{file}: wrong program format");
    let r = analyze_elf(&bytes, file, None);
    assert!(r.error.is_none() && r.notes.is_empty(), "{format}/{file}: {:?} {:?}", r.error, r.notes);
    for f in &r.findings {
        eprintln!("{format}/{file}: {:?} {} x{} {:?} | {}", f.severity, f.signal, f.count, f.reach, f.detail);
    }
    for k in &r.embedded_keys {
        let bytes = pqscan::known::decode_b58(&k.address).unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        eprintln!("{format}/{file}: key {} {} on_curve={} {hex}", k.address, k.usage, k.on_curve);
    }
    let g = r.graph.expect("call graph");
    assert_eq!(g.no_path, 0, "{format}/{file}: {g:?}");
    Some(r)
}

#[test]
fn every_curve_syscall_is_found_in_a_program_built_by_the_solana_toolchain() {
    for (format, flags) in FORMATS {
        let Some(r) = scan(format, flags, "pqscan_testdata_bls.so") else { continue };
        assert_eq!(r.rating, Rating::Exposed, "{format}");
        assert_eq!(r.labels(), vec!["forgeable proof", "needs review"], "{format}");
        for (name, severity) in [
            ("sol_curve_pairing_map", Severity::Exposed),
            ("sol_curve_group_op", Severity::Review),
            ("sol_curve_validate_point", Severity::Review),
            ("sol_curve_decompress", Severity::Review),
            ("sol_curve_multiscalar_mul", Severity::Review),
            ("sol_big_mod_exp", Severity::Review),
        ] {
            let signal = format!("syscall:{name}");
            let f = r.findings.iter().find(|f| f.signal == signal).unwrap_or_else(|| panic!("{format}: no {signal}"));
            assert_eq!(f.severity, severity, "{format}: {signal}");
            assert_eq!(f.count, 1, "{format}: {signal}");
            assert_eq!(f.reach, Some(Reach::Direct), "{format}: {signal}");
        }
    }
}

#[test]
fn an_embedded_curve_library_is_recognised_by_its_constants() {
    for (format, flags) in FORMATS {
        let Some(r) = scan(format, flags, "pqscan_testdata_curves.so") else { continue };
        assert_eq!(r.rating, Rating::Review, "{format}");
        let detail = |name: &str| -> &str {
            let signal = format!("curve-constant:{name}");
            let f = r.findings.iter().find(|f| f.signal == signal).unwrap_or_else(|| panic!("{format}: no {signal}"));
            assert_eq!(f.reach, Some(Reach::Direct), "{format}: {signal}");
            &f.detail
        };
        // curve25519-dalek: field elements in 51-bit limbs, scalars in 52-bit.
        assert!(detail("Ed25519 curve constant d").contains("in 51-bit limbs"));
        assert!(detail("Ed25519 group order").contains("in 52-bit limbs"));
        // k256: field elements in 52-bit limbs, the order as 64-bit words.
        assert!(detail("secp256k1 generator x").contains("in 52-bit limbs"));
        let _ = detail("secp256k1 group order");
        // p256 must be recognised too, by whichever of its constants survive.
        assert!(
            r.findings.iter().any(|f| f.signal.starts_with("curve-constant:P-256")),
            "{format}: nothing identifies the P-256 library"
        );
        // Field elements stored word by word are not addresses.
        assert!(r.embedded_keys.is_empty(), "{format}: {:?}", r.embedded_keys);
    }
}
