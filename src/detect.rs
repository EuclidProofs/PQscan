//! Static analysis of one sBPF program binary.
//!
//! Five passes, all over the bytes that are actually deployed:
//! 1. syscalls the program imports or calls,
//! 2. references to signature precompiles and proof programs,
//! 3. curve parameters compiled into the binary,
//! 4. 32-byte addresses assembled in code (embedded keys),
//! 5. a rating and a "what breaks" label for each signal.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::elf::{self, Elf};
use crate::known::{self, AddrKind, CURVE_CONSTS, KNOWN_ADDRS, SYSCALLS};
use crate::model::{EmbeddedKey, Finding, Label, Rating, Report, Severity};

const OP_LDDW: u8 = 0x18;
const OP_CALL: u8 = 0x85;
const OP_MOV64_IMM: u8 = 0xb7;
const OP_MOV32_IMM: u8 = 0xb4;
/// SBPFv2 replaces `lddw` with `mov32` followed by `hor64` (OR into the high half).
const OP_HOR64_IMM: u8 = 0xf7;
const OP_STXDW: u8 = 0x7b;
const OP_LDXDW: u8 = 0x79;
const OP_JEQ_REG: u8 = 0x1d;
const OP_JNE_REG: u8 = 0x5d;
const OP_XOR64_REG: u8 = 0xaf;
/// How far back to look for the memory word a compared register came from.
const COMPARE_LOOKBACK: usize = 6;

/// How far apart (in instruction slots) the four 8-byte halves of one
/// address may be and still count as one address.
const ADDR_WINDOW: usize = 32;
/// Largest gap between consecutive 64-bit immediates of one embedded key.
const KEY_GAP: usize = 8;
/// Upper bound on embedded-key candidates kept per program.
const MAX_KEYS: usize = 64;

/// An immediate value loaded by one instruction.
struct Imm {
    slot: usize,
    value: u64,
    /// A 64-bit load that does not fit in 32 bits. Pointers into the
    /// binary are small before relocation, so wide values are real data.
    wide: bool,
    /// Register the value was loaded into.
    reg: u8,
}

struct Code {
    /// Every instruction slot, sections separated by a gap of empty slots.
    insns: Vec<elf::Insn>,
    imms: Vec<Imm>,
    /// Immediates of every `call` instruction.
    calls: Vec<i32>,
}

const EMPTY: elf::Insn = elf::Insn { opcode: 0, dst: 0, src: 0, off: 0, imm: 0 };

fn read_code(elf: &Elf) -> Code {
    let mut insns: Vec<elf::Insn> = Vec::new();
    let mut imms = Vec::new();
    let mut calls = Vec::new();
    for text in elf.code() {
        let base = insns.len();
        insns.extend(text.chunks_exact(8).map(elf::decode));
        let n = insns.len() - base;
        let mut i = 0;
        while i < n {
            let ins = insns[base + i];
            let next = if i + 1 < n { Some(insns[base + i + 1]) } else { None };
            match (ins.opcode, next) {
                (OP_LDDW, Some(hi)) => {
                    let value = (ins.imm as u32 as u64) | ((hi.imm as u32 as u64) << 32);
                    imms.push(Imm { slot: base + i, value, wide: value >> 32 != 0, reg: ins.dst });
                    i += 2;
                    continue;
                }
                (OP_MOV32_IMM, Some(hi)) if hi.opcode == OP_HOR64_IMM && hi.dst == ins.dst => {
                    let value = (ins.imm as u32 as u64) | ((hi.imm as u32 as u64) << 32);
                    imms.push(Imm { slot: base + i, value, wide: value >> 32 != 0, reg: ins.dst });
                    i += 2;
                    continue;
                }
                (OP_MOV64_IMM, _) => {
                    imms.push(Imm { slot: base + i, value: ins.imm as i64 as u64, wide: false, reg: ins.dst })
                }
                (OP_MOV32_IMM, _) => {
                    imms.push(Imm { slot: base + i, value: ins.imm as u32 as u64, wide: false, reg: ins.dst })
                }
                (OP_CALL, _) => calls.push(ins.imm),
                _ => {}
            }
            i += 1;
        }
        // Keep sections apart so a window never spans two of them.
        insns.extend(std::iter::repeat_n(EMPTY, ADDR_WINDOW + 1));
    }
    Code { insns, imms, calls }
}

fn chunks_le(b: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (i, c) in b.chunks_exact(8).enumerate() {
        out[i] = u64::from_le_bytes(c.try_into().unwrap());
    }
    out
}

fn count_raw(hay: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || hay.len() < needle.len() {
        return 0;
    }
    let first = needle[0];
    let mut n = 0;
    let mut i = 0;
    let last = hay.len() - needle.len();
    while i <= last {
        match hay[i..=last].iter().position(|&b| b == first) {
            Some(p) => {
                i += p;
                if &hay[i..i + needle.len()] == needle {
                    n += 1;
                    i += needle.len();
                } else {
                    i += 1;
                }
            }
            None => break,
        }
    }
    n
}

/// Times an address is assembled in code from four immediates.
fn count_in_code(addr: &[u8; 32], index: &HashMap<u64, Vec<usize>>) -> usize {
    let chunks = chunks_le(addr);
    // Addresses made mostly of small values would match unrelated code.
    if chunks.iter().filter(|c| **c >> 32 != 0).count() < 2 {
        return 0;
    }
    let mut lists: Vec<&Vec<usize>> = Vec::with_capacity(4);
    for c in &chunks {
        match index.get(c) {
            Some(l) => lists.push(l),
            None => return 0,
        }
    }
    // Anchor on the rarest half, then require the other three nearby.
    let anchor = (0..4).min_by_key(|&i| lists[i].len()).unwrap();
    let mut hits = 0;
    for &s in lists[anchor] {
        let near = |l: &Vec<usize>| l.iter().any(|&t| t.abs_diff(s) <= ADDR_WINDOW);
        if (0..4).filter(|&i| i != anchor).all(|i| near(lists[i])) {
            hits += 1;
        }
    }
    hits
}

pub fn is_on_curve(b: &[u8; 32]) -> bool {
    curve25519_dalek::edwards::CompressedEdwardsY(*b).decompress().is_some()
}

/// Where an 8-byte immediate ends up: which base register and offset it is
/// stored to, or which memory word it is compared against.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Slot8 {
    compare: bool,
    base: u8,
    off: i16,
}

/// How a wide immediate at `imm` is used by the instructions around it.
fn use_of(code: &Code, imm: &Imm) -> Option<Slot8> {
    let at = |i: usize| code.insns.get(i).copied().unwrap_or(EMPTY);
    // Store: `lddw rX, c` then `stxdw [base+off], rX`.
    let after = at(imm.slot + 2);
    if after.opcode == OP_STXDW && after.src == imm.reg {
        return Some(Slot8 { compare: false, base: after.dst, off: after.off });
    }
    // Compare: the immediate meets a register that holds a memory word, in a
    // conditional jump (`jne rY, rX`) or an `xor` (how a branch-free 32-byte
    // comparison is compiled). The register holds `[base+off]` if it was just
    // loaded from there or just stored there.
    for j in imm.slot + 2..=imm.slot + 3 {
        let op = at(j);
        if op.opcode != OP_JNE_REG && op.opcode != OP_JEQ_REG && op.opcode != OP_XOR64_REG {
            continue;
        }
        let other = if op.dst == imm.reg {
            op.src
        } else if op.src == imm.reg {
            op.dst
        } else {
            continue;
        };
        if other == imm.reg {
            continue;
        }
        let lo = imm.slot.saturating_sub(COMPARE_LOOKBACK);
        for k in (lo..j).rev() {
            let ins = at(k);
            if ins.opcode == OP_LDXDW && ins.dst == other {
                return Some(Slot8 { compare: true, base: ins.src, off: ins.off });
            }
            if ins.opcode == OP_STXDW && ins.src == other {
                return Some(Slot8 { compare: true, base: ins.dst, off: ins.off });
            }
        }
    }
    None
}

/// True for 32 bytes that are plainly not an address: text that the compiler
/// loads eight characters at a time, or numeric constants. A real address is
/// 32 effectively random bytes, so either pattern is vanishingly unlikely.
fn looks_like_data(b: &[u8; 32]) -> bool {
    let printable = b.iter().filter(|c| (0x20..0x7f).contains(*c)).count();
    let flat = b.iter().filter(|c| **c == 0 || **c == 0xff).count();
    printable >= 24 || flat >= 6
}

/// 32-byte constants that code writes to, or compares with, four consecutive
/// 8-byte memory words. That is how a compiled program stores or checks an
/// address, so each result is a real 32-byte value with known byte order.
fn embedded_keys(code: &Code) -> Vec<[u8; 32]> {
    let used: Vec<(&Imm, Slot8)> =
        code.imms.iter().filter(|i| i.wide).filter_map(|i| use_of(code, i).map(|u| (i, u))).collect();
    let mut out: Vec<[u8; 32]> = Vec::new();
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    // Index just past the last accepted group.
    let mut consumed = 0;
    let mut i = 0;
    while i + 4 <= used.len() {
        let g = &used[i..i + 4];
        let kind = g[0].1;
        let together = g.windows(2).all(|w| w[1].0.slot - w[0].0.slot <= KEY_GAP);
        let same = g.iter().all(|(_, u)| u.compare == kind.compare && u.base == kind.base);
        let mut parts: Vec<(i16, u64)> = g.iter().map(|(im, u)| (u.off, im.value)).collect();
        parts.sort();
        let consecutive = parts.windows(2).all(|w| w[1].0 as i32 - w[0].0 as i32 == 8);
        // When code checks one value against two addresses, their words are
        // interleaved: A0 B0 A1 A2 A3. Skipping A0 would splice B0 onto A's
        // tail. A leftover neighbour aimed at the same four words gives it away.
        let spliced = i > consumed && {
            let (prev, pu) = (used[i - 1].0, used[i - 1].1);
            g[0].0.slot - prev.slot <= KEY_GAP
                && pu.compare == kind.compare
                && pu.base == kind.base
                && pu.off >= parts[0].0
                && pu.off <= parts[3].0
        };
        if together && same && consecutive && !spliced {
            let mut b = [0u8; 32];
            for (n, (_, v)) in parts.iter().enumerate() {
                b[n * 8..n * 8 + 8].copy_from_slice(&v.to_le_bytes());
            }
            if !looks_like_data(&b) && seen.insert(b) && out.len() < MAX_KEYS {
                out.push(b);
            }
            i += 4;
            consumed = i;
        } else {
            i += 1;
        }
    }
    out
}

/// Every 32-byte value the program stores or compares as four 8-byte words,
/// well-known addresses included. Exposed for tests and tooling.
pub fn assembled_addresses(bytes: &[u8]) -> Vec<[u8; 32]> {
    match Elf::parse(bytes) {
        Ok(elf) => embedded_keys(&read_code(&elf)),
        Err(_) => vec![],
    }
}

fn finding(signal: String, severity: Severity, label: Label, detail: String, count: usize) -> Finding {
    Finding { signal, severity, label, detail, count }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// Analyse one program binary. Never panics on malformed input.
pub fn analyze_elf(bytes: &[u8], name: &str, program_id: Option<&str>) -> Report {
    let elf = match Elf::parse(bytes) {
        Ok(e) => e,
        Err(e) => return Report::error(name, program_id, e),
    };
    let mut findings: Vec<Finding> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let code = read_code(&elf);
    if code.insns.is_empty() {
        notes.push("no code section found; only whole-file checks ran".into());
    }
    if elf.machine != 247 && elf.machine != 263 {
        notes.push(format!("unexpected ELF machine type {} (expected BPF)", elf.machine));
    }

    // 1. Syscalls: imported by name (relocated calls) or called by hash.
    let symbols = elf.dyn_symbols();
    let mut reloc_calls: BTreeMap<&str, usize> = BTreeMap::new();
    for (_, ty, sym) in elf.relocations() {
        if ty == elf::R_BPF_64_32 {
            if let Some(n) = symbols.get(sym as usize) {
                if let Some(s) = SYSCALLS.iter().find(|s| s.name == n) {
                    *reloc_calls.entry(s.name).or_default() += 1;
                }
            }
        }
    }
    for sc in SYSCALLS {
        let imported = symbols.iter().any(|s| s == sc.name);
        let hash = elf::murmur3_32(sc.name.as_bytes(), 0) as i32;
        let by_hash = code.calls.iter().filter(|&&c| c == hash).count();
        let by_reloc = reloc_calls.get(sc.name).copied().unwrap_or(0);
        let mut needle = sc.name.as_bytes().to_vec();
        needle.push(0);
        let named = imported || count_raw(elf.bytes, &needle) > 0;
        let sites = by_hash + by_reloc;
        if sites == 0 && !named {
            continue;
        }
        let where_ = if sites > 0 {
            plural(sites, "call site", "call sites")
        } else {
            "imported, no call site resolved".to_string()
        };
        findings.push(finding(
            format!("syscall:{}", sc.name),
            sc.severity,
            sc.label,
            format!("`{}`: {} ({}).", sc.name, sc.meaning, where_),
            sites,
        ));
    }

    // 2. Precompiles and proof programs, as raw bytes or built in code.
    let mut index: HashMap<u64, Vec<usize>> = HashMap::new();
    for i in &code.imms {
        index.entry(i.value).or_default().push(i.slot);
    }
    for k in KNOWN_ADDRS.iter().filter(|k| k.kind != AddrKind::Benign) {
        let addr = known::decode_b58(k.b58).expect("known address");
        let raw = count_raw(elf.bytes, &addr);
        let built = count_in_code(&addr, &index);
        if raw + built == 0 {
            continue;
        }
        let mut how = Vec::new();
        if raw > 0 {
            how.push(format!("{} in data", plural(raw, "copy", "copies")));
        }
        if built > 0 {
            how.push(format!("built from immediates in code {}", plural(built, "time", "times")));
        }
        let (severity, label, meaning) = match k.kind {
            AddrKind::SigPrecompile => (
                Severity::Exposed,
                Label::ForgeableAuthority,
                "the program checks signatures over messages it chooses itself",
            ),
            AddrKind::ZkProof => (
                Severity::Review,
                Label::BrokenPrivacy,
                "confidential balances and their proofs rest on the discrete-log problem; encrypted data recorded today can be decrypted later",
            ),
            AddrKind::InstructionsSysvar => (
                Severity::Info,
                Label::Info,
                "instruction introspection, the usual way to read a precompile's result",
            ),
            AddrKind::Benign => unreachable!(),
        };
        findings.push(finding(
            format!("address:{}", k.b58),
            severity,
            label,
            format!("Reference to the {} ({}): {}.", k.name, how.join(", "), meaning),
            raw + built,
        ));
    }

    // 3. Curve parameters compiled into the binary.
    for c in CURVE_CONSTS {
        let be = known::hex32(c.hex_be);
        let mut le = be;
        le.reverse();
        let n = count_raw(elf.bytes, &be) + count_raw(elf.bytes, &le);
        if n > 0 {
            findings.push(finding(
                format!("curve-constant:{}", c.name),
                Severity::Review,
                Label::Review,
                format!("The {} is compiled into the binary: an elliptic-curve library is embedded.", c.name),
                n,
            ));
        }
    }

    // 4. Addresses assembled in code that are not well-known programs.
    let own = program_id.and_then(known::decode_b58);
    let mut keys: Vec<EmbeddedKey> = Vec::new();
    for b in embedded_keys(&code) {
        if known::known_name(&b).is_some() || Some(b) == own {
            continue;
        }
        keys.push(EmbeddedKey { address: known::encode_b58(&b), on_curve: is_on_curve(&b), resolved: None });
    }
    if !keys.is_empty() {
        let on = keys.iter().filter(|k| k.on_curve).count();
        findings.push(finding(
            "embedded-addresses".into(),
            Severity::Info,
            Label::Info,
            format!(
                "{} stored or compared in code, other than well-known programs: {} on the Ed25519 curve (a private key can exist), {} off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart.",
                plural(keys.len(), "address", "addresses"),
                on,
                keys.len() - on,
            ),
            keys.len(),
        ));
    }

    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.signal.cmp(&b.signal)));
    let rating = rate(&findings);
    Report {
        name: name.to_string(),
        program_id: program_id.map(str::to_string),
        rating,
        findings,
        embedded_keys: keys,
        loader: None,
        upgradeable: None,
        upgrade_authority: None,
        authority_kind: None,
        last_deploy_slot: None,
        elf_size: bytes.len(),
        error: None,
        notes,
    }
}

pub fn rate(findings: &[Finding]) -> Rating {
    match findings.iter().map(|f| f.severity).max() {
        Some(Severity::Exposed) => Rating::Exposed,
        Some(Severity::Review) => Rating::Review,
        _ => Rating::NoneDetected,
    }
}
