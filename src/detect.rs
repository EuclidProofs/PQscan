//! Static analysis of one sBPF program binary.
//!
//! Passes, all over the bytes that are actually deployed:
//! 1. syscalls the program imports or calls,
//! 2. references to signature precompiles and proof programs,
//! 3. curve parameters compiled into the binary,
//! 4. 32-byte addresses the code stores or compares (embedded keys),
//! 5. whether each signal can run from the entrypoint (see `graph`),
//! 6. references to other programs in the same scan,
//! 7. a rating and a "what breaks" label for each signal.

use std::collections::{BTreeMap, HashMap};

use crate::elf::{self, Elf};
use crate::graph::{CallGraph, Reach};
use crate::known::{self, AddrKind, CURVE_CONSTS, KNOWN_ADDRS, SYSCALLS};
use crate::model::{EmbeddedKey, Finding, Label, Rating, Reference, Report, Severity};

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

/// How far apart (in instruction slots) the four 8-byte words of one known
/// address may be loaded and still count as that address. A comparison often
/// tests the first word, branches away, and tests the other three later: in
/// one oracle program on mainnet they are 42 slots apart. Four exact
/// 64-bit values do not turn up near each other by chance, so the window can
/// be generous.
const ADDR_WINDOW: usize = 256;
/// Window for the limbs of one curve constant loaded as immediates.
const LIMB_WINDOW: usize = 256;
/// Largest gap between consecutive 64-bit immediates of one embedded key.
const KEY_GAP: usize = 8;
/// Largest span of one compared key when a branch separates its words.
const BRANCH_GAP: usize = 64;
/// Upper bound on embedded-key candidates kept per program.
const MAX_KEYS: usize = 128;

/// Extra context for a scan.
#[derive(Default)]
pub struct Options<'a> {
    /// Other programs in the same scan: (address, name). A reference to one
    /// of them is recorded so inherited exposure can be worked out afterwards.
    pub watch: &'a [([u8; 32], String)],
}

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
    /// (slot, immediate) of every `call` instruction.
    calls: Vec<(usize, i32)>,
}

const EMPTY: elf::Insn = elf::Insn { opcode: 0, dst: 0, src: 0, off: 0, imm: 0 };

fn read_code(elf: &Elf) -> Code {
    let mut insns: Vec<elf::Insn> = Vec::new();
    let mut imms = Vec::new();
    let mut calls = Vec::new();
    for text in elf.code() {
        let base = insns.len();
        insns.extend(text.as_chunks::<8>().0.iter().map(elf::decode));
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
                (OP_CALL, _) => calls.push((base + i, ins.imm)),
                _ => {}
            }
            i += 1;
        }
        // Keep sections apart so a window never spans two of them.
        insns.extend(std::iter::repeat_n(EMPTY, LIMB_WINDOW + 1));
    }
    Code { insns, imms, calls }
}

fn chunks_le(b: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (i, c) in b.as_chunks::<8>().0.iter().enumerate() {
        out[i] = u64::from_le_bytes(*c);
    }
    out
}

/// File offsets of every non-overlapping occurrence of `needle`.
fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || hay.len() < needle.len() {
        return out;
    }
    let first = needle[0];
    let last = hay.len() - needle.len();
    let mut i = 0;
    while i <= last {
        match hay[i..=last].iter().position(|&b| b == first) {
            Some(p) => {
                i += p;
                if &hay[i..i + needle.len()] == needle {
                    out.push(i);
                    i += needle.len();
                } else {
                    i += 1;
                }
            }
            None => break,
        }
    }
    out
}

/// Slots where every value in `words` is loaded within `window` of the rarest one.
/// Values that fit in 32 bits are too common to anchor on, so at least two
/// must be wide.
fn loaded_together(words: &[u64], index: &HashMap<u64, Vec<usize>>, window: usize) -> Vec<usize> {
    if words.iter().filter(|c| **c >> 32 != 0).count() < 2 {
        return vec![];
    }
    let mut lists: Vec<&Vec<usize>> = Vec::with_capacity(words.len());
    for c in words {
        match index.get(c) {
            Some(l) => lists.push(l),
            None => return vec![],
        }
    }
    let anchor = (0..words.len()).min_by_key(|&i| lists[i].len()).unwrap();
    lists[anchor]
        .iter()
        .copied()
        .filter(|&s| {
            (0..words.len())
                .filter(|&i| i != anchor)
                .all(|i| lists[i].iter().any(|&t| t.abs_diff(s) <= window))
        })
        .collect()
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
/// loads eight characters at a time, numeric constants, or the limbs of a
/// field element from a curve library. A real address is 32 effectively
/// random bytes, so each pattern is vanishingly unlikely.
fn looks_like_data(b: &[u8; 32]) -> bool {
    let printable = b.iter().filter(|c| (0x20..0x7f).contains(*c)).count();
    let flat = b.iter().filter(|c| **c == 0 || **c == 0xff).count();
    // Four limbs of a field element: each 8-byte word has an empty top byte.
    let limbs = b.as_chunks::<8>().0.iter().all(|w| w[7] == 0);
    printable >= 24 || flat >= 6 || limbs
}

/// True for a value that is not a well-known address although every one of
/// its 8-byte words is a word of one, in the same position. Code that checks
/// an account against two programs interleaves their words, so three words of
/// the SPL Token id can sit next to the first word of the Token-2022 id.
///
/// One shared word is not enough to say this. A program seen on mainnet
/// compares against a value that has the first eight bytes of the Token-2022
/// id and 24 other bytes: a mistyped constant, and really in the binary.
fn spliced_from_known_addresses(b: &[u8; 32]) -> bool {
    static KNOWN: std::sync::OnceLock<Vec<[u64; 4]>> = std::sync::OnceLock::new();
    let known =
        KNOWN.get_or_init(|| KNOWN_ADDRS.iter().filter_map(|k| known::decode_b58(k.b58)).map(|a| chunks_le(&a)).collect());
    let words = chunks_le(b);
    !known.contains(&words) && (0..4).all(|i| known.iter().any(|k| k[i] == words[i]))
}

/// One place where code handles a 32-byte constant.
struct KeyUse {
    bytes: [u8; 32],
    /// Compared against memory (true) or written to memory (false).
    compared: bool,
    slot: usize,
}

/// 32-byte constants that code writes to, or compares with, four consecutive
/// 8-byte memory words. That is how a compiled program stores or checks an
/// address, so each result is a real 32-byte value with known byte order.
fn key_uses(code: &Code) -> Vec<KeyUse> {
    let used: Vec<(&Imm, Slot8)> =
        code.imms.iter().filter(|i| i.wide).filter_map(|i| use_of(code, i).map(|u| (i, u))).collect();
    let mut out: Vec<KeyUse> = Vec::new();
    // Index just past the last accepted group.
    let mut consumed = 0;
    let mut i = 0;
    while i + 4 <= used.len() {
        let g = &used[i..i + 4];
        let kind = g[0].1;
        // The words sit next to each other, except that a comparison may
        // test one word, branch, and test the rest further on.
        let wide_gaps = g.windows(2).filter(|w| w[1].0.slot - w[0].0.slot > KEY_GAP).count();
        let span = g[3].0.slot - g[0].0.slot;
        let together = wide_gaps == 0 || (kind.compare && wide_gaps == 1 && span <= BRANCH_GAP);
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
            if !looks_like_data(&b) && !spliced_from_known_addresses(&b) {
                out.push(KeyUse { bytes: b, compared: kind.compare, slot: g[0].0.slot });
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
/// well-known addresses included, in first-seen order. For tests and tooling.
pub fn assembled_addresses(bytes: &[u8]) -> Vec<[u8; 32]> {
    let Ok(elf) = Elf::parse(bytes) else { return vec![] };
    let mut out: Vec<[u8; 32]> = Vec::new();
    for u in key_uses(&read_code(&elf)) {
        if !out.contains(&u.bytes) {
            out.push(u.bytes);
        }
    }
    out
}

/// One function on the way from the entrypoint to a call site.
pub struct TraceStep {
    /// First instruction slot of the function.
    pub start: usize,
    /// Addresses the function stores or compares.
    pub addresses: Vec<[u8; 32]>,
}

/// For every call site of `syscall`, the chain of functions from the
/// entrypoint to it, with the addresses each function handles. This is what
/// to read when asking what a signal is used for.
pub fn trace_syscall(bytes: &[u8], syscall: &str) -> Vec<Vec<TraceStep>> {
    let Ok(elf) = Elf::parse(bytes) else { return vec![] };
    let code = read_code(&elf);
    let graph = CallGraph::build(&elf, &code.insns);
    let uses = key_uses(&code);
    let symbols = elf.dyn_syms();
    let hash = elf::murmur3_32(syscall.as_bytes(), 0) as i32;
    let mut sites: Vec<usize> = code.calls.iter().filter(|c| c.1 == hash).map(|c| c.0).collect();
    for (off, ty, sym) in elf.relocations() {
        if ty == elf::R_BPF_64_32 && symbols.get(sym as usize).is_some_and(|s| s.name == syscall) {
            sites.extend(graph.slot_of(off));
        }
    }
    sites
        .into_iter()
        .filter_map(|s| graph.path_to(s))
        .map(|path| {
            path.into_iter()
                .map(|start| {
                    let end = graph.function_end(start);
                    let mut addresses: Vec<[u8; 32]> = Vec::new();
                    for u in uses.iter().filter(|u| u.slot >= start && u.slot < end) {
                        if !addresses.contains(&u.bytes) {
                            addresses.push(u.bytes);
                        }
                    }
                    TraceStep { start, addresses }
                })
                .collect()
        })
        .collect()
}

/// Split a 256-bit big-endian value into `bits`-wide limbs, least significant
/// first. This is how curve libraries keep field elements (51-bit limbs) and
/// scalars (52-bit limbs).
fn limbs(be: &[u8; 32], bits: u32) -> Vec<u64> {
    let mut v = [0u64; 4];
    for (i, c) in be.as_chunks::<8>().0.iter().enumerate() {
        v[3 - i] = u64::from_be_bytes(*c);
    }
    let bit = |n: u32| -> u64 {
        if n >= 256 {
            0
        } else {
            (v[(n / 64) as usize] >> (n % 64)) & 1
        }
    };
    (0..5).map(|l| (0..bits).fold(0u64, |acc, b| acc | (bit(l * bits + b) << b))).collect()
}

/// True for a limb that could not be mistaken for an ordinary number: wider
/// than 32 bits, with at most one 0x00 or 0xff among its low six bytes. Two
/// such values near each other identify a curve constant on their own.
fn distinctive(limb: u64) -> bool {
    let flat = limb.to_le_bytes()[..6].iter().filter(|b| **b == 0 || **b == 0xff).count();
    limb >> 32 != 0 && flat <= 1
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

pub(crate) fn reach_note(r: Option<Reach>, depth: Option<usize>) -> String {
    match (r, depth) {
        (Some(Reach::Direct), Some(0)) => " Reachable from the entrypoint: it sits in the entrypoint function.".into(),
        (Some(Reach::Direct), Some(d)) => {
            format!(" Reachable from the entrypoint, {} deep.", plural(d, "call", "calls"))
        }
        (Some(Reach::Direct), None) => " Reachable from the entrypoint.".into(),
        (Some(Reach::Indirect), _) => " Reachable only through an indirect call.".into(),
        (Some(Reach::NoPath), _) => " No path from the entrypoint was found; this may be unused code.".into(),
        (None, _) => String::new(),
    }
}

/// Analyse one program binary. Never panics on malformed input.
pub fn analyze_elf(bytes: &[u8], name: &str, program_id: Option<&str>) -> Report {
    analyze_elf_with(bytes, name, program_id, &Options::default())
}

pub fn analyze_elf_with(bytes: &[u8], name: &str, program_id: Option<&str>, opts: &Options) -> Report {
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
    // Versions 0 and 3 are what the toolchain builds and what is deployed.
    // Version 2 moves instruction encodings around; nothing built that way
    // was available to check against, so say so instead of guessing.
    if !matches!(elf.flags, 0 | 3) {
        notes.push(format!(
            "built as SBPF v{}: pqscan is checked against real v0 and v3 programs only, so signals may be missed",
            elf.flags
        ));
    }
    let graph = CallGraph::build(&elf, &code.insns);
    if !code.insns.is_empty() && !graph.usable {
        notes.push("entrypoint not found; reachability was not analysed".into());
    }
    let best = |slots: &[usize]| -> Option<Reach> { slots.iter().filter_map(|&s| graph.reach(s)).max() };
    let depth = |slots: &[usize]| -> Option<usize> {
        slots.iter().filter_map(|&s| graph.path_to(s)).map(|p| p.len() - 1).min()
    };

    // Immediate value -> slots that load it.
    let mut index: HashMap<u64, Vec<usize>> = HashMap::new();
    for i in &code.imms {
        index.entry(i.value).or_default().push(i.slot);
    }
    // Slots of code that points at a file offset (a constant kept in data).
    let xrefs = |file_off: usize| -> Vec<usize> {
        elf.sections
            .iter()
            .find(|s| {
                // Mapped sections only. The newest format maps read-only data at address 0.
                s.flags & elf::SHF_ALLOC != 0
                    && !s.data.is_empty()
                    && file_off >= s.offset
                    && file_off - s.offset < s.data.len()
            })
            .and_then(|s| index.get(&(s.addr + (file_off - s.offset) as u64)))
            .cloned()
            .unwrap_or_default()
    };

    // 1. Syscalls: imported by name (relocated calls) or called by hash.
    let symbols = elf.dyn_syms();
    let mut reloc_sites: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut reloc_count: BTreeMap<&str, usize> = BTreeMap::new();
    for (off, ty, sym) in elf.relocations() {
        if ty == elf::R_BPF_64_32 {
            if let Some(sc) = symbols.get(sym as usize).and_then(|n| SYSCALLS.iter().find(|s| s.name == n.name)) {
                *reloc_count.entry(sc.name).or_default() += 1;
                if let Some(slot) = graph.slot_of(off) {
                    reloc_sites.entry(sc.name).or_default().push(slot);
                }
            }
        }
    }
    for sc in SYSCALLS {
        let imported = symbols.iter().any(|s| s.name == sc.name);
        let hash = elf::murmur3_32(sc.name.as_bytes(), 0) as i32;
        let mut slots: Vec<usize> = code.calls.iter().filter(|c| c.1 == hash).map(|c| c.0).collect();
        let by_hash = slots.len();
        slots.extend(reloc_sites.get(sc.name).into_iter().flatten().copied());
        let sites = by_hash + reloc_count.get(sc.name).copied().unwrap_or(0);
        let mut needle = sc.name.as_bytes().to_vec();
        needle.push(0);
        if sites == 0 && !imported && find_all(elf.content, &needle).is_empty() {
            continue;
        }
        let where_ = if sites > 0 {
            plural(sites, "call site", "call sites")
        } else {
            "imported, no call site resolved".to_string()
        };
        let (reach, depth) = (best(&slots), depth(&slots));
        findings.push(Finding {
            signal: format!("syscall:{}", sc.name),
            severity: sc.severity,
            label: sc.label,
            detail: format!("`{}`: {} ({}).{}", sc.name, sc.meaning, where_, reach_note(reach, depth)),
            count: sites,
            reach,
            depth,
        });
    }

    // 2. Precompiles and proof programs, as raw bytes or built in code.
    for k in KNOWN_ADDRS.iter().filter(|k| k.kind != AddrKind::Benign) {
        let addr = known::decode_b58(k.b58).expect("known address");
        let mut raw = find_all(elf.content, &addr);
        let built = loaded_together(&chunks_le(&addr), &index, ADDR_WINDOW);
        // Some programs keep an address as base58 text and parse it at run time.
        let text = find_all(elf.content, k.b58.as_bytes());
        if raw.is_empty() && built.is_empty() && text.is_empty() {
            continue;
        }
        let mut how = Vec::new();
        if !raw.is_empty() {
            how.push(format!("{} in data", plural(raw.len(), "copy", "copies")));
        }
        if !text.is_empty() {
            how.push(format!("{} as text", plural(text.len(), "copy", "copies")));
            raw.extend(text);
        }
        if !built.is_empty() {
            how.push(format!("built from immediates in code {}", plural(built.len(), "time", "times")));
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
        let mut slots = built.clone();
        for off in &raw {
            slots.extend(xrefs(*off));
        }
        let (reach, depth) = (best(&slots), depth(&slots));
        findings.push(Finding {
            signal: format!("address:{}", k.b58),
            severity,
            label,
            detail: format!(
                "Reference to the {} ({}): {}.{}",
                k.name,
                how.join(", "),
                meaning,
                reach_note(reach, depth)
            ),
            count: raw.len() + built.len(),
            reach,
            depth,
        });
    }

    // 3. Curve parameters compiled into the binary: as bytes in either order,
    //    or as the 51- and 52-bit limbs that curve libraries use.
    for c in CURVE_CONSTS {
        let be = known::hex32(c.hex_be);
        let mut le = be;
        le.reverse();
        let mut hits = find_all(elf.content, &be);
        hits.extend(find_all(elf.content, &le));
        let mut slots: Vec<usize> = hits.iter().flat_map(|o| xrefs(*o)).collect();
        let mut count = hits.len();
        let mut form = "";
        for bits in [51u32, 52, 64] {
            let l = if bits == 64 { chunks_le(&le).to_vec() } else { limbs(&be, bits) };
            // As consecutive words in data. For 64-bit limbs that is the
            // little-endian byte string, already counted above.
            let raw: Vec<u8> = l.iter().flat_map(|w| w.to_le_bytes()).collect();
            let in_data = if bits == 64 { vec![] } else { find_all(elf.content, &raw) };
            // As immediates in code. A compiler folds the small limbs into
            // other instructions, so only the distinctive ones are required.
            let marks: Vec<u64> = l.iter().copied().filter(|w| distinctive(*w)).collect();
            let mut in_code = if marks.len() >= 2 { loaded_together(&marks, &index, LIMB_WINDOW) } else { vec![] };
            // Subtracting a constant is compiled as adding its negation, so a
            // comparison against a curve order holds the limbs negated or
            // inverted instead.
            if bits == 64 && in_code.is_empty() && marks.len() >= 2 {
                for flip in [|w: u64| w.wrapping_neg(), |w: u64| !w] {
                    let mut flipped = marks.clone();
                    flipped[0] = flip(flipped[0]);
                    for other in [|w: u64| w.wrapping_neg(), |w: u64| !w] {
                        let mut f = flipped.clone();
                        for w in f.iter_mut().skip(1) {
                            *w = other(*w);
                        }
                        in_code.extend(loaded_together(&f, &index, LIMB_WINDOW));
                    }
                }
                in_code.sort_unstable();
                in_code.dedup();
            }
            if !in_data.is_empty() || !in_code.is_empty() {
                if form.is_empty() && hits.is_empty() {
                    form = match bits {
                        51 => " in 51-bit limbs",
                        52 => " in 52-bit limbs",
                        _ => " in 64-bit limbs",
                    };
                }
                count += in_data.len() + in_code.len();
                slots.extend(in_data.iter().flat_map(|o| xrefs(*o)));
                slots.extend(in_code);
            }
        }
        if count == 0 {
            continue;
        }
        let (reach, depth) = (best(&slots), depth(&slots));
        findings.push(Finding {
            signal: format!("curve-constant:{}", c.name),
            severity: Severity::Review,
            label: Label::Review,
            detail: format!(
                "The {} is compiled into the binary{}: an elliptic-curve library is embedded.{}",
                c.name,
                form,
                reach_note(reach, depth)
            ),
            count,
            reach,
            depth,
        });
    }

    // 4. Addresses stored or compared in code that are not well-known programs.
    let own = program_id.and_then(known::decode_b58);
    let uses = key_uses(&code);
    let mut keys: Vec<EmbeddedKey> = Vec::new();
    let mut order: Vec<[u8; 32]> = Vec::new();
    for u in &uses {
        if !order.contains(&u.bytes) {
            order.push(u.bytes);
        }
    }
    for b in order.iter() {
        if keys.len() >= MAX_KEYS {
            break;
        }
        if known::known_name(b).is_some() || Some(*b) == own {
            continue;
        }
        let mine: Vec<&KeyUse> = uses.iter().filter(|u| u.bytes == *b).collect();
        let (cmp, sto) = (mine.iter().any(|u| u.compared), mine.iter().any(|u| !u.compared));
        let slots: Vec<usize> = mine.iter().map(|u| u.slot).collect();
        keys.push(EmbeddedKey {
            address: known::encode_b58(b),
            on_curve: is_on_curve(b),
            usage: match (cmp, sto) {
                (true, true) => "compared and stored",
                (true, false) => "compared",
                _ => "stored",
            }
            .into(),
            reach: best(&slots),
            resolved: None,
        });
    }
    if !keys.is_empty() {
        let on = keys.iter().filter(|k| k.on_curve).count();
        findings.push(Finding {
            signal: "embedded-addresses".into(),
            severity: Severity::Info,
            label: Label::Info,
            detail: format!(
                "{} stored or compared in code, other than well-known programs: {} on the Ed25519 curve (a private key can exist), {} off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart.",
                plural(keys.len(), "address", "addresses"),
                on,
                keys.len() - on,
            ),
            count: keys.len(),
            reach: None,
            depth: None,
        });
    }

    // 6. Other programs in this scan that the binary refers to.
    let mut references: Vec<Reference> = Vec::new();
    for (addr, wname) in opts.watch {
        if Some(*addr) == own {
            continue;
        }
        let in_code = order.contains(addr) || !loaded_together(&chunks_le(addr), &index, ADDR_WINDOW).is_empty();
        let b58 = known::encode_b58(addr);
        if in_code || !find_all(elf.content, addr).is_empty() || !find_all(elf.content, b58.as_bytes()).is_empty() {
            references.push(Reference { program_id: known::encode_b58(addr), name: wname.clone() });
        }
    }

    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.signal.cmp(&b.signal)));
    let rating = rate(&findings);
    Report {
        name: name.to_string(),
        program_id: program_id.map(str::to_string),
        rating,
        findings,
        embedded_keys: keys,
        references,
        depends_on_exposed: vec![],
        loader: None,
        upgradeable: None,
        upgrade_authority: None,
        authority_kind: None,
        last_deploy_slot: None,
        elf_size: bytes.len(),
        graph: graph.usable.then(|| graph.stats()),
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

/// Work out inherited exposure across one scan: a program that refers to
/// another program rated exposed relies on that program's cryptography, even
/// if it has none of its own. Ratings are not changed.
pub fn link_dependencies(reports: &mut [Report]) {
    let exposed: Vec<(String, String)> = reports
        .iter()
        .filter(|r| r.rating == Rating::Exposed)
        .filter_map(|r| r.program_id.clone().map(|id| (id, r.name.clone())))
        .collect();
    for r in reports.iter_mut() {
        let mut deps: Vec<String> = r
            .references
            .iter()
            .filter_map(|f| exposed.iter().find(|(id, _)| *id == f.program_id).map(|(_, n)| n.clone()))
            .collect();
        deps.sort();
        deps.dedup();
        r.depends_on_exposed = deps;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limbs_recombine_to_the_original_value() {
        // Ed25519 curve constant d.
        let be = known::hex32("52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3");
        for bits in [51u32, 52] {
            let l = limbs(&be, bits);
            assert_eq!(l.len(), 5);
            assert!(l.iter().all(|w| *w < 1u64 << bits));
            let mut acc = [0u8; 40];
            for (i, w) in l.iter().enumerate() {
                for b in 0..bits {
                    if (w >> b) & 1 == 1 {
                        let n = (i as u32 * bits + b) as usize;
                        acc[n / 8] |= 1 << (n % 8);
                    }
                }
            }
            let mut le = be;
            le.reverse();
            assert_eq!(&acc[..32], &le[..]);
        }
    }

    #[test]
    fn limbs_of_d_match_the_values_curve25519_dalek_publishes() {
        let be = known::hex32("52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3");
        assert_eq!(
            limbs(&be, 51),
            [929955233495203, 466365720129213, 1662059464998953, 2033849074728123, 1442794654840575]
        );
    }
}
