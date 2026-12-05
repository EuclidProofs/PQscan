//! Call graph of an sBPF program: which code can run from the entrypoint.
//!
//! A syscall that is linked in but never called is not exposure. This pass
//! follows direct calls from the entrypoint, and separately from every
//! function whose address the program takes (trait objects and function
//! pointers are called indirectly), and classifies each instruction slot.
//!
//! The result is evidence, not proof. Function boundaries are inferred from
//! call targets, and an indirect call can reach any function whose address
//! is taken. "No path" therefore means none was found.

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::elf::{self, Elf, Insn};

const OP_CALL: u8 = 0x85;
const OP_CALLX: u8 = 0x8d;
const OP_LDDW: u8 = 0x18;
const OP_JA: u8 = 0x05;
const OP_EXIT: u8 = 0x95;
const OP_RETURN: u8 = 0x9d;

/// How a piece of code relates to the entrypoint. Ordered weakest to strongest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Reach {
    /// No chain of calls from the entrypoint was found.
    #[serde(rename = "no path")]
    NoPath,
    /// Reachable only through a function whose address is taken.
    #[serde(rename = "indirect")]
    Indirect,
    /// Reachable from the entrypoint through direct calls.
    #[serde(rename = "direct")]
    Direct,
}

impl Reach {
    pub fn as_str(&self) -> &'static str {
        match self {
            Reach::Direct => "direct",
            Reach::Indirect => "indirect",
            Reach::NoPath => "no path",
        }
    }
}

pub struct CallGraph {
    /// Sorted first slots of every function found.
    starts: Vec<usize>,
    direct: HashSet<usize>,
    indirect: HashSet<usize>,
    /// For each directly reachable function, the function that calls it on a
    /// shortest path from the entrypoint.
    parent: HashMap<usize, usize>,
    /// False when the entrypoint could not be located; nothing is classified.
    pub usable: bool,
    /// Virtual address and slot count of the code section analysed.
    text_addr: u64,
    slots: usize,
}

/// Counts for the report and for sanity checks.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct GraphStats {
    pub functions: usize,
    pub direct: usize,
    pub indirect: usize,
    pub no_path: usize,
}

impl CallGraph {
    fn empty() -> CallGraph {
        CallGraph {
            starts: vec![],
            direct: HashSet::new(),
            indirect: HashSet::new(),
            parent: HashMap::new(),
            usable: false,
            text_addr: 0,
            slots: 0,
        }
    }

    /// Build the graph for the first code section, whose instructions are `insns`.
    pub fn build(elf: &Elf, insns: &[Insn]) -> CallGraph {
        let Some(text) = elf
            .sections
            .iter()
            .find(|s| s.flags & elf::SHF_EXECINSTR != 0 && !s.data.is_empty())
            .or_else(|| elf.section(".text"))
        else {
            return CallGraph::empty();
        };
        let n = (text.data.len() / 8).min(insns.len());
        let text_addr = text.addr;
        let slot_of = |vaddr: u64| -> Option<usize> {
            let off = vaddr.checked_sub(text_addr)?;
            (off % 8 == 0 && ((off / 8) as usize) < n).then_some((off / 8) as usize)
        };

        let dyn_syms = elf.dyn_syms();
        let mut starts: HashSet<usize> = HashSet::new();
        let mut taken: HashSet<usize> = HashSet::new();
        // Call instruction slot -> callee slot, for calls patched by a relocation.
        let mut relocated: HashMap<usize, Option<usize>> = HashMap::new();
        let relocs = elf.relocations();
        for &(r_off, ty, sym) in &relocs {
            match ty {
                elf::R_BPF_64_32 => {
                    if let Some(slot) = slot_of(r_off) {
                        let target = dyn_syms.get(sym as usize).filter(|s| s.shndx != 0).and_then(|s| slot_of(s.value));
                        relocated.insert(slot, target);
                    }
                }
                elf::R_BPF_64_64 => {
                    if let Some(t) = dyn_syms.get(sym as usize).filter(|s| s.shndx != 0).and_then(|s| slot_of(s.value)) {
                        taken.insert(t);
                    }
                }
                elf::R_BPF_64_RELATIVE => {
                    if let Some(slot) = slot_of(r_off) {
                        // An `lddw` in code: the address is its 64-bit immediate.
                        if slot + 1 < n && insns[slot].opcode == OP_LDDW {
                            let v = (insns[slot].imm as u32 as u64) | ((insns[slot + 1].imm as u32 as u64) << 32);
                            if let Some(t) = slot_of(v) {
                                taken.insert(t);
                            }
                        }
                    } else if let Some((sec, off)) = elf.locate(r_off) {
                        // A pointer in data, such as a vtable entry. Older
                        // toolchains keep the address in the upper half.
                        if let Some(w) = sec.data.get(off..off + 8) {
                            let lo = u32::from_le_bytes(w[0..4].try_into().unwrap()) as u64;
                            let hi = u32::from_le_bytes(w[4..8].try_into().unwrap()) as u64;
                            for v in [lo | (hi << 32), lo, hi] {
                                if v != 0 {
                                    if let Some(t) = slot_of(v) {
                                        taken.insert(t);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // Newer formats have no relocations at all. There a vtable entry is
        // just a data word that holds a code address. A number can look like
        // one by chance, so the address must also be where a function can
        // begin: at the top of the code or straight after an instruction
        // that never falls through.
        let can_begin = |t: usize| -> bool {
            if t == 0 {
                return true;
            }
            let second_half_of_lddw = t >= 2 && insns[t - 2].opcode == OP_LDDW;
            !second_half_of_lddw && matches!(insns[t - 1].opcode, OP_EXIT | OP_RETURN | OP_JA | OP_CALL | OP_CALLX)
        };
        if relocs.is_empty() {
            for sec in elf.sections.iter().filter(|s| s.sh_type == 1 && s.flags & elf::SHF_EXECINSTR == 0) {
                for w in sec.data.as_chunks::<8>().0 {
                    if let Some(t) = slot_of(u64::from_le_bytes(*w)).filter(|t| can_begin(*t)) {
                        taken.insert(t);
                    }
                }
            }
        }

        // Direct call edges, by call-site slot.
        let mut calls: Vec<(usize, usize)> = Vec::new();
        let mut has_indirect_call = false;
        let mut i = 0;
        while i < n {
            let ins = insns[i];
            match ins.opcode {
                OP_LDDW => {
                    // Without relocations (newer formats) a code address loaded
                    // as a constant is the only sign of a function pointer.
                    if relocs.is_empty() && i + 1 < n {
                        let v = (ins.imm as u32 as u64) | ((insns[i + 1].imm as u32 as u64) << 32);
                        if let Some(t) = slot_of(v).filter(|t| can_begin(*t)) {
                            taken.insert(t);
                        }
                    }
                    i += 2;
                    continue;
                }
                OP_CALLX => has_indirect_call = true,
                OP_CALL => {
                    let target = match relocated.get(&i) {
                        Some(t) => *t,
                        None => {
                            let t = i as i64 + 1 + ins.imm as i64;
                            (t >= 0 && (t as usize) < n).then_some(t as usize)
                        }
                    };
                    if let Some(t) = target {
                        calls.push((i, t));
                        starts.insert(t);
                    }
                }
                _ => {}
            }
            i += 1;
        }

        let entry = slot_of(elf.entry)
            .or_else(|| dyn_syms.iter().find(|s| s.name == "entrypoint" && s.shndx != 0).and_then(|s| slot_of(s.value)));
        for s in dyn_syms.iter().chain(elf.static_syms().iter()) {
            if s.is_func && s.shndx != 0 {
                if let Some(t) = slot_of(s.value) {
                    starts.insert(t);
                }
            }
        }
        starts.extend(taken.iter().copied());
        if let Some(e) = entry {
            starts.insert(e);
        }
        let mut sorted: Vec<usize> = starts.into_iter().collect();
        sorted.sort_unstable();

        let func_of = |slot: usize| -> Option<usize> {
            match sorted.binary_search(&slot) {
                Ok(i) => Some(sorted[i]),
                Err(0) => None,
                Err(i) => Some(sorted[i - 1]),
            }
        };
        let mut edges: HashMap<usize, Vec<usize>> = HashMap::new();
        for (site, target) in calls {
            if let Some(f) = func_of(site) {
                edges.entry(f).or_default().push(target);
            }
        }
        let walk = |roots: Vec<usize>, skip: &HashSet<usize>| -> HashSet<usize> {
            let mut seen: HashSet<usize> = HashSet::new();
            let mut stack = roots;
            while let Some(f) = stack.pop() {
                if skip.contains(&f) || !seen.insert(f) {
                    continue;
                }
                if let Some(next) = edges.get(&f) {
                    stack.extend(next.iter().copied());
                }
            }
            seen
        };
        let Some(entry) = entry else {
            return CallGraph { starts: sorted, text_addr, slots: n, ..CallGraph::empty() };
        };
        // Breadth-first from the entrypoint, so `parent` gives shortest paths.
        let mut direct: HashSet<usize> = HashSet::new();
        let mut parent: HashMap<usize, usize> = HashMap::new();
        let mut queue = std::collections::VecDeque::from([entry]);
        direct.insert(entry);
        while let Some(f) = queue.pop_front() {
            for &t in edges.get(&f).into_iter().flatten() {
                if direct.insert(t) {
                    parent.insert(t, f);
                    queue.push_back(t);
                }
            }
        }
        let indirect =
            if has_indirect_call { walk(taken.into_iter().collect(), &direct) } else { HashSet::new() };
        CallGraph { starts: sorted, direct, indirect, parent, usable: true, text_addr, slots: n }
    }

    /// Classification of the function that contains `slot`.
    pub fn reach(&self, slot: usize) -> Option<Reach> {
        if !self.usable || slot >= self.slots {
            return None;
        }
        let f = match self.starts.binary_search(&slot) {
            Ok(i) => self.starts[i],
            Err(0) => return Some(Reach::NoPath),
            Err(i) => self.starts[i - 1],
        };
        Some(if self.direct.contains(&f) {
            Reach::Direct
        } else if self.indirect.contains(&f) {
            Reach::Indirect
        } else {
            Reach::NoPath
        })
    }

    /// First slot of the function that contains `slot`.
    pub fn function_of(&self, slot: usize) -> Option<usize> {
        if slot >= self.slots {
            return None;
        }
        match self.starts.binary_search(&slot) {
            Ok(i) => Some(self.starts[i]),
            Err(0) => None,
            Err(i) => Some(self.starts[i - 1]),
        }
    }

    /// Last slot (exclusive) of the function that starts at `start`.
    pub fn function_end(&self, start: usize) -> usize {
        match self.starts.binary_search(&start) {
            Ok(i) if i + 1 < self.starts.len() => self.starts[i + 1],
            _ => self.slots,
        }
    }

    /// Functions on a shortest chain of direct calls from the entrypoint to
    /// the function containing `slot`, entrypoint first. None if there is no
    /// such chain.
    pub fn path_to(&self, slot: usize) -> Option<Vec<usize>> {
        let mut f = self.function_of(slot)?;
        if !self.direct.contains(&f) {
            return None;
        }
        let mut path = vec![f];
        while let Some(&p) = self.parent.get(&f) {
            path.push(p);
            f = p;
        }
        path.reverse();
        Some(path)
    }

    /// Slot of a virtual address inside the analysed code section.
    pub fn slot_of(&self, vaddr: u64) -> Option<usize> {
        let off = vaddr.checked_sub(self.text_addr)?;
        (off % 8 == 0 && ((off / 8) as usize) < self.slots).then_some((off / 8) as usize)
    }

    /// Jumps that land in a different function from the one they are in.
    /// Compiled code never does this, so anything above zero means a function
    /// boundary was placed where there is none. A self-check for tests.
    pub fn crossing_jumps(&self, insns: &[Insn]) -> usize {
        let n = self.slots.min(insns.len());
        let mut crossing = 0;
        let mut i = 0;
        while i < n {
            let op = insns[i].opcode;
            if op == OP_LDDW {
                i += 2;
                continue;
            }
            let is_jump = op & 0x07 == 0x05 && !matches!(op, OP_CALL | OP_CALLX | OP_EXIT | OP_RETURN);
            if is_jump {
                let t = i as i64 + 1 + insns[i].off as i64;
                let lands = (t >= 0 && (t as usize) < n).then(|| self.function_of(t as usize)).flatten();
                if lands != self.function_of(i) {
                    crossing += 1;
                }
            }
            i += 1;
        }
        crossing
    }

    pub fn stats(&self) -> GraphStats {
        let direct = self.starts.iter().filter(|f| self.direct.contains(f)).count();
        let indirect = self.starts.iter().filter(|f| self.indirect.contains(f)).count();
        GraphStats { functions: self.starts.len(), direct, indirect, no_path: self.starts.len() - direct - indirect }
    }
}
