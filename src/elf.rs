//! A small, bounds-checked reader for sBPF ELF files.
//!
//! Only what the scanner needs: section headers, dynamic symbols, relocations
//! and instruction decoding. Malformed input yields an error, never a panic.

pub const SHT_NOBITS: u32 = 8;
pub const SHF_EXECINSTR: u64 = 0x4;
/// Set on sections that are mapped into the program's memory.
pub const SHF_ALLOC: u64 = 0x2;
/// Relocation type the loader uses to patch a `call` with a syscall hash.
pub const R_BPF_64_32: u32 = 10;

#[derive(Clone, Debug)]
pub struct Section<'a> {
    pub name: String,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: usize,
    pub link: u32,
    pub data: &'a [u8],
}

#[derive(Debug)]
pub struct Elf<'a> {
    pub bytes: &'a [u8],
    pub sections: Vec<Section<'a>>,
    pub machine: u16,
    pub flags: u32,
    /// Virtual address of the entrypoint.
    pub entry: u64,
    /// The file's real content: everything up to the end of the last section
    /// or header. Program accounts are padded with zeros far past it.
    pub content: &'a [u8],
}

/// A symbol table entry.
#[derive(Clone, Debug)]
pub struct Sym {
    pub name: String,
    /// Section index; 0 means undefined (imported).
    pub shndx: u16,
    pub value: u64,
    /// True for a function symbol.
    pub is_func: bool,
}

/// Relocation that stores the address of something inside the binary.
pub const R_BPF_64_RELATIVE: u32 = 8;
/// Relocation that stores a symbol's 64-bit address.
pub const R_BPF_64_64: u32 = 1;

/// One 8-byte sBPF instruction slot.
#[derive(Clone, Copy, Debug)]
pub struct Insn {
    pub opcode: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
}

fn rd<const N: usize>(b: &[u8], o: usize) -> Option<[u8; N]> {
    b.get(o..o.checked_add(N)?)?.try_into().ok()
}
fn rd_u16(b: &[u8], o: usize) -> Option<u16> {
    rd(b, o).map(u16::from_le_bytes)
}
fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    rd(b, o).map(u32::from_le_bytes)
}
fn rd_u64(b: &[u8], o: usize) -> Option<u64> {
    rd(b, o).map(u64::from_le_bytes)
}

fn cstr(b: &[u8], o: usize) -> String {
    match b.get(o..) {
        Some(rest) => {
            let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
            String::from_utf8_lossy(&rest[..end]).into_owned()
        }
        None => String::new(),
    }
}

impl<'a> Elf<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Elf<'a>, String> {
        if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
            return Err("not an ELF file".into());
        }
        if bytes[4] != 2 {
            return Err("not a 64-bit ELF".into());
        }
        if bytes[5] != 1 {
            return Err("not a little-endian ELF".into());
        }
        let machine = rd_u16(bytes, 0x12).ok_or("truncated header")?;
        let entry = rd_u64(bytes, 0x18).ok_or("truncated header")?;
        let shoff = rd_u64(bytes, 0x28).ok_or("truncated header")? as usize;
        let flags = rd_u32(bytes, 0x30).ok_or("truncated header")?;
        let shentsize = rd_u16(bytes, 0x3A).ok_or("truncated header")? as usize;
        let shnum = rd_u16(bytes, 0x3C).ok_or("truncated header")? as usize;
        let shstrndx = rd_u16(bytes, 0x3E).ok_or("truncated header")? as usize;

        let mut raw: Vec<(u32, u32, u64, u64, usize, usize, u32)> = Vec::new();
        if shoff != 0 && shentsize >= 64 && shnum < 4096 {
            for i in 0..shnum {
                // Take the whole 64-byte header first so no offset can overflow.
                let Some(h) = shoff.checked_add(i * shentsize).and_then(|o| rd::<64>(bytes, o)) else {
                    break;
                };
                let (Some(name), Some(ty), Some(fl), Some(addr), Some(off), Some(size), Some(link)) = (
                    rd_u32(&h, 0),
                    rd_u32(&h, 4),
                    rd_u64(&h, 8),
                    rd_u64(&h, 16),
                    rd_u64(&h, 24),
                    rd_u64(&h, 32),
                    rd_u32(&h, 40),
                ) else {
                    break;
                };
                raw.push((name, ty, fl, addr, off as usize, size as usize, link));
            }
        }

        let strtab: &[u8] = raw
            .get(shstrndx)
            .and_then(|s| bytes.get(s.4..s.4.checked_add(s.5)?))
            .unwrap_or(&[]);

        let mut extent = 64usize.max(shoff.saturating_add(raw.len() * shentsize.max(64)));
        for s in &raw {
            if s.1 != SHT_NOBITS {
                extent = extent.max(s.4.saturating_add(s.5));
            }
        }
        // A file without a usable section table is searched whole.
        let content = if raw.is_empty() { bytes } else { &bytes[..extent.min(bytes.len())] };
        let mut sections = Vec::with_capacity(raw.len());
        for (name, ty, fl, addr, off, size, link) in raw {
            let data: &[u8] = if ty == SHT_NOBITS {
                &[]
            } else {
                off.checked_add(size).and_then(|end| bytes.get(off..end)).unwrap_or(&[])
            };
            sections.push(Section {
                name: cstr(strtab, name as usize),
                sh_type: ty,
                flags: fl,
                addr,
                offset: off,
                link,
                data,
            });
        }
        Ok(Elf { bytes, sections, machine, flags, entry, content })
    }

    pub fn section(&self, name: &str) -> Option<&Section<'a>> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// Names of the dynamic symbols, by symbol index.
    pub fn dyn_symbols(&self) -> Vec<String> {
        let Some(sym) = self.section(".dynsym") else { return vec![] };
        let strtab: &[u8] = self
            .sections
            .get(sym.link as usize)
            .filter(|s| !s.data.is_empty())
            .or_else(|| self.section(".dynstr"))
            .map(|s| s.data)
            .unwrap_or(&[]);
        sym.data
            .as_chunks::<24>()
            .0
            .iter()
            .map(|e| cstr(strtab, u32::from_le_bytes(e[0..4].try_into().unwrap()) as usize))
            .collect()
    }

    fn symbols_in(&self, table: &str, fallback_strtab: &str) -> Vec<Sym> {
        let Some(sym) = self.section(table) else { return vec![] };
        let strtab: &[u8] = self
            .sections
            .get(sym.link as usize)
            .filter(|s| !s.data.is_empty())
            .or_else(|| self.section(fallback_strtab))
            .map(|s| s.data)
            .unwrap_or(&[]);
        sym.data
            .as_chunks::<24>()
            .0
            .iter()
            .map(|e| Sym {
                name: cstr(strtab, u32::from_le_bytes(e[0..4].try_into().unwrap()) as usize),
                is_func: e[4] & 0x0f == 2,
                shndx: u16::from_le_bytes(e[6..8].try_into().unwrap()),
                value: u64::from_le_bytes(e[8..16].try_into().unwrap()),
            })
            .collect()
    }

    /// Dynamic symbols, by symbol index (the table relocations refer to).
    pub fn dyn_syms(&self) -> Vec<Sym> {
        self.symbols_in(".dynsym", ".dynstr")
    }

    /// The full symbol table, when the binary was not stripped.
    pub fn static_syms(&self) -> Vec<Sym> {
        self.symbols_in(".symtab", ".strtab")
    }

    /// The section that holds a virtual address, and the offset into its data.
    pub fn locate(&self, vaddr: u64) -> Option<(&Section<'a>, usize)> {
        self.sections.iter().find_map(|s| {
            let off = vaddr.checked_sub(s.addr)? as usize;
            (s.flags & SHF_ALLOC != 0 && off < s.data.len()).then_some((s, off))
        })
    }

    /// (file offset or address, type, symbol index) for every dynamic relocation.
    pub fn relocations(&self) -> Vec<(u64, u32, u32)> {
        let mut out = Vec::new();
        for s in self.sections.iter().filter(|s| s.name.starts_with(".rel") && !s.name.starts_with(".rela")) {
            for e in s.data.as_chunks::<16>().0 {
                let off = u64::from_le_bytes(e[0..8].try_into().unwrap());
                let info = u64::from_le_bytes(e[8..16].try_into().unwrap());
                out.push((off, (info & 0xffff_ffff) as u32, (info >> 32) as u32));
            }
        }
        out
    }

    /// Byte ranges that hold code. Falls back to `.text` by name.
    pub fn code(&self) -> Vec<&'a [u8]> {
        let exec: Vec<&'a [u8]> = self
            .sections
            .iter()
            .filter(|s| s.flags & SHF_EXECINSTR != 0 && !s.data.is_empty())
            .map(|s| s.data)
            .collect();
        if !exec.is_empty() {
            return exec;
        }
        self.section(".text").map(|s| vec![s.data]).unwrap_or_default()
    }
}

pub fn decode(slot: &[u8; 8]) -> Insn {
    Insn {
        opcode: slot[0],
        dst: slot[1] & 0x0f,
        src: slot[1] >> 4,
        off: i16::from_le_bytes([slot[2], slot[3]]),
        imm: i32::from_le_bytes([slot[4], slot[5], slot[6], slot[7]]),
    }
}

/// The syscall hash the sBPF loader uses: Murmur3 (32-bit, seed 0) of the name.
pub fn murmur3_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h = seed;
    let (chunks, rem) = data.as_chunks::<4>();
    for c in chunks {
        let mut k = u32::from_le_bytes(*c);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    if !rem.is_empty() {
        let mut k = 0u32;
        for (i, b) in rem.iter().enumerate() {
            k ^= (*b as u32) << (8 * i);
        }
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn murmur3_reference_vectors() {
        assert_eq!(murmur3_32(b"", 0), 0);
        assert_eq!(murmur3_32(b"abc", 0), 0xB3DD_93FA);
        assert_eq!(murmur3_32(b"Hello, world!", 0), 0xC036_3E43);
    }

    #[test]
    fn rejects_non_elf() {
        assert!(Elf::parse(b"hello").is_err());
        assert!(Elf::parse(&[0u8; 200]).is_err());
    }

    #[test]
    fn truncated_elf_does_not_panic() {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        // Section header table claimed far past the end of the file.
        b[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        b[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
        b[0x3C..0x3E].copy_from_slice(&10u16.to_le_bytes());
        let e = Elf::parse(&b).unwrap();
        assert!(e.sections.is_empty());
        assert!(e.dyn_symbols().is_empty());
        assert!(e.code().is_empty());
    }
}
