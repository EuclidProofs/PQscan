//! Builds small sBPF ELF files for tests.
#![allow(dead_code)]

pub fn ins(opcode: u8, dst: u8, src: u8, off: i16, imm: i32) -> Vec<u8> {
    let mut b = vec![opcode, (src << 4) | (dst & 0x0f)];
    b.extend_from_slice(&off.to_le_bytes());
    b.extend_from_slice(&imm.to_le_bytes());
    b
}

/// `lddw dst, value` (two slots).
pub fn lddw(dst: u8, value: u64) -> Vec<u8> {
    let mut b = ins(0x18, dst, 0, 0, value as u32 as i32);
    b.extend(ins(0, 0, 0, 0, (value >> 32) as u32 as i32));
    b
}

/// SBPFv2 form of a 64-bit load: `mov32 dst, lo` then `hor64 dst, hi`.
pub fn mov32_hor64(dst: u8, value: u64) -> Vec<u8> {
    let mut b = ins(0xb4, dst, 0, 0, value as u32 as i32);
    b.extend(ins(0xf7, dst, 0, 0, (value >> 32) as u32 as i32));
    b
}

pub fn stxdw(base: u8, off: i16, src: u8) -> Vec<u8> {
    ins(0x7b, base, src, off, 0)
}
pub fn ldxdw(dst: u8, base: u8, off: i16) -> Vec<u8> {
    ins(0x79, dst, base, off, 0)
}
pub fn jne_reg(a: u8, b: u8, off: i16) -> Vec<u8> {
    ins(0x5d, a, b, off, 0)
}
pub fn call(imm: i32) -> Vec<u8> {
    ins(0x85, 0, 0, 0, imm)
}
/// `callx reg`: an indirect call.
pub fn callx(reg: u8) -> Vec<u8> {
    ins(0x8d, 0, 0, 0, reg as i32)
}
/// File offset (and virtual address) at which the code section starts.
pub const TEXT_ADDR: u64 = 64;
pub fn exit() -> Vec<u8> {
    ins(0x95, 0, 0, 0, 0)
}

pub fn words(key: &[u8; 32]) -> [u64; 4] {
    let mut w = [0u64; 4];
    for (i, c) in key.chunks_exact(8).enumerate() {
        w[i] = u64::from_le_bytes(c.try_into().unwrap());
    }
    w
}

/// Code that writes `key` to the stack as four 8-byte words, in the given word order.
pub fn store_key(key: &[u8; 32], order: [usize; 4]) -> Vec<u8> {
    let w = words(key);
    let mut b = Vec::new();
    for i in order {
        b.extend(lddw(1, w[i]));
        b.extend(stxdw(10, -32 + 8 * i as i16, 1));
    }
    b
}

/// Code that compares the 32 bytes at `[r6]` with `key`, word by word.
pub fn compare_key(key: &[u8; 32]) -> Vec<u8> {
    let w = words(key);
    let mut b = Vec::new();
    for (i, v) in w.iter().enumerate() {
        b.extend(ldxdw(2, 6, 8 * i as i16));
        b.extend(lddw(3, *v));
        b.extend(jne_reg(2, 3, 20));
    }
    b
}

#[derive(Default)]
pub struct Program {
    pub text: Vec<u8>,
    pub rodata: Vec<u8>,
    /// Imported syscall names (dynamic symbols).
    pub imports: Vec<String>,
    /// (instruction slot, index into `imports`) for each relocated call.
    pub relocated_calls: Vec<(usize, usize)>,
    /// Slot of the entrypoint; `None` leaves the ELF without one.
    pub entry: Option<usize>,
    /// Function symbols defined by the program: (name, slot).
    pub functions: Vec<(String, usize)>,
    /// Slots of `lddw` instructions that hold an address inside the binary.
    pub address_loads: Vec<usize>,
    /// Offsets into the data section of 8-byte pointers into the binary.
    pub data_pointers: Vec<usize>,
}

impl Program {
    pub fn new() -> Program {
        Program { entry: Some(0), ..Program::default() }
    }

    /// Slot the next instruction will occupy.
    pub fn here(&self) -> usize {
        self.text.len() / 8
    }

    /// Append a direct call to the function at `target` slot.
    pub fn call_fn(&mut self, target: usize) -> &mut Program {
        let imm = target as i64 - (self.here() as i64 + 1);
        self.text.extend(ins(0x85, 0, 1, 0, imm as i32));
        self
    }

    /// Append `lddw reg, <address of the function at target slot>`, marked
    /// with the relocation a linker emits for a function pointer.
    pub fn load_fn_address(&mut self, reg: u8, target: usize) -> &mut Program {
        self.address_loads.push(self.here());
        self.text.extend(lddw(reg, TEXT_ADDR + target as u64 * 8));
        self
    }

    /// Append a pointer to the function at `target` slot to the data section,
    /// as a vtable entry would be.
    pub fn data_fn_pointer(&mut self, target: usize) -> &mut Program {
        self.data_pointers.push(self.rodata.len());
        self.rodata.extend_from_slice(&(TEXT_ADDR + target as u64 * 8).to_le_bytes());
        self
    }

    /// Declare a function symbol at the current position.
    pub fn function(&mut self, name: &str) -> usize {
        let at = self.here();
        self.functions.push((name.to_string(), at));
        at
    }

    pub fn exit(&mut self) -> &mut Program {
        self.text.extend(exit());
        self
    }

    /// Append a `call` to an imported syscall, patched by a relocation.
    pub fn call_import(&mut self, name: &str) -> &mut Program {
        let idx = match self.imports.iter().position(|n| n == name) {
            Some(i) => i,
            None => {
                self.imports.push(name.to_string());
                self.imports.len() - 1
            }
        };
        self.relocated_calls.push((self.text.len() / 8, idx));
        self.text.extend(call(-1));
        self
    }

    pub fn code(&mut self, bytes: Vec<u8>) -> &mut Program {
        self.text.extend(bytes);
        self
    }

    pub fn data(&mut self, bytes: &[u8]) -> &mut Program {
        self.rodata.extend_from_slice(bytes);
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let mut text = self.text.clone();
        text.extend(exit());

        let mut dynstr = vec![0u8];
        let mut dynsym = vec![0u8; 24];
        for name in &self.imports {
            let off = dynstr.len() as u32;
            dynstr.extend_from_slice(name.as_bytes());
            dynstr.push(0);
            let mut e = vec![0u8; 24];
            e[0..4].copy_from_slice(&off.to_le_bytes());
            e[4] = 0x10; // global, no type
            dynsym.extend(e);
        }
        for (name, slot) in &self.functions {
            let off = dynstr.len() as u32;
            dynstr.extend_from_slice(name.as_bytes());
            dynstr.push(0);
            let mut e = vec![0u8; 24];
            e[0..4].copy_from_slice(&off.to_le_bytes());
            e[4] = 0x12; // global function
            e[6..8].copy_from_slice(&1u16.to_le_bytes()); // defined in .text
            e[8..16].copy_from_slice(&(TEXT_ADDR + *slot as u64 * 8).to_le_bytes());
            dynsym.extend(e);
        }

        let names = [".text", ".rodata", ".dynsym", ".dynstr", ".rel.dyn", ".shstrtab"];
        let mut shstr = vec![0u8];
        let mut name_off = Vec::new();
        for n in names {
            name_off.push(shstr.len() as u32);
            shstr.extend_from_slice(n.as_bytes());
            shstr.push(0);
        }

        let text_off = TEXT_ADDR as usize;
        let rodata_off = text_off + text.len();
        let mut rel = Vec::new();
        for (slot, sym) in &self.relocated_calls {
            rel.extend_from_slice(&((text_off + slot * 8) as u64).to_le_bytes());
            rel.extend_from_slice(&((((*sym as u64) + 1) << 32) | 10).to_le_bytes());
        }
        for slot in &self.address_loads {
            rel.extend_from_slice(&((text_off + slot * 8) as u64).to_le_bytes());
            rel.extend_from_slice(&8u64.to_le_bytes());
        }
        for off in &self.data_pointers {
            rel.extend_from_slice(&((rodata_off + off) as u64).to_le_bytes());
            rel.extend_from_slice(&8u64.to_le_bytes());
        }

        let bodies: [&[u8]; 6] = [&text, &self.rodata, &dynsym, &dynstr, &rel, &shstr];
        let types = [1u32, 1, 11, 3, 9, 3];
        let flags = [0x6u64, 0x2, 0x2, 0x2, 0x2, 0];
        let links = [0u32, 0, 4, 0, 3, 0];

        let mut file = vec![0u8; 64];
        let mut offsets = Vec::new();
        for b in bodies {
            offsets.push(file.len());
            file.extend_from_slice(b);
        }
        let shoff = file.len();
        file.extend(vec![0u8; 64]); // null section
        for i in 0..6 {
            let mut h = vec![0u8; 64];
            h[0..4].copy_from_slice(&name_off[i].to_le_bytes());
            h[4..8].copy_from_slice(&types[i].to_le_bytes());
            h[8..16].copy_from_slice(&flags[i].to_le_bytes());
            h[16..24].copy_from_slice(&(offsets[i] as u64).to_le_bytes());
            h[24..32].copy_from_slice(&(offsets[i] as u64).to_le_bytes());
            h[32..40].copy_from_slice(&(bodies[i].len() as u64).to_le_bytes());
            h[40..44].copy_from_slice(&links[i].to_le_bytes());
            file.extend(h);
        }
        file[0..4].copy_from_slice(b"\x7fELF");
        file[4] = 2; // 64-bit
        file[5] = 1; // little-endian
        file[6] = 1;
        file[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // shared object
        file[0x12..0x14].copy_from_slice(&247u16.to_le_bytes()); // BPF
        if let Some(slot) = self.entry {
            file[0x18..0x20].copy_from_slice(&(TEXT_ADDR + slot as u64 * 8).to_le_bytes());
        }
        file[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        file[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
        file[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
        file[0x3C..0x3E].copy_from_slice(&7u16.to_le_bytes());
        file[0x3E..0x40].copy_from_slice(&6u16.to_le_bytes());
        file
    }
}
