// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Small manually-made ELF data, for tests.

use super::parse::{Eheader, Pheader};

pub const PT_LOAD: u32 = 1;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

/// An ELF image to serialize. The header and program headers are written verbatim, the program
/// header table is put at `eh.e_phoff`, and each `data` chunk is put at its file offset. Everything
/// else is zero-filled.
#[derive(Debug, Clone)]
pub struct Image {
    pub eh: Eheader,
    pub phs: Vec<Pheader>,
    pub data: Vec<(usize, Vec<u8>)>,
}

impl Image {
    /// A valid static RV64 soft-float executable with no program headers.
    pub fn new() -> Self {
        let mut e_ident = [0u8; 16];
        e_ident[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        Self {
            eh: Eheader {
                e_ident,
                e_type: 2,
                e_machine: 243,
                e_version: 1,
                e_entry: 0x1_0000,
                e_phoff: 64,
                e_shoff: 0,
                e_flags: 0,
                e_ehsize: 64,
                e_phentsize: 56,
                e_phnum: 0,
                e_shentsize: 64,
                e_shnum: 0,
                e_shstrndx: 0,
            },
            phs: Vec::new(),
            data: Vec::new(),
        }
    }

    /// Appends a `PT_LOAD` program header with its file bytes placed at `off`, and bumps
    /// `e_phnum`.
    pub fn load(mut self, off: u64, vaddr: u64, memsz: u64, flags: u32, bytes: &[u8]) -> Self {
        self.phs.push(Pheader {
            p_type: PT_LOAD,
            p_flags: flags,
            p_offset: off,
            p_vaddr: vaddr,
            p_paddr: vaddr,
            p_filesz: u64::try_from(bytes.len()).expect("fits"),
            p_memsz: memsz,
            p_align: 0x1000,
        });
        if !bytes.is_empty() {
            let off = usize::try_from(off).expect("test offsets fit in usize");
            self.data.push((off, bytes.to_vec()));
        }
        self.with_phnum()
    }

    /// Appends a program header with only `p_type` set, and bumps `e_phnum`.
    pub fn other(mut self, p_type: u32) -> Self {
        self.phs.push(Pheader {
            p_type,
            p_flags: 0,
            p_offset: 0,
            p_vaddr: 0,
            p_paddr: 0,
            p_filesz: 0,
            p_memsz: 0,
            p_align: 0,
        });
        self.with_phnum()
    }

    fn with_phnum(mut self) -> Self {
        self.eh.e_phnum = u16::try_from(self.phs.len()).expect("fits");
        self
    }

    pub fn bytes(&self) -> Vec<u8> {
        let eh = &self.eh;
        let mut out = Vec::new();
        let mut hdr = Vec::with_capacity(64);
        hdr.extend_from_slice(&eh.e_ident);
        hdr.extend_from_slice(&eh.e_type.to_le_bytes());
        hdr.extend_from_slice(&eh.e_machine.to_le_bytes());
        hdr.extend_from_slice(&eh.e_version.to_le_bytes());
        hdr.extend_from_slice(&eh.e_entry.to_le_bytes());
        hdr.extend_from_slice(&eh.e_phoff.to_le_bytes());
        hdr.extend_from_slice(&eh.e_shoff.to_le_bytes());
        hdr.extend_from_slice(&eh.e_flags.to_le_bytes());
        hdr.extend_from_slice(&eh.e_ehsize.to_le_bytes());
        hdr.extend_from_slice(&eh.e_phentsize.to_le_bytes());
        hdr.extend_from_slice(&eh.e_phnum.to_le_bytes());
        hdr.extend_from_slice(&eh.e_shentsize.to_le_bytes());
        hdr.extend_from_slice(&eh.e_shnum.to_le_bytes());
        hdr.extend_from_slice(&eh.e_shstrndx.to_le_bytes());
        put(&mut out, 0, &hdr);

        let mut table = Vec::with_capacity(56 * self.phs.len());
        for ph in &self.phs {
            table.extend_from_slice(&ph.p_type.to_le_bytes());
            table.extend_from_slice(&ph.p_flags.to_le_bytes());
            table.extend_from_slice(&ph.p_offset.to_le_bytes());
            table.extend_from_slice(&ph.p_vaddr.to_le_bytes());
            table.extend_from_slice(&ph.p_paddr.to_le_bytes());
            table.extend_from_slice(&ph.p_filesz.to_le_bytes());
            table.extend_from_slice(&ph.p_memsz.to_le_bytes());
            table.extend_from_slice(&ph.p_align.to_le_bytes());
        }
        if !table.is_empty() {
            let off = usize::try_from(eh.e_phoff).expect("test e_phoff fits in usize");
            put(&mut out, off, &table);
        }

        for (off, chunk) in &self.data {
            put(&mut out, *off, chunk);
        }
        out
    }
}

fn put(out: &mut Vec<u8>, off: usize, bytes: &[u8]) {
    let end = off + bytes.len();
    if out.len() < end {
        out.resize(end, 0);
    }
    out[off..end].copy_from_slice(bytes);
}
