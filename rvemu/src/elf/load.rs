// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! ELF executable loader.

use super::parse::{
    EheaderParseError, LoadSegmentsParseError, PheadersParseError, parse_eheader,
    parse_load_segments, parse_pheaders,
};
use crate::machine::Machine;
use crate::machine::cpu::{Cpu, CpuFeatures};
use crate::machine::memory::{Addr, MemPerms, MemRegion, Memory};
use crate::uint::fit::FitFrom;

/// After some initial testing, it seems that some code, including unmodified rustc output, assumes
/// uniform permissions within larger-than-single-byte blocks. In one case, rustc placed an
/// `AtomicBool` as the very last byte of `.bss`, occupying only 1 byte, and then emitted code to
/// access it with word-sized (4-byte-sized) AMOs. It seems like the solution is to mimic Linux by
/// aligning `PT_LOAD` segments to whole pages.
const PAGE_SIZE: Addr = 4096;

#[derive(Debug, Clone, thiserror::Error)]
pub enum LoadExecutableError {
    #[error(transparent)]
    EheaderParse(#[from] EheaderParseError),

    #[error(transparent)]
    PheadersParse(#[from] PheadersParseError),

    #[error(transparent)]
    LoadSegmentsParse(#[from] LoadSegmentsParseError),

    #[error(
        "\
ELF object is a PIE executable (PIE is unsupported) or not a static executable (shared library, object file, etc.)"
    )]
    NotExec,

    #[error("executable is not a RISC-V executable (not EM_RISCV)")]
    NotRiscv,

    #[error("executable uses a hardware float ABI; only soft-float is supported")]
    NotSoftFloat,

    #[error("executable is an RV64E executable, not RV64I")]
    Rve,

    #[error("executable has a write-only PT_LOAD segment; write-only memory is unsupported")]
    WOnlyLoadSegment,

    #[error("executable has a W+X PT_LOAD segment; only W^X memory is supported")]
    WxLoadSegment,

    #[error(
        "\
executable has PT_LOAD segments with `p_memsz`s that, rounded to 4KiB pages, add up to a size too \
large; the maximum allowed total size is 10485760 bytes (10MiB)"
    )]
    LoadSegmentsSizeLimit,

    #[error("executable has multiple PT_LOAD segments that fall on the same 4KiB page")]
    SegmentPagesOverlap,
}

pub fn load_executable(elf: &[u8]) -> Result<Machine, LoadExecutableError> {
    let elf = parse_eheader(elf)?;
    if elf.eheader().e_type != 2 {
        // ET_EXEC
        return Err(LoadExecutableError::NotExec);
    }
    if elf.eheader().e_machine != 243 {
        // EM_RISCV
        return Err(LoadExecutableError::NotRiscv);
    }

    let flags = elf.eheader().e_flags;
    let rvc = flags & 0b0001 == 0b0001;
    if flags & 0b0110 != 0 {
        return Err(LoadExecutableError::NotSoftFloat);
    }
    if flags & 0b1000 != 0 {
        return Err(LoadExecutableError::Rve);
    }
    // tso (0b0001_0000) is supported, one hart is trivially tso

    let elf = parse_pheaders(elf)?;
    let elf = parse_load_segments(elf)?;
    let mut regions = Vec::with_capacity(elf.load_segments().len());
    let mut total_size = 0usize;
    for seg in elf.load_segments() {
        let base = seg.addr & !(PAGE_SIZE - 1);
        // inclusive
        let Some(highest) = seg.addr.checked_add(Addr::fit_from(seg.memsz - 1)) else {
            panic!("parse_load_segments() should've rejected segments that go past Addr::MAX");
        };
        let highest = highest | (PAGE_SIZE - 1);
        let Some(len) = (highest - base)
            .checked_add(1)
            .and_then(|l| usize::try_from(l).ok())
        else {
            // spans the whole address space or doesn't fit in a usize
            return Err(LoadExecutableError::LoadSegmentsSizeLimit);
        };
        total_size = total_size.saturating_add(len);
        if total_size > 10_485_760 {
            return Err(LoadExecutableError::LoadSegmentsSizeLimit);
        }
        let perms = match seg.flags & 0b111 {
            0b000 => continue,
            0b001 => MemPerms::X,
            0b010 => return Err(LoadExecutableError::WOnlyLoadSegment),
            0b100 => MemPerms::R,
            0b101 => MemPerms::Rx,
            0b110 => MemPerms::Rw,
            0b011 | 0b111 => return Err(LoadExecutableError::WxLoadSegment),
            _ => unreachable!(),
        };
        let Some(mut region) = MemRegion::new(base, len, perms) else {
            // len is nonzero, base and len are page-aligned, and base + (len - 1) is highest
            unreachable!();
        };
        let off = usize::fit_from(seg.addr - base);
        region.data_mut()[off..(off + seg.bytes.len())].copy_from_slice(seg.bytes);
        regions.push(region);
    }

    // parse_load_segments() rejects raw overlaps, so this can only happen with multiple segments
    // sharing a page
    let Ok(mem) = Memory::new(regions) else {
        return Err(LoadExecutableError::SegmentPagesOverlap);
    };
    // only turn on the c extension if it must be, since it decreases IALIGN and complicates the
    // debug dump around pc on fault
    let cpu = Cpu::new(elf.eheader().e_entry, CpuFeatures { c: rvc });

    Ok(Machine::new(cpu, mem))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::test_image::{Image, PF_R, PF_W, PF_X};
    use crate::machine::memory::WantMemPerm;

    fn load(img: &Image) -> Result<Machine, LoadExecutableError> {
        load_executable(&img.bytes())
    }

    #[test]
    fn loads_segments() {
        let img = Image::new()
            .load(0x200, 0x1_0000, 4, PF_R | PF_X, &[1, 2, 3, 4])
            .load(0x300, 0x1_1004, 4, PF_R, &[5, 6])
            .load(0, 0x2_0000, 0x10, PF_R | PF_W, &[])
            .load(0, 0x3_0000, 0x10, 0, &[]);
        let m = load(&img).expect("executable should be valid");
        assert_eq!(m.r_pc(), 0x1_0000);
        assert!(!m.features().c);

        // contents, with before addr and past filesz zeroed
        let got = m.read_bytes(0x1_0000, 8).expect("should be readable");
        assert_eq!(&*got, &[1, 2, 3, 4, 0, 0, 0, 0]);
        let got = m.read_bytes(0x1_1000, 0x1000).expect("should be readable");
        assert_eq!(&got[..8], &[0, 0, 0, 0, 5, 6, 0, 0]);
        assert!(got[8..].iter().all(|&b| b == 0));

        // perms
        assert!(m.accessible(0x1_0000, 0x1000, WantMemPerm::Execute));
        assert!(!m.accessible(0x1_0000, 0x1000, WantMemPerm::Write));
        assert!(m.accessible(0x1_1000, 0x1000, WantMemPerm::Read));
        assert!(!m.accessible(0x1_1000, 1, WantMemPerm::Execute));
        assert!(!m.accessible(0x1_1000, 1, WantMemPerm::Write));
        assert!(m.accessible(0x2_0000, 0x1000, WantMemPerm::Write));
        assert!(!m.accessible(0x2_0000, 1, WantMemPerm::Execute));

        // past the rounded-up-to pages should be inaccessible
        assert!(!m.accessible(0x1_2000, 1, WantMemPerm::Read));
        assert!(!m.accessible(0x2_1000, 1, WantMemPerm::Read));
        assert!(!m.accessible(0x1_ffff, 1, WantMemPerm::Read));

        // no-perms segment is left unmapped
        assert!(!m.accessible(0x3_0000, 1, WantMemPerm::Read));
    }

    #[test]
    fn rvc_flag_enables_c() {
        let mut img = Image::new();
        img.eh.e_flags = 0b0001;
        assert!(load(&img).expect("executable should be valid").features().c);
        // tso is fine too
        img.eh.e_flags = 0b1_0000;
        load(&img).expect("executable should be valid");
    }

    #[test]
    fn not_exec() {
        let mut img = Image::new();
        img.eh.e_type = 3; // ET_DYN
        let r = load(&img);
        assert!(matches!(r, Err(LoadExecutableError::NotExec)), "{r:?}");
    }

    #[test]
    fn not_riscv() {
        let mut img = Image::new();
        img.eh.e_machine = 62; // EM_X86_64
        let r = load(&img);
        assert!(matches!(r, Err(LoadExecutableError::NotRiscv)), "{r:?}");
    }

    #[test]
    fn not_soft_float() {
        for flags in [0b0010, 0b0100, 0b0110] {
            let mut img = Image::new();
            img.eh.e_flags = flags;
            let r = load(&img);
            assert!(
                matches!(r, Err(LoadExecutableError::NotSoftFloat)),
                "{flags:#b}: {r:?}"
            );
        }
    }

    #[test]
    fn rve() {
        let mut img = Image::new();
        img.eh.e_flags = 0b1000;
        let r = load(&img);
        assert!(matches!(r, Err(LoadExecutableError::Rve)), "{r:?}");
    }

    #[test]
    fn w_only_segment() {
        let img = Image::new().load(0, 0x1_0000, 4, PF_W, &[]);
        let r = load(&img);
        assert!(
            matches!(r, Err(LoadExecutableError::WOnlyLoadSegment)),
            "{r:?}"
        );
    }

    #[test]
    fn wx_segment() {
        for flags in [PF_W | PF_X, PF_R | PF_W | PF_X] {
            let img = Image::new().load(0, 0x1_0000, 4, flags, &[]);
            let r = load(&img);
            assert!(
                matches!(r, Err(LoadExecutableError::WxLoadSegment)),
                "{flags:#b}: {r:?}"
            );
        }
    }

    #[test]
    fn segments_size_limit() {
        const MIB: u64 = 1_048_576;

        // one huge segment
        let img = Image::new().load(0, 0x1_0000, 64 * 1024 * MIB, PF_R, &[]);
        let r = load(&img);
        assert!(
            matches!(r, Err(LoadExecutableError::LoadSegmentsSizeLimit)),
            "{r:?}"
        );

        // many small segments adding up to exactly the limit
        let mut img = Image::new();
        for i in 0..10 {
            img = img.load(0, 0x1_0000 + i * MIB, MIB, PF_R, &[]);
        }
        load(&img).expect("executable should be valid");

        // one more byte past the limit
        let img = img.load(0, 0x1_0000 + 10 * MIB, 1, PF_R, &[]);
        let r = load(&img);
        assert!(
            matches!(r, Err(LoadExecutableError::LoadSegmentsSizeLimit)),
            "{r:?}"
        );

        // p_memsz adds up to exactly the limit on its own but doesn't after rounding to whole pages
        let mut img = Image::new();
        for i in 0..10 {
            img = img.load(0, 0x1_0001 + i * 2 * MIB, MIB, PF_R, &[]);
        }
        let r = load(&img);
        assert!(
            matches!(r, Err(LoadExecutableError::LoadSegmentsSizeLimit)),
            "{r:?}"
        );
    }

    #[test]
    fn last_page_of_address_space() {
        let img = Image::new().load(0x200, u64::MAX - 1, 2, PF_R, &[1, 2]);
        let m = load(&img).expect("executable should be valid");
        let got = m.read_bytes(u64::MAX - 3, 4).expect("should be readable");
        assert_eq!(&*got, &[0, 0, 1, 2]);
        assert!(m.accessible(u64::MAX - 0xfff, 0x1000, WantMemPerm::Read));
    }

    #[test]
    fn segments_on_same_page() {
        // adjacent pages
        let img =
            Image::new()
                .load(0, 0x1_0000, 4, PF_R | PF_X, &[])
                .load(0, 0x1_1ff0, 4, PF_R, &[]);
        load(&img).expect("executable should be valid");

        // disjoint but in the same page
        let img =
            Image::new()
                .load(0, 0x1_0000, 4, PF_R | PF_X, &[])
                .load(0, 0x1_0ff0, 4, PF_R, &[]);
        let r = load(&img);
        assert!(
            matches!(r, Err(LoadExecutableError::SegmentPagesOverlap)),
            "{r:?}"
        );
    }
}
