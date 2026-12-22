// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

use super::parse::{
    EheaderParseError, LoadSegmentsParseError, PheadersParseError, parse_eheader,
    parse_load_segments, parse_pheaders,
};
use crate::machine::Machine;
use crate::machine::cpu::{Cpu, CpuFeatures};
use crate::machine::memory::{MemPerms, MemRegion, Memory};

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
executable has PT_LOAD segments with p_memsz that add up to a size too large; the maximum allowed \
total size is 10485760 bytes (10MiB)"
    )]
    LoadSegmentsSizeLimit,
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
    let mut total_memsz = 0usize;
    for seg in elf.load_segments() {
        total_memsz = total_memsz.saturating_add(seg.memsz);
        if total_memsz > 10_485_760 {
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
        let Some(mut region) = MemRegion::new(seg.addr, seg.memsz, perms) else {
            panic!("parse_load_segments() should've rejected segments that go past Addr::MAX");
        };
        region.data_mut()[..seg.bytes.len()].copy_from_slice(seg.bytes);
        regions.push(region);
    }

    let Ok(mem) = Memory::new(regions) else {
        panic!("parse_load_segments() should've rejected overlapping segments");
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

    fn load(img: &Image) -> Result<Machine, LoadExecutableError> {
        load_executable(&img.bytes())
    }

    #[test]
    fn loads_segments() {
        let img = Image::new()
            .load(0x200, 0x1_0000, 4, PF_R | PF_X, &[1, 2, 3, 4])
            .load(0x300, 0x1_0004, 4, PF_R, &[5, 6])
            .load(0, 0x2_0000, 0x10, PF_R | PF_W, &[])
            .load(0, 0x3_0000, 0x10, 0, &[]);
        let m = load(&img).expect("executable should be valid");
        assert_eq!(m.r_pc(), 0x1_0000);
        assert!(!m.features().c);

        // contents, with the tail past filesz zeroed
        let got = m.read_bytes(0x1_0000, 8).expect("should be readable");
        assert_eq!(&*got, &[1, 2, 3, 4, 5, 6, 0, 0]);

        // perms
        assert!(m.accessible(0x1_0000, 4, MemPerms::executable));
        assert!(!m.accessible(0x1_0004, 4, MemPerms::executable));
        assert!(!m.accessible(0x1_0004, 4, MemPerms::writable));
        assert!(m.accessible(0x2_0000, 0x10, MemPerms::writable));
        assert!(!m.accessible(0x2_0000, 0x10, MemPerms::executable));

        // no-perms segment is left unmapped
        assert!(!m.accessible(0x3_0000, 1, MemPerms::readable));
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
    }
}
