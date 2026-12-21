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
ELF object is a PIE executable, shared library, or not an executable (not ET_EXEC); PIE is unsupported"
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

    #[error("executable has PT_LOAD segment that extends past the end of the address space")]
    LoadSegmentPastMaxAddr,

    #[error("executable has PT_LOAD segments that would overlap in memory")]
    OverlappingLoadSegments,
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
    for seg in elf.load_segments() {
        if seg.memsz == 0 {
            continue;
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
            return Err(LoadExecutableError::LoadSegmentPastMaxAddr);
        };
        region.data_mut()[..seg.bytes.len()].copy_from_slice(seg.bytes);
        regions.push(region);
    }

    let Ok(mem) = Memory::new(regions) else {
        return Err(LoadExecutableError::OverlappingLoadSegments);
    };
    // only turn on the c extension if it must be, since it decreases IALIGN and complicates the
    // debug dump around pc on fault
    let cpu = Cpu::new(elf.eheader().e_entry, CpuFeatures { c: rvc });

    Ok(Machine::new(cpu, mem))
}
