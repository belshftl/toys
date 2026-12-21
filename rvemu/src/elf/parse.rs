// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

#![forbid(clippy::arithmetic_side_effects)]
#![forbid(clippy::indexing_slicing)]
#![forbid(clippy::panic)]
#![forbid(clippy::panic_in_result_fn)]
#![forbid(clippy::string_slice)]
#![forbid(clippy::unimplemented)]
#![forbid(clippy::unreachable)]

// ----------------------------------------------------------------------------
// helper cursor struct
struct Cursor<'a, E: Clone>(&'a [u8], E);

impl<E: Clone> Cursor<'_, E> {
    // the error branches are intended to be unreachable, hopefully they'll be optimized out

    #[cold]
    fn e(&self) -> E {
        self.1.clone()
    }

    fn r<const N: usize>(&mut self) -> Result<[u8; N], E> {
        let (head, rest) = self.0.split_first_chunk::<N>().ok_or_else(|| self.e())?;
        self.0 = rest;
        Ok(*head)
    }
    fn u16(&mut self) -> Result<u16, E> {
        self.r().map(u16::from_le_bytes)
    }
    fn u32(&mut self) -> Result<u32, E> {
        self.r().map(u32::from_le_bytes)
    }
    fn u64(&mut self) -> Result<u64, E> {
        self.r().map(u64::from_le_bytes)
    }
    #[track_caller]
    fn assert_empty(&self) {
        debug_assert_eq!(self.0, []);
    }
}

// ----------------------------------------------------------------------------
// elf header

/// A 64-bit ELF header.
#[derive(Debug, Clone)]
pub struct Eheader {
    pub e_ident: [u8; 16],
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

/// A 64-bit little-endian ELF object byte blob alongside its already-parsed ELF header.
#[derive(Debug, Clone)]
pub struct EheaderParsed<'a> {
    blob: &'a [u8],
    eheader: Eheader,
}

impl<'a> EheaderParsed<'a> {
    pub const fn blob(&self) -> &'a [u8] {
        self.blob
    }

    pub const fn eheader(&self) -> &Eheader {
        &self.eheader
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum EheaderParseError {
    #[error("too small to read an ELF header's worth")]
    TooSmall,

    #[error("bad magic bytes")]
    BadMagic,

    #[error("not a 64-bit ELF object")]
    Not64Bit,

    #[error("not a little-endian ELF object")]
    NotLittleEndian,

    #[error("not an ELF version 1 object (its version is {got})")]
    ElfVersionMismatch { got: u8 },
}

/// Parses the ELF header of an ELF object, requiring the object to have:
/// - `EI_CLASS = 2` (64-bit);
/// - `EI_DATA = 1` (little-endian);
/// - `EI_VERSION = 1` (ELF version 1).
pub fn parse_eheader(elf: &[u8]) -> Result<EheaderParsed<'_>, EheaderParseError> {
    const ELFCLASS64: u8 = 2;
    const ELFDATA2LSB: u8 = 1;

    let hdr = elf.first_chunk::<64>().ok_or(EheaderParseError::TooSmall)?;
    let mut c = Cursor(hdr, EheaderParseError::TooSmall);

    let e_ident: [u8; 16] = c.r()?;
    if !e_ident.starts_with(b"\x7fELF") {
        return Err(EheaderParseError::BadMagic);
    }
    // EI_CLASS
    if e_ident[4] != ELFCLASS64 {
        return Err(EheaderParseError::Not64Bit);
    }
    // EI_DATA
    if e_ident[5] != ELFDATA2LSB {
        return Err(EheaderParseError::NotLittleEndian);
    }
    // EI_VERSION
    if e_ident[6] != 1 {
        return Err(EheaderParseError::ElfVersionMismatch { got: e_ident[6] });
    }

    let eheader = Eheader {
        e_ident,
        e_type: c.u16()?,
        e_machine: c.u16()?,
        e_version: c.u32()?,
        e_entry: c.u64()?,
        e_phoff: c.u64()?,
        e_shoff: c.u64()?,
        e_flags: c.u32()?,
        e_ehsize: c.u16()?,
        e_phentsize: c.u16()?,
        e_phnum: c.u16()?,
        e_shentsize: c.u16()?,
        e_shnum: c.u16()?,
        e_shstrndx: c.u16()?,
    };
    c.assert_empty();
    Ok(EheaderParsed { blob: elf, eheader })
}

// ----------------------------------------------------------------------------
// program headers

/// A 64-bit ELF program header.
#[derive(Debug, Clone)]
pub struct Pheader {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

/// A 64-bit little-endian ELF object byte blob alongside its already-parsed ELF header and program
/// headers.
#[derive(Debug, Clone)]
pub struct PheadersParsed<'a> {
    blob: &'a [u8],
    eheader: Eheader,
    pheaders: Box<[Pheader]>,
}

impl<'a> PheadersParsed<'a> {
    pub const fn blob(&self) -> &'a [u8] {
        self.blob
    }

    pub const fn eheader(&self) -> &Eheader {
        &self.eheader
    }

    pub const fn pheaders(&self) -> &[Pheader] {
        &self.pheaders
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum PheadersParseError {
    #[error("unexpected e_phentsize value: {got}, expected 56")]
    UnexpectedPhentsize { got: u16 },

    #[error(
        "\
e_phnum == 0xffff (65535+ program headers, specified via the section header table) is unsupported"
    )]
    TooManyPheaders,

    #[error("program header offset is greater than the size of the entire address space")]
    PhoffTooLarge,

    #[error("program header table is larger than the entire address space")]
    PheadersTooLarge,

    #[error(
        "\
need to read {size} bytes at file offset {off} for the program header table, which is out of bounds"
    )]
    PhoffOutOfBounds { off: usize, size: usize },
}

/// Parses the program headers of an ELF object with its ELF header already parsed, requiring the
/// object to have:
/// - if `e_phnum > 0`, `e_phentsize == 56` (standard program header size for a 64-bit object);
/// - `e_phnum < 0xffff` (no support for specifying a count greater than 65534 via the section
///   header table).
pub fn parse_pheaders(elf: EheaderParsed<'_>) -> Result<PheadersParsed<'_>, PheadersParseError> {
    if elf.eheader().e_phnum == 0 {
        return Ok(PheadersParsed {
            blob: elf.blob,
            eheader: elf.eheader,
            pheaders: Box::new([]),
        });
    }

    if elf.eheader().e_phentsize != 56 {
        return Err(PheadersParseError::UnexpectedPhentsize {
            got: elf.eheader().e_phentsize,
        });
    }
    if elf.eheader().e_phnum == 0xffff {
        return Err(PheadersParseError::TooManyPheaders);
    }

    let Ok(off) = usize::try_from(elf.eheader().e_phoff) else {
        return Err(PheadersParseError::PhoffTooLarge);
    };
    let num = usize::from(elf.eheader().e_phnum);
    let Some(size) = num.checked_mul(56) else {
        // can only overflow if usize is 16 bits
        return Err(PheadersParseError::PheadersTooLarge);
    };

    let Some(data) = elf.blob().get(off..).and_then(|s| s.get(..size)) else {
        return Err(PheadersParseError::PhoffOutOfBounds { off, size });
    };
    let mut c = Cursor(data, PheadersParseError::PhoffOutOfBounds { off, size });
    let mut phdrs = Vec::with_capacity(num);
    for _ in 0..num {
        phdrs.push(Pheader {
            p_type: c.u32()?,
            p_flags: c.u32()?,
            p_offset: c.u64()?,
            p_vaddr: c.u64()?,
            p_paddr: c.u64()?,
            p_filesz: c.u64()?,
            p_memsz: c.u64()?,
            p_align: c.u64()?,
        });
    }
    c.assert_empty();
    Ok(PheadersParsed {
        blob: elf.blob,
        eheader: elf.eheader,
        pheaders: phdrs.into_boxed_slice(),
    })
}

// ----------------------------------------------------------------------------
// `PT_LOAD` segments

/// A 64-bit `PT_LOAD` segment description.
#[derive(Debug, Clone)]
pub struct LoadSegment<'a> {
    /// The original program header's `p_flags`.
    pub flags: u32,
    /// Address at which this segment should be placed; the original program header's `p_vaddr`.
    pub addr: u64,
    /// Number of bytes this segment occupies in memory; the original program header's `p_memsz`.
    pub memsz: usize,
    /// Bytes to be copied to the start of the segment; no longer than `memsz`.
    pub bytes: &'a [u8],
}

/// A 64-bit little-endian ELF object byte blob alongside its already-parsed ELF header and
/// `PT_LOAD` segments.
#[derive(Debug, Clone)]
pub struct LoadSegmentsParsed<'a> {
    blob: &'a [u8],
    eheader: Eheader,
    load_segments: Box<[LoadSegment<'a>]>,
}

impl<'a> LoadSegmentsParsed<'a> {
    pub const fn blob(&self) -> &'a [u8] {
        self.blob
    }

    pub const fn eheader(&self) -> &Eheader {
        &self.eheader
    }

    pub const fn load_segments(&self) -> &[LoadSegment<'a>] {
        &self.load_segments
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum LoadSegmentsParseError {
    #[error("unsupported segment type: {p_type}")]
    UnsupportedSegmentType { p_type: u32 },

    #[error("PT_LOAD segment wraps past u64::MAX")]
    SegmentWraps,

    #[error(
        "\
ELF object has PT_LOAD segments with p_vaddr not ascending or [p_vaddr, p_vaddr + p_memsz)
overlapping"
    )]
    SegmentsOverlap,

    #[error("PT_LOAD segment has filesz {filesz} greater than memsz {memsz}")]
    FileszAboveMemsz { filesz: u64, memsz: u64 },

    #[error("PT_LOAD segment has file offset greater than the size of the entire address space")]
    OffsetTooLarge,

    #[error("PT_LOAD segment has filesz greater than the size of the entire address space")]
    FileszTooLarge,

    #[error("PT_LOAD segment has memsz greater than the size of the entire address space")]
    MemszTooLarge,

    #[error(
        "\
need to read {size} bytes at file offset {off} for a PT_LOAD segment, which is out of bounds"
    )]
    OffsetOutOfBounds { off: usize, size: usize },
}

/// Parses the `PT_LOAD` segments of an ELF object with its ELF header and program headers already
/// parsed, requiring the object to have no `PT_DYNAMIC`, `PT_INTERP`, or `PT_TLS` segments. Other
/// non-`PT_LOAD` segments are ignored.
///
/// `p_vaddr` is used as the address to place the segments at; `p_paddr` is ignored.
pub fn parse_load_segments(
    elf: PheadersParsed<'_>,
) -> Result<LoadSegmentsParsed<'_>, LoadSegmentsParseError> {
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const PT_INTERP: u32 = 3;
    const PT_TLS: u32 = 7;

    let mut segs = Vec::with_capacity(elf.pheaders().len()); // worst case
    let mut last_end = None;
    for ph in elf.pheaders() {
        if matches!(ph.p_type, PT_DYNAMIC | PT_INTERP | PT_TLS) {
            return Err(LoadSegmentsParseError::UnsupportedSegmentType { p_type: ph.p_type });
        } else if ph.p_type == PT_LOAD {
            let Some(memsz_sub_1) = ph.p_memsz.checked_sub(1) else {
                continue;
            };
            let Some(end) = ph.p_vaddr.checked_add(memsz_sub_1) else {
                return Err(LoadSegmentsParseError::SegmentWraps);
            };

            if last_end.is_some_and(|l| l >= ph.p_vaddr) {
                return Err(LoadSegmentsParseError::SegmentsOverlap);
            }
            last_end = Some(end);

            if ph.p_filesz > ph.p_memsz {
                return Err(LoadSegmentsParseError::FileszAboveMemsz {
                    filesz: ph.p_filesz,
                    memsz: ph.p_memsz,
                });
            }
            let Ok(size) = usize::try_from(ph.p_filesz) else {
                return Err(LoadSegmentsParseError::FileszTooLarge);
            };
            let Ok(memsz) = usize::try_from(ph.p_memsz) else {
                return Err(LoadSegmentsParseError::MemszTooLarge);
            };
            let bytes = if size == 0 {
                &[]
            } else {
                let Ok(off) = usize::try_from(ph.p_offset) else {
                    return Err(LoadSegmentsParseError::OffsetTooLarge);
                };
                let Some(bytes) = elf.blob().get(off..).and_then(|s| s.get(..size)) else {
                    return Err(LoadSegmentsParseError::OffsetOutOfBounds { off, size });
                };
                bytes
            };
            segs.push(LoadSegment {
                flags: ph.p_flags,
                addr: ph.p_vaddr,
                memsz,
                bytes,
            });
        }
    }

    Ok(LoadSegmentsParsed {
        blob: elf.blob,
        eheader: elf.eheader,
        load_segments: segs.into_boxed_slice(),
    })
}
