// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Basic parser of some components of ELF objects, including the ELF header, program headers, and
//! `PT_LOAD` segments.

// allowed only in the nested tests module
#![deny(clippy::arithmetic_side_effects)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::panic)]
#![deny(clippy::panic_in_result_fn)]
#![deny(clippy::string_slice)]
#![deny(clippy::unimplemented)]
#![deny(clippy::unreachable)]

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
#[derive(Debug, Clone, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
    SegmentsUnordered,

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

            let Some(memsz_sub_1) = ph.p_memsz.checked_sub(1) else {
                continue;
            };
            let Some(end) = ph.p_vaddr.checked_add(memsz_sub_1) else {
                return Err(LoadSegmentsParseError::SegmentWraps);
            };
            if last_end.is_some_and(|l| l >= ph.p_vaddr) {
                return Err(LoadSegmentsParseError::SegmentsUnordered);
            }
            last_end = Some(end);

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

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::elf::test_image::{Image, PF_R, PF_W, PF_X};

    fn pheaders(b: &[u8]) -> Result<PheadersParsed<'_>, PheadersParseError> {
        parse_pheaders(parse_eheader(b).expect("eheader should be valid"))
    }

    fn segs(b: &[u8]) -> Result<LoadSegmentsParsed<'_>, LoadSegmentsParseError> {
        parse_load_segments(pheaders(b).expect("pheaders should be valid"))
    }

    // ------------------------------------------------------------------------
    // elf header
    #[test]
    fn eheader_fields_read_from_right_offsets() {
        let mut img = Image::new();
        img.eh = Eheader {
            e_ident: *b"\x7fELF\x02\x01\x01\x03\x04\x05\x06\x07\x08\x09\x0a\x0b",
            e_type: 0x1111,
            e_machine: 0x2222,
            e_version: 0x3333_3333,
            e_entry: 0x4444_4444_4444_4444,
            e_phoff: 0x5555_5555_5555_5555,
            e_shoff: 0x6666_6666_6666_6666,
            e_flags: 0x7777_7777,
            e_ehsize: 0x8888,
            e_phentsize: 0x9999,
            e_phnum: 0xaaaa,
            e_shentsize: 0xbbbb,
            e_shnum: 0xcccc,
            e_shstrndx: 0xdddd,
        };
        let b = img.bytes();
        let parsed = parse_eheader(&b).expect("eheader should be valid");
        assert_eq!(parsed.eheader(), &img.eh);
    }

    #[test]
    fn eheader_too_small() {
        let b = Image::new().bytes();
        assert_eq!(b.len(), 64);
        let r = parse_eheader(&b[..63]);
        assert!(matches!(r, Err(EheaderParseError::TooSmall)), "{r:?}");
        let r = parse_eheader(&[]);
        assert!(matches!(r, Err(EheaderParseError::TooSmall)), "{r:?}");
    }

    #[test]
    fn eheader_bad_magic() {
        let mut img = Image::new();
        img.eh.e_ident[3] = b'f';
        let r = parse_eheader(&img.bytes()).map(|_| ());
        assert!(matches!(r, Err(EheaderParseError::BadMagic)), "{r:?}");
    }

    #[test]
    fn eheader_not_64_bit() {
        let mut img = Image::new();
        img.eh.e_ident[4] = 1;
        let r = parse_eheader(&img.bytes()).map(|_| ());
        assert!(matches!(r, Err(EheaderParseError::Not64Bit)), "{r:?}");
    }

    #[test]
    fn eheader_not_little_endian() {
        let mut img = Image::new();
        img.eh.e_ident[5] = 2;
        let r = parse_eheader(&img.bytes()).map(|_| ());
        assert!(
            matches!(r, Err(EheaderParseError::NotLittleEndian)),
            "{r:?}"
        );
    }

    #[test]
    fn eheader_elf_version_mismatch() {
        let mut img = Image::new();
        img.eh.e_ident[6] = 0;
        let r = parse_eheader(&img.bytes()).map(|_| ());
        assert!(
            matches!(r, Err(EheaderParseError::ElfVersionMismatch { got: 0 })),
            "{r:?}"
        );
    }

    // ------------------------------------------------------------------------
    // program headers
    #[test]
    fn pheaders_fields_read_from_right_offsets() {
        let mut img = Image::new().other(0).other(0);
        img.eh.e_phoff = 0x100;
        for (i, ph) in (1u64..).zip(&mut img.phs) {
            *ph = Pheader {
                p_type: 0x1111_1111 * u32::try_from(i).expect("fits"),
                p_flags: 0x2222_2222,
                p_offset: 0x3333_3333_3333_3333,
                p_vaddr: 0x4444_4444_4444_4444,
                p_paddr: 0x5555_5555_5555_5555,
                p_filesz: 0x6666_6666_6666_6666,
                p_memsz: 0x7777_7777_7777_7777,
                p_align: 0x8888_8888_8888_8888 + i,
            };
        }
        let b = img.bytes();
        let parsed = pheaders(&b).expect("pheaders should be valid");
        assert_eq!(parsed.pheaders(), img.phs);
    }

    #[test]
    fn pheaders_phnum_zero_skips_other_checks() {
        let mut img = Image::new();
        img.eh.e_phentsize = 0;
        img.eh.e_phoff = u64::MAX;
        let b = img.bytes();
        let parsed = pheaders(&b).expect("pheaders should be valid");
        assert_eq!(parsed.pheaders(), []);
    }

    #[test]
    fn pheaders_unexpected_phentsize() {
        let mut img = Image::new().other(0);
        img.eh.e_phentsize = 64;
        let r = pheaders(&img.bytes()).map(|_| ());
        assert!(
            matches!(r, Err(PheadersParseError::UnexpectedPhentsize { got: 64 })),
            "{r:?}"
        );
    }

    #[test]
    fn pheaders_too_many() {
        let mut img = Image::new();
        img.eh.e_phnum = 0xffff;
        let r = pheaders(&img.bytes()).map(|_| ());
        assert!(
            matches!(r, Err(PheadersParseError::TooManyPheaders)),
            "{r:?}"
        );
    }

    // PhoffTooLarge can't happen with a 64-bit usize, and PheadersTooLarge can only happen with a
    // 16-bit one

    #[test]
    #[cfg(target_pointer_width = "32")]
    fn pheaders_phoff_too_large() {
        let mut img = Image::new();
        img.eh.e_phnum = 1;
        img.eh.e_phoff = 1 << 32;
        let r = pheaders(&img.bytes()).map(|_| ());
        assert!(matches!(r, Err(PheadersParseError::PhoffTooLarge)), "{r:?}");
    }

    #[test]
    fn pheaders_phoff_out_of_bounds() {
        // table cut short by one byte
        let b = Image::new().other(0).other(0).bytes();
        let r = pheaders(&b[..b.len() - 1]).map(|_| ());
        assert!(
            matches!(
                r,
                Err(PheadersParseError::PhoffOutOfBounds { off: 64, size: 112 })
            ),
            "{r:?}"
        );

        // table offset far past the end, where `off + size` would overflow
        let mut img = Image::new();
        img.eh.e_phnum = 1;
        img.eh.e_phoff = u64::try_from(usize::MAX).expect("fits");
        let r = pheaders(&img.bytes()).map(|_| ());
        assert!(
            matches!(
                r,
                Err(PheadersParseError::PhoffOutOfBounds {
                    off: usize::MAX,
                    size: 56
                })
            ),
            "{r:?}"
        );
    }

    // ------------------------------------------------------------------------
    // `PT_LOAD` segments
    #[test]
    fn load_segments_fields() {
        let b = Image::new()
            .other(4) // PT_NOTE
            .load(0x200, 0x1_0000, 6, PF_R | PF_X, &[1, 2, 3, 4])
            .other(0x6474_e551) // PT_GNU_STACK
            .load(0x300, 0x2_0000, 0x1000, PF_R | PF_W, &[5, 6])
            .bytes();
        let parsed = segs(&b).expect("segments should be valid");
        let got: Vec<_> = parsed
            .load_segments()
            .iter()
            .map(|s| (s.flags, s.addr, s.memsz, s.bytes))
            .collect();
        assert_eq!(
            got,
            [
                (PF_R | PF_X, 0x1_0000, 6, &[1, 2, 3, 4][..]),
                (PF_R | PF_W, 0x2_0000, 0x1000, &[5, 6][..]),
            ]
        );
    }

    #[test]
    fn load_segments_zero_memsz_dropped() {
        // the zero-sized segment sits inside the other one's range, and isn't an overlap either
        let b = Image::new()
            .load(0, 0x1_0000, 0x1000, PF_R, &[])
            .load(0, 0x1_0800, 0, PF_R, &[])
            .bytes();
        let parsed = segs(&b).expect("segments should be valid");
        assert_eq!(parsed.load_segments().len(), 1);
    }

    #[test]
    fn load_segments_zero_filesz_ignores_offset() {
        let b = Image::new().load(u64::MAX, 0x1_0000, 8, PF_R, &[]).bytes();
        let parsed = segs(&b).expect("segments should be valid");
        assert_eq!(parsed.load_segments()[0].bytes, &[]);
    }

    #[test]
    fn load_segments_unsupported_type() {
        for p_type in [2, 3, 7] {
            let r = segs(&Image::new().other(p_type).bytes()).map(|_| ());
            assert!(
                matches!(
                    r,
                    Err(LoadSegmentsParseError::UnsupportedSegmentType { p_type: t }) if t == p_type
                ),
                "{r:?}"
            );
        }
    }

    #[test]
    fn load_segments_wrap() {
        // ends exactly at u64::MAX, fine
        let b = Image::new().load(0, u64::MAX - 1, 2, PF_R, &[]).bytes();
        segs(&b).expect("segments should be valid");

        let b = Image::new().load(0, u64::MAX - 1, 3, PF_R, &[]).bytes();
        let r = segs(&b).map(|_| ());
        assert!(
            matches!(r, Err(LoadSegmentsParseError::SegmentWraps)),
            "{r:?}"
        );
    }

    #[test]
    fn load_segments_unordered() {
        // adjacent, fine
        let b = Image::new()
            .load(0, 0x1_0000, 0x1000, PF_R, &[])
            .load(0, 0x1_1000, 0x1000, PF_R, &[])
            .bytes();
        segs(&b).expect("segments should be valid");

        // one byte of overlap
        let b = Image::new()
            .load(0, 0x1_0000, 0x1001, PF_R, &[])
            .load(0, 0x1_1000, 0x1000, PF_R, &[])
            .bytes();
        let r = segs(&b).map(|_| ());
        assert!(
            matches!(r, Err(LoadSegmentsParseError::SegmentsUnordered)),
            "{r:?}"
        );

        // not ascending
        let b = Image::new()
            .load(0, 0x2_0000, 0x1000, PF_R, &[])
            .load(0, 0x1_0000, 0x1000, PF_R, &[])
            .bytes();
        let r = segs(&b).map(|_| ());
        assert!(
            matches!(r, Err(LoadSegmentsParseError::SegmentsUnordered)),
            "{r:?}"
        );
    }

    #[test]
    fn load_segments_filesz_above_memsz() {
        let b = Image::new()
            .load(0x100, 0x1_0000, 3, PF_R, &[1, 2, 3, 4])
            .bytes();
        let r = segs(&b).map(|_| ());
        assert!(
            matches!(
                r,
                Err(LoadSegmentsParseError::FileszAboveMemsz {
                    filesz: 4,
                    memsz: 3
                })
            ),
            "{r:?}"
        );

        // zero-sized segments aren't exempt
        let mut img = Image::new().load(0, 0x1_0000, 0, PF_R, &[]);
        img.phs[0].p_offset = 0xffff_ffff_ffff_0000;
        img.phs[0].p_filesz = 0x1000;
        let r = segs(&img.bytes()).map(|_| ());
        assert!(
            matches!(
                r,
                Err(LoadSegmentsParseError::FileszAboveMemsz {
                    filesz: 0x1000,
                    memsz: 0
                })
            ),
            "{r:?}"
        );
    }

    // OffsetTooLarge, FileszTooLarge, and MemszTooLarge can't happen with a 64-bit usize

    #[test]
    #[cfg(target_pointer_width = "32")]
    fn load_segments_too_large() {
        let mut img = Image::new().load(0, 0x1_0000, 1 << 32, PF_R, &[]);
        img.phs[0].p_filesz = 1 << 32;
        let r = segs(&img.bytes()).map(|_| ());
        assert!(
            matches!(r, Err(LoadSegmentsParseError::FileszTooLarge)),
            "{r:?}"
        );

        let img = Image::new().load(0, 0x1_0000, 1 << 32, PF_R, &[]);
        let r = segs(&img.bytes()).map(|_| ());
        assert!(
            matches!(r, Err(LoadSegmentsParseError::MemszTooLarge)),
            "{r:?}"
        );

        let mut img = Image::new().load(0, 0x1_0000, 4, PF_R, &[]);
        img.phs[0].p_offset = 1 << 32;
        img.phs[0].p_filesz = 1;
        let r = segs(&img.bytes()).map(|_| ());
        assert!(
            matches!(r, Err(LoadSegmentsParseError::OffsetTooLarge)),
            "{r:?}"
        );
    }

    #[test]
    fn load_segments_offset_out_of_bounds() {
        // file bytes cut short by one byte
        let b = Image::new()
            .load(0x100, 0x1_0000, 4, PF_R, &[1, 2, 3, 4])
            .bytes();
        let r = segs(&b[..b.len() - 1]).map(|_| ());
        assert!(
            matches!(
                r,
                Err(LoadSegmentsParseError::OffsetOutOfBounds {
                    off: 0x100,
                    size: 4
                })
            ),
            "{r:?}"
        );

        // offset far past the end, where `off + size` would overflow
        let mut img = Image::new().load(0, 0x1_0000, 4, PF_R, &[]);
        img.phs[0].p_offset = u64::try_from(usize::MAX).expect("fits");
        img.phs[0].p_filesz = 1;
        let r = segs(&img.bytes()).map(|_| ());
        assert!(
            matches!(
                r,
                Err(LoadSegmentsParseError::OffsetOutOfBounds {
                    off: usize::MAX,
                    size: 1
                })
            ),
            "{r:?}"
        );
    }
}
