// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Mapped memory for the emulated CPU.

use std::borrow::Cow;
use std::num::NonZero;
use std::ops::Range;

use super::Reg;
use super::exceptions::{Exception, ExceptionCode};
use crate::uint::Uint;
use crate::uint::fit::FitFrom;

// ----------------------------------------------------------------------------
// primitive types

/// A memory address in a 64-bit address space.
pub type Addr = Reg;

/// Whether an address is naturally aligned to the size of `T`.
pub fn is_aligned<T: ReadWriteLe>(addr: Addr) -> bool {
    addr.is_multiple_of(Addr::fit_from(size_of::<T>()))
}

/// W^X set of permissions for a memory region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemPerms {
    R,
    X,
    Rw,
    Rx,
}

impl MemPerms {
    pub const fn readable(self) -> bool {
        matches!(self, Self::R | Self::Rw | Self::Rx)
    }

    pub const fn writable(self) -> bool {
        matches!(self, Self::Rw)
    }

    pub const fn executable(self) -> bool {
        matches!(self, Self::X | Self::Rx)
    }
}

// ----------------------------------------------------------------------------
// helper traits

/// Trait to allow reading/writing unsigned integers from/to memory as little-endian.
pub trait ReadWriteLe: Uint {
    /// `[u8; size_of::<Self>()]`.
    type Bytes: AsRef<[u8]> + AsMut<[u8]> + Default;

    fn from_le(bytes: Self::Bytes) -> Self;
    fn to_le(self) -> Self::Bytes;
}

macro_rules! impl_read_write_le {
    ($($t:ty),*) => {$(
        impl ReadWriteLe for $t {
            type Bytes = [u8; size_of::<$t>()];
            fn from_le(bytes: Self::Bytes) -> Self { <$t>::from_le_bytes(bytes) }
            fn to_le(self) -> Self::Bytes { self.to_le_bytes() }
        }
    )*};
}
impl_read_write_le!(u8, u16, u32, u64);

// ----------------------------------------------------------------------------
// memory regions

/// A non-empty region of memory within a 64-bit address space, owning a byte slice corresponding to
/// the memory it covers. The base address is allowed to be 0.
#[derive(Debug)]
pub struct MemRegion {
    base: Addr,
    data: Box<[u8]>,
    perms: MemPerms,

    // cache to avoid recomputing every time; the highest address within this region
    highest: Addr,
}

impl MemRegion {
    /// Creates a new [`MemRegion`] with the given base address, length, and permissions.
    ///
    /// Returns `None` if `len` is zero or large enough that the region extends past the end of a
    /// 64-bit address space (in other words, if `base + (len - 1) > Addr::MAX`).
    pub fn new(base: Addr, len: usize, perms: MemPerms) -> Option<Self> {
        let len = NonZero::new(len)?;
        let highest = base.checked_add(Addr::try_from(len.get() - 1).ok()?)?;
        Some(Self {
            base,
            data: vec![0u8; len.get()].into_boxed_slice(),
            perms,
            highest,
        })
    }

    pub const fn base(&self) -> Addr {
        self.base
    }

    pub const fn data(&self) -> &[u8] {
        &self.data
    }

    pub const fn data_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }

    pub const fn perms(&self) -> MemPerms {
        self.perms
    }

    pub const fn len(&self) -> NonZero<usize> {
        let Some(len) = NonZero::new(self.data.len()) else {
            // a MemRegion with a zero-length backing slice is impossible to construct; see `new()`
            unreachable!()
        };
        len
    }

    pub const fn highest(&self) -> Addr {
        self.highest
    }

    pub const fn contains_addr(&self, addr: Addr) -> bool {
        self.base <= addr && addr <= self.highest
    }

    pub const fn overlaps(&self, other: &MemRegion) -> bool {
        self.base <= other.highest && other.base <= self.highest
    }

    /// Creates a slice from `addr` to the end of this region (both ends included). Returns `None`
    /// if `addr` is not in this region.
    pub fn slice_starting_at(&self, addr: Addr) -> Option<&[u8]> {
        self.contains_addr(addr)
            .then(|| &self.data[usize::fit_from(addr - self.base())..])
    }

    /// Creates a slice from `addr` to the end of this region (both ends included). Returns `None`
    /// if `addr` is not in this region.
    pub fn slice_starting_at_mut(&mut self, addr: Addr) -> Option<&mut [u8]> {
        let base = self.base();
        self.contains_addr(addr)
            .then(|| &mut self.data[usize::fit_from(addr - base)..])
    }
}

// ----------------------------------------------------------------------------
// memory

/// A collection of zero or more non-overlapping (but not necessarily contiguous) [`MemRegion`]s.
/// Intended to only hold maybe five or six; not optimized for large counts.
#[derive(Debug)]
pub struct Memory {
    // sorted by `base`
    regions: Box<[MemRegion]>,
}

impl Memory {
    /// Creates a new [`Memory`] holding the given regions. If any of the regions overlap, they are
    /// returned back, sorted by base address.
    pub fn new(mut regions: Vec<MemRegion>) -> Result<Self, Vec<MemRegion>> {
        regions.sort_unstable_by_key(MemRegion::base);
        if regions.windows(2).any(|w| w[0].overlaps(&w[1])) {
            return Err(regions);
        }
        Ok(Self {
            regions: regions.into_boxed_slice(),
        })
    }

    /// Whether every address in `addr..addr + len` is mapped and passes the `allowed` permission
    /// check. A zero-length span always passes, and a span that wraps past `Addr::MAX` never
    /// passes even if every address in it is mapped.
    pub fn accessible(&self, addr: Addr, len: usize, allowed: fn(MemPerms) -> bool) -> bool {
        self.locate(addr, len, allowed).is_ok()
    }

    /// Like [`Memory::accessible`], but returns the faulting address if not accessible, and `None`
    /// if accessible.
    pub fn faulting_addr(
        &self,
        addr: Addr,
        len: usize,
        allowed: fn(MemPerms) -> bool,
    ) -> Option<Addr> {
        self.locate(addr, len, allowed).err()
    }

    pub fn read_bytes(&self, addr: Addr, len: usize) -> Result<Cow<'_, [u8]>, Exception> {
        let mut chunks = self
            .chunks(addr, len, MemPerms::readable)
            .map_err(|tval| Exception {
                code: ExceptionCode::LoadAccessFault,
                tval,
            })?;
        let first = chunks.next().unwrap_or_default();
        if first.len() == len {
            Ok(Cow::Borrowed(first))
        } else {
            let mut buf = Vec::with_capacity(len);
            buf.extend_from_slice(first);
            chunks.for_each(|c| buf.extend_from_slice(c));
            Ok(Cow::Owned(buf))
        }
    }

    pub fn read_bytes_into(&self, addr: Addr, buf: &mut [u8]) -> Result<(), Exception> {
        self.read_into(addr, buf, MemPerms::readable)
            .map_err(|tval| Exception {
                code: ExceptionCode::LoadAccessFault,
                tval,
            })
    }

    pub fn write_bytes(&mut self, addr: Addr, bytes: &[u8]) -> Result<(), Exception> {
        self.write_span(addr, bytes).map_err(|tval| Exception {
            code: ExceptionCode::StoreAmoAccessFault,
            tval,
        })
    }

    pub fn load<T: ReadWriteLe>(&self, addr: Addr) -> Result<T, Exception> {
        if !is_aligned::<T>(addr) {
            return Err(Exception {
                code: ExceptionCode::LoadMisaligned,
                tval: addr,
            });
        }
        let mut bytes = T::Bytes::default();
        self.read_bytes_into(addr, bytes.as_mut())?;
        Ok(T::from_le(bytes))
    }

    pub fn store<T: ReadWriteLe>(&mut self, addr: Addr, val: T) -> Result<(), Exception> {
        if !is_aligned::<T>(addr) {
            return Err(Exception {
                code: ExceptionCode::StoreAmoMisaligned,
                tval: addr,
            });
        }
        self.write_bytes(addr, val.to_le().as_ref())
    }

    pub fn instr_fetch<T: ReadWriteLe>(&self, addr: Addr) -> Result<T, Exception> {
        if !is_aligned::<T>(addr) {
            return Err(Exception {
                code: ExceptionCode::InstrMisaligned,
                tval: addr,
            });
        }
        let mut bytes = T::Bytes::default();
        self.read_into(addr, bytes.as_mut(), MemPerms::executable)
            .map_err(|tval| Exception {
                code: ExceptionCode::InstrAccessFault,
                tval,
            })?;
        Ok(T::from_le(bytes))
    }

    /// Returns the faulting address on failure, as per [`Memory::span`]. `buf` is not modified in
    /// that case.
    fn read_into(
        &self,
        addr: Addr,
        buf: &mut [u8],
        allowed: fn(MemPerms) -> bool,
    ) -> Result<(), Addr> {
        let mut done = 0;
        for c in self.chunks(addr, buf.len(), allowed)? {
            buf[done..done + c.len()].copy_from_slice(c);
            done += c.len();
        }
        Ok(())
    }

    /// Returns the faulting address on failure, as per [`Memory::span`]. Memory is not modified in
    /// that case.
    fn write_span(&mut self, addr: Addr, bytes: &[u8]) -> Result<(), Addr> {
        let mut done = 0;
        for c in self.chunks_mut(addr, bytes.len())? {
            c.copy_from_slice(&bytes[done..done + c.len()]);
            done += c.len();
        }
        Ok(())
    }

    /// Returns the slices covering `addr..addr + len`, in address order, after validating the
    /// whole span. An iterator not yielding any slices is returned for a zero-length span.
    ///
    /// Returns the faulting address on failure, as per [`Memory::span`].
    fn chunks(
        &self,
        addr: Addr,
        len: usize,
        allowed: fn(MemPerms) -> bool,
    ) -> Result<impl Iterator<Item = &[u8]>, Addr> {
        let (range, mut offset) = self.locate(addr, len, allowed)?;
        let mut remaining = len;
        Ok(self.regions[range].iter().map(move |r| {
            let chunk = &r.data()[offset..];
            let chunk = &chunk[..chunk.len().min(remaining)];
            offset = 0;
            remaining -= chunk.len();
            chunk
        }))
    }

    /// Requires all relevant regions to be [`MemPerms::writable`].
    fn chunks_mut(
        &mut self,
        addr: Addr,
        len: usize,
    ) -> Result<impl Iterator<Item = &mut [u8]>, Addr> {
        let (range, mut offset) = self.locate(addr, len, MemPerms::writable)?;
        let mut remaining = len;
        Ok(self.regions[range].iter_mut().map(move |r| {
            let chunk = &mut r.data_mut()[offset..];
            let n = chunk.len().min(remaining);
            offset = 0;
            remaining -= n;
            &mut chunk[..n]
        }))
    }

    /// Returns the indices in `regions` of the regions covering the span (as per [`Memory::span`]),
    /// and the offset of `addr` within the first such region. An empty range is returned for a
    /// zero-length span.
    ///
    /// Returns the faulting address on failure, as per [`Memory::span`].
    fn locate(
        &self,
        addr: Addr,
        len: usize,
        allowed: fn(MemPerms) -> bool,
    ) -> Result<(Range<usize>, usize), Addr> {
        let Some(len) = NonZero::new(len) else {
            return Ok((0..0, 0));
        };
        let range = self.span(addr, len, allowed)?;
        let offset = usize::fit_from(addr - self.regions[range.start].base());
        Ok((range, offset))
    }

    /// Returns the index of the region in `regions` containing `addr`.
    fn find(&self, addr: Addr) -> Option<usize> {
        let i = self
            .regions
            .partition_point(|r| r.base() <= addr)
            .checked_sub(1)?;
        self.regions[i].contains_addr(addr).then_some(i)
    }

    /// Returns the range of contiguous regions in `regions` covering `addr..=addr + (len - 1)`.
    ///
    /// Returns the faulting address if any address in the span is unmapped, any relevant region
    /// fails the `allowed` check, or the span wraps past `Addr::MAX`. The faulting address is the
    /// first unmapped address in the span; if the span wraps past `Addr::MAX`, it is the span's
    /// start, even if it's mapped.
    fn span(
        &self,
        addr: Addr,
        len: NonZero<usize>,
        allowed: fn(MemPerms) -> bool,
    ) -> Result<Range<usize>, Addr> {
        // `None` if the span wraps past `Addr::MAX`
        let last = Addr::try_from(len.get() - 1)
            .ok()
            .and_then(|n| addr.checked_add(n));
        let start = self.find(addr).ok_or(addr)?;
        let mut end = start;
        // the first address not yet validated
        let mut next = addr;
        loop {
            let r = self
                .regions
                .get(end)
                .filter(|r| r.contains_addr(next) && allowed(r.perms()))
                .ok_or(next)?;
            end += 1;
            if last.is_some_and(|last| r.highest() >= last) {
                return Ok(start..end);
            }
            // can only overflow if the span wraps past `Addr::MAX`
            next = r.highest().checked_add(1).ok_or(addr)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::MemPerms::{R, Rw, Rx, X};
    use super::*;
    use crate::uint::trunc::TruncFrom;

    macro_rules! assert_exception {
        ($result:expr, $code:ident, $tval:expr) => {{
            let result = $result;
            let expected: Reg = $tval;
            assert!(
                matches!(
                    result,
                    Err(Exception { code: ExceptionCode::$code, tval }) if tval == expected
                ),
                "expected {} with tval={expected:#x}, got {result:x?}",
                stringify!($code),
            );
        }};
    }

    fn region(base: Addr, len: usize, perms: MemPerms) -> MemRegion {
        let mut r = MemRegion::new(base, len, perms).expect("region should be valid");
        for (addr, b) in (base..=r.highest()).zip(r.data_mut()) {
            *b = u8::trunc_from(addr);
        }
        r
    }

    fn memory(regions: &[(Addr, usize, MemPerms)]) -> Memory {
        let regions = regions
            .iter()
            .map(|&(base, len, perms)| region(base, len, perms))
            .collect();
        Memory::new(regions).expect("regions should not overlap")
    }

    // ------------------------------------------------------------------------
    // regions
    #[test]
    fn region_new() {
        let r = MemRegion::new(0, 16, Rw).expect("region should be valid");
        assert_eq!(r.base(), 0);
        assert_eq!(r.highest(), 0xf);
        assert_eq!(r.len().get(), 16);
        assert_eq!(r.perms(), Rw);
        assert_eq!(r.data(), [0; 16]);
    }

    #[test]
    fn region_new_bounds() {
        assert!(MemRegion::new(0x1000, 0, R).is_none());
        assert!(MemRegion::new(Addr::MAX, 2, R).is_none());

        let r = MemRegion::new(Addr::MAX, 1, R).expect("region should be valid");
        assert_eq!(r.highest(), Addr::MAX);
    }

    #[test]
    fn region_contains_addr() {
        let r = region(0x1000, 16, R);
        assert!(!r.contains_addr(0xfff));
        assert!(r.contains_addr(0x1000));
        assert!(r.contains_addr(0x100f));
        assert!(!r.contains_addr(0x1010));
    }

    #[test]
    fn region_overlaps() {
        let r = region(0x1000, 16, R);
        for (base, len, expected) in [
            (0xff0, 16, false),  // adjacent, below
            (0xff0, 17, true),   // shares the first byte
            (0x1004, 4, true),   // contained
            (0xff0, 64, true),   // containing
            (0x100f, 16, true),  // shares the last byte
            (0x1010, 16, false), // adjacent, above
        ] {
            let other = region(base, len, R);
            assert_eq!(r.overlaps(&other), expected, "{base:#x}, {len}");
            assert_eq!(other.overlaps(&r), expected, "{base:#x}, {len}");
        }
    }

    #[test]
    fn region_slices() {
        let mut r = region(0x1000, 4, R);
        assert_eq!(r.slice_starting_at(0xfff), None);
        assert_eq!(r.slice_starting_at(0x1000), Some(&[0, 1, 2, 3][..]));
        assert_eq!(r.slice_starting_at(0x1003), Some(&[3][..]));
        assert_eq!(r.slice_starting_at(0x1004), None);

        assert!(r.slice_starting_at_mut(0xfff).is_none());
        assert!(r.slice_starting_at_mut(0x1004).is_none());
        r.slice_starting_at_mut(0x1002)
            .expect("address should be in region")
            .fill(0xaa);
        assert_eq!(r.data(), [0, 1, 0xaa, 0xaa]);
    }

    #[test]
    fn memory_new_sorts_regions() {
        let mem = memory(&[(0x2000, 16, R), (0x1000, 16, R), (0x1010, 16, R)]);
        let bases: Vec<Addr> = mem.regions.iter().map(MemRegion::base).collect();
        assert_eq!(bases, [0x1000, 0x1010, 0x2000]);
    }

    #[test]
    fn memory_new_rejects_overlap() {
        let regions = vec![region(0x100f, 16, R), region(0x1000, 16, R)];
        let regions = Memory::new(regions).expect_err("regions should overlap");
        let bases: Vec<Addr> = regions.iter().map(MemRegion::base).collect();
        assert_eq!(bases, [0x1000, 0x100f]);
    }

    // ------------------------------------------------------------------------
    // accessibility checks
    #[test]
    fn accessible_within_and_across_regions() {
        let mem = memory(&[(0x1000, 16, R), (0x1010, 16, Rw), (0x1020, 16, Rx)]);
        for (addr, len) in [
            (0x1000, 1),
            (0x1004, 8),
            (0x1010, 16),   // exactly one region
            (0x102f, 1),    // last mapped byte
            (0x1008, 0x10), // across two regions
            (0x1000, 0x30), // across all regions
        ] {
            assert!(
                mem.accessible(addr, len, MemPerms::readable),
                "{addr:#x}, {len:#x}"
            );
        }
        assert!(mem.accessible(0x1010, 16, MemPerms::writable));
        assert!(mem.accessible(0x1020, 16, MemPerms::executable));
    }

    #[test]
    fn accessible_rejects_unmapped() {
        let mem = memory(&[(0x1000, 16, Rw), (0x1020, 16, Rw)]);
        for (addr, len) in [
            (0, 1),
            (0xfff, 2),     // starts before the first region
            (0x100f, 2),    // ends in a gap
            (0x1008, 0x20), // spans a gap
            (0x1010, 0x10), // entirely in a gap
            (0x102f, 2),    // extends past the last region
            (0x1030, 1),    // entirely past the last region
            (0x1000, usize::MAX),
        ] {
            assert!(
                !mem.accessible(addr, len, MemPerms::readable),
                "{addr:#x}, {len:#x}"
            );
        }
        assert!(!memory(&[]).accessible(0, 1, MemPerms::readable));
    }

    #[test]
    fn accessible_rejects_insufficient_perms() {
        // writable at both ends, readonly in the middle
        let mem = memory(&[(0x1000, 16, Rw), (0x1010, 16, R), (0x1020, 16, Rw)]);
        for (addr, len) in [
            (0x1008, 0x10), // unwritable last region
            (0x1008, 0x20), // unwritable middle region
            (0x1018, 0x10), // unwritable first region
        ] {
            assert!(
                mem.accessible(addr, len, MemPerms::readable),
                "{addr:#x}, {len:#x}"
            );
            assert!(
                !mem.accessible(addr, len, MemPerms::writable),
                "{addr:#x}, {len:#x}"
            );
        }

        let mem = memory(&[(0x1000, 16, X), (0x1010, 16, Rx)]);
        assert!(mem.accessible(0x1008, 0x10, MemPerms::executable));
        assert!(!mem.accessible(0x1008, 0x10, MemPerms::readable));
    }

    #[test]
    fn accessible_zero_length() {
        let mem = memory(&[(0x1000, 16, X)]);
        for addr in [0, 0x1000, Addr::MAX] {
            for allowed in [MemPerms::readable, MemPerms::writable, MemPerms::executable] {
                assert!(mem.accessible(addr, 0, allowed), "{addr:#x}");
            }
        }
        assert!(memory(&[]).accessible(0, 0, MemPerms::readable));
    }

    #[test]
    fn accessible_end_of_address_space() {
        let base = Addr::MAX - 0xf;
        let mem = memory(&[(0, 16, Rw), (base, 16, Rw)]);
        assert!(mem.accessible(base, 16, MemPerms::readable));
        assert!(mem.accessible(Addr::MAX, 1, MemPerms::readable));

        // every address in these is mapped, but the spans wrap past `Addr::MAX`
        assert!(!mem.accessible(Addr::MAX, 2, MemPerms::readable));
        assert!(!mem.accessible(base, 32, MemPerms::readable));

        assert!(!mem.accessible(base, usize::MAX, MemPerms::readable));
    }

    // ------------------------------------------------------------------------
    // successful accesses
    #[test]
    fn read_bytes_borrows_within_region() {
        let mem = memory(&[(0x1000, 16, R), (0x1010, 16, R)]);
        for (addr, expected) in [
            (0x1000, [0, 1, 2, 3]),
            (0x100c, [0xc, 0xd, 0xe, 0xf]),
            (0x1010, [0x10, 0x11, 0x12, 0x13]),
        ] {
            let bytes = mem.read_bytes(addr, 4).expect("read should succeed");
            assert!(matches!(bytes, Cow::Borrowed(_)), "{addr:#x}");
            assert_eq!(*bytes, expected, "{addr:#x}");
        }
    }

    #[test]
    fn reads_across_regions() {
        let mem = memory(&[(0x1000, 4, R), (0x1004, 4, Rw), (0x1008, 4, Rx)]);
        let expected = [2, 3, 4, 5, 6, 7, 8, 9];

        let bytes = mem.read_bytes(0x1002, 8).expect("read should succeed");
        assert!(matches!(bytes, Cow::Owned(_)));
        assert_eq!(*bytes, expected);

        let mut buf = [0; 8];
        mem.read_bytes_into(0x1002, &mut buf)
            .expect("read should succeed");
        assert_eq!(buf, expected);
    }

    #[test]
    fn write_bytes_across_regions() {
        let mut mem = memory(&[(0x1000, 4, Rw), (0x1004, 4, Rw), (0x1008, 4, Rw)]);
        mem.write_bytes(0x1003, &[0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5])
            .expect("write should succeed");
        assert_eq!(mem.regions[0].data(), [0, 1, 2, 0xa0]);
        assert_eq!(mem.regions[1].data(), [0xa1, 0xa2, 0xa3, 0xa4]);
        assert_eq!(mem.regions[2].data(), [0xa5, 9, 0xa, 0xb]);
    }

    #[test]
    fn zero_length_accesses_succeed_at_any_address() {
        let mut mem = memory(&[(0x1000, 16, X)]);
        for addr in [0, 0x1000, Addr::MAX] {
            let bytes = mem.read_bytes(addr, 0).expect("read should succeed");
            assert!(bytes.is_empty());
            mem.read_bytes_into(addr, &mut [])
                .expect("read should succeed");
            mem.write_bytes(addr, &[]).expect("write should succeed");
        }
    }

    #[test]
    fn load_is_little_endian() {
        let mem = memory(&[(0x1000, 16, R)]);
        let msg = "load should succeed";
        assert_eq!(mem.load::<u8>(0x1001).expect(msg), 0x01);
        assert_eq!(mem.load::<u16>(0x1002).expect(msg), 0x0302);
        assert_eq!(mem.load::<u32>(0x1004).expect(msg), 0x0706_0504);
        assert_eq!(mem.load::<u64>(0x1008).expect(msg), 0x0f0e_0d0c_0b0a_0908);
    }

    #[test]
    fn store_is_little_endian() {
        let mut mem = memory(&[(0x1000, 16, Rw)]);
        let msg = "store should succeed";
        mem.store(0x1001, 0xa0_u8).expect(msg);
        mem.store(0x1002, 0xb1b0_u16).expect(msg);
        mem.store(0x1004, 0xc3c2_c1c0_u32).expect(msg);
        mem.store(0x1008, 0xd7d6_d5d4_d3d2_d1d0_u64).expect(msg);
        assert_eq!(
            mem.regions[0].data(),
            [
                0x00, 0xa0, 0xb0, 0xb1, 0xc0, 0xc1, 0xc2, 0xc3, // 0x1000
                0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, // 0x1008
            ]
        );
    }

    #[test]
    fn instr_fetch_from_executable_regions() {
        let mem = memory(&[(0x1000, 16, X), (0x1010, 16, Rx)]);
        let msg = "fetch should succeed";
        assert_eq!(mem.instr_fetch::<u16>(0x1002).expect(msg), 0x0302);
        assert_eq!(mem.instr_fetch::<u32>(0x1010).expect(msg), 0x1312_1110);
    }

    #[test]
    fn aligned_accesses_across_regions() {
        let mut mem = memory(&[(0x1000, 6, Rw), (0x1006, 10, Rw)]);
        let val = mem.load::<u64>(0x1000).expect("load should succeed");
        assert_eq!(val, 0x0706_0504_0302_0100);
        mem.store(0x1004, 0xa3a2_a1a0_u32)
            .expect("store should succeed");
        assert_eq!(mem.regions[0].data()[4..], [0xa0, 0xa1]);
        assert_eq!(mem.regions[1].data()[..3], [0xa2, 0xa3, 8]);

        let mem = memory(&[(0x1000, 6, X), (0x1006, 10, Rx)]);
        let instr = mem
            .instr_fetch::<u32>(0x1004)
            .expect("fetch should succeed");
        assert_eq!(instr, 0x0706_0504);
    }

    // ------------------------------------------------------------------------
    // exceptions
    #[test]
    fn misaligned() {
        // 0x2001 is unmapped, misalignment has priority over access faults
        let mut mem = memory(&[(0x1000, 16, Rw)]);
        for addr in [0x1001, 0x2001] {
            assert_exception!(mem.load::<u16>(addr), LoadMisaligned, addr);
            assert_exception!(mem.store(addr, 0_u32), StoreAmoMisaligned, addr);
            assert_exception!(mem.instr_fetch::<u32>(addr), InstrMisaligned, addr);
        }
        assert_exception!(mem.load::<u64>(0x1004), LoadMisaligned, 0x1004);
    }

    #[test]
    fn unmapped() {
        let mut mem = memory(&[(0x1000, 16, Rw), (0x1020, 16, Rw)]);
        for addr in [0, 0xff8, 0x1010, 0x1018, 0x1030, Addr::MAX - 7] {
            assert_exception!(mem.load::<u64>(addr), LoadAccessFault, addr);
            assert_exception!(mem.store(addr, 0_u64), StoreAmoAccessFault, addr);
            assert_exception!(mem.instr_fetch::<u32>(addr), InstrAccessFault, addr);
            assert_exception!(mem.read_bytes(addr, 1), LoadAccessFault, addr);
            assert_exception!(mem.read_bytes_into(addr, &mut [0]), LoadAccessFault, addr);
            assert_exception!(mem.write_bytes(addr, &[0]), StoreAmoAccessFault, addr);
        }
    }

    #[test]
    fn empty_memory() {
        let mem = memory(&[]);
        assert_exception!(mem.load::<u8>(0), LoadAccessFault, 0);
    }

    #[test]
    fn insufficient_perms() {
        let mut mem = memory(&[
            (0x1000, 16, R),
            (0x1010, 16, X),
            (0x1020, 16, Rw),
            (0x1030, 16, Rx),
        ]);
        assert_exception!(mem.load::<u32>(0x1018), LoadAccessFault, 0x1018);
        for addr in [0x1008, 0x1018, 0x1038] {
            assert_exception!(mem.store(addr, 0_u32), StoreAmoAccessFault, addr);
        }
        for addr in [0x1008, 0x1028] {
            assert_exception!(mem.instr_fetch::<u32>(addr), InstrAccessFault, addr);
        }
    }

    #[test]
    fn tval_is_first_inaccessible_address() {
        // 0x1006 is the first non-writable address, 0x100a is the first unmapped address
        let mut mem = memory(&[(0x1000, 6, Rw), (0x1006, 4, R)]);
        assert_exception!(mem.load::<u32>(0x1008), LoadAccessFault, 0x100a);
        assert_exception!(mem.store(0x1004, 0_u32), StoreAmoAccessFault, 0x1006);
        assert_exception!(mem.read_bytes(0x1000, 16), LoadAccessFault, 0x100a);
        assert_exception!(mem.read_bytes(0x1000, usize::MAX), LoadAccessFault, 0x100a);
        assert_exception!(
            mem.write_bytes(0x1002, &[0; 16]),
            StoreAmoAccessFault,
            0x1006
        );

        let mem = memory(&[(0x1000, 6, X), (0x1006, 4, R)]);
        assert_exception!(mem.instr_fetch::<u32>(0x1004), InstrAccessFault, 0x1006);
    }

    #[test]
    fn failed_accesses_have_no_side_effects() {
        let mut mem = memory(&[(0x1000, 4, Rw), (0x1004, 4, R)]);
        assert_exception!(
            mem.write_bytes(0x1002, &[0xff; 4]),
            StoreAmoAccessFault,
            0x1004
        );
        assert_eq!(mem.regions[0].data(), [0, 1, 2, 3]);
        assert_eq!(mem.regions[1].data(), [4, 5, 6, 7]);

        let mut buf = [0xaa; 16];
        assert_exception!(
            mem.read_bytes_into(0x1000, &mut buf),
            LoadAccessFault,
            0x1008
        );
        assert_eq!(buf, [0xaa; 16]);
    }

    #[test]
    fn end_of_address_space() {
        let base = Addr::MAX - 0xf;

        let mem = memory(&[(0, 16, Rw), (base, 16, Rw)]);
        let val = mem.load::<u64>(Addr::MAX - 7).expect("load should succeed");
        assert_eq!(val, 0xfffe_fdfc_fbfa_f9f8);
        assert_exception!(mem.read_bytes(Addr::MAX, 2), LoadAccessFault, Addr::MAX);

        // an inaccessible address before the wrap has priority
        let mem = memory(&[(base, 8, Rw)]);
        assert_exception!(mem.read_bytes(base, 32), LoadAccessFault, base + 8);
    }
}
