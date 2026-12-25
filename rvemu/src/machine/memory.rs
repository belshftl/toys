// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Mapped memory for the emulated CPU.

use std::borrow::Cow;
use std::hint::cold_path;
use std::num::NonZero;
use std::ops::Range;

use super::Reg;
use super::exceptions::{Exception, ExceptionCode};
use crate::uint::Uint;
use crate::uint::fit::FitFrom;

// ----------------------------------------------------------------------------
// helper traits
mod private {
    pub trait Sealed {}
}

/// Trait to allow reading/writing unsigned integers from/to memory as little-endian.
pub trait ReadWriteLe: private::Sealed + Uint {
    /// Reads `size_of::<Self>()` bytes from the start of `src`, or returns `None` if `src` is too
    /// small.
    fn read_le(src: &[u8]) -> Option<Self>;

    /// Writes `size_of::<Self>()` bytes to the start of `dst`, or returns `false` (leaving `dst`
    /// unmodified) if `dst` is too small.
    fn write_le(self, dst: &mut [u8]) -> bool;
}

macro_rules! impl_read_write_le {
    ($($t:ty),*) => {$(
        impl private::Sealed for $t {}
        impl ReadWriteLe for $t {
            #[inline]
            fn read_le(src: &[u8]) -> Option<Self> {
                src.first_chunk().map(|b| <$t>::from_le_bytes(*b))
            }
            #[inline]
            fn write_le(self, dst: &mut [u8]) -> bool {
                let Some(d) = dst.first_chunk_mut() else {
                    return false;
                };
                *d = self.to_le_bytes();
                true
            }
        }
    )*};
}
impl_read_write_le!(u8, u16, u32, u64);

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

/// A particular permission that a memory operation needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WantMemPerm {
    Read,
    Write,
    Execute,
}

impl WantMemPerm {
    pub const fn satisfies(self, perms: MemPerms) -> bool {
        match self {
            WantMemPerm::Read => perms.readable(),
            WantMemPerm::Write => perms.writable(),
            WantMemPerm::Execute => perms.executable(),
        }
    }
}

// ----------------------------------------------------------------------------
// memory regions

/// A non-empty region of memory within a 64-bit address space, owning a byte slice corresponding to
/// the memory it covers. The base address is allowed to be 0.
///
/// Both the base address and the exclusive end address are aligned to [`MemRegion::ALIGN`], so a
/// naturally aligned access of up to [`MemRegion::ALIGN`] bytes is always entirely within a single
/// region or entirely outside of every region no matter what.
#[derive(Debug)]
pub struct MemRegion {
    base: Addr,
    data: Box<[u8]>,
    perms: MemPerms,

    // cache to avoid recomputing every time; the highest address within this region
    highest: Addr,
}

const _: () = assert!(MemRegion::ALIGN >= size_of::<u64>() && MemRegion::ALIGN.is_power_of_two());
impl MemRegion {
    /// Required alignment of the base address and exclusive end address.
    pub const ALIGN: usize = 8;

    /// Creates a new [`MemRegion`] with the given base address, length, and permissions.
    ///
    /// Returns `None` if `len` is zero, `base` or `len` is not a multiple of [`MemRegion::ALIGN`],
    /// or `len` is large enough that the region extends past the end of a 64-bit address space (in
    /// other words, if `base + (len - 1) > Addr::MAX`).
    pub fn new(base: Addr, len: usize, perms: MemPerms) -> Option<Self> {
        if !base.is_multiple_of(Addr::fit_from(Self::ALIGN)) || !len.is_multiple_of(Self::ALIGN) {
            return None;
        }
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

    /// The inclusive end of this region; the highest address contained within it.
    pub const fn highest(&self) -> Addr {
        self.highest
    }

    /// Whether this region contains `addr`.
    ///
    /// For a naturally-aligned access at address `access_addr` of up to [`MemRegion::ALIGN`] bytes
    /// in size, `region.contains_addr(access_addr)` iff the access is entirely within `region`.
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
            .then(|| &self.data[usize::fit_from(addr - self.base)..])
    }

    /// Creates a slice from `addr` to the end of this region (both ends included). Returns `None`
    /// if `addr` is not in this region.
    pub fn slice_starting_at_mut(&mut self, addr: Addr) -> Option<&mut [u8]> {
        self.contains_addr(addr)
            .then(|| &mut self.data[usize::fit_from(addr - self.base)..])
    }
}

// ----------------------------------------------------------------------------
// memory
fn ex<T>(code: ExceptionCode, tval: Addr) -> Result<T, Exception> {
    Err(Exception { code, tval })
}

/// A collection of zero or more non-overlapping (but not necessarily contiguous) [`MemRegion`]s.
/// Intended to only hold maybe five or six; not optimized for large counts.
///
/// Optimized for small (up to [`MemRegion::ALIGN`] bytes), naturally-aligned accesses. Large
/// accesses that may span multiple regions are supported but are slower.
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

    // --------------------------------
    // fast accesses

    // these are `#[inline(always)]` because, after some testing, it turns out llvm's inlining-cost
    // checker counts the `unreachable!()` branches, and that extra cost is enough to push
    // `instr_fetch::<u16>` over the default inlining threshold (cost=270 vs threshold=250), which
    // was nearly a ~30% slowdown
    //
    // an older version of this code had `unsafe fn read_le` / `unsafe fn write_le`, skipping the
    // bounds checks, since that seemed to provide a performance gain, but it was only a gain
    // because then the functions were small enough they happened to get inlined. with
    // `#[inline(always)]`, the perfomance is essentially identical, because in the non-unsafe
    // version, the branch is never taken so it's perfectly predicted, the compare reads values that
    // were already computed for the address arithmetic, and the load doesn't wait for it

    /// Performs a fast naturally-aligned load of `size_of::<T>()` bytes at `addr`. Produces a
    /// load-misaligned exception if `addr` is not suitably aligned, and a load-access-fault
    /// exception if any byte in `[addr, addr + size)` is not mapped and readable.
    #[inline(always)] // see above
    pub fn load<T: ReadWriteLe>(&self, addr: Addr) -> Result<T, Exception> {
        const {
            assert!(size_of::<T>() > 0);
            assert!(size_of::<T>() <= MemRegion::ALIGN);
        }

        if !is_aligned::<T>(addr) {
            cold_path();
            return ex(ExceptionCode::LoadMisaligned, addr);
        }
        let Some(slice) = self.slice_starting_at_if(addr, WantMemPerm::Read) else {
            cold_path();
            return ex(ExceptionCode::LoadAccessFault, addr);
        };

        let Some(v) = T::read_le(slice) else {
            // see the comment on `MemRegion::contains_addr`
            unreachable!()
        };
        Ok(v)
    }

    /// Performs a fast naturally-aligned store of `size_of::<T>()` bytes at `addr`. Produces a
    /// store/AMO-misaligned exception if `addr` is not suitably aligned, and a
    /// store/AMO-access-fault exception if any byte in `[addr, addr + size)` is not mapped and
    /// writable.
    #[inline(always)] // see above
    pub fn store<T: ReadWriteLe>(&mut self, addr: Addr, val: T) -> Result<(), Exception> {
        const {
            assert!(size_of::<T>() > 0);
            assert!(size_of::<T>() <= MemRegion::ALIGN);
        }

        if !is_aligned::<T>(addr) {
            cold_path();
            return ex(ExceptionCode::StoreAmoMisaligned, addr);
        }
        let Some(slice) = self.slice_starting_at_mut_if(addr, WantMemPerm::Write) else {
            cold_path();
            return ex(ExceptionCode::StoreAmoAccessFault, addr);
        };

        if !val.write_le(slice) {
            // see the comment on `MemRegion::contains_addr`
            unreachable!()
        }
        Ok(())
    }

    /// Performs a fast naturally-aligned fetch of `size_of::<T>()` bytes at `addr`. Produces an
    /// instruction-misaligned exception if `addr` is not suitably aligned, and an
    /// instruction-access-fault exception if any byte in `[addr, addr + size)` is not mapped and
    /// executable.
    #[inline(always)] // see above
    pub fn instr_fetch<T: ReadWriteLe>(&self, addr: Addr) -> Result<T, Exception> {
        const {
            assert!(size_of::<T>() > 0);
            assert!(size_of::<T>() <= MemRegion::ALIGN);
        }

        if !is_aligned::<T>(addr) {
            cold_path();
            return ex(ExceptionCode::InstrMisaligned, addr);
        }
        let Some(slice) = self.slice_starting_at_if(addr, WantMemPerm::Execute) else {
            cold_path();
            return ex(ExceptionCode::InstrAccessFault, addr);
        };

        let Some(v) = T::read_le(slice) else {
            // see the comment on `MemRegion::contains_addr`
            unreachable!()
        };
        Ok(v)
    }

    // --------------------------------
    // slow, general accesses

    /// Whether every address in `[addr, addr + len)` is mapped and passes `allowed`. A zero-length
    /// span always passes, and a span that wraps past `Addr::MAX` never passes even if every
    /// address in it is mapped and accessible.
    pub fn accessible(&self, addr: Addr, len: usize, allowed: WantMemPerm) -> bool {
        self.locate(addr, len, allowed).is_ok()
    }

    /// Like [`Memory::accessible`], but returns the faulting address if not accessible, and `None`
    /// if accessible.
    pub fn faulting_addr(&self, addr: Addr, len: usize, allowed: WantMemPerm) -> Option<Addr> {
        self.locate(addr, len, allowed).err()
    }

    /// Reads `len` bytes starting from `addr`. Produces a load-access-fault exception if any byte
    /// in `[addr, addr + len)` is not mapped and readable, or if the span wraps past `Addr::MAX`; a
    /// zero-sized read always succeeds.
    ///
    /// Quite a lot slower than the small fast-access methods, like [`Memory::load`].
    pub fn read_bytes(&self, addr: Addr, len: usize) -> Result<Cow<'_, [u8]>, Exception> {
        let mut chunks = self
            .chunks(addr, len, WantMemPerm::Read)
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

    /// Like [`read_bytes`], but reads into a buffer.
    pub fn read_bytes_into(&self, addr: Addr, buf: &mut [u8]) -> Result<(), Exception> {
        self.read_into(addr, buf, WantMemPerm::Read)
            .map_err(|tval| Exception {
                code: ExceptionCode::LoadAccessFault,
                tval,
            })
    }

    /// Writes `bytes.len()` bytes starting from `addr`. Produces a store/AMO-access-fault exception
    /// if any byte in `[addr, addr + len)` is not mapped and writable, or if the span wraps past
    /// `Addr::MAX`: a zero-sized write always succeeds.
    ///
    /// Quite a lot slower than the small fast-access methods, like [`Memory::store`].
    pub fn write_bytes(&mut self, addr: Addr, bytes: &[u8]) -> Result<(), Exception> {
        self.write_span(addr, bytes).map_err(|tval| Exception {
            code: ExceptionCode::StoreAmoAccessFault,
            tval,
        })
    }

    // --------------------------------
    // fast-access helpers

    /// Calls [`MemRegion::slice_starting_at`] on the region in `regions` containing `addr`, if
    /// there is one, or returns `None` if its permissions don't pass `allowed`.
    fn slice_starting_at_if(&self, addr: Addr, allowed: WantMemPerm) -> Option<&[u8]> {
        let i = self.last_not_higher(addr)?;
        if allowed.satisfies(self.regions[i].perms()) {
            self.regions[i].slice_starting_at(addr)
        } else {
            None
        }
    }

    /// Calls [`MemRegion::slice_starting_at_mut`] on the region in `regions` containing `addr`, if
    /// there is one, or returns `None` if its permissions don't pass `allowed`.
    fn slice_starting_at_mut_if(&mut self, addr: Addr, allowed: WantMemPerm) -> Option<&mut [u8]> {
        let i = self.last_not_higher(addr)?;
        if allowed.satisfies(self.regions[i].perms()) {
            self.regions[i].slice_starting_at_mut(addr)
        } else {
            None
        }
    }

    /// Returns the index of the last region in `regions` whose base is not greater than `addr`.
    #[inline]
    fn last_not_higher(&self, addr: Addr) -> Option<usize> {
        self.regions
            .partition_point(|r| r.base() <= addr)
            .checked_sub(1)
    }

    // --------------------------------
    // slow-access helpers

    /// Returns the index of the region in `regions` containing `addr`.
    fn find(&self, addr: Addr) -> Option<usize> {
        let i = self.last_not_higher(addr)?;
        self.regions[i].contains_addr(addr).then_some(i)
    }

    /// Returns the faulting address on failure, as per [`Memory::span`]. `buf` is not modified in
    /// that case.
    fn read_into(&self, addr: Addr, buf: &mut [u8], allowed: WantMemPerm) -> Result<(), Addr> {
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
        allowed: WantMemPerm,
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

    /// Requires all relevant regions to be [`WantMemPerm::Write`].
    fn chunks_mut(
        &mut self,
        addr: Addr,
        len: usize,
    ) -> Result<impl Iterator<Item = &mut [u8]>, Addr> {
        let (range, mut offset) = self.locate(addr, len, WantMemPerm::Write)?;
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
        allowed: WantMemPerm,
    ) -> Result<(Range<usize>, usize), Addr> {
        let Some(len) = NonZero::new(len) else {
            return Ok((0..0, 0));
        };
        let range = self.span(addr, len, allowed)?;
        let offset = usize::fit_from(addr - self.regions[range.start].base());
        Ok((range, offset))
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
        allowed: WantMemPerm,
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
                .filter(|r| r.contains_addr(next) && allowed.satisfies(r.perms()))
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
        assert!(MemRegion::new(Addr::MAX - 7, 16, R).is_none());

        let r = MemRegion::new(Addr::MAX - 7, 8, R).expect("region should be valid");
        assert_eq!(r.highest(), Addr::MAX);
    }

    #[test]
    fn region_new_rejects_misaligned() {
        assert!(MemRegion::new(0x1004, 8, R).is_none());
        assert!(MemRegion::new(0x1000, 12, R).is_none());
        assert!(MemRegion::new(0x1004, 12, R).is_none());
        assert!(MemRegion::new(0x1000, 1, R).is_none());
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
        let r = region(0x1000, 32, R);
        for (base, len, expected) in [
            (0xff0, 16, false),  // adjacent, below
            (0xff8, 16, true),   // shares the first 8 bytes
            (0x1008, 8, true),   // contained
            (0xff0, 64, true),   // containing
            (0x1018, 16, true),  // shares the last 8 bytes
            (0x1020, 16, false), // adjacent, above
        ] {
            let other = region(base, len, R);
            assert_eq!(r.overlaps(&other), expected, "{base:#x}, {len}");
            assert_eq!(other.overlaps(&r), expected, "{base:#x}, {len}");
        }
    }

    #[test]
    fn region_slices() {
        let mut r = region(0x1000, 8, R);
        assert_eq!(r.slice_starting_at(0xfff), None);
        assert_eq!(
            r.slice_starting_at(0x1000),
            Some(&[0, 1, 2, 3, 4, 5, 6, 7][..])
        );
        assert_eq!(r.slice_starting_at(0x1007), Some(&[7][..]));
        assert_eq!(r.slice_starting_at(0x1008), None);

        assert!(r.slice_starting_at_mut(0xfff).is_none());
        assert!(r.slice_starting_at_mut(0x1008).is_none());
        r.slice_starting_at_mut(0x1006)
            .expect("address should be in region")
            .fill(0xaa);
        assert_eq!(r.data(), [0, 1, 2, 3, 4, 5, 0xaa, 0xaa]);
    }

    #[test]
    fn memory_new_sorts_regions() {
        let mem = memory(&[(0x2000, 16, R), (0x1000, 16, R), (0x1010, 16, R)]);
        let bases: Vec<Addr> = mem.regions.iter().map(MemRegion::base).collect();
        assert_eq!(bases, [0x1000, 0x1010, 0x2000]);
    }

    #[test]
    fn memory_new_rejects_overlap() {
        let regions = vec![region(0x1008, 16, R), region(0x1000, 16, R)];
        let regions = Memory::new(regions).expect_err("regions should overlap");
        let bases: Vec<Addr> = regions.iter().map(MemRegion::base).collect();
        assert_eq!(bases, [0x1000, 0x1008]);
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
                mem.accessible(addr, len, WantMemPerm::Read),
                "{addr:#x}, {len:#x}"
            );
        }
        assert!(mem.accessible(0x1010, 16, WantMemPerm::Write));
        assert!(mem.accessible(0x1020, 16, WantMemPerm::Execute));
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
                !mem.accessible(addr, len, WantMemPerm::Read),
                "{addr:#x}, {len:#x}"
            );
        }
        assert!(!memory(&[]).accessible(0, 1, WantMemPerm::Read));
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
                mem.accessible(addr, len, WantMemPerm::Read),
                "{addr:#x}, {len:#x}"
            );
            assert!(
                !mem.accessible(addr, len, WantMemPerm::Write),
                "{addr:#x}, {len:#x}"
            );
        }

        let mem = memory(&[(0x1000, 16, X), (0x1010, 16, Rx)]);
        assert!(mem.accessible(0x1008, 0x10, WantMemPerm::Execute));
        assert!(!mem.accessible(0x1008, 0x10, WantMemPerm::Read));
    }

    #[test]
    fn accessible_zero_length() {
        let mem = memory(&[(0x1000, 16, X)]);
        for addr in [0, 0x1000, Addr::MAX] {
            for allowed in [WantMemPerm::Read, WantMemPerm::Write, WantMemPerm::Execute] {
                assert!(mem.accessible(addr, 0, allowed), "{addr:#x}");
            }
        }
        assert!(memory(&[]).accessible(0, 0, WantMemPerm::Read));
    }

    #[test]
    fn accessible_end_of_address_space() {
        let base = Addr::MAX - 0xf;
        let mem = memory(&[(0, 16, Rw), (base, 16, Rw)]);
        assert!(mem.accessible(base, 16, WantMemPerm::Read));
        assert!(mem.accessible(Addr::MAX, 1, WantMemPerm::Read));

        // every address in these is mapped, but the spans wrap past `Addr::MAX`
        assert!(!mem.accessible(Addr::MAX, 2, WantMemPerm::Read));
        assert!(!mem.accessible(base, 32, WantMemPerm::Read));

        assert!(!mem.accessible(base, usize::MAX, WantMemPerm::Read));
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
        let mem = memory(&[(0x1000, 8, R), (0x1008, 8, Rw), (0x1010, 8, Rx)]);
        let expected = [6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x10, 0x11];

        let bytes = mem.read_bytes(0x1006, 12).expect("read should succeed");
        assert!(matches!(bytes, Cow::Owned(_)));
        assert_eq!(*bytes, expected);

        let mut buf = [0; 12];
        mem.read_bytes_into(0x1006, &mut buf)
            .expect("read should succeed");
        assert_eq!(buf, expected);
    }

    #[test]
    fn write_bytes_across_regions() {
        let mut mem = memory(&[(0x1000, 8, Rw), (0x1008, 8, Rw), (0x1010, 8, Rw)]);
        let bytes: Vec<u8> = (0xa0..0xaa).collect();
        mem.write_bytes(0x1007, &bytes)
            .expect("write should succeed");
        assert_eq!(mem.regions[0].data(), [0, 1, 2, 3, 4, 5, 6, 0xa0]);
        assert_eq!(mem.regions[1].data(), &bytes[1..9]);
        assert_eq!(
            mem.regions[2].data(),
            [0xa9, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17]
        );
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
        // 0x1008 is the first non-writable address, 0x1010 is the first unmapped address
        let mut mem = memory(&[(0x1000, 8, Rw), (0x1008, 8, R)]);
        assert_exception!(mem.read_bytes(0x100c, 8), LoadAccessFault, 0x1010);
        assert_exception!(mem.read_bytes(0x1000, 32), LoadAccessFault, 0x1010);
        assert_exception!(mem.read_bytes(0x1000, usize::MAX), LoadAccessFault, 0x1010);
        assert_exception!(
            mem.write_bytes(0x1004, &[0; 8]),
            StoreAmoAccessFault,
            0x1008
        );
        assert_exception!(
            mem.write_bytes(0x1002, &[0; 32]),
            StoreAmoAccessFault,
            0x1008
        );
    }

    #[test]
    fn failed_accesses_have_no_side_effects() {
        let mut mem = memory(&[(0x1000, 8, Rw), (0x1008, 8, R)]);
        assert_exception!(
            mem.write_bytes(0x1004, &[0xff; 8]),
            StoreAmoAccessFault,
            0x1008
        );
        assert_eq!(mem.regions[0].data(), [0, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(mem.regions[1].data(), [8, 9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf]);

        let mut buf = [0xaa; 32];
        assert_exception!(
            mem.read_bytes_into(0x1000, &mut buf),
            LoadAccessFault,
            0x1010
        );
        assert_eq!(buf, [0xaa; 32]);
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
