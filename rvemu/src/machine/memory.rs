// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Mapped memory for the emulated CPU.

use std::borrow::Cow;
use std::num::NonZero;
use std::ops::Range;

use super::exceptions::Exception;
use crate::uint::Uint;
use crate::uint::fit::FitFrom;

// ----------------------------------------------------------------------------
// primitive types

/// A memory address in a 64-bit address space.
pub type Addr = u64;

fn is_aligned<T>(addr: Addr) -> bool {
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
    regions: Vec<MemRegion>,
}

impl Memory {
    /// Creates a new [`Memory`] holding the given regions. If any of the regions overlap, they are
    /// returned back, sorted by base address.
    pub fn new(mut regions: Vec<MemRegion>) -> Result<Self, Vec<MemRegion>> {
        regions.sort_unstable_by_key(MemRegion::base);
        if regions.windows(2).any(|w| w[0].overlaps(&w[1])) {
            return Err(regions);
        }
        Ok(Self { regions })
    }

    pub fn read_bytes(&self, addr: Addr, len: usize) -> Result<Cow<'_, [u8]>, Exception> {
        let mut chunks = self
            .chunks(addr, len, MemPerms::readable)
            .ok_or(Exception::LoadAccessFault)?;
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
            .ok_or(Exception::LoadAccessFault)
    }

    pub fn write_bytes(&mut self, addr: Addr, bytes: &[u8]) -> Result<(), Exception> {
        self.write_span(addr, bytes)
            .ok_or(Exception::StoreAmoAccessFault)
    }

    pub fn load<T: ReadWriteLe>(&self, addr: Addr) -> Result<T, Exception> {
        if !is_aligned::<T>(addr) {
            return Err(Exception::LoadMisaligned);
        }
        let mut bytes = T::Bytes::default();
        self.read_bytes_into(addr, bytes.as_mut())?;
        Ok(T::from_le(bytes))
    }

    pub fn store<T: ReadWriteLe>(&mut self, addr: Addr, val: T) -> Result<(), Exception> {
        if !is_aligned::<T>(addr) {
            return Err(Exception::StoreAmoMisaligned);
        }
        self.write_bytes(addr, val.to_le().as_ref())
    }

    pub fn instr_fetch<T: ReadWriteLe>(&self, addr: Addr) -> Result<T, Exception> {
        if !is_aligned::<T>(addr) {
            return Err(Exception::InstrMisaligned);
        }
        let mut bytes = T::Bytes::default();
        self.read_into(addr, bytes.as_mut(), MemPerms::executable)
            .ok_or(Exception::InstrAccessFault)?;
        Ok(T::from_le(bytes))
    }

    fn read_into(&self, addr: Addr, buf: &mut [u8], allowed: fn(MemPerms) -> bool) -> Option<()> {
        let mut done = 0;
        for c in self.chunks(addr, buf.len(), allowed)? {
            buf[done..done + c.len()].copy_from_slice(c);
            done += c.len();
        }
        Some(())
    }

    fn write_span(&mut self, addr: Addr, bytes: &[u8]) -> Option<()> {
        let mut done = 0;
        for c in self.chunks_mut(addr, bytes.len())? {
            c.copy_from_slice(&bytes[done..done + c.len()]);
            done += c.len();
        }
        Some(())
    }

    /// Returns the slices covering `addr..addr + len`, in address order, after validating the
    /// whole span. An iterator not yielding any slices is returned for a zero-length span.
    fn chunks(
        &self,
        addr: Addr,
        len: usize,
        allowed: fn(MemPerms) -> bool,
    ) -> Option<impl Iterator<Item = &[u8]>> {
        let (range, mut offset) = self.locate(addr, len, allowed)?;
        let mut remaining = len;
        Some(self.regions[range].iter().map(move |r| {
            let chunk = &r.data()[offset..];
            let chunk = &chunk[..chunk.len().min(remaining)];
            offset = 0;
            remaining -= chunk.len();
            chunk
        }))
    }

    fn chunks_mut(&mut self, addr: Addr, len: usize) -> Option<impl Iterator<Item = &mut [u8]>> {
        let (range, mut offset) = self.locate(addr, len, MemPerms::writable)?;
        let mut remaining = len;
        Some(self.regions[range].iter_mut().map(move |r| {
            let chunk = &mut r.data_mut()[offset..];
            let n = chunk.len().min(remaining);
            offset = 0;
            remaining -= n;
            &mut chunk[..n]
        }))
    }

    /// Returns the indices in `regions` of the regions covering the span (as per [`Memory::span`]),
    /// and the offset from `addr` to the first such region. An empty range is returned for a
    /// zero-length span.
    fn locate(
        &self,
        addr: Addr,
        len: usize,
        allowed: fn(MemPerms) -> bool,
    ) -> Option<(Range<usize>, usize)> {
        let Some(len) = NonZero::new(len) else {
            return Some((0..0, 0));
        };
        let range = self.span(addr, len, allowed)?;
        let offset = usize::fit_from(addr - self.regions[range.start].base());
        Some((range, offset))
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
    /// Returns `None` if any address in the span is unmapped, any relevant region fails the
    /// `allowed` check, or the span wraps past `Addr::MAX`.
    fn span(
        &self,
        addr: Addr,
        len: NonZero<usize>,
        allowed: fn(MemPerms) -> bool,
    ) -> Option<Range<usize>> {
        let last = addr.checked_add(Addr::try_from(len.get() - 1).ok()?)?;
        let start = self.find(addr)?;
        let mut end = start;
        loop {
            let r = &self.regions[end];
            if !allowed(r.perms()) {
                return None;
            }
            end += 1;
            if r.highest() >= last {
                return Some(start..end);
            }
            // `r.highest() < last <= Addr::MAX`, so `+ 1` can't overflow
            let next = self.regions.get(end)?;
            if next.base() != r.highest() + 1 {
                return None;
            }
        }
    }
}
