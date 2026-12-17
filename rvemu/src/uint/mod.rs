// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Utilities related to unsigned integers and converting between them.

pub mod fit;
pub mod trunc;

use std::ops::{Add, BitAnd, BitOr, BitXor, Div, Mul, Not, Rem, Shl, Shr, Sub};

mod private {
    pub trait Sealed {}
}

/// Trait implemented only by primitive unsigned integer types.
pub trait Uint:
    private::Sealed
    + Sized
    + Copy
    + 'static
    + Ord
    + Add<Output = Self>
    + Sub<Output = Self>
    + Mul<Output = Self>
    + Div<Output = Self>
    + Rem<Output = Self>
    + BitAnd<Output = Self>
    + BitOr<Output = Self>
    + BitXor<Output = Self>
    + Not<Output = Self>
    + Shl<Output = Self>
    + Shr<Output = Self>
{
}

macro_rules! impl_uint {
    ($($t:ty),+) => {
        $(
            impl private::Sealed for $t {}
            impl Uint for $t {}
        )*
    };
}

impl_uint!(u8, u16, u32, u64, u128, usize);
