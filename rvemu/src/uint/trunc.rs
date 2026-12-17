// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Traits for truncating casts.

use super::Uint;

pub trait TruncInto<T: Uint>: Uint {
    /// Truncates `self` to `T`.
    fn trunc_into(self) -> T;
}

macro_rules! trunc_into {
    ($to:ty, $($t:ty),*) => {
        $(
            impl TruncInto<$to> for $t {
                fn trunc_into(self) -> $to {
                    self.into()
                }
            }
        )*
    };
}

macro_rules! trunc_into_as {
    ($to:ty, $($t:ty),*) => {
        $(
            impl TruncInto<$to> for $t {
                #[allow(clippy::as_conversions)]
                #[allow(clippy::cast_possible_truncation)]
                fn trunc_into(self) -> $to {
                    self as $to
                }
            }
        )*
    };
}

trunc_into!(u8, u8);
trunc_into_as!(u8, u16, u32, u64, u128, usize);

trunc_into!(u16, u8, u16);
trunc_into_as!(u16, u32, u64, u128, usize);

trunc_into!(u32, u8, u16, u32);
trunc_into_as!(u32, u64, u128, usize);

trunc_into!(u64, u8, u16, u32, u64);
trunc_into_as!(u64, u128, usize);

trunc_into!(usize, u8, u16, usize);
trunc_into_as!(usize, u32, u64, u128);

pub trait TruncFrom<T: Uint>: Uint {
    /// Truncates `T` to `Self`.
    fn trunc_from(v: T) -> Self;
}

impl<U: Uint, T: TruncInto<U>> TruncFrom<T> for U {
    fn trunc_from(v: T) -> Self {
        T::trunc_into(v)
    }
}
