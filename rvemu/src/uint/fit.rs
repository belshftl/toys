// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Traits to "fit" a value of a larger integer type into a smaller one, where the caller promises
//! it is in range of the smaller one.

use super::Uint;
use super::trunc::TruncInto;

pub trait FitInto<T: Uint>: Uint {
    /// Tries to fit `self` into `T`; if it doesn't actually fit, panics in debug builds and
    /// truncates in release builds.
    fn fit_into(self) -> T;
}

impl<T: Uint, U: Uint + TruncInto<T> + TryInto<T>> FitInto<T> for U {
    fn fit_into(self) -> T {
        debug_assert!(
            self.try_into().is_ok(),
            "fit_into operand doesn't actually fit"
        );
        self.trunc_into()
    }
}

pub trait FitFrom<T: Uint>: Uint {
    /// Tries to fit `T` into `Self`; if it doesn't actually fit, panics in debug builds and
    /// truncates in release builds.
    fn fit_from(v: T) -> Self;
}

impl<U: Uint, T: FitInto<U>> FitFrom<T> for U {
    fn fit_from(v: T) -> Self {
        T::fit_into(v)
    }
}
