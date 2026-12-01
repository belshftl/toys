// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Some shared helpers.

/// Extension trait for [`u32`] with a function to try to fit it into a [`u8`].
pub trait FitIntoU8 {
    fn fit_into_u8(self) -> u8;
}

impl FitIntoU8 for u32 {
    /// Tries to fit this [`u32`] into a [`u8`]. In debug builds, this panics if it doesn't fit; in
    /// release builds, this truncates.
    #[allow(clippy::as_conversions)]
    #[allow(clippy::cast_possible_truncation)]
    fn fit_into_u8(self) -> u8 {
        debug_assert!(
            u8::try_from(self).is_ok(),
            "fit_into_u8 operand doesn't actually fit into a u8"
        );
        self as u8
    }
}
