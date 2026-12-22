// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Formats every one-parcel and two-parcel input with [`rvemu::decode::fmt::fmt`] and checks that
//! none of them panic. This ensures it doesn't panic for every decodable instruction, but not that
//! its output is correct for every decodable instruction; `fmt_diff` tests every one-parcel
//! instruction and a random subset of two-parcel instructions for that.
//!
//! Ignored by default, as it is quite slow, especially without optimizations. Run with the
//! `optimized-test` profile; it enables both debug assertions / overflow checks and optimizations,
//! and this test fails if debug assertions are off since that skips some checks.

use std::fmt::Write;
use std::num::NonZero;

use rvemu::decode::fmt::fmt;

struct Discard;

// avoid allocating and dropping a new `String` every time
impl Write for Discard {
    fn write_str(&mut self, _: &str) -> std::fmt::Result {
        Ok(())
    }
}

fn check(parcels: &[u16]) {
    assert!(
        std::panic::catch_unwind(|| write!(Discard, "{}", fmt(parcels, 0))).is_ok(),
        "fmt panicked on parcels {parcels:04x?}"
    );
}

#[test]
#[ignore = "too slow without optimizations; run with --profile optimized-test"]
#[allow(clippy::assertions_on_constants)]
fn all_len2_and_len4() {
    assert!(
        cfg!(debug_assertions),
        "debug assertions must be enabled; run with --profile optimized-test"
    );

    for p in 0..=u16::MAX {
        check(&[p]);
    }

    let threads = std::thread::available_parallelism().map_or(1, NonZero::<usize>::get);
    std::thread::scope(|s| {
        for t in 0..threads {
            s.spawn(move || {
                for hi in (0..=u16::MAX).skip(t).step_by(threads) {
                    for lo in 0..=u16::MAX {
                        check(&[lo, hi]);
                    }
                }
            });
        }
    });
}
