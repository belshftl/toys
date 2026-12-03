// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

// only for the main module, not integration tests
#![forbid(clippy::expect_used)]
#![forbid(clippy::unwrap_used)]

pub mod decode;
pub mod disasm;
pub mod model;

mod util;
