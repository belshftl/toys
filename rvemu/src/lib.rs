// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

// only for the main module, not integration tests
#![forbid(clippy::expect_used)]

pub mod decode;
pub mod elf;
pub mod instr;
pub mod machine;
pub mod uint;
