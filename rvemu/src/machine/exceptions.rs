// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Exceptions.

use super::Reg;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExceptionCode {
    // instructions
    InstrMisaligned,
    InstrAccessFault,
    InstrIllegal,

    // breakpoint
    Breakpoint,

    // load/store
    LoadMisaligned,
    LoadAccessFault,
    StoreAmoMisaligned,
    StoreAmoAccessFault,

    // ecall
    EcallUMode,
}

impl ExceptionCode {
    pub const fn code(self) -> u8 {
        match self {
            Self::InstrMisaligned => 0,
            Self::InstrAccessFault => 1,
            Self::InstrIllegal => 2,
            Self::Breakpoint => 3,
            Self::LoadMisaligned => 4,
            Self::LoadAccessFault => 5,
            Self::StoreAmoMisaligned => 6,
            Self::StoreAmoAccessFault => 7,
            Self::EcallUMode => 8,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Exception {
    pub code: ExceptionCode,
    pub tval: Reg,
}
