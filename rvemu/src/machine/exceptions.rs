// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Exceptions.

use std::fmt::Display;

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

impl Display for ExceptionCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InstrMisaligned => write!(f, "instruction misaligned (code 0)"),
            Self::InstrAccessFault => write!(f, "instruction access fault (code 1)"),
            Self::InstrIllegal => write!(f, "illegal instruction (code 2)"),
            Self::Breakpoint => write!(f, "breakpoint (code 3)"),
            Self::LoadMisaligned => write!(f, "load misaligned (code 4)"),
            Self::LoadAccessFault => write!(f, "load access fault (code 5)"),
            Self::StoreAmoMisaligned => write!(f, "store/AMO misaligned (code 6)"),
            Self::StoreAmoAccessFault => write!(f, "store/AMO access fault (code 7)"),
            Self::EcallUMode => write!(f, "U-mode ecall (code 8)"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Exception {
    pub code: ExceptionCode,
    pub tval: Reg,
}
