// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Abstract representation of RV64IM instructions.

use std::fmt::Display;

use crate::uint::fit::FitFrom;
use crate::uint::trunc::TruncInto;

/// A register number, in [0, 31], i.e. with its top 3 bits clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegNo(u8);

impl RegNo {
    /// Creates a new [`RegNo`] if `value` is in [0, 31].
    pub fn new(value: u8) -> Option<Self> {
        (value < 32).then_some(Self(value))
    }

    /// Creates a new [`RegNo`] by masking `value` to only its low 5 bits.
    pub fn masked<T: TruncInto<u8>>(value: T) -> Self {
        Self(value.trunc_into() & 0b0001_1111)
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

impl Display for RegNo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "x{}", self.0)
    }
}

/// A normalized immediate. "Normalized" here means branch/`jal` offsets are already in bytes (bit 0
/// restored), the U-type immediate is already lshifted 12, and the value is stored already
/// sign-extended to [`i32`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Imm(i32);

impl Imm {
    pub const fn new(value: i32) -> Self {
        Self(value)
    }

    pub const fn get(self) -> i32 {
        self.0
    }
}

impl Display for Imm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0 < 0 {
            write!(f, "-{:#x}", self.0.unsigned_abs())
        } else {
            write!(f, "{:#x}", self.0)
        }
    }
}

/// An `slli`/`srli`/`srai` shift amount, in [0, 63], i.e. with its top 2 bits clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shamt6(u8);

impl Shamt6 {
    /// Creates a new [`Shamt6`] by masking `value` to only its low 6 bits.
    pub fn masked<T: TruncInto<u8>>(value: T) -> Self {
        Self(value.trunc_into() & 0b0011_1111)
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

impl Display for Shamt6 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

/// An `slliw`/`srliw`/`sraiw` shift amount, in [0, 31], i.e. with its top 3 bits clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shamt5(u8);

impl Shamt5 {
    /// Creates a new [`Shamt5`] by masking `value` to only its low 5 bits.
    pub fn masked<T: TruncInto<u8>>(value: T) -> Self {
        Self(value.trunc_into() & 0b0001_1111)
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

impl Display for Shamt5 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

/// A normalized `fence` immediate, consisting of `fm`/`pred`/`succ`. "Normalized" here means `fm`
/// is set to `0000` unless it's equal to `1000` and `pred`/`succ` are both equal to `0011` (i.e.
/// `rw`). That behavior is mandated by the spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fence {
    fm: u8,
    pred: u8,
    succ: u8,
}

impl Fence {
    /// Creates a new [`Fence`] by treating bits [11:8], [7:4], and [3:0] of `packed` respectively
    /// as `fm`/`pred`/`succ`, and normalizing `fm` as described in the type-level docs.
    pub fn unpacked_normalized(packed: u32) -> Self {
        let mut fm = u8::fit_from((packed & 0xf00) >> 8);
        let pred = u8::fit_from((packed & 0xf0) >> 4);
        let succ = u8::fit_from(packed & 0xf);

        if !(fm == 0b1000 && pred == 0b0011 && succ == 0b0011) {
            fm = 0b0000;
        }

        Self { fm, pred, succ }
    }

    pub const fn fm(self) -> u8 {
        self.fm
    }

    pub const fn pred(self) -> u8 {
        self.pred
    }

    pub const fn succ(self) -> u8 {
        self.succ
    }
}

/// A particular instruction from the RV64IM instruction set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instr {
    // ---
    // base rv64i
    Lui {
        rd: RegNo,
        imm: Imm,
    },
    Auipc {
        rd: RegNo,
        imm: Imm,
    },
    Jal {
        rd: RegNo,
        imm: Imm,
    },
    Jalr {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Beq {
        rs1: RegNo,
        rs2: RegNo,
        imm: Imm,
    },
    Bne {
        rs1: RegNo,
        rs2: RegNo,
        imm: Imm,
    },
    Blt {
        rs1: RegNo,
        rs2: RegNo,
        imm: Imm,
    },
    Bge {
        rs1: RegNo,
        rs2: RegNo,
        imm: Imm,
    },
    Bltu {
        rs1: RegNo,
        rs2: RegNo,
        imm: Imm,
    },
    Bgeu {
        rs1: RegNo,
        rs2: RegNo,
        imm: Imm,
    },
    Lb {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Lh {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Lw {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Ld {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Lbu {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Lhu {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Lwu {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Sb {
        rs1: RegNo,
        rs2: RegNo,
        imm: Imm,
    },
    Sh {
        rs1: RegNo,
        rs2: RegNo,
        imm: Imm,
    },
    Sw {
        rs1: RegNo,
        rs2: RegNo,
        imm: Imm,
    },
    Sd {
        rs1: RegNo,
        rs2: RegNo,
        imm: Imm,
    },
    Addi {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Addiw {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Slti {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Sltiu {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Xori {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Ori {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Andi {
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    },
    Slli {
        rd: RegNo,
        rs1: RegNo,
        shamt: Shamt6,
    },
    Slliw {
        rd: RegNo,
        rs1: RegNo,
        shamt: Shamt5,
    },
    Srli {
        rd: RegNo,
        rs1: RegNo,
        shamt: Shamt6,
    },
    Srliw {
        rd: RegNo,
        rs1: RegNo,
        shamt: Shamt5,
    },
    Srai {
        rd: RegNo,
        rs1: RegNo,
        shamt: Shamt6,
    },
    Sraiw {
        rd: RegNo,
        rs1: RegNo,
        shamt: Shamt5,
    },
    Add {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Addw {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Sub {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Subw {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Sll {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Sllw {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Slt {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Sltu {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Xor {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Srl {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Srlw {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Sra {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Sraw {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Or {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    And {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Fence {
        fence: Fence,
    },
    // FENCE.TSO and PAUSE are just special FENCEs, leave them out
    Ecall,
    Ebreak,

    // ---
    // m extension
    Mul {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Mulh {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Mulw {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Mulhsu {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Mulhu {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Div {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Divw {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Divu {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Divuw {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Rem {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Remw {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Remu {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
    Remuw {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
    },
}
