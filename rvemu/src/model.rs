// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Abstract representation of RV64IM instructions and decode results.

use std::fmt::Display;

use crate::util::FitIntoU8;

/// A register number, in [0, 31], i.e. with its top 3 bits clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reg(u8);

impl Reg {
    /// Creates a new [`Reg`] by masking `value` to only its low 5 bits.
    pub fn masked(value: u32) -> Self {
        Self((value & 0b0001_1111).fit_into_u8())
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

impl Display for Reg {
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
    pub fn masked(value: u32) -> Self {
        Self((value & 0b0011_1111).fit_into_u8())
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
    pub fn masked(value: u32) -> Self {
        Self((value & 0b0001_1111).fit_into_u8())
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
/// equal to neither `0000` nor `1000` is normalized to `0000`, and `fm=1000` with `pred`/`succ` not
/// equal to `0011` (i.e. `rw`) is normalized to `fm=0000`. That behavior is mandated by the spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fence {
    fm: u8,
    pred: u8,
    succ: u8,
}

impl Fence {
    /// Creates a new [`Fence`] by treating bytes 2 (`0xf00`), 1 (`0xf0`), and 0 (`0xf`) of `packed`
    /// respectively as `fm`/`pred`/`succ`, and normalizing `fm` as described in the type-level
    /// docs.
    pub fn unpacked_normalized(packed: u32) -> Self {
        let mut fm = ((packed & 0b1111_0000_0000) >> 8).fit_into_u8();
        let pred = ((packed & 0b1111_0000) >> 4).fit_into_u8();
        let succ = (packed & 0b1111).fit_into_u8();

        if (fm != 0b0000 && fm != 0b1000) || (fm == 0b1000 && (pred != 0b0011 || succ != 0b0011)) {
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
    Lui { rd: Reg, imm: Imm },
    Auipc { rd: Reg, imm: Imm },
    Jal { rd: Reg, imm: Imm },
    Jalr { rd: Reg, rs1: Reg, imm: Imm },
    Beq { rs1: Reg, rs2: Reg, imm: Imm },
    Bne { rs1: Reg, rs2: Reg, imm: Imm },
    Blt { rs1: Reg, rs2: Reg, imm: Imm },
    Bge { rs1: Reg, rs2: Reg, imm: Imm },
    Bltu { rs1: Reg, rs2: Reg, imm: Imm },
    Bgeu { rs1: Reg, rs2: Reg, imm: Imm },
    Lb { rd: Reg, rs1: Reg, imm: Imm },
    Lh { rd: Reg, rs1: Reg, imm: Imm },
    Lw { rd: Reg, rs1: Reg, imm: Imm },
    Ld { rd: Reg, rs1: Reg, imm: Imm },
    Lbu { rd: Reg, rs1: Reg, imm: Imm },
    Lhu { rd: Reg, rs1: Reg, imm: Imm },
    Lwu { rd: Reg, rs1: Reg, imm: Imm },
    Sb { rs1: Reg, rs2: Reg, imm: Imm },
    Sh { rs1: Reg, rs2: Reg, imm: Imm },
    Sw { rs1: Reg, rs2: Reg, imm: Imm },
    Sd { rs1: Reg, rs2: Reg, imm: Imm },
    Addi { rd: Reg, rs1: Reg, imm: Imm },
    Addiw { rd: Reg, rs1: Reg, imm: Imm },
    Slti { rd: Reg, rs1: Reg, imm: Imm },
    Sltiu { rd: Reg, rs1: Reg, imm: Imm },
    Xori { rd: Reg, rs1: Reg, imm: Imm },
    Ori { rd: Reg, rs1: Reg, imm: Imm },
    Andi { rd: Reg, rs1: Reg, imm: Imm },
    Slli { rd: Reg, rs1: Reg, shamt: Shamt6 },
    Slliw { rd: Reg, rs1: Reg, shamt: Shamt5 },
    Srli { rd: Reg, rs1: Reg, shamt: Shamt6 },
    Srliw { rd: Reg, rs1: Reg, shamt: Shamt5 },
    Srai { rd: Reg, rs1: Reg, shamt: Shamt6 },
    Sraiw { rd: Reg, rs1: Reg, shamt: Shamt5 },
    Add { rd: Reg, rs1: Reg, rs2: Reg },
    Addw { rd: Reg, rs1: Reg, rs2: Reg },
    Sub { rd: Reg, rs1: Reg, rs2: Reg },
    Subw { rd: Reg, rs1: Reg, rs2: Reg },
    Sll { rd: Reg, rs1: Reg, rs2: Reg },
    Sllw { rd: Reg, rs1: Reg, rs2: Reg },
    Slt { rd: Reg, rs1: Reg, rs2: Reg },
    Sltu { rd: Reg, rs1: Reg, rs2: Reg },
    Xor { rd: Reg, rs1: Reg, rs2: Reg },
    Srl { rd: Reg, rs1: Reg, rs2: Reg },
    Srlw { rd: Reg, rs1: Reg, rs2: Reg },
    Sra { rd: Reg, rs1: Reg, rs2: Reg },
    Sraw { rd: Reg, rs1: Reg, rs2: Reg },
    Or { rd: Reg, rs1: Reg, rs2: Reg },
    And { rd: Reg, rs1: Reg, rs2: Reg },
    Fence { fence: Fence },
    // FENCE.TSO and PAUSE are just special FENCEs, leave them out
    Ecall,
    Ebreak,

    // ---
    // m extension
    Mul { rd: Reg, rs1: Reg, rs2: Reg },
    Mulh { rd: Reg, rs1: Reg, rs2: Reg },
    Mulw { rd: Reg, rs1: Reg, rs2: Reg },
    Mulhsu { rd: Reg, rs1: Reg, rs2: Reg },
    Mulhu { rd: Reg, rs1: Reg, rs2: Reg },
    Div { rd: Reg, rs1: Reg, rs2: Reg },
    Divw { rd: Reg, rs1: Reg, rs2: Reg },
    Divu { rd: Reg, rs1: Reg, rs2: Reg },
    Divuw { rd: Reg, rs1: Reg, rs2: Reg },
    Rem { rd: Reg, rs1: Reg, rs2: Reg },
    Remw { rd: Reg, rs1: Reg, rs2: Reg },
    Remu { rd: Reg, rs1: Reg, rs2: Reg },
    Remuw { rd: Reg, rs1: Reg, rs2: Reg },
}
