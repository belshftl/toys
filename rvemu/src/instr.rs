// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Abstract representation of RV64IMAC instructions.

use std::fmt::Display;

use crate::uint::fit::FitFrom;
use crate::uint::trunc::TruncInto;

/// A register number, in [0, 31], i.e. with its top 3 bits clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegNo(u8);

macro_rules! define_x_consts {
    ($($n:expr),*) => {
        pastey::paste! {
            $(
                pub const [<X $n>]: Self = Self($n);
            )*
        }
    };
}

impl RegNo {
    define_x_consts!(
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31
    );

    /// Creates a new [`RegNo`] if `value` is in [0, 31].
    pub const fn new(value: u8) -> Option<Self> {
        if value < 32 { Some(Self(value)) } else { None }
    }

    /// Creates a new [`RegNo`] by masking `value` to only its low 5 bits.
    pub fn masked<T: TruncInto<u8>>(value: T) -> Self {
        Self(value.trunc_into() & 0b0001_1111)
    }

    /// Creates a new [`RegNo`] by masking `value` to only its low 3 bits and interpreting them as a
    /// short register field from the C extension (e.g. `rs1'`). For example, low bits `010` are
    /// `x10`.
    pub fn masked_short<T: TruncInto<u8>>(value: T) -> Self {
        Self((value.trunc_into() & 0b0000_0111) + 8)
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
/// sign-extended to [`i32`] (for compressed instructions with an unsigned immediate, it is
/// zero-extended).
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

/// An LR/SC/AMO instruction's `aq`/`rl` fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AqRl {
    // bit 1 = aq, bit 0 = rl
    aq_rl: u8,
}

impl AqRl {
    /// Creates a new [`AqRl`] by masking `value` to only its low 2 bits, treating bit 1 as `aq` and
    /// bit 0 as `rl`.
    pub fn masked<T: TruncInto<u8>>(value: T) -> Self {
        Self {
            aq_rl: value.trunc_into() & 0b0000_0011,
        }
    }

    pub const fn aq(self) -> bool {
        self.aq_rl & 0b10 == 0b10
    }

    pub const fn rl(self) -> bool {
        self.aq_rl & 0b01 == 0b01
    }
}

impl Display for AqRl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.aq_rl & 0b11 {
            0b00 => Ok(()),
            0b01 => write!(f, ".rl"),
            0b10 => write!(f, ".aq"),
            0b11 => write!(f, ".aqrl"),
            _ => unreachable!(),
        }
    }
}

/// A particular instruction from the RV64IMA instruction set.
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

    // ---
    // a extension
    LrW {
        rd: RegNo,
        rs1: RegNo,
        aq_rl: AqRl,
    },
    ScW {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmoswapW {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmoaddW {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmoxorW {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmoandW {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmoorW {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmominW {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmomaxW {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmominuW {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmomaxuW {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    LrD {
        rd: RegNo,
        rs1: RegNo,
        aq_rl: AqRl,
    },
    ScD {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmoswapD {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmoaddD {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmoxorD {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmoandD {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmoorD {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmominD {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmomaxD {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmominuD {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
    AmomaxuD {
        rd: RegNo,
        rs1: RegNo,
        rs2: RegNo,
        aq_rl: AqRl,
    },
}

/// A particular compressed instruction from the RV64C instruction set (no F/D).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CInstr {
    Addi4spn { rd: RegNo, imm: Imm },
    Lw { rd: RegNo, rs1: RegNo, imm: Imm },
    Ld { rd: RegNo, rs1: RegNo, imm: Imm },
    Sw { rs1: RegNo, rs2: RegNo, imm: Imm },
    Sd { rs1: RegNo, rs2: RegNo, imm: Imm },
    Nop { imm: Imm },
    Addi { rd_rs1: RegNo, imm: Imm },
    Addiw { rd_rs1: RegNo, imm: Imm },
    Li { rd: RegNo, imm: Imm },
    Addi16sp { imm: Imm },
    Lui { rd: RegNo, imm: Imm },
    Srli { rd_rs1: RegNo, shamt: Shamt6 },
    Srai { rd_rs1: RegNo, shamt: Shamt6 },
    Andi { rd_rs1: RegNo, imm: Imm },
    Sub { rd_rs1: RegNo, rs2: RegNo },
    Xor { rd_rs1: RegNo, rs2: RegNo },
    Or { rd_rs1: RegNo, rs2: RegNo },
    And { rd_rs1: RegNo, rs2: RegNo },
    Subw { rd_rs1: RegNo, rs2: RegNo },
    Addw { rd_rs1: RegNo, rs2: RegNo },
    J { imm: Imm },
    Beqz { rs1: RegNo, imm: Imm },
    Bnez { rs1: RegNo, imm: Imm },
    Slli { rd_rs1: RegNo, shamt: Shamt6 },
    Lwsp { rd: RegNo, imm: Imm },
    Ldsp { rd: RegNo, imm: Imm },
    Jr { rs1: RegNo },
    Mv { rd: RegNo, rs2: RegNo },
    Ebreak,
    Jalr { rs1: RegNo },
    Add { rd_rs1: RegNo, rs2: RegNo },
    Swsp { rs2: RegNo, imm: Imm },
    Sdsp { rs2: RegNo, imm: Imm },
}

impl CInstr {
    /// Expands this instruction to its corresponding full-width instruction.
    pub fn expand(self) -> Instr {
        match self {
            CInstr::Addi4spn { rd, imm } => Instr::Addi {
                rd,
                rs1: RegNo::X2,
                imm,
            },
            CInstr::Lw { rd, rs1, imm } => Instr::Lw { rd, rs1, imm },
            CInstr::Ld { rd, rs1, imm } => Instr::Ld { rd, rs1, imm },
            CInstr::Sw { rs1, rs2, imm } => Instr::Sw { rs1, rs2, imm },
            CInstr::Sd { rs1, rs2, imm } => Instr::Sd { rs1, rs2, imm },
            CInstr::Nop { imm } => Instr::Addi {
                rd: RegNo::X0,
                rs1: RegNo::X0,
                imm,
            },
            CInstr::Addi { rd_rs1, imm } => Instr::Addi {
                rd: rd_rs1,
                rs1: rd_rs1,
                imm,
            },
            CInstr::Addiw { rd_rs1, imm } => Instr::Addiw {
                rd: rd_rs1,
                rs1: rd_rs1,
                imm,
            },
            CInstr::Li { rd, imm } => Instr::Addi {
                rd,
                rs1: RegNo::X0,
                imm,
            },
            CInstr::Addi16sp { imm } => Instr::Addi {
                rd: RegNo::X2,
                rs1: RegNo::X2,
                imm,
            },
            CInstr::Lui { rd, imm } => Instr::Lui { rd, imm },
            CInstr::Srli { rd_rs1, shamt } => Instr::Srli {
                rd: rd_rs1,
                rs1: rd_rs1,
                shamt,
            },
            CInstr::Srai { rd_rs1, shamt } => Instr::Srai {
                rd: rd_rs1,
                rs1: rd_rs1,
                shamt,
            },
            CInstr::Andi { rd_rs1, imm } => Instr::Andi {
                rd: rd_rs1,
                rs1: rd_rs1,
                imm,
            },
            CInstr::Sub { rd_rs1, rs2 } => Instr::Sub {
                rd: rd_rs1,
                rs1: rd_rs1,
                rs2,
            },
            CInstr::Xor { rd_rs1, rs2 } => Instr::Xor {
                rd: rd_rs1,
                rs1: rd_rs1,
                rs2,
            },
            CInstr::Or { rd_rs1, rs2 } => Instr::Or {
                rd: rd_rs1,
                rs1: rd_rs1,
                rs2,
            },
            CInstr::And { rd_rs1, rs2 } => Instr::And {
                rd: rd_rs1,
                rs1: rd_rs1,
                rs2,
            },
            CInstr::Subw { rd_rs1, rs2 } => Instr::Subw {
                rd: rd_rs1,
                rs1: rd_rs1,
                rs2,
            },
            CInstr::Addw { rd_rs1, rs2 } => Instr::Addw {
                rd: rd_rs1,
                rs1: rd_rs1,
                rs2,
            },
            CInstr::J { imm } => Instr::Jal { rd: RegNo::X0, imm },
            CInstr::Beqz { rs1, imm } => Instr::Beq {
                rs1,
                rs2: RegNo::X0,
                imm,
            },
            CInstr::Bnez { rs1, imm } => Instr::Bne {
                rs1,
                rs2: RegNo::X0,
                imm,
            },
            CInstr::Slli { rd_rs1, shamt } => Instr::Slli {
                rd: rd_rs1,
                rs1: rd_rs1,
                shamt,
            },
            CInstr::Lwsp { rd, imm } => Instr::Lw {
                rd,
                rs1: RegNo::X2,
                imm,
            },
            CInstr::Ldsp { rd, imm } => Instr::Ld {
                rd,
                rs1: RegNo::X2,
                imm,
            },
            CInstr::Jr { rs1 } => Instr::Jalr {
                rd: RegNo::X0,
                rs1,
                imm: Imm::new(0),
            },
            CInstr::Mv { rd, rs2 } => Instr::Add {
                rd,
                rs1: RegNo::X0,
                rs2,
            },
            CInstr::Ebreak => Instr::Ebreak,
            CInstr::Jalr { rs1 } => Instr::Jalr {
                rd: RegNo::X1,
                rs1,
                imm: Imm::new(0),
            },
            CInstr::Add { rd_rs1, rs2 } => Instr::Add {
                rd: rd_rs1,
                rs1: rd_rs1,
                rs2,
            },
            CInstr::Swsp { rs2, imm } => Instr::Sw {
                rs1: RegNo::X2,
                rs2,
                imm,
            },
            CInstr::Sdsp { rs2, imm } => Instr::Sd {
                rs1: RegNo::X2,
                rs2,
                imm,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[track_caller]
    fn expands(c: CInstr, expected: Instr) {
        assert_eq!(c.expand(), expected, "{c:?}");
    }

    #[test]
    fn expand() {
        let (rd, rs1, rs2) = (RegNo::X8, RegNo::X9, RegNo::X10);
        let (zero, ra, sp) = (RegNo::X0, RegNo::X1, RegNo::X2);
        let imm = Imm::new(-12);
        let imm0 = Imm::new(0);
        let shamt = Shamt6::masked(33_u32);

        expands(
            CInstr::Addi4spn { rd, imm },
            Instr::Addi { rd, rs1: sp, imm },
        );
        expands(CInstr::Lw { rd, rs1, imm }, Instr::Lw { rd, rs1, imm });
        expands(CInstr::Ld { rd, rs1, imm }, Instr::Ld { rd, rs1, imm });
        expands(CInstr::Sw { rs1, rs2, imm }, Instr::Sw { rs1, rs2, imm });
        expands(CInstr::Sd { rs1, rs2, imm }, Instr::Sd { rs1, rs2, imm });
        expands(
            CInstr::Nop { imm },
            Instr::Addi {
                rd: zero,
                rs1: zero,
                imm,
            },
        );
        expands(
            CInstr::Addi { rd_rs1: rd, imm },
            Instr::Addi { rd, rs1: rd, imm },
        );
        expands(
            CInstr::Addiw { rd_rs1: rd, imm },
            Instr::Addiw { rd, rs1: rd, imm },
        );
        expands(CInstr::Li { rd, imm }, Instr::Addi { rd, rs1: zero, imm });
        expands(
            CInstr::Addi16sp { imm },
            Instr::Addi {
                rd: sp,
                rs1: sp,
                imm,
            },
        );
        expands(CInstr::Lui { rd, imm }, Instr::Lui { rd, imm });
        expands(
            CInstr::Srli { rd_rs1: rd, shamt },
            Instr::Srli { rd, rs1: rd, shamt },
        );
        expands(
            CInstr::Srai { rd_rs1: rd, shamt },
            Instr::Srai { rd, rs1: rd, shamt },
        );
        expands(
            CInstr::Andi { rd_rs1: rd, imm },
            Instr::Andi { rd, rs1: rd, imm },
        );
        expands(
            CInstr::Sub { rd_rs1: rd, rs2 },
            Instr::Sub { rd, rs1: rd, rs2 },
        );
        expands(
            CInstr::Xor { rd_rs1: rd, rs2 },
            Instr::Xor { rd, rs1: rd, rs2 },
        );
        expands(
            CInstr::Or { rd_rs1: rd, rs2 },
            Instr::Or { rd, rs1: rd, rs2 },
        );
        expands(
            CInstr::And { rd_rs1: rd, rs2 },
            Instr::And { rd, rs1: rd, rs2 },
        );
        expands(
            CInstr::Subw { rd_rs1: rd, rs2 },
            Instr::Subw { rd, rs1: rd, rs2 },
        );
        expands(
            CInstr::Addw { rd_rs1: rd, rs2 },
            Instr::Addw { rd, rs1: rd, rs2 },
        );
        expands(CInstr::J { imm }, Instr::Jal { rd: zero, imm });
        expands(
            CInstr::Beqz { rs1, imm },
            Instr::Beq {
                rs1,
                rs2: zero,
                imm,
            },
        );
        expands(
            CInstr::Bnez { rs1, imm },
            Instr::Bne {
                rs1,
                rs2: zero,
                imm,
            },
        );
        expands(
            CInstr::Slli { rd_rs1: rd, shamt },
            Instr::Slli { rd, rs1: rd, shamt },
        );
        expands(CInstr::Lwsp { rd, imm }, Instr::Lw { rd, rs1: sp, imm });
        expands(CInstr::Ldsp { rd, imm }, Instr::Ld { rd, rs1: sp, imm });
        expands(
            CInstr::Jr { rs1 },
            Instr::Jalr {
                rd: zero,
                rs1,
                imm: imm0,
            },
        );
        expands(CInstr::Mv { rd, rs2 }, Instr::Add { rd, rs1: zero, rs2 });
        expands(CInstr::Ebreak, Instr::Ebreak);
        expands(
            CInstr::Jalr { rs1 },
            Instr::Jalr {
                rd: ra,
                rs1,
                imm: imm0,
            },
        );
        expands(
            CInstr::Add { rd_rs1: rd, rs2 },
            Instr::Add { rd, rs1: rd, rs2 },
        );
        expands(CInstr::Swsp { rs2, imm }, Instr::Sw { rs1: sp, rs2, imm });
        expands(CInstr::Sdsp { rs2, imm }, Instr::Sd { rs1: sp, rs2, imm });
    }
}
