// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Abstract representation of RV64IM instructions and decode results.

/// A register number, in [0, 31], i.e. with its top 3 bits clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reg(u8);

impl Reg {
    /// Creates a new [`Reg`] by masking `value` to only its low 5 bits.
    pub fn masked(value: u32) -> Self {
        let Ok(value) = u8::try_from(value & 0b0001_1111) else {
            unreachable!()
        };
        Self(value)
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

/// A normalized immediate. "Normalized" means branch/`jal` offsets are already in bytes (bit 0
/// restored), the U-type immediate is already lshifted 12, and the value is stored already
/// sign-extended to [`i32`]. The sign-extension is unconditional, so things like `fence`'s `fm`
/// also get sign-extended.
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

/// An `slli`/`srli`/`srai` shift amount, in [0, 63], i.e. with its top 2 bits clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shamt6(u8);

impl Shamt6 {
    /// Creates a new [`Shamt6`] by masking `value` to only its low 6 bits.
    pub fn masked(value: u32) -> Self {
        let Ok(value) = u8::try_from(value & 0b0011_1111) else {
            unreachable!()
        };
        Self(value)
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

/// An `slliw`/`srliw`/`sraiw` shift amount, in [0, 31], i.e. with its top 3 bits clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shamt5(u8);

impl Shamt5 {
    /// Creates a new [`Shamt5`] by masking `value` to only its low 5 bits.
    pub fn masked(value: u32) -> Self {
        let Ok(value) = u8::try_from(value & 0b0001_1111) else {
            unreachable!()
        };
        Self(value)
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Byte length of an instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Len {
    Four = 4,
}

impl From<Len> for usize {
    fn from(value: Len) -> Self {
        match value {
            Len::Four => 4,
        }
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
    Fence { imm: Imm }, // rd and rs1 are to be ignored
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

/// A successfully decoded instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decoded {
    pub len: Len,
    pub instr: Instr,
    pub raw: u32,
}

/// An unsuccessfully decoded instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Illegal {
    pub raw: u32,
}

impl From<u32> for Illegal {
    fn from(value: u32) -> Self {
        Self { raw: value }
    }
}

/// An instruction that may or may not have been decoded successfully.
pub type DecodeResult = Result<Decoded, Illegal>;
