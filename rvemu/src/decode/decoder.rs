// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Decoder.

use crate::instr::{AqRl, CInstr, Fence, Imm, Instr, RegNo, Shamt5, Shamt6};
use crate::uint::fit::FitFrom;

// ----------------------------------------------------------------------------
// extractor functions (len 4)
fn rd(word: u32) -> RegNo {
    RegNo::masked(word >> 7)
}

fn funct3(word: u32) -> u8 {
    u8::fit_from((word >> 12) & 0b0000_0111)
}

fn rs1(word: u32) -> RegNo {
    RegNo::masked(word >> 15)
}

fn rs2(word: u32) -> RegNo {
    RegNo::masked(word >> 20)
}

fn funct5(word: u32) -> u8 {
    u8::fit_from(word >> 27)
}

fn funct6(word: u32) -> u8 {
    u8::fit_from(word >> 26)
}

fn funct7(word: u32) -> u8 {
    u8::fit_from(word >> 25)
}

fn imm_i(word: u32) -> Imm {
    Imm::new(word.cast_signed() >> 20)
}

fn imm_s(word: u32) -> Imm {
    let imm_val = ((word & 0xfe00_0000).cast_signed() >> 20) // imm[11:5]
        | ((word.cast_signed() & 0xf80) >> 7)                // imm[4:0]
        ;
    Imm::new(imm_val)
}

fn imm_b(word: u32) -> Imm {
    let sw = word.cast_signed();
    let imm_val = ((word & 0x8000_0000).cast_signed() >> 19) // imm[12]
        | ((sw & 0x80) << 4)                                 // imm[11]
        | ((sw & 0x7e00_0000) >> 20)                         // imm[10:5]
        | ((sw & 0xf00) >> 7)                                // imm[4:1]
        ;
    Imm::new(imm_val)
}

fn imm_u(word: u32) -> Imm {
    Imm::new((word & 0xffff_f000).cast_signed())
}

fn imm_j(word: u32) -> Imm {
    let sw = word.cast_signed();
    let imm_val = ((word & 0x8000_0000).cast_signed() >> 11) // imm[20]
        | (sw & 0x000f_f000)                                 // imm[19:12]
        | ((sw & 0x0010_0000) >> 9)                          // imm[11]
        | ((sw & 0x7fe0_0000) >> 20)                         // imm[10:1]
        ;
    Imm::new(imm_val)
}

fn shamt6(word: u32) -> Shamt6 {
    Shamt6::masked(word >> 20)
}

fn shamt5(word: u32) -> Shamt5 {
    Shamt5::masked(word >> 20)
}

fn fence(word: u32) -> Fence {
    Fence::unpacked_normalized(word >> 20)
}

fn aq_rl(word: u32) -> AqRl {
    AqRl::masked(word >> 25)
}

// ----------------------------------------------------------------------------
// particular opcodes (len 4)
fn decode_load(word: u32) -> Option<Instr> {
    let rd = rd(word);
    let rs1 = rs1(word);
    let imm = imm_i(word);
    match funct3(word) {
        0b000 => Some(Instr::Lb { rd, rs1, imm }),
        0b001 => Some(Instr::Lh { rd, rs1, imm }),
        0b010 => Some(Instr::Lw { rd, rs1, imm }),
        0b011 => Some(Instr::Ld { rd, rs1, imm }),
        0b100 => Some(Instr::Lbu { rd, rs1, imm }),
        0b101 => Some(Instr::Lhu { rd, rs1, imm }),
        0b110 => Some(Instr::Lwu { rd, rs1, imm }),
        0b111 => None,
        _ => unreachable!(),
    }
}

fn decode_misc_mem(word: u32) -> Option<Instr> {
    let fence = fence(word);
    match funct3(word) {
        0b000 => Some(Instr::Fence { fence }),
        0b001..=0b111 => None,
        _ => unreachable!(),
    }
}

fn decode_op_imm(word: u32) -> Option<Instr> {
    let rd = rd(word);
    let rs1 = rs1(word);
    let imm = imm_i(word);
    match funct3(word) {
        0b000 => Some(Instr::Addi { rd, rs1, imm }),
        0b001 => {
            let shamt = shamt6(word);
            match funct6(word) {
                0b00_0000 => Some(Instr::Slli { rd, rs1, shamt }),
                0b00_0001..=0b11_1111 => None,
                _ => unreachable!(),
            }
        }
        0b010 => Some(Instr::Slti { rd, rs1, imm }),
        0b011 => Some(Instr::Sltiu { rd, rs1, imm }),
        0b100 => Some(Instr::Xori { rd, rs1, imm }),
        0b101 => {
            let shamt = shamt6(word);
            match funct6(word) {
                0b00_0000 => Some(Instr::Srli { rd, rs1, shamt }),
                0b01_0000 => Some(Instr::Srai { rd, rs1, shamt }),
                0b00_0001..=0b00_1111 | 0b01_0001..=0b11_1111 => None,
                _ => unreachable!(),
            }
        }
        0b110 => Some(Instr::Ori { rd, rs1, imm }),
        0b111 => Some(Instr::Andi { rd, rs1, imm }),
        _ => unreachable!(),
    }
}

fn decode_auipc(word: u32) -> Instr {
    let rd = rd(word);
    let imm = imm_u(word);
    Instr::Auipc { rd, imm }
}

fn decode_op_imm_32(word: u32) -> Option<Instr> {
    let rd = rd(word);
    let rs1 = rs1(word);
    match funct3(word) {
        0b000 => {
            let imm = imm_i(word);
            Some(Instr::Addiw { rd, rs1, imm })
        }
        0b001 => {
            let shamt = shamt5(word);
            match funct7(word) {
                0b000_0000 => Some(Instr::Slliw { rd, rs1, shamt }),
                0b000_0001..=0b111_1111 => None,
                _ => unreachable!(),
            }
        }
        0b101 => {
            let shamt = shamt5(word);
            match funct7(word) {
                0b000_0000 => Some(Instr::Srliw { rd, rs1, shamt }),
                0b010_0000 => Some(Instr::Sraiw { rd, rs1, shamt }),
                0b000_0001..=0b001_1111 | 0b010_0001..=0b111_1111 => None,
                _ => unreachable!(),
            }
        }
        0b010 | 0b011 | 0b100 | 0b110 | 0b111 => None,
        _ => unreachable!(),
    }
}

fn decode_store(word: u32) -> Option<Instr> {
    let rs1 = rs1(word);
    let rs2 = rs2(word);
    let imm = imm_s(word);
    match funct3(word) {
        0b000 => Some(Instr::Sb { rs1, rs2, imm }),
        0b001 => Some(Instr::Sh { rs1, rs2, imm }),
        0b010 => Some(Instr::Sw { rs1, rs2, imm }),
        0b011 => Some(Instr::Sd { rs1, rs2, imm }),
        0b100..=0b111 => None,
        _ => unreachable!(),
    }
}

fn decode_amo(word: u32) -> Option<Instr> {
    let rd = rd(word);
    let rs1 = rs1(word);
    let rs2 = rs2(word);
    let aq_rl = aq_rl(word);
    match funct3(word) {
        0b010 => match funct5(word) {
            0b00010 => (rs2 == RegNo::X0).then_some(Instr::LrW { rd, rs1, aq_rl }),
            0b00011 => Some(Instr::ScW {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b00001 => Some(Instr::AmoswapW {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b00000 => Some(Instr::AmoaddW {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b00100 => Some(Instr::AmoxorW {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b01100 => Some(Instr::AmoandW {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b01000 => Some(Instr::AmoorW {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b10000 => Some(Instr::AmominW {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b10100 => Some(Instr::AmomaxW {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b11000 => Some(Instr::AmominuW {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b11100 => Some(Instr::AmomaxuW {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b00101..=0b00111
            | 0b01001..=0b01011
            | 0b01101..=0b01111
            | 0b10001..=0b10011
            | 0b10101..=0b10111
            | 0b11001..=0b11011
            | 0b11101..=0b11111 => None,
            _ => unreachable!(),
        },
        0b011 => match funct5(word) {
            0b00010 => (rs2 == RegNo::X0).then_some(Instr::LrD { rd, rs1, aq_rl }),
            0b00011 => Some(Instr::ScD {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b00001 => Some(Instr::AmoswapD {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b00000 => Some(Instr::AmoaddD {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b00100 => Some(Instr::AmoxorD {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b01100 => Some(Instr::AmoandD {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b01000 => Some(Instr::AmoorD {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b10000 => Some(Instr::AmominD {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b10100 => Some(Instr::AmomaxD {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b11000 => Some(Instr::AmominuD {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b11100 => Some(Instr::AmomaxuD {
                rd,
                rs1,
                rs2,
                aq_rl,
            }),
            0b00101..=0b00111
            | 0b01001..=0b01011
            | 0b01101..=0b01111
            | 0b10001..=0b10011
            | 0b10101..=0b10111
            | 0b11001..=0b11011
            | 0b11101..=0b11111 => None,
            _ => unreachable!(),
        },
        0b000 | 0b001 | 0b100..=0b111 => None,
        _ => unreachable!(),
    }
}

fn decode_op(word: u32) -> Option<Instr> {
    let rd = rd(word);
    let rs1 = rs1(word);
    let rs2 = rs2(word);
    match funct3(word) {
        0b000 => match funct7(word) {
            0b000_0000 => Some(Instr::Add { rd, rs1, rs2 }),
            0b000_0001 => Some(Instr::Mul { rd, rs1, rs2 }),
            0b010_0000 => Some(Instr::Sub { rd, rs1, rs2 }),
            0b000_0010..=0b001_1111 | 0b010_0001..=0b111_1111 => None,
            _ => unreachable!(),
        },
        0b001 => match funct7(word) {
            0b000_0000 => Some(Instr::Sll { rd, rs1, rs2 }),
            0b000_0001 => Some(Instr::Mulh { rd, rs1, rs2 }),
            0b000_0010..=0b111_1111 => None,
            _ => unreachable!(),
        },
        0b010 => match funct7(word) {
            0b000_0000 => Some(Instr::Slt { rd, rs1, rs2 }),
            0b000_0001 => Some(Instr::Mulhsu { rd, rs1, rs2 }),
            0b000_0010..=0b111_1111 => None,
            _ => unreachable!(),
        },
        0b011 => match funct7(word) {
            0b000_0000 => Some(Instr::Sltu { rd, rs1, rs2 }),
            0b000_0001 => Some(Instr::Mulhu { rd, rs1, rs2 }),
            0b000_0010..=0b111_1111 => None,
            _ => unreachable!(),
        },
        0b100 => match funct7(word) {
            0b000_0000 => Some(Instr::Xor { rd, rs1, rs2 }),
            0b000_0001 => Some(Instr::Div { rd, rs1, rs2 }),
            0b000_0010..=0b111_1111 => None,
            _ => unreachable!(),
        },
        0b101 => match funct7(word) {
            0b000_0000 => Some(Instr::Srl { rd, rs1, rs2 }),
            0b000_0001 => Some(Instr::Divu { rd, rs1, rs2 }),
            0b010_0000 => Some(Instr::Sra { rd, rs1, rs2 }),
            0b000_0010..=0b001_1111 | 0b010_0001..=0b111_1111 => None,
            _ => unreachable!(),
        },
        0b110 => match funct7(word) {
            0b000_0000 => Some(Instr::Or { rd, rs1, rs2 }),
            0b000_0001 => Some(Instr::Rem { rd, rs1, rs2 }),
            0b000_0010..=0b111_1111 => None,
            _ => unreachable!(),
        },
        0b111 => match funct7(word) {
            0b000_0000 => Some(Instr::And { rd, rs1, rs2 }),
            0b000_0001 => Some(Instr::Remu { rd, rs1, rs2 }),
            0b000_0010..=0b111_1111 => None,
            _ => unreachable!(),
        },
        _ => unreachable!(),
    }
}

fn decode_lui(word: u32) -> Instr {
    let rd = rd(word);
    let imm = imm_u(word);
    Instr::Lui { rd, imm }
}

fn decode_op_32(word: u32) -> Option<Instr> {
    let rd = rd(word);
    let rs1 = rs1(word);
    let rs2 = rs2(word);
    match funct3(word) {
        0b000 => match funct7(word) {
            0b000_0000 => Some(Instr::Addw { rd, rs1, rs2 }),
            0b000_0001 => Some(Instr::Mulw { rd, rs1, rs2 }),
            0b010_0000 => Some(Instr::Subw { rd, rs1, rs2 }),
            0b000_0010..=0b001_1111 | 0b010_0001..=0b111_1111 => None,
            _ => unreachable!(),
        },
        0b001 => match funct7(word) {
            0b000_0000 => Some(Instr::Sllw { rd, rs1, rs2 }),
            0b000_0001..=0b111_1111 => None,
            _ => unreachable!(),
        },
        0b100 => match funct7(word) {
            0b000_0001 => Some(Instr::Divw { rd, rs1, rs2 }),
            0b000_0000..=0b111_1111 => None,
            _ => unreachable!(),
        },
        0b101 => match funct7(word) {
            0b000_0000 => Some(Instr::Srlw { rd, rs1, rs2 }),
            0b000_0001 => Some(Instr::Divuw { rd, rs1, rs2 }),
            0b010_0000 => Some(Instr::Sraw { rd, rs1, rs2 }),
            0b000_0010..=0b001_1111 | 0b010_0001..=0b111_1111 => None,
            _ => unreachable!(),
        },
        0b110 => match funct7(word) {
            0b000_0001 => Some(Instr::Remw { rd, rs1, rs2 }),
            0b000_0000..=0b111_1111 => None,
            _ => unreachable!(),
        },
        0b111 => match funct7(word) {
            0b000_0001 => Some(Instr::Remuw { rd, rs1, rs2 }),
            0b000_0000..=0b111_1111 => None,
            _ => unreachable!(),
        },
        0b010 | 0b011 => None,
        _ => unreachable!(),
    }
}

fn decode_branch(word: u32) -> Option<Instr> {
    let rs1 = rs1(word);
    let rs2 = rs2(word);
    let imm = imm_b(word);
    match funct3(word) {
        0b000 => Some(Instr::Beq { rs1, rs2, imm }),
        0b001 => Some(Instr::Bne { rs1, rs2, imm }),
        0b100 => Some(Instr::Blt { rs1, rs2, imm }),
        0b101 => Some(Instr::Bge { rs1, rs2, imm }),
        0b110 => Some(Instr::Bltu { rs1, rs2, imm }),
        0b111 => Some(Instr::Bgeu { rs1, rs2, imm }),
        0b010 | 0b011 => None,
        _ => unreachable!(),
    }
}

fn decode_jalr(word: u32) -> Option<Instr> {
    let rd = rd(word);
    let rs1 = rs1(word);
    let imm = imm_i(word);
    match funct3(word) {
        0b000 => Some(Instr::Jalr { rd, rs1, imm }),
        0b001..=0b111 => None,
        _ => unreachable!(),
    }
}

fn decode_jal(word: u32) -> Instr {
    let rd = rd(word);
    let imm = imm_j(word);
    Instr::Jal { rd, imm }
}

fn decode_system(word: u32) -> Option<Instr> {
    if rd(word) != RegNo::X0 || funct3(word) != 0 || rs1(word) != RegNo::X0 {
        return None;
    }
    match imm_i(word).get() {
        0 => Some(Instr::Ecall),
        1 => Some(Instr::Ebreak),
        _ => None,
    }
}

// ----------------------------------------------------------------------------
// len 4 decode

/// Decodes an instruction word of length 4 (low bits `11`). Returns `None` for an
/// illegal/custom/reserved instruction, an instruction not in RV64IMA, or an instruction of a
/// length other than `11`.
pub fn decode_len4(word: u32) -> Option<Instr> {
    if word & 0b11 != 0b11 {
        return None;
    }

    match (word & 0b0111_1100) >> 2 {
        0b00_000 => decode_load(word),
        0b00_011 => decode_misc_mem(word),
        0b00_100 => decode_op_imm(word),
        0b00_101 => Some(decode_auipc(word)),
        0b00_110 => decode_op_imm_32(word),
        0b01_000 => decode_store(word),
        0b01_011 => decode_amo(word),
        0b01_100 => decode_op(word),
        0b01_101 => Some(decode_lui(word)),
        0b01_110 => decode_op_32(word),
        0b11_000 => decode_branch(word),
        0b11_001 => decode_jalr(word),
        0b11_011 => Some(decode_jal(word)),
        0b11_100 => decode_system(word),
        _ => None,
    }
}

// ----------------------------------------------------------------------------
// extractor functions (len 2)

/// Bits [15:13].
fn c_funct3(parcel: u16) -> u8 {
    u8::fit_from(parcel >> 13)
}

/// Bits [11:10].
fn c_funct2_cb(parcel: u16) -> u8 {
    u8::fit_from((parcel >> 10) & 0b0000_0011)
}

/// Bits [6:5].
fn c_funct2_ca(parcel: u16) -> u8 {
    u8::fit_from((parcel >> 5) & 0b0000_0011)
}

/// Bit 12.
fn c_funct1_ca_cr(parcel: u16) -> u8 {
    u8::fit_from((parcel >> 12) & 0b0000_0001)
}

fn c_reg_9_7(parcel: u16) -> RegNo {
    RegNo::masked_short(parcel >> 7)
}

fn c_reg_4_2(parcel: u16) -> RegNo {
    RegNo::masked_short(parcel >> 2)
}

fn c_reg_11_7(parcel: u16) -> RegNo {
    RegNo::masked(parcel >> 7)
}

fn c_reg_11_7_ne(parcel: u16, ne: RegNo) -> Option<RegNo> {
    let r = c_reg_11_7(parcel);
    (r != ne).then_some(r)
}

fn c_reg_6_2(parcel: u16) -> RegNo {
    RegNo::masked(parcel >> 2)
}

fn c_reg_6_2_ne(parcel: u16, ne: RegNo) -> Option<RegNo> {
    let r = c_reg_6_2(parcel);
    (r != ne).then_some(r)
}

fn imm_ciw(parcel: u16) -> Option<Imm> {
    // the immediate is zero-extended and must be nonzero
    let imm_val = ((parcel & 0x1800) >> 7) // nzuimm[5:4]
        | ((parcel & 0x0780) >> 1)         // nzuimm[9:6]
        | ((parcel & 0x0040) >> 4)         // nzuimm[2]
        | ((parcel & 0x0020) >> 2)         // nzuimm[3]
        ;
    (imm_val != 0).then_some(Imm::new(i32::from(imm_val)))
}

/// CL-type immediate with the second field treated as `uimm[2|6]`, as for `c.lw`/`c.sw`.
fn imm_cl_lw_sw(parcel: u16) -> Imm {
    // the immediate is zero-extended
    let imm_val = ((parcel & 0x1c00) >> 7) // uimm[5:3]
        | ((parcel & 0x0040) >> 4)         // uimm[2]
        | ((parcel & 0x0020) << 1)         // uimm[6]
        ;
    Imm::new(i32::from(imm_val))
}

/// CL-type immediate with the second field treated as `uimm[7:6]`, as for `c.ld`/`c.sd`.
fn imm_cl_ld_sd(parcel: u16) -> Imm {
    // the immediate is zero-extended
    let imm_val = ((parcel & 0x1c00) >> 7) // uimm[5:3]
        | ((parcel & 0x0060) << 1)         // uimm[7:6]
        ;
    Imm::new(i32::from(imm_val))
}

/// CI-type immediate with the fields treated as `imm[5]` and `imm[4:0]`. Also used for `c.andi`;
/// even though the spec says it's CB, its immediate is laid out like CI.
fn imm_ci(parcel: u16) -> Imm {
    // the immediate is sign-extended
    let sp = parcel.cast_signed();
    let imm_val = (((sp & 0x1000) << 3) >> 10) // imm[5]; pull into sign bit first to sign-extend
        | ((sp & 0x007c) >> 2)                 // imm[4:0]
        ;
    Imm::new(i32::from(imm_val))
}

/// CI-type immediate with the fields treated as `nzimm[9]` and `nzimm[4|6|8:7|5]`.
fn imm_ci_addi16sp(parcel: u16) -> Option<Imm> {
    // the immediate is sign-extended and must be nonzero
    let sp = parcel.cast_signed();
    let imm_val = (((sp & 0x1000) << 3) >> 6) // nzimm[9]; pull into sign bit first to sign-extend
        | ((sp & 0x0040) >> 2)                // nzimm[4]
        | ((sp & 0x0020) << 1)                // nzimm[6]
        | ((sp & 0x0018) << 4)                // nzimm[8:7]
        | ((sp & 0x0004) << 3)                // nzimm[5]
        ;
    (imm_val != 0).then_some(Imm::new(i32::from(imm_val)))
}

/// CI-type immediate with the fields treated as `nzimm[17]` and `nzimm[16:12]`.
fn imm_ci_lui(parcel: u16) -> Option<Imm> {
    // the immediate is sign-extended and must be nonzero
    let sp32 = i32::from(parcel.cast_signed());
    let imm_val = (((sp32 & 0x1000) << 19) >> 14) // nzimm[17]; pull into sign bit first to sign-extend
        | ((sp32 & 0x007c) << 10)                 // nzimm[16:12]
        ;
    (imm_val != 0).then_some(Imm::new(imm_val))
}

/// CI-type immediate with the fields treated as `uimm[5]` and `uimm[4:2|7:6]`.
fn imm_ci_lwsp(parcel: u16) -> Imm {
    // the immediate is zero-extended
    let imm_val = ((parcel & 0x1000) >> 7) // uimm[5]
        | ((parcel & 0x0070) >> 2)         // uimm[4:2]
        | ((parcel & 0x000c) << 4)         // uimm[7:6]
        ;
    Imm::new(i32::from(imm_val))
}

/// CI-type immediate with the fields treated as `uimm[5]` and `uimm[4:3|8:6]`.
fn imm_ci_ldsp(parcel: u16) -> Imm {
    // the immediate is zero-extended
    let imm_val = ((parcel & 0x1000) >> 7) // uimm[5]
        | ((parcel & 0x0060) >> 2)         // uimm[4:3]
        | ((parcel & 0x001c) << 4)         // uimm[8:6]
        ;
    Imm::new(i32::from(imm_val))
}

fn imm_cj(parcel: u16) -> Imm {
    // the immediate is sign-extended
    let sp = parcel.cast_signed();
    let imm_val = (((sp & 0x1000) << 3) >> 4) // imm[11]; pull into sign bit first to sign-extend
        | ((sp & 0x0800) >> 7)                // imm[4]
        | ((sp & 0x0600) >> 1)                // imm[9:8]
        | ((sp & 0x0100) << 2)                // imm[10]
        | ((sp & 0x0080) >> 1)                // imm[6]
        | ((sp & 0x0040) << 1)                // imm[7]
        | ((sp & 0x0038) >> 2)                // imm[3:1]
        | ((sp & 0x0004) << 3)                // imm[5]
        ;
    Imm::new(i32::from(imm_val))
}

/// CB-type immediate with the fields treated as `imm[8|4:3]` and `imm[7:6|2:1|5]`.
fn imm_cb(parcel: u16) -> Imm {
    // the immediate is sign-extended
    let sp = parcel.cast_signed();
    let imm_val = (((sp & 0x1000) << 3) >> 7) // imm[8]; pull into sign bit first to sign-extend
        | ((sp & 0x0c00) >> 7)                // imm[4:3]
        | ((sp & 0x0060) << 1)                // imm[7:6]
        | ((sp & 0x0018) >> 2)                // imm[2:1]
        | ((sp & 0x0004) << 3)                // imm[5]
        ;
    Imm::new(i32::from(imm_val))
}

/// CSS-type immediate with the field treated as `uimm[5:2|7:6]`.
fn imm_css_swsp(parcel: u16) -> Imm {
    // the immediate is zero-extended
    let imm_val = ((parcel & 0x1e00) >> 7) // uimm[5:2]
        | ((parcel & 0x0180) >> 1)         // uimm[7:6]
        ;
    Imm::new(i32::from(imm_val))
}

/// CSS-type immediate with the field treated as `uimm[5:3|8:6]`.
fn imm_css_sdsp(parcel: u16) -> Imm {
    // the immediate is zero-extended
    let imm_val = ((parcel & 0x1c00) >> 7) // uimm[5:3]
        | ((parcel & 0x0380) >> 1)         // uimm[8:6]
        ;
    Imm::new(i32::from(imm_val))
}

fn c_shamt6(parcel: u16) -> Shamt6 {
    let shamt = ((parcel & 0x1000) >> 7) // shamt[5]
        | ((parcel & 0x007c) >> 2)       // shamt[4:0]
        ;
    Shamt6::masked(shamt)
}

// ----------------------------------------------------------------------------
// particular quadrants (len 2)
fn decode_c_q0(parcel: u16) -> Option<CInstr> {
    match c_funct3(parcel) {
        0b000 => imm_ciw(parcel).map(|imm| CInstr::Addi4spn {
            rd: c_reg_4_2(parcel),
            imm,
        }),
        0b010 => Some(CInstr::Lw {
            rd: c_reg_4_2(parcel),
            rs1: c_reg_9_7(parcel),
            imm: imm_cl_lw_sw(parcel),
        }),
        0b011 => Some(CInstr::Ld {
            rd: c_reg_4_2(parcel),
            rs1: c_reg_9_7(parcel),
            imm: imm_cl_ld_sd(parcel),
        }),
        0b110 => Some(CInstr::Sw {
            rs1: c_reg_9_7(parcel),
            rs2: c_reg_4_2(parcel),
            imm: imm_cl_lw_sw(parcel),
        }),
        0b111 => Some(CInstr::Sd {
            rs1: c_reg_9_7(parcel),
            rs2: c_reg_4_2(parcel),
            imm: imm_cl_ld_sd(parcel),
        }),
        0b001 | 0b100 | 0b101 => None, // 001/101 are c.fld/c.fsd, reserved without D
        _ => unreachable!(),
    }
}

fn decode_c_q1(parcel: u16) -> Option<CInstr> {
    match c_funct3(parcel) {
        0b000 => {
            let imm = imm_ci(parcel);
            match c_reg_11_7_ne(parcel, RegNo::X0) {
                Some(rd_rs1) => Some(CInstr::Addi { rd_rs1, imm }),
                None => Some(CInstr::Nop { imm }),
            }
        }
        0b001 => c_reg_11_7_ne(parcel, RegNo::X0).map(|rd_rs1| CInstr::Addiw {
            rd_rs1,
            imm: imm_ci(parcel),
        }),
        0b010 => Some(CInstr::Li {
            rd: c_reg_11_7(parcel),
            imm: imm_ci(parcel),
        }),
        0b011 => match c_reg_11_7_ne(parcel, RegNo::X2) {
            Some(rd) => imm_ci_lui(parcel).map(|imm| CInstr::Lui { rd, imm }),
            None => imm_ci_addi16sp(parcel).map(|imm| CInstr::Addi16sp { imm }),
        },
        0b100 => match c_funct2_cb(parcel) {
            0b00 => Some(CInstr::Srli {
                rd_rs1: c_reg_9_7(parcel),
                shamt: c_shamt6(parcel),
            }),
            0b01 => Some(CInstr::Srai {
                rd_rs1: c_reg_9_7(parcel),
                shamt: c_shamt6(parcel),
            }),
            0b10 => Some(CInstr::Andi {
                rd_rs1: c_reg_9_7(parcel),
                imm: imm_ci(parcel),
            }),
            0b11 => {
                let rd_rs1 = c_reg_9_7(parcel);
                let rs2 = c_reg_4_2(parcel);
                match c_funct1_ca_cr(parcel) {
                    0b0 => match c_funct2_ca(parcel) {
                        0b00 => Some(CInstr::Sub { rd_rs1, rs2 }),
                        0b01 => Some(CInstr::Xor { rd_rs1, rs2 }),
                        0b10 => Some(CInstr::Or { rd_rs1, rs2 }),
                        0b11 => Some(CInstr::And { rd_rs1, rs2 }),
                        _ => unreachable!(),
                    },
                    0b1 => match c_funct2_ca(parcel) {
                        0b00 => Some(CInstr::Subw { rd_rs1, rs2 }),
                        0b01 => Some(CInstr::Addw { rd_rs1, rs2 }),
                        0b10 | 0b11 => None,
                        _ => unreachable!(),
                    },
                    _ => unreachable!(),
                }
            }
            _ => unreachable!(),
        },
        0b101 => Some(CInstr::J {
            imm: imm_cj(parcel),
        }),
        0b110 => Some(CInstr::Beqz {
            rs1: c_reg_9_7(parcel),
            imm: imm_cb(parcel),
        }),
        0b111 => Some(CInstr::Bnez {
            rs1: c_reg_9_7(parcel),
            imm: imm_cb(parcel),
        }),
        _ => unreachable!(),
    }
}

fn decode_c_q2(parcel: u16) -> Option<CInstr> {
    match c_funct3(parcel) {
        0b000 => Some(CInstr::Slli {
            rd_rs1: c_reg_11_7(parcel),
            shamt: c_shamt6(parcel),
        }),
        0b010 => c_reg_11_7_ne(parcel, RegNo::X0).map(|rd| CInstr::Lwsp {
            rd,
            imm: imm_ci_lwsp(parcel),
        }),
        0b011 => c_reg_11_7_ne(parcel, RegNo::X0).map(|rd| CInstr::Ldsp {
            rd,
            imm: imm_ci_ldsp(parcel),
        }),
        0b100 => match c_funct1_ca_cr(parcel) {
            0b0 => match c_reg_6_2_ne(parcel, RegNo::X0) {
                Some(rs2) => Some(CInstr::Mv {
                    rd: c_reg_11_7(parcel),
                    rs2,
                }),
                None => c_reg_11_7_ne(parcel, RegNo::X0).map(|rs1| CInstr::Jr { rs1 }),
            },
            0b1 => match c_reg_6_2_ne(parcel, RegNo::X0) {
                Some(rs2) => Some(CInstr::Add {
                    rd_rs1: c_reg_11_7(parcel),
                    rs2,
                }),
                None => match c_reg_11_7_ne(parcel, RegNo::X0) {
                    Some(rs1) => Some(CInstr::Jalr { rs1 }),
                    None => Some(CInstr::Ebreak),
                },
            },
            _ => unreachable!(),
        },
        0b110 => Some(CInstr::Swsp {
            rs2: c_reg_6_2(parcel),
            imm: imm_css_swsp(parcel),
        }),
        0b111 => Some(CInstr::Sdsp {
            rs2: c_reg_6_2(parcel),
            imm: imm_css_sdsp(parcel),
        }),
        0b001 | 0b101 => None, // c.fldsp/c.fsdsp, reserved without D
        _ => unreachable!(),
    }
}

// ----------------------------------------------------------------------------
// len 2 decode

/// Decodes an instruction parcel of length 2 (low bits `00`, `01`, or `10`). Returns `None` for an
/// illegal/custom/reserved instruction, an instruction not in RV64C, or an instruction of length
/// `11`.
pub fn decode_len2(parcel: u16) -> Option<CInstr> {
    match parcel & 0b11 {
        0b00 => decode_c_q0(parcel),
        0b01 => decode_c_q1(parcel),
        0b10 => decode_c_q2(parcel),
        0b11 => None,
        _ => unreachable!(),
    }
}

// ----------------------------------------------------------------------------
// instruction length

/// Gives the length of an instruction **in 16-bit parcels** based on its first parcel. Returns
/// `None` for the reserved encoding of instructions of 192+ bits.
pub fn instr_len(first: u16) -> Option<u8> {
    if first & 0b11 != 0b11 {
        Some(1)
    } else if first & 0b0001_1100 != 0b0001_1100 {
        Some(2)
    } else if first & 0b0011_1111 == 0b0001_1111 {
        Some(3)
    } else if first & 0b0111_1111 == 0b0011_1111 {
        Some(4)
    } else {
        // xnnnxxxxx1111111 = 80 + 16 * nnn bits, nnn = 111 is reserved
        let nnn = u8::fit_from((first >> 12) & 0b111);
        (nnn != 0b111).then_some(5 + nnn)
    }
}

/// Splits `parcels` into instructions. Each yielded item holds the parcels of one instruction, with
/// two exceptions:
/// - a starting parcel with the reserved encoding of instructions of 192+ bits is yielded
///   immediately by itself;
/// - if `parcels` ends mid-instruction, the last item ends that way too, holding fewer parcels than
///   its encoded instruction length.
///
/// Each item holds at most 11 parcels.
pub fn split_instrs(parcels: &[u16]) -> SplitInstrs<'_> {
    SplitInstrs { rest: parcels }
}

/// Iterator returned by [`split_instrs`].
#[derive(Debug, Clone)]
pub struct SplitInstrs<'a> {
    rest: &'a [u16],
}

impl<'a> Iterator for SplitInstrs<'a> {
    type Item = &'a [u16];

    fn next(&mut self) -> Option<Self::Item> {
        let &first = self.rest.first()?;
        // `1 <= n <= self.rest.len()`, so every item is nonempty and the iteration ends
        let n = instr_len(first).map_or(1, usize::from).min(self.rest.len());
        let (cur, tail) = self.rest.split_at(n);
        self.rest = tail;
        Some(cur)
    }
}

impl std::iter::FusedIterator for SplitInstrs<'_> {}

// ----------------------------------------------------------------------------
// tests
#[cfg(test)]
mod tests {
    use super::*;

    fn x(n: u32) -> RegNo {
        assert!(n < 32);
        RegNo::masked(n)
    }

    fn imm(value: i32) -> Imm {
        Imm::new(value)
    }

    fn sh6(n: u32) -> Shamt6 {
        assert!(n < 64);
        Shamt6::masked(n)
    }

    fn sh5(n: u32) -> Shamt5 {
        assert!(n < 32);
        Shamt5::masked(n)
    }

    #[track_caller]
    fn ok(word: u32, instr: Instr) {
        assert_eq!(decode_len4(word), Some(instr), "word {word:#010x}");
    }

    #[track_caller]
    fn illegal(word: u32) {
        assert_eq!(decode_len4(word), None, "word {word:#010x}");
    }

    #[track_caller]
    fn c_ok(parcel: u16, instr: CInstr) {
        assert_eq!(decode_len2(parcel), Some(instr), "parcel {parcel:#06x}");
    }

    #[track_caller]
    fn c_illegal(parcel: u16) {
        assert_eq!(decode_len2(parcel), None, "parcel {parcel:#06x}");
    }

    // ------------------------------------------------------------------------
    // len 4 tests
    #[test]
    fn load() {
        let (rd, rs1) = (x(10), x(11));
        // lb x10, 0(x11)
        ok(
            0x0005_8503,
            Instr::Lb {
                rd,
                rs1,
                imm: imm(0),
            },
        );
        // lh x10, -4(x11)
        ok(
            0xffc5_9503,
            Instr::Lh {
                rd,
                rs1,
                imm: imm(-4),
            },
        );
        // lw x10, 2047(x11)
        ok(
            0x7ff5_a503,
            Instr::Lw {
                rd,
                rs1,
                imm: imm(2047),
            },
        );
        // ld x1, 8(x2)
        ok(
            0x0081_3083,
            Instr::Ld {
                rd: x(1),
                rs1: x(2),
                imm: imm(8),
            },
        );
        // lbu x10, -2048(x11)
        ok(
            0x8005_c503,
            Instr::Lbu {
                rd,
                rs1,
                imm: imm(-2048),
            },
        );
        // lhu x10, 0(x11)
        ok(
            0x0005_d503,
            Instr::Lhu {
                rd,
                rs1,
                imm: imm(0),
            },
        );
        // lwu x10, 4(x11)
        ok(
            0x0045_e503,
            Instr::Lwu {
                rd,
                rs1,
                imm: imm(4),
            },
        );
        // funct3=111
        illegal(0x0005_f503);
    }

    #[test]
    fn misc_mem() {
        // fence iorw, iorw
        ok(
            0x0ff0_000f,
            Instr::Fence {
                fence: Fence::unpacked_normalized(0b0000_1111_1111),
            },
        );
        // fence.tso
        ok(
            0x8330_000f,
            Instr::Fence {
                fence: Fence::unpacked_normalized(0b1000_0011_0011),
            },
        );
        // pause
        ok(
            0x0100_000f,
            Instr::Fence {
                fence: Fence::unpacked_normalized(0b0000_0001_0000),
            },
        );
        // fence iorw, iorw with rd = x1, rs1 = x1
        ok(
            0x0ff0_808f,
            Instr::Fence {
                fence: Fence::unpacked_normalized(0b0000_1111_1111),
            },
        );
        // fence.tso with pred, succ = iorw, iorw
        ok(
            0x8ff0_000f,
            Instr::Fence {
                fence: Fence::unpacked_normalized(0b0000_1111_1111),
            },
        );
        // fence.i (zifencei is unsupported)
        illegal(0x0000_100f);
    }

    #[test]
    fn op_imm() {
        let (rd, rs1) = (x(10), x(11));
        // addi x0, x0, 0
        ok(
            0x0000_0013,
            Instr::Addi {
                rd: x(0),
                rs1: x(0),
                imm: imm(0),
            },
        );
        // addi x2, x2, -16
        ok(
            0xff01_0113,
            Instr::Addi {
                rd: x(2),
                rs1: x(2),
                imm: imm(-16),
            },
        );
        // slti x10, x11, 2047
        ok(
            0x7ff5_a513,
            Instr::Slti {
                rd,
                rs1,
                imm: imm(2047),
            },
        );
        // sltiu x10, x11, -2048
        ok(
            0x8005_b513,
            Instr::Sltiu {
                rd,
                rs1,
                imm: imm(-2048),
            },
        );
        // xori x10, x11, -1
        ok(
            0xfff5_c513,
            Instr::Xori {
                rd,
                rs1,
                imm: imm(-1),
            },
        );
        // ori x10, x11, 0xff
        ok(
            0x0ff5_e513,
            Instr::Ori {
                rd,
                rs1,
                imm: imm(0xff),
            },
        );
        // ori x0, x10, 1; with zicbop, prefetch.r 0(x10)
        ok(
            0x0015_6013,
            Instr::Ori {
                rd: x(0),
                rs1: x(10),
                imm: imm(1),
            },
        );
        // andi x10, x11, 0xff
        ok(
            0x0ff5_f513,
            Instr::Andi {
                rd,
                rs1,
                imm: imm(0xff),
            },
        );

        // slli x10, x11, 0
        ok(
            0x0005_9513,
            Instr::Slli {
                rd,
                rs1,
                shamt: sh6(0),
            },
        );
        // slli x10, x11, 63
        ok(
            0x03f5_9513,
            Instr::Slli {
                rd,
                rs1,
                shamt: sh6(63),
            },
        );
        // srli x10, x11, 32
        ok(
            0x0205_d513,
            Instr::Srli {
                rd,
                rs1,
                shamt: sh6(32),
            },
        );
        // srai x10, x11, 1
        ok(
            0x4015_d513,
            Instr::Srai {
                rd,
                rs1,
                shamt: sh6(1),
            },
        );
        // srai x10, x11, 63
        ok(
            0x43f5_d513,
            Instr::Srai {
                rd,
                rs1,
                shamt: sh6(63),
            },
        );
        // slli with imm[11:6] = 0b010000, which is only valid to turn srli into srai
        illegal(0x4005_9513);
        // slli, srli, srai with imm[6] set
        illegal(0x0405_9513);
        illegal(0x0405_d513);
        illegal(0x4405_d513);
    }

    #[test]
    fn auipc() {
        // auipc x1, 0
        ok(
            0x0000_0097,
            Instr::Auipc {
                rd: x(1),
                imm: imm(0),
            },
        );
        // auipc x2, 1
        ok(
            0x0000_1117,
            Instr::Auipc {
                rd: x(2),
                imm: imm(0x1000),
            },
        );
        // auipc x10, 0x12345
        ok(
            0x1234_5517,
            Instr::Auipc {
                rd: x(10),
                imm: imm(0x1234_5000),
            },
        );
        // auipc x31, 0xfffff
        ok(
            0xffff_ff97,
            Instr::Auipc {
                rd: x(31),
                imm: imm(-0x1000),
            },
        );
        // auipc x5, 0x80000
        ok(
            0x8000_0297,
            Instr::Auipc {
                rd: x(5),
                imm: imm(i32::MIN),
            },
        );
    }

    #[test]
    fn op_imm_32() {
        let (rd, rs1) = (x(10), x(11));
        // addiw x10, x11, -1
        ok(
            0xfff5_851b,
            Instr::Addiw {
                rd,
                rs1,
                imm: imm(-1),
            },
        );
        // addiw x10, x11, 0
        ok(
            0x0005_851b,
            Instr::Addiw {
                rd,
                rs1,
                imm: imm(0),
            },
        );
        // slliw x10, x11, 31
        ok(
            0x01f5_951b,
            Instr::Slliw {
                rd,
                rs1,
                shamt: sh5(31),
            },
        );
        // srliw x10, x11, 31
        ok(
            0x01f5_d51b,
            Instr::Srliw {
                rd,
                rs1,
                shamt: sh5(31),
            },
        );
        // sraiw x10, x11, 0
        ok(
            0x4005_d51b,
            Instr::Sraiw {
                rd,
                rs1,
                shamt: sh5(0),
            },
        );
        // sraiw x10, x11, 31
        ok(
            0x41f5_d51b,
            Instr::Sraiw {
                rd,
                rs1,
                shamt: sh5(31),
            },
        );
        // slliw, srliw, sraiw with imm[5] set
        illegal(0x0205_951b);
        illegal(0x0205_d51b);
        illegal(0x4205_d51b);
        // funct3=010
        illegal(0x0005_a51b);
    }

    #[test]
    fn store() {
        let (rs1, rs2) = (x(11), x(10));
        // sb x10, 0(x11)
        ok(
            0x00a5_8023,
            Instr::Sb {
                rs1,
                rs2,
                imm: imm(0),
            },
        );
        // sh x10, 2(x11)
        ok(
            0x00a5_9123,
            Instr::Sh {
                rs1,
                rs2,
                imm: imm(2),
            },
        );
        // sw x10, -4(x11)
        ok(
            0xfea5_ae23,
            Instr::Sw {
                rs1,
                rs2,
                imm: imm(-4),
            },
        );
        // sd x1, 8(x2)
        ok(
            0x0011_3423,
            Instr::Sd {
                rs1: x(2),
                rs2: x(1),
                imm: imm(8),
            },
        );
        // sd x10, 2047(x11)
        ok(
            0x7ea5_bfa3,
            Instr::Sd {
                rs1,
                rs2,
                imm: imm(2047),
            },
        );
        // sw x10, -2048(x11)
        ok(
            0x80a5_a023,
            Instr::Sw {
                rs1,
                rs2,
                imm: imm(-2048),
            },
        );
        // sb x10, 683(x11)
        ok(
            0x2aa5_85a3,
            Instr::Sb {
                rs1,
                rs2,
                imm: imm(683),
            },
        );
        // funct3=100
        illegal(0x00a5_c023);
    }

    #[test]
    fn amo() {
        let (rd, rs1, rs2) = (x(10), x(11), x(12));
        let aq_rl = AqRl::masked(0b00u32);

        // lr.w x10, (x11)
        ok(0x1005_a52f, Instr::LrW { rd, rs1, aq_rl });
        // <op>.w x10, x12, (x11)
        ok(
            0x18c5_a52f,
            Instr::ScW {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0x08c5_a52f,
            Instr::AmoswapW {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0x00c5_a52f,
            Instr::AmoaddW {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0x20c5_a52f,
            Instr::AmoxorW {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0x60c5_a52f,
            Instr::AmoandW {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0x40c5_a52f,
            Instr::AmoorW {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0x80c5_a52f,
            Instr::AmominW {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0xa0c5_a52f,
            Instr::AmomaxW {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0xc0c5_a52f,
            Instr::AmominuW {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0xe0c5_a52f,
            Instr::AmomaxuW {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );

        // lr.d x10, (x11)
        ok(0x1005_b52f, Instr::LrD { rd, rs1, aq_rl });
        // <op>.d x10, x12, (x11)
        ok(
            0x18c5_b52f,
            Instr::ScD {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0x08c5_b52f,
            Instr::AmoswapD {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0x00c5_b52f,
            Instr::AmoaddD {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0x20c5_b52f,
            Instr::AmoxorD {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0x60c5_b52f,
            Instr::AmoandD {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0x40c5_b52f,
            Instr::AmoorD {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0x80c5_b52f,
            Instr::AmominD {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0xa0c5_b52f,
            Instr::AmomaxD {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0xc0c5_b52f,
            Instr::AmominuD {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );
        ok(
            0xe0c5_b52f,
            Instr::AmomaxuD {
                rd,
                rs1,
                rs2,
                aq_rl,
            },
        );

        // amoswap.w{.rl,.aq,.aqrl} x10, x12, (x11)
        for (word, bits) in [
            (0x0ac5_a52f, 0b01u32),
            (0x0cc5_a52f, 0b10),
            (0x0ec5_a52f, 0b11),
        ] {
            let aq_rl = AqRl::masked(bits);
            ok(
                word,
                Instr::AmoswapW {
                    rd,
                    rs1,
                    rs2,
                    aq_rl,
                },
            );
        }
        // lr.d.aqrl x10, (x11)
        let aq_rl = AqRl::masked(0b11u32);
        ok(0x1605_b52f, Instr::LrD { rd, rs1, aq_rl });

        // lr.w with rs2 = x12
        illegal(0x10c5_a52f);
        // funct3 other than 010 or 011
        illegal(0x00c5_852f);
        illegal(0x00c5_952f);
        illegal(0x00c5_c52f);
        illegal(0x00c5_d52f);
        illegal(0x00c5_e52f);
        illegal(0x00c5_f52f);
        // funct5=00101 (amocas.w, zacas is unsupported)
        illegal(0x28c5_a52f);
        // funct5=11111
        illegal(0xf8c5_b52f);
    }

    #[test]
    fn op() {
        // add x1, x2, x3
        ok(
            0x0031_00b3,
            Instr::Add {
                rd: x(1),
                rs1: x(2),
                rs2: x(3),
            },
        );
        // add x31, x31, x31
        ok(
            0x01ff_8fb3,
            Instr::Add {
                rd: x(31),
                rs1: x(31),
                rs2: x(31),
            },
        );

        // <op> x10, x11, x12
        let (rd, rs1, rs2) = (x(10), x(11), x(12));
        ok(0x00c5_8533, Instr::Add { rd, rs1, rs2 });
        ok(0x40c5_8533, Instr::Sub { rd, rs1, rs2 });
        ok(0x00c5_9533, Instr::Sll { rd, rs1, rs2 });
        ok(0x00c5_a533, Instr::Slt { rd, rs1, rs2 });
        ok(0x00c5_b533, Instr::Sltu { rd, rs1, rs2 });
        ok(0x00c5_c533, Instr::Xor { rd, rs1, rs2 });
        ok(0x00c5_d533, Instr::Srl { rd, rs1, rs2 });
        ok(0x40c5_d533, Instr::Sra { rd, rs1, rs2 });
        ok(0x00c5_e533, Instr::Or { rd, rs1, rs2 });
        ok(0x00c5_f533, Instr::And { rd, rs1, rs2 });
        ok(0x02c5_8533, Instr::Mul { rd, rs1, rs2 });
        ok(0x02c5_9533, Instr::Mulh { rd, rs1, rs2 });
        ok(0x02c5_a533, Instr::Mulhsu { rd, rs1, rs2 });
        ok(0x02c5_b533, Instr::Mulhu { rd, rs1, rs2 });
        ok(0x02c5_c533, Instr::Div { rd, rs1, rs2 });
        ok(0x02c5_d533, Instr::Divu { rd, rs1, rs2 });
        ok(0x02c5_e533, Instr::Rem { rd, rs1, rs2 });
        ok(0x02c5_f533, Instr::Remu { rd, rs1, rs2 });

        // funct7=0b0100000, funct3=001
        illegal(0x40c5_9533);
        // funct7=0b1000000
        illegal(0x80c5_8533);
    }

    #[test]
    fn lui() {
        // lui x1, 0
        ok(
            0x0000_00b7,
            Instr::Lui {
                rd: x(1),
                imm: imm(0),
            },
        );
        // lui x2, 1
        ok(
            0x0000_1137,
            Instr::Lui {
                rd: x(2),
                imm: imm(0x1000),
            },
        );
        // lui x10, 0x12345
        ok(
            0x1234_5537,
            Instr::Lui {
                rd: x(10),
                imm: imm(0x1234_5000),
            },
        );
        // lui x31, 0xfffff
        ok(
            0xffff_ffb7,
            Instr::Lui {
                rd: x(31),
                imm: imm(-0x1000),
            },
        );
        // lui x5, 0x80000
        ok(
            0x8000_02b7,
            Instr::Lui {
                rd: x(5),
                imm: imm(i32::MIN),
            },
        );
    }

    #[test]
    fn op_32() {
        // <op> x10, x11, x12
        let (rd, rs1, rs2) = (x(10), x(11), x(12));
        ok(0x00c5_853b, Instr::Addw { rd, rs1, rs2 });
        ok(0x40c5_853b, Instr::Subw { rd, rs1, rs2 });
        ok(0x00c5_953b, Instr::Sllw { rd, rs1, rs2 });
        ok(0x00c5_d53b, Instr::Srlw { rd, rs1, rs2 });
        ok(0x40c5_d53b, Instr::Sraw { rd, rs1, rs2 });
        ok(0x02c5_853b, Instr::Mulw { rd, rs1, rs2 });
        ok(0x02c5_c53b, Instr::Divw { rd, rs1, rs2 });
        ok(0x02c5_d53b, Instr::Divuw { rd, rs1, rs2 });
        ok(0x02c5_e53b, Instr::Remw { rd, rs1, rs2 });
        ok(0x02c5_f53b, Instr::Remuw { rd, rs1, rs2 });

        // funct7=0, funct3 with no w form (slt, sltu, xor, or, and)
        illegal(0x00c5_a53b);
        illegal(0x00c5_b53b);
        illegal(0x00c5_c53b);
        illegal(0x00c5_e53b);
        illegal(0x00c5_f53b);
        // funct7=1, funct3 with no w form (mulh, mulhsu, mulhu)
        illegal(0x02c5_953b);
        illegal(0x02c5_a53b);
        illegal(0x02c5_b53b);
    }

    #[test]
    fn branch() {
        let (rs1, rs2) = (x(10), x(11));
        // beq x10, x11, 8
        ok(
            0x00b5_0463,
            Instr::Beq {
                rs1,
                rs2,
                imm: imm(8),
            },
        );
        // bne x10, x0, -4
        ok(
            0xfe05_1ee3,
            Instr::Bne {
                rs1,
                rs2: x(0),
                imm: imm(-4),
            },
        );
        // blt x10, x11, 2048
        ok(
            0x00b5_40e3,
            Instr::Blt {
                rs1,
                rs2,
                imm: imm(2048),
            },
        );
        // bge x10, x11, 4094 (max)
        ok(
            0x7eb5_5fe3,
            Instr::Bge {
                rs1,
                rs2,
                imm: imm(4094),
            },
        );
        // bltu x10, x11, -4096 (min)
        ok(
            0x80b5_6063,
            Instr::Bltu {
                rs1,
                rs2,
                imm: imm(-4096),
            },
        );
        // bgeu x10, x11, 16
        ok(
            0x00b5_7863,
            Instr::Bgeu {
                rs1,
                rs2,
                imm: imm(16),
            },
        );
        // beq x10, x11, -2732
        ok(
            0xd4b5_0a63,
            Instr::Beq {
                rs1,
                rs2,
                imm: imm(-2732),
            },
        );
        // funct3=010
        illegal(0x00b5_2063);
        // funct3=011
        illegal(0x00b5_3063);
    }

    #[test]
    fn jalr() {
        // jalr x0, 0(x1)
        ok(
            0x0000_8067,
            Instr::Jalr {
                rd: x(0),
                rs1: x(1),
                imm: imm(0),
            },
        );
        // jalr x1, -1(x5)
        ok(
            0xfff2_80e7,
            Instr::Jalr {
                rd: x(1),
                rs1: x(5),
                imm: imm(-1),
            },
        );
        // funct3=001
        illegal(0x0000_9067);
    }

    #[test]
    fn jal() {
        // jal x0, 0
        ok(
            0x0000_006f,
            Instr::Jal {
                rd: x(0),
                imm: imm(0),
            },
        );
        // jal x1, 2048
        ok(
            0x0010_00ef,
            Instr::Jal {
                rd: x(1),
                imm: imm(2048),
            },
        );
        // jal x0, -4
        ok(
            0xffdf_f06f,
            Instr::Jal {
                rd: x(0),
                imm: imm(-4),
            },
        );
        // jal x0, 0xffffe (max)
        ok(
            0x7fff_f06f,
            Instr::Jal {
                rd: x(0),
                imm: imm(0x000f_fffe),
            },
        );
        // jal x0, -0x100000 (min)
        ok(
            0x8000_006f,
            Instr::Jal {
                rd: x(0),
                imm: imm(-0x0010_0000),
            },
        );
        // jal x1, 0xabcde
        ok(
            0x4dfa_b0ef,
            Instr::Jal {
                rd: x(1),
                imm: imm(0x000a_bcde),
            },
        );
    }

    #[test]
    fn system() {
        ok(0x0000_0073, Instr::Ecall);
        ok(0x0010_0073, Instr::Ebreak);
        // ecall with rd = x1
        illegal(0x0000_00f3);
        // ecall with rs1 = x1
        illegal(0x0000_8073);
        // csrrs x1, mstatus, x2 (zicsr is unsupported)
        illegal(0x3001_20f3);
    }

    #[test]
    fn non_32_bit_lengths() {
        // all 0s and all 1s
        illegal(0x0000_0000);
        illegal(0xffff_ffff);
        // c.nop
        illegal(0x0000_0001);
        // c.ret
        illegal(0x0000_8082);
    }

    #[test]
    fn other_opcodes() {
        // flw f10, 0(x11)
        illegal(0x0005_a507);
        // fadd.s f0, f0, f0
        illegal(0x0000_0053);
        // vadd.vv v0, v0, v0, v0.t
        illegal(0x0000_0057);
        // custom-0 through custom-3
        illegal(0x0000_000b);
        illegal(0x0000_002b);
        illegal(0x0000_005b);
        illegal(0x0000_007b);
        // reserved
        illegal(0x0000_006b);
    }

    // ------------------------------------------------------------------------
    // len 2 tests
    #[test]
    fn c_addi4spn() {
        let addi4spn = |rd, i| CInstr::Addi4spn {
            rd: x(rd),
            imm: imm(i),
        };
        // c.addi4spn x8, sp, 16
        c_ok(0x0800, addi4spn(8, 16));
        // c.addi4spn x15, sp, 1020 (max)
        c_ok(0x1ffc, addi4spn(15, 1020));
        // c.addi4spn x9, sp, 340
        c_ok(0x0ac4, addi4spn(9, 340));
        // c.addi4spn x10, sp, 408
        c_ok(0x0b28, addi4spn(10, 408));
        // c.addi4spn x11, sp, 480
        c_ok(0x138c, addi4spn(11, 480));
        // c.addi4spn x12, sp, 512
        c_ok(0x0410, addi4spn(12, 512));
        // all 0s
        c_illegal(0x0000);
        // nzuimm = 0
        c_illegal(0x001c);
    }

    #[test]
    fn c_load_store() {
        let lw = |rd, rs1, i| CInstr::Lw {
            rd: x(rd),
            rs1: x(rs1),
            imm: imm(i),
        };
        let ld = |rd, rs1, i| CInstr::Ld {
            rd: x(rd),
            rs1: x(rs1),
            imm: imm(i),
        };
        let sw = |rs1, rs2, i| CInstr::Sw {
            rs1: x(rs1),
            rs2: x(rs2),
            imm: imm(i),
        };
        let sd = |rs1, rs2, i| CInstr::Sd {
            rs1: x(rs1),
            rs2: x(rs2),
            imm: imm(i),
        };

        // c.lw x10, 0(x11)
        c_ok(0x4188, lw(10, 11, 0));
        // c.lw x15, 124(x8) (max)
        c_ok(0x5c7c, lw(15, 8, 124));
        // c.lw x14, 84(x9)
        c_ok(0x48f8, lw(14, 9, 84));
        // c.lw x13, 24(x12)
        c_ok(0x4e14, lw(13, 12, 24));
        // c.lw x8, 96(x15)
        c_ok(0x53a0, lw(8, 15, 96));

        // c.ld x10, 8(x11)
        c_ok(0x6588, ld(10, 11, 8));
        // c.ld x15, 248(x8) (max)
        c_ok(0x7c7c, ld(15, 8, 248));
        // c.ld x14, 168(x9)
        c_ok(0x74d8, ld(14, 9, 168));
        // c.ld x13, 48(x12)
        c_ok(0x7a14, ld(13, 12, 48));
        // c.ld x8, 192(x15)
        c_ok(0x63e0, ld(8, 15, 192));

        // c.sw x10, 0(x11)
        c_ok(0xc188, sw(11, 10, 0));
        // c.sw x15, 124(x8) (max)
        c_ok(0xdc7c, sw(8, 15, 124));
        // c.sw x14, 84(x9)
        c_ok(0xc8f8, sw(9, 14, 84));
        // c.sw x13, 24(x12)
        c_ok(0xce14, sw(12, 13, 24));
        // c.sw x8, 96(x15)
        c_ok(0xd3a0, sw(15, 8, 96));

        // c.sd x10, 8(x11)
        c_ok(0xe588, sd(11, 10, 8));
        // c.sd x15, 248(x8) (max)
        c_ok(0xfc7c, sd(8, 15, 248));
        // c.sd x14, 168(x9)
        c_ok(0xf4d8, sd(9, 14, 168));
        // c.sd x13, 48(x12)
        c_ok(0xfa14, sd(12, 13, 48));
        // c.sd x8, 192(x15)
        c_ok(0xe3e0, sd(15, 8, 192));
    }

    #[test]
    fn c_nop_addi() {
        let nop = |i| CInstr::Nop { imm: imm(i) };
        let addi = |rd, i| CInstr::Addi {
            rd_rs1: x(rd),
            imm: imm(i),
        };
        // c.nop
        c_ok(0x0001, nop(0));
        // c.nop with imm = 31 (HINT)
        c_ok(0x007d, nop(31));
        // c.nop with imm = -32 (HINT)
        c_ok(0x1001, nop(-32));
        // c.addi x2, -16
        c_ok(0x1141, addi(2, -16));
        // c.addi x10, 31 (max)
        c_ok(0x057d, addi(10, 31));
        // c.addi x31, -32 (min)
        c_ok(0x1f81, addi(31, -32));
        // c.addi x1, -22
        c_ok(0x10a9, addi(1, -22));
        // c.addi x30, 21
        c_ok(0x0f55, addi(30, 21));
        // c.addi x10, 0 (HINT)
        c_ok(0x0501, addi(10, 0));
    }

    #[test]
    fn c_addiw() {
        let addiw = |rd, i| CInstr::Addiw {
            rd_rs1: x(rd),
            imm: imm(i),
        };
        // c.addiw x10, 0 (sext.w)
        c_ok(0x2501, addiw(10, 0));
        // c.addiw x10, -1
        c_ok(0x357d, addiw(10, -1));
        // c.addiw x31, 21
        c_ok(0x2fd5, addiw(31, 21));
        // c.addiw x1, -22
        c_ok(0x30a9, addiw(1, -22));
        // rd = x0
        c_illegal(0x2001);
        c_illegal(0x207d);
    }

    #[test]
    fn c_li() {
        let li = |rd, i| CInstr::Li {
            rd: x(rd),
            imm: imm(i),
        };
        // c.li x10, 0
        c_ok(0x4501, li(10, 0));
        // c.li x10, -1
        c_ok(0x557d, li(10, -1));
        // c.li x15, 31 (max)
        c_ok(0x47fd, li(15, 31));
        // c.li x31, -32 (min)
        c_ok(0x5f81, li(31, -32));
        // c.li x0, -22 (HINT)
        c_ok(0x5029, li(0, -22));
    }

    #[test]
    fn c_lui_addi16sp() {
        let lui = |rd, i| CInstr::Lui {
            rd: x(rd),
            imm: imm(i),
        };
        let addi16sp = |i| CInstr::Addi16sp { imm: imm(i) };
        // c.lui x10, 0x1
        c_ok(0x6505, lui(10, 0x1000));
        // c.lui x10, 0xfffff
        c_ok(0x757d, lui(10, -0x1000));
        // c.lui x31, 0x1f (max)
        c_ok(0x6ffd, lui(31, 0x0001_f000));
        // c.lui x1, 0xfffe0 (min)
        c_ok(0x7081, lui(1, -0x0002_0000));
        // c.lui x3, 0xfffea
        c_ok(0x71a9, lui(3, -0x0001_6000));
        // c.lui x0, 0x1 (HINT)
        c_ok(0x6005, lui(0, 0x1000));
        // nzimm = 0, rd = x10, and rd = x0
        c_illegal(0x6501);
        c_illegal(0x6001);

        // c.addi16sp sp, -64
        c_ok(0x7139, addi16sp(-64));
        // c.addi16sp sp, 496 (max)
        c_ok(0x617d, addi16sp(496));
        // c.addi16sp sp, -512 (min)
        c_ok(0x7101, addi16sp(-512));
        // c.addi16sp sp, 336
        c_ok(0x6171, addi16sp(336));
        // c.addi16sp sp, -416
        c_ok(0x7125, addi16sp(-416));
        // c.addi16sp sp, -128
        c_ok(0x7119, addi16sp(-128));
        // nzimm = 0
        c_illegal(0x6101);
    }

    #[test]
    fn c_misc_alu() {
        let srli = |rd, s| CInstr::Srli {
            rd_rs1: x(rd),
            shamt: sh6(s),
        };
        let srai = |rd, s| CInstr::Srai {
            rd_rs1: x(rd),
            shamt: sh6(s),
        };
        let andi = |rd, i| CInstr::Andi {
            rd_rs1: x(rd),
            imm: imm(i),
        };
        // c.srli x10, 1
        c_ok(0x8105, srli(10, 1));
        // c.srli x15, 63
        c_ok(0x93fd, srli(15, 63));
        // c.srli x8, 32
        c_ok(0x9001, srli(8, 32));
        // c.srli x10, 0 (HINT)
        c_ok(0x8101, srli(10, 0));
        // c.srai x10, 1
        c_ok(0x8505, srai(10, 1));
        // c.srai x15, 63
        c_ok(0x97fd, srai(15, 63));
        // c.srai x9, 42
        c_ok(0x94a9, srai(9, 42));
        // c.srai x11, 21
        c_ok(0x85d5, srai(11, 21));
        // c.andi x10, -1
        c_ok(0x997d, andi(10, -1));
        // c.andi x15, 31 (max)
        c_ok(0x8bfd, andi(15, 31));
        // c.andi x8, -32 (min)
        c_ok(0x9801, andi(8, -32));
        // c.andi x12, -22
        c_ok(0x9a29, andi(12, -22));
        // c.andi x10, 0
        c_ok(0x8901, andi(10, 0));

        // <op> x10, x11
        let (rd_rs1, rs2) = (x(10), x(11));
        c_ok(0x8d0d, CInstr::Sub { rd_rs1, rs2 });
        c_ok(0x8d2d, CInstr::Xor { rd_rs1, rs2 });
        c_ok(0x8d4d, CInstr::Or { rd_rs1, rs2 });
        c_ok(0x8d6d, CInstr::And { rd_rs1, rs2 });
        c_ok(0x9d0d, CInstr::Subw { rd_rs1, rs2 });
        c_ok(0x9d2d, CInstr::Addw { rd_rs1, rs2 });
        // c.sub x8, x15; c.subw x8, x15
        let (rd_rs1, rs2) = (x(8), x(15));
        c_ok(0x8c1d, CInstr::Sub { rd_rs1, rs2 });
        c_ok(0x9c1d, CInstr::Subw { rd_rs1, rs2 });
        // c.and x15, x8; c.addw x15, x8
        let (rd_rs1, rs2) = (x(15), x(8));
        c_ok(0x8fe1, CInstr::And { rd_rs1, rs2 });
        c_ok(0x9fa1, CInstr::Addw { rd_rs1, rs2 });

        // bit 12 = 1, funct2 = 10/11
        c_illegal(0x9d4d);
        c_illegal(0x9d6d);
    }

    #[test]
    fn c_j() {
        let j = |i| CInstr::J { imm: imm(i) };
        // c.j 0
        c_ok(0xa001, j(0));
        // c.j -2
        c_ok(0xbffd, j(-2));
        // c.j 2046 (max)
        c_ok(0xaffd, j(2046));
        // c.j -2048 (min)
        c_ok(0xb001, j(-2048));
        // c.j -1366 (offset[11:0] = 0xaaa)
        c_ok(0xb46d, j(-1366));
        // c.j -820 (0xccc)
        c_ok(0xb1f1, j(-820));
        // c.j 240 (0x0f0)
        c_ok(0xa8c5, j(240));
        // c.j -256 (0xf00)
        c_ok(0xb701, j(-256));
    }

    #[test]
    fn c_branch() {
        let beqz = |rs1, i| CInstr::Beqz {
            rs1: x(rs1),
            imm: imm(i),
        };
        let bnez = |rs1, i| CInstr::Bnez {
            rs1: x(rs1),
            imm: imm(i),
        };
        // c.beqz x10, 0
        c_ok(0xc101, beqz(10, 0));
        // c.beqz x10, -2
        c_ok(0xdd7d, beqz(10, -2));
        // c.beqz x15, 254 (max)
        c_ok(0xcffd, beqz(15, 254));
        // c.beqz x8, -256 (min)
        c_ok(0xd001, beqz(8, -256));
        // c.beqz x9, 170 (offset[8:0] = 0x0aa)
        c_ok(0xc4cd, beqz(9, 170));
        // c.beqz x11, 204 (0x0cc)
        c_ok(0xc5f1, beqz(11, 204));
        // c.beqz x12, 240 (0x0f0)
        c_ok(0xca65, beqz(12, 240));
        // c.bnez, same operands
        c_ok(0xe101, bnez(10, 0));
        c_ok(0xfd7d, bnez(10, -2));
        c_ok(0xeffd, bnez(15, 254));
        c_ok(0xf001, bnez(8, -256));
        c_ok(0xe4cd, bnez(9, 170));
        c_ok(0xe5f1, bnez(11, 204));
        c_ok(0xea65, bnez(12, 240));
    }

    #[test]
    fn c_slli() {
        let slli = |rd, s| CInstr::Slli {
            rd_rs1: x(rd),
            shamt: sh6(s),
        };
        // c.slli x10, 1
        c_ok(0x0506, slli(10, 1));
        // c.slli x31, 63
        c_ok(0x1ffe, slli(31, 63));
        // c.slli x1, 32
        c_ok(0x1082, slli(1, 32));
        // c.slli x5, 42
        c_ok(0x12aa, slli(5, 42));
        // c.slli x0, 1 (HINT)
        c_ok(0x0006, slli(0, 1));
        // c.slli x10, 0 (HINT)
        c_ok(0x0502, slli(10, 0));
    }

    #[test]
    fn c_sp_load_store() {
        let lwsp = |rd, i| CInstr::Lwsp {
            rd: x(rd),
            imm: imm(i),
        };
        let ldsp = |rd, i| CInstr::Ldsp {
            rd: x(rd),
            imm: imm(i),
        };
        let swsp = |rs2, i| CInstr::Swsp {
            rs2: x(rs2),
            imm: imm(i),
        };
        let sdsp = |rs2, i| CInstr::Sdsp {
            rs2: x(rs2),
            imm: imm(i),
        };

        // c.lwsp x10, 0(sp)
        c_ok(0x4502, lwsp(10, 0));
        // c.lwsp x31, 252(sp) (max)
        c_ok(0x5ffe, lwsp(31, 252));
        // c.lwsp x1, 84(sp)
        c_ok(0x40d6, lwsp(1, 84));
        // c.lwsp x15, 152(sp)
        c_ok(0x47ea, lwsp(15, 152));
        // c.lwsp x16, 224(sp)
        c_ok(0x580e, lwsp(16, 224));
        // c.lwsp x0, 0(sp) (reserved)
        c_illegal(0x4002);

        // c.ldsp x1, 8(sp)
        c_ok(0x60a2, ldsp(1, 8));
        // c.ldsp x31, 504(sp) (max)
        c_ok(0x7ffe, ldsp(31, 504));
        // c.ldsp x10, 168(sp)
        c_ok(0x752a, ldsp(10, 168));
        // c.ldsp x15, 304(sp)
        c_ok(0x77d2, ldsp(15, 304));
        // c.ldsp x16, 448(sp)
        c_ok(0x681e, ldsp(16, 448));
        // c.ldsp x0, 8(sp) (reserved)
        c_illegal(0x6022);

        // c.swsp x1, 12(sp)
        c_ok(0xc606, swsp(1, 12));
        // c.swsp x31, 252(sp) (max)
        c_ok(0xdffe, swsp(31, 252));
        // c.swsp x10, 84(sp)
        c_ok(0xcaaa, swsp(10, 84));
        // c.swsp x15, 152(sp)
        c_ok(0xcd3e, swsp(15, 152));
        // c.swsp x16, 224(sp)
        c_ok(0xd1c2, swsp(16, 224));
        // c.swsp x0, 0(sp)
        c_ok(0xc002, swsp(0, 0));

        // c.sdsp x1, 8(sp)
        c_ok(0xe406, sdsp(1, 8));
        // c.sdsp x31, 504(sp) (max)
        c_ok(0xfffe, sdsp(31, 504));
        // c.sdsp x10, 168(sp)
        c_ok(0xf52a, sdsp(10, 168));
        // c.sdsp x15, 304(sp)
        c_ok(0xfa3e, sdsp(15, 304));
        // c.sdsp x16, 448(sp)
        c_ok(0xe3c2, sdsp(16, 448));
    }

    #[test]
    fn c_jr_mv_ebreak_jalr_add() {
        let jr = |rs1| CInstr::Jr { rs1: x(rs1) };
        let jalr = |rs1| CInstr::Jalr { rs1: x(rs1) };
        let mv = |rd, rs2| CInstr::Mv {
            rd: x(rd),
            rs2: x(rs2),
        };
        let add = |rd, rs2| CInstr::Add {
            rd_rs1: x(rd),
            rs2: x(rs2),
        };
        // c.jr x1 (ret)
        c_ok(0x8082, jr(1));
        // c.jr x31
        c_ok(0x8f82, jr(31));
        // c.jr x0 (reserved)
        c_illegal(0x8002);
        // c.mv x10, x11
        c_ok(0x852e, mv(10, 11));
        // c.mv x31, x1
        c_ok(0x8f86, mv(31, 1));
        // c.mv x0, x10 (HINT)
        c_ok(0x802a, mv(0, 10));
        // c.ebreak
        c_ok(0x9002, CInstr::Ebreak);
        // c.jalr x1
        c_ok(0x9082, jalr(1));
        // c.jalr x31
        c_ok(0x9f82, jalr(31));
        // c.add x10, x11
        c_ok(0x952e, add(10, 11));
        // c.add x31, x1
        c_ok(0x9f86, add(31, 1));
        // c.add x0, x10 (HINT)
        c_ok(0x902a, add(0, 10));
    }

    #[test]
    fn c_unsupported() {
        // c.fld f8, 0(x8)
        c_illegal(0x2000);
        // c.fsd f8, 0(x8)
        c_illegal(0xa000);
        // c.fldsp f8, 0(sp)
        c_illegal(0x2402);
        // c.fsdsp f8, 0(sp)
        c_illegal(0xa022);
        // quadrant 0, funct3 = 100 (reserved; zcb c.lbu x8, 0(x8))
        c_illegal(0x8000);
    }

    #[test]
    fn c_non_16_bit_lengths() {
        c_illegal(0x0003);
        // low half of addi x10, x11, 0 (0x0005_8513)
        c_illegal(0x8513);
        c_illegal(0xffff);
    }

    #[test]
    fn c_expand_matches_len4() {
        let pairs = [
            // c.nop / addi x0, x0, 0
            (0x0001, 0x0000_0013),
            // c.addi x2, -16 / addi x2, x2, -16
            (0x1141, 0xff01_0113),
            // c.ldsp x1, 8(sp) / ld x1, 8(x2)
            (0x60a2, 0x0081_3083),
            // c.sdsp x1, 8(sp) / sd x1, 8(x2)
            (0xe406, 0x0011_3423),
            // c.jr x1 / jalr x0, 0(x1)
            (0x8082, 0x0000_8067),
            // c.ebreak / ebreak
            (0x9002, 0x0010_0073),
            // c.add x31, x31 / add x31, x31, x31
            (0x9ffe, 0x01ff_8fb3),
            // c.j 0 / jal x0, 0
            (0xa001, 0x0000_006f),
            // c.j -4 / jal x0, -4
            (0xbff5, 0xffdf_f06f),
            // c.bnez x10, -4 / bne x10, x0, -4
            (0xfd75, 0xfe05_1ee3),
            // c.lui x31, 0xfffff / lui x31, 0xfffff
            (0x7ffd, 0xffff_ffb7),
        ];
        for (parcel, word) in pairs {
            let expanded = decode_len2(parcel).map(CInstr::expand);
            assert!(expanded.is_some(), "parcel {parcel:#06x}");
            assert_eq!(
                expanded,
                decode_len4(word),
                "parcel {parcel:#06x}, word {word:#010x}"
            );
        }
    }

    // ------------------------------------------------------------------------
    // instruction length tests
    #[track_caller]
    fn has_len(parcel: u16, expected: Option<u8>) {
        assert_eq!(instr_len(parcel), expected, "parcel {parcel:#06x}");
    }

    #[track_caller]
    fn splits(parcels: &[u16], expected: &[&[u16]]) {
        let items: Vec<&[u16]> = split_instrs(parcels).collect();
        assert_eq!(items, expected, "parcels {parcels:04x?}");
    }

    #[test]
    fn instr_len_correct() {
        // 16 bit
        has_len(0x0000, Some(1));
        has_len(0x0001, Some(1));
        has_len(0x0002, Some(1));
        has_len(0xfffe, Some(1));
        // 32 bit
        has_len(0x0003, Some(2));
        // low half of addi x10, x11, 0
        has_len(0x8513, Some(2));
        has_len(0xfffb, Some(2));
        // 48 bit
        has_len(0x001f, Some(3));
        has_len(0xffdf, Some(3));
        // 64 bit
        has_len(0x003f, Some(4));
        has_len(0xffbf, Some(4));
        // 80 + 16 * nnn bits
        has_len(0x007f, Some(5));
        has_len(0x107f, Some(6));
        has_len(0x207f, Some(7));
        has_len(0x307f, Some(8));
        has_len(0x407f, Some(9));
        has_len(0x507f, Some(10));
        has_len(0x607f, Some(11));
        // same thing with bit 15 and bits [11:7] set
        has_len(0x8fff, Some(5));
        has_len(0xefff, Some(11));
        // nnn = 111
        has_len(0x707f, None);
        has_len(0xffff, None);
    }

    #[test]
    fn split_instrs_correct() {
        splits(&[], &[]);
        // c.li x10, 0; c.jr x1
        splits(&[0x4501, 0x8082], &[&[0x4501], &[0x8082]]);
        // c.addi x2, -16; sd x1, 8(x2); c.jr x1
        splits(
            &[0x1141, 0x3423, 0x0011, 0x8082],
            &[&[0x1141], &[0x3423, 0x0011], &[0x8082]],
        );
        // lui x31, 0xfffff
        splits(&[0xffb7, 0xffff], &[&[0xffb7, 0xffff]]);
        // 48-bit, then c.nop
        splits(
            &[0x001f, 0xffff, 0xffff, 0x0001],
            &[&[0x001f, 0xffff, 0xffff], &[0x0001]],
        );
        // 64 bit, then c.nop
        splits(
            &[0x003f, 0xffff, 0xffff, 0xffff, 0x0001],
            &[&[0x003f, 0xffff, 0xffff, 0xffff], &[0x0001]],
        );
        // 80 bit (nnn = 0), then c.nop
        splits(
            &[0x007f, 0xffff, 0xffff, 0xffff, 0xffff, 0x0001],
            &[&[0x007f, 0xffff, 0xffff, 0xffff, 0xffff], &[0x0001]],
        );
        // 176 bit (nnn = 6), then c.nop
        let mut long = vec![0x607fu16];
        long.extend_from_slice(&[0xffff; 10]);
        let mut parcels = long.clone();
        parcels.push(0x0001);
        splits(&parcels, &[long.as_slice(), &[0x0001]]);
        // 192+ bit, yielded alone
        splits(
            &[0x707f, 0x0001, 0x8513, 0x0005],
            &[&[0x707f], &[0x0001], &[0x8513, 0x0005]],
        );
        // cut off by the end of `parcels`: 32-bit, 48-bit, 176-bit
        splits(&[0x0001, 0x8513], &[&[0x0001], &[0x8513]]);
        splits(&[0x001f, 0xffff], &[&[0x001f, 0xffff]]);
        splits(&[0x607f, 0xffff, 0xffff], &[&[0x607f, 0xffff, 0xffff]]);
    }

    #[test]
    fn split_instrs_fused() {
        let mut it = split_instrs(&[0x0001]);
        assert_eq!(it.next(), Some(&[0x0001][..]));
        assert_eq!(it.next(), None);
        assert_eq!(it.next(), None);
    }
}
