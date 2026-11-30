// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Decoder.

use crate::model::{DecodeResult, Decoded, Illegal, Imm, Instr, Len, Reg, Shamt5, Shamt6};
use crate::util::FitIntoU8;

// ----------------------------------------------------------------------------
// extractor functions
fn rd(word: u32) -> Reg {
    Reg::masked(word >> 7)
}

fn funct3(word: u32) -> u8 {
    ((word >> 12) & 0b0000_0111).fit_into_u8()
}

fn rs1(word: u32) -> Reg {
    Reg::masked(word >> 15)
}

fn rs2(word: u32) -> Reg {
    Reg::masked(word >> 20)
}

fn funct6(word: u32) -> u8 {
    (word >> 26).fit_into_u8()
}

fn funct7(word: u32) -> u8 {
    (word >> 25).fit_into_u8()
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

fn fm_pred_succ(word: u32) -> (u8, u8, u8) {
    let packed = word >> 20;
    (
        ((packed & 0xf00) >> 8).fit_into_u8(),
        ((packed & 0xf0) >> 4).fit_into_u8(),
        (packed & 0xf).fit_into_u8(),
    )
}

// ----------------------------------------------------------------------------
// particular opcodes
fn decode_load(word: u32) -> Result<Instr, Illegal> {
    let rd = rd(word);
    let rs1 = rs1(word);
    let imm = imm_i(word);
    match funct3(word) {
        0b000 => Ok(Instr::Lb { rd, rs1, imm }),
        0b001 => Ok(Instr::Lh { rd, rs1, imm }),
        0b010 => Ok(Instr::Lw { rd, rs1, imm }),
        0b011 => Ok(Instr::Ld { rd, rs1, imm }),
        0b100 => Ok(Instr::Lbu { rd, rs1, imm }),
        0b101 => Ok(Instr::Lhu { rd, rs1, imm }),
        0b110 => Ok(Instr::Lwu { rd, rs1, imm }),
        0b111 => Err(word.into()),
        _ => unreachable!(),
    }
}

fn decode_misc_mem(word: u32) -> Result<Instr, Illegal> {
    let (fm, pred, succ) = fm_pred_succ(word);
    match funct3(word) {
        0b000 => Ok(Instr::Fence { fm, pred, succ }),
        0b001..=0b111 => Err(word.into()),
        _ => unreachable!(),
    }
}

fn decode_op_imm(word: u32) -> Result<Instr, Illegal> {
    let rd = rd(word);
    let rs1 = rs1(word);
    let imm = imm_i(word);
    match funct3(word) {
        0b000 => Ok(Instr::Addi { rd, rs1, imm }),
        0b001 => {
            let shamt = shamt6(word);
            match funct6(word) {
                0b00_0000 => Ok(Instr::Slli { rd, rs1, shamt }),
                _ => Err(word.into()),
            }
        }
        0b010 => Ok(Instr::Slti { rd, rs1, imm }),
        0b011 => Ok(Instr::Sltiu { rd, rs1, imm }),
        0b100 => Ok(Instr::Xori { rd, rs1, imm }),
        0b101 => {
            let shamt = shamt6(word);
            match funct6(word) {
                0b00_0000 => Ok(Instr::Srli { rd, rs1, shamt }),
                0b01_0000 => Ok(Instr::Srai { rd, rs1, shamt }),
                _ => Err(word.into()),
            }
        }
        0b110 => Ok(Instr::Ori { rd, rs1, imm }),
        0b111 => Ok(Instr::Andi { rd, rs1, imm }),
        _ => unreachable!(),
    }
}

fn decode_auipc(word: u32) -> Instr {
    let rd = rd(word);
    let imm = imm_u(word);
    Instr::Auipc { rd, imm }
}

fn decode_op_imm_32(word: u32) -> Result<Instr, Illegal> {
    let rd = rd(word);
    let rs1 = rs1(word);
    match funct3(word) {
        0b000 => {
            let imm = imm_i(word);
            Ok(Instr::Addiw { rd, rs1, imm })
        }
        0b001 => {
            let shamt = shamt5(word);
            match funct7(word) {
                0b000_0000 => Ok(Instr::Slliw { rd, rs1, shamt }),
                _ => Err(word.into()),
            }
        }
        0b101 => {
            let shamt = shamt5(word);
            match funct7(word) {
                0b000_0000 => Ok(Instr::Srliw { rd, rs1, shamt }),
                0b010_0000 => Ok(Instr::Sraiw { rd, rs1, shamt }),
                _ => Err(word.into()),
            }
        }
        0b010 | 0b011 | 0b100 | 0b110 | 0b111 => Err(word.into()),
        _ => unreachable!(),
    }
}

fn decode_store(word: u32) -> Result<Instr, Illegal> {
    let rs1 = rs1(word);
    let rs2 = rs2(word);
    let imm = imm_s(word);
    match funct3(word) {
        0b000 => Ok(Instr::Sb { rs1, rs2, imm }),
        0b001 => Ok(Instr::Sh { rs1, rs2, imm }),
        0b010 => Ok(Instr::Sw { rs1, rs2, imm }),
        0b011 => Ok(Instr::Sd { rs1, rs2, imm }),
        0b100..=0b111 => Err(word.into()),
        _ => unreachable!(),
    }
}

fn decode_op(word: u32) -> Result<Instr, Illegal> {
    let rd = rd(word);
    let rs1 = rs1(word);
    let rs2 = rs2(word);
    match funct3(word) {
        0b000 => match funct7(word) {
            0b000_0000 => Ok(Instr::Add { rd, rs1, rs2 }),
            0b000_0001 => Ok(Instr::Mul { rd, rs1, rs2 }),
            0b010_0000 => Ok(Instr::Sub { rd, rs1, rs2 }),
            _ => Err(word.into()),
        },
        0b001 => match funct7(word) {
            0b000_0000 => Ok(Instr::Sll { rd, rs1, rs2 }),
            0b000_0001 => Ok(Instr::Mulh { rd, rs1, rs2 }),
            _ => Err(word.into()),
        },
        0b010 => match funct7(word) {
            0b000_0000 => Ok(Instr::Slt { rd, rs1, rs2 }),
            0b000_0001 => Ok(Instr::Mulhsu { rd, rs1, rs2 }),
            _ => Err(word.into()),
        },
        0b011 => match funct7(word) {
            0b000_0000 => Ok(Instr::Sltu { rd, rs1, rs2 }),
            0b000_0001 => Ok(Instr::Mulhu { rd, rs1, rs2 }),
            _ => Err(word.into()),
        },
        0b100 => match funct7(word) {
            0b000_0000 => Ok(Instr::Xor { rd, rs1, rs2 }),
            0b000_0001 => Ok(Instr::Div { rd, rs1, rs2 }),
            _ => Err(word.into()),
        },
        0b101 => match funct7(word) {
            0b000_0000 => Ok(Instr::Srl { rd, rs1, rs2 }),
            0b000_0001 => Ok(Instr::Divu { rd, rs1, rs2 }),
            0b010_0000 => Ok(Instr::Sra { rd, rs1, rs2 }),
            _ => Err(word.into()),
        },
        0b110 => match funct7(word) {
            0b000_0000 => Ok(Instr::Or { rd, rs1, rs2 }),
            0b000_0001 => Ok(Instr::Rem { rd, rs1, rs2 }),
            _ => Err(word.into()),
        },
        0b111 => match funct7(word) {
            0b000_0000 => Ok(Instr::And { rd, rs1, rs2 }),
            0b000_0001 => Ok(Instr::Remu { rd, rs1, rs2 }),
            _ => Err(word.into()),
        },
        _ => unreachable!(),
    }
}

fn decode_lui(word: u32) -> Instr {
    let rd = rd(word);
    let imm = imm_u(word);
    Instr::Lui { rd, imm }
}

fn decode_op_32(word: u32) -> Result<Instr, Illegal> {
    let rd = rd(word);
    let rs1 = rs1(word);
    let rs2 = rs2(word);
    match funct3(word) {
        0b000 => match funct7(word) {
            0b000_0000 => Ok(Instr::Addw { rd, rs1, rs2 }),
            0b000_0001 => Ok(Instr::Mulw { rd, rs1, rs2 }),
            0b010_0000 => Ok(Instr::Subw { rd, rs1, rs2 }),
            _ => Err(word.into()),
        },
        0b001 => match funct7(word) {
            0b000_0000 => Ok(Instr::Sllw { rd, rs1, rs2 }),
            _ => Err(word.into()),
        },
        0b100 => match funct7(word) {
            0b000_0001 => Ok(Instr::Divw { rd, rs1, rs2 }),
            _ => Err(word.into()),
        },
        0b101 => match funct7(word) {
            0b000_0000 => Ok(Instr::Srlw { rd, rs1, rs2 }),
            0b000_0001 => Ok(Instr::Divuw { rd, rs1, rs2 }),
            0b010_0000 => Ok(Instr::Sraw { rd, rs1, rs2 }),
            _ => Err(word.into()),
        },
        0b110 => match funct7(word) {
            0b000_0001 => Ok(Instr::Remw { rd, rs1, rs2 }),
            _ => Err(word.into()),
        },
        0b111 => match funct7(word) {
            0b000_0001 => Ok(Instr::Remuw { rd, rs1, rs2 }),
            _ => Err(word.into()),
        },
        0b010 | 0b011 => Err(word.into()),
        _ => unreachable!(),
    }
}

fn decode_branch(word: u32) -> Result<Instr, Illegal> {
    let rs1 = rs1(word);
    let rs2 = rs2(word);
    let imm = imm_b(word);
    match funct3(word) {
        0b000 => Ok(Instr::Beq { rs1, rs2, imm }),
        0b001 => Ok(Instr::Bne { rs1, rs2, imm }),
        0b100 => Ok(Instr::Blt { rs1, rs2, imm }),
        0b101 => Ok(Instr::Bge { rs1, rs2, imm }),
        0b110 => Ok(Instr::Bltu { rs1, rs2, imm }),
        0b111 => Ok(Instr::Bgeu { rs1, rs2, imm }),
        0b010 | 0b011 => Err(word.into()),
        _ => unreachable!(),
    }
}

fn decode_jalr(word: u32) -> Result<Instr, Illegal> {
    let rd = rd(word);
    let rs1 = rs1(word);
    let imm = imm_i(word);
    match funct3(word) {
        0b000 => Ok(Instr::Jalr { rd, rs1, imm }),
        0b001..=0b111 => Err(word.into()),
        _ => unreachable!(),
    }
}

fn decode_jal(word: u32) -> Instr {
    let rd = rd(word);
    let imm = imm_j(word);
    Instr::Jal { rd, imm }
}

fn decode_system(word: u32) -> Result<Instr, Illegal> {
    if rd(word).get() != 0 || funct3(word) != 0 || rs1(word).get() != 0 {
        return Err(word.into());
    }
    match imm_i(word).get() {
        0 => Ok(Instr::Ecall),
        1 => Ok(Instr::Ebreak),
        _ => Err(word.into()),
    }
}

// ----------------------------------------------------------------------------
// unified decode function
pub fn decode(word: u32) -> DecodeResult {
    if word & 0b11 != 0b11 {
        return Err(word.into());
    }

    let instr = match (word & 0b0111_1100) >> 2 {
        0b00_000 => decode_load(word)?,      // LOAD
        0b00_011 => decode_misc_mem(word)?,  // MISC-MEM
        0b00_100 => decode_op_imm(word)?,    // OP-IMM
        0b00_101 => decode_auipc(word),      // AUIPC
        0b00_110 => decode_op_imm_32(word)?, // OP-IMM-32
        0b01_000 => decode_store(word)?,     // STORE
        0b01_100 => decode_op(word)?,        // OP
        0b01_101 => decode_lui(word),        // LUI
        0b01_110 => decode_op_32(word)?,     // OP-32
        0b11_000 => decode_branch(word)?,    // BRANCH
        0b11_001 => decode_jalr(word)?,      // JALR
        0b11_011 => decode_jal(word),        // JAL
        0b11_100 => decode_system(word)?,    // SYSTEM
        _ => return Err(word.into()),
    };

    Ok(Decoded {
        len: Len::Four,
        instr,
        raw: word,
    })
}

// ----------------------------------------------------------------------------
// tests
#[cfg(test)]
mod tests {
    use super::*;

    fn x(n: u32) -> Reg {
        assert!(n < 32);
        Reg::masked(n)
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
        assert_eq!(
            decode(word),
            Ok(Decoded {
                len: Len::Four,
                instr,
                raw: word
            }),
            "word {word:#010x}",
        );
    }

    #[track_caller]
    fn illegal(word: u32) {
        assert_eq!(
            decode(word),
            Err(Illegal { raw: word }),
            "word {word:#010x}"
        );
    }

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
                fm: 0b0000,
                pred: 0b1111,
                succ: 0b1111,
            },
        );
        // fence.tso
        ok(
            0x8330_000f,
            Instr::Fence {
                fm: 0b1000,
                pred: 0b0011,
                succ: 0b0011,
            },
        );
        // pause
        ok(
            0x0100_000f,
            Instr::Fence {
                fm: 0b0000,
                pred: 0b0001,
                succ: 0b0000,
            },
        );
        // fence iorw, iorw with rd = x1, rs1 = x1
        ok(
            0x0ff0_808f,
            Instr::Fence {
                fm: 0b0000,
                pred: 0b1111,
                succ: 0b1111,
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
        // amoadd.w x10, x12, (x11)
        illegal(0x00c5_a52f);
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
}
