// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Basic `llvm-objdump`-like string formatting capabilities for instructions (no pseudoinstruction
//! or register alias support).

use std::fmt::{Display, Write};

use super::decoder::{decode_len2, decode_len4, instr_len};
use crate::instr::{CInstr, Imm, Instr, RegNo};

/// Wrapper struct providing a [`Display`] for an [`Imm`] of a U-type.
struct UTypeImm(pub Imm);

impl Display for UTypeImm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        debug_assert_eq!(
            self.0.get() & 0xfff,
            0,
            "imm meant to be u-type doesn't have its 12 low bits clear"
        );
        write!(f, "{:#x}", self.0.get().cast_unsigned() >> 12)
    }
}

/// Wrapper struct providing a [`Display`] for a set of I/O/R/W bits from a `fence` (`pred` or
/// `succ`).
struct Iorw(pub u8);

impl Display for Iorw {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        debug_assert_eq!(
            self.0 & 0b1111_0000,
            0,
            "bits meant to be a fence pred/succ don't have the top 4 bits clear"
        );
        if self.0 == 0b0000 {
            write!(f, "0")
        } else {
            write!(
                f,
                "{}{}{}{}",
                if self.0 & 0b1000 == 0b1000 { "i" } else { "" },
                if self.0 & 0b0100 == 0b0100 { "o" } else { "" },
                if self.0 & 0b0010 == 0b0010 { "r" } else { "" },
                if self.0 & 0b0001 == 0b0001 { "w" } else { "" },
            )
        }
    }
}

fn target(pc: u64, imm: Imm) -> u64 {
    pc.wrapping_add_signed(i64::from(imm.get()))
}

/// Formats one instruction into something like `addi x0, x0, 0x0`. `pc` is used to mimic how
/// objdump prints branch/jump targets as absolute `pc` numbers.
fn format_instr(instr: Instr, pc: u64, w: &mut impl Write) -> std::fmt::Result {
    match instr {
        Instr::Lui { rd, imm } => write!(w, "lui {rd}, {}", UTypeImm(imm)),
        Instr::Auipc { rd, imm } => write!(w, "auipc {rd}, {}", UTypeImm(imm)),
        Instr::Jal { rd, imm } => write!(w, "jal {rd}, {:#x}", target(pc, imm)),
        Instr::Jalr { rd, rs1, imm } => write!(w, "jalr {rd}, {imm}({rs1})"),
        Instr::Beq { rs1, rs2, imm } => write!(w, "beq {rs1}, {rs2}, {:#x}", target(pc, imm)),
        Instr::Bne { rs1, rs2, imm } => write!(w, "bne {rs1}, {rs2}, {:#x}", target(pc, imm)),
        Instr::Blt { rs1, rs2, imm } => write!(w, "blt {rs1}, {rs2}, {:#x}", target(pc, imm)),
        Instr::Bge { rs1, rs2, imm } => write!(w, "bge {rs1}, {rs2}, {:#x}", target(pc, imm)),
        Instr::Bltu { rs1, rs2, imm } => write!(w, "bltu {rs1}, {rs2}, {:#x}", target(pc, imm)),
        Instr::Bgeu { rs1, rs2, imm } => write!(w, "bgeu {rs1}, {rs2}, {:#x}", target(pc, imm)),
        Instr::Lb { rd, rs1, imm } => write!(w, "lb {rd}, {imm}({rs1})"),
        Instr::Lh { rd, rs1, imm } => write!(w, "lh {rd}, {imm}({rs1})"),
        Instr::Lw { rd, rs1, imm } => write!(w, "lw {rd}, {imm}({rs1})"),
        Instr::Ld { rd, rs1, imm } => write!(w, "ld {rd}, {imm}({rs1})"),
        Instr::Lbu { rd, rs1, imm } => write!(w, "lbu {rd}, {imm}({rs1})"),
        Instr::Lhu { rd, rs1, imm } => write!(w, "lhu {rd}, {imm}({rs1})"),
        Instr::Lwu { rd, rs1, imm } => write!(w, "lwu {rd}, {imm}({rs1})"),
        Instr::Sb { rs1, rs2, imm } => write!(w, "sb {rs2}, {imm}({rs1})"),
        Instr::Sh { rs1, rs2, imm } => write!(w, "sh {rs2}, {imm}({rs1})"),
        Instr::Sw { rs1, rs2, imm } => write!(w, "sw {rs2}, {imm}({rs1})"),
        Instr::Sd { rs1, rs2, imm } => write!(w, "sd {rs2}, {imm}({rs1})"),
        Instr::Addi { rd, rs1, imm } => write!(w, "addi {rd}, {rs1}, {imm}"),
        Instr::Addiw { rd, rs1, imm } => write!(w, "addiw {rd}, {rs1}, {imm}"),
        Instr::Slti { rd, rs1, imm } => write!(w, "slti {rd}, {rs1}, {imm}"),
        Instr::Sltiu { rd, rs1, imm } => write!(w, "sltiu {rd}, {rs1}, {imm}"),
        Instr::Xori { rd, rs1, imm } => write!(w, "xori {rd}, {rs1}, {imm}"),
        Instr::Ori { rd, rs1, imm } => write!(w, "ori {rd}, {rs1}, {imm}"),
        Instr::Andi { rd, rs1, imm } => write!(w, "andi {rd}, {rs1}, {imm}"),
        Instr::Slli { rd, rs1, shamt } => write!(w, "slli {rd}, {rs1}, {shamt}"),
        Instr::Slliw { rd, rs1, shamt } => write!(w, "slliw {rd}, {rs1}, {shamt}"),
        Instr::Srli { rd, rs1, shamt } => write!(w, "srli {rd}, {rs1}, {shamt}"),
        Instr::Srliw { rd, rs1, shamt } => write!(w, "srliw {rd}, {rs1}, {shamt}"),
        Instr::Srai { rd, rs1, shamt } => write!(w, "srai {rd}, {rs1}, {shamt}"),
        Instr::Sraiw { rd, rs1, shamt } => write!(w, "sraiw {rd}, {rs1}, {shamt}"),
        Instr::Add { rd, rs1, rs2 } => write!(w, "add {rd}, {rs1}, {rs2}"),
        Instr::Addw { rd, rs1, rs2 } => write!(w, "addw {rd}, {rs1}, {rs2}"),
        Instr::Sub { rd, rs1, rs2 } => write!(w, "sub {rd}, {rs1}, {rs2}"),
        Instr::Subw { rd, rs1, rs2 } => write!(w, "subw {rd}, {rs1}, {rs2}"),
        Instr::Sll { rd, rs1, rs2 } => write!(w, "sll {rd}, {rs1}, {rs2}"),
        Instr::Sllw { rd, rs1, rs2 } => write!(w, "sllw {rd}, {rs1}, {rs2}"),
        Instr::Slt { rd, rs1, rs2 } => write!(w, "slt {rd}, {rs1}, {rs2}"),
        Instr::Sltu { rd, rs1, rs2 } => write!(w, "sltu {rd}, {rs1}, {rs2}"),
        Instr::Xor { rd, rs1, rs2 } => write!(w, "xor {rd}, {rs1}, {rs2}"),
        Instr::Srl { rd, rs1, rs2 } => write!(w, "srl {rd}, {rs1}, {rs2}"),
        Instr::Srlw { rd, rs1, rs2 } => write!(w, "srlw {rd}, {rs1}, {rs2}"),
        Instr::Sra { rd, rs1, rs2 } => write!(w, "sra {rd}, {rs1}, {rs2}"),
        Instr::Sraw { rd, rs1, rs2 } => write!(w, "sraw {rd}, {rs1}, {rs2}"),
        Instr::Or { rd, rs1, rs2 } => write!(w, "or {rd}, {rs1}, {rs2}"),
        Instr::And { rd, rs1, rs2 } => write!(w, "and {rd}, {rs1}, {rs2}"),
        Instr::Fence { fence } => match fence.fm() {
            0b0000 => write!(w, "fence {}, {}", Iorw(fence.pred()), Iorw(fence.succ())),
            0b1000 => write!(w, "fence.tso"),
            _ => unreachable!(),
        },
        Instr::Ecall => write!(w, "ecall"),
        Instr::Ebreak => write!(w, "ebreak"),
        Instr::Mul { rd, rs1, rs2 } => write!(w, "mul {rd}, {rs1}, {rs2}"),
        Instr::Mulh { rd, rs1, rs2 } => write!(w, "mulh {rd}, {rs1}, {rs2}"),
        Instr::Mulw { rd, rs1, rs2 } => write!(w, "mulw {rd}, {rs1}, {rs2}"),
        Instr::Mulhsu { rd, rs1, rs2 } => write!(w, "mulhsu {rd}, {rs1}, {rs2}"),
        Instr::Mulhu { rd, rs1, rs2 } => write!(w, "mulhu {rd}, {rs1}, {rs2}"),
        Instr::Div { rd, rs1, rs2 } => write!(w, "div {rd}, {rs1}, {rs2}"),
        Instr::Divw { rd, rs1, rs2 } => write!(w, "divw {rd}, {rs1}, {rs2}"),
        Instr::Divu { rd, rs1, rs2 } => write!(w, "divu {rd}, {rs1}, {rs2}"),
        Instr::Divuw { rd, rs1, rs2 } => write!(w, "divuw {rd}, {rs1}, {rs2}"),
        Instr::Rem { rd, rs1, rs2 } => write!(w, "rem {rd}, {rs1}, {rs2}"),
        Instr::Remw { rd, rs1, rs2 } => write!(w, "remw {rd}, {rs1}, {rs2}"),
        Instr::Remu { rd, rs1, rs2 } => write!(w, "remu {rd}, {rs1}, {rs2}"),
        Instr::Remuw { rd, rs1, rs2 } => write!(w, "remuw {rd}, {rs1}, {rs2}"),
        Instr::LrW { rd, rs1, aq_rl } => write!(w, "lr.w{aq_rl} {rd}, ({rs1})"),
        Instr::ScW {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "sc.w{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmoswapW {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amoswap.w{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmoaddW {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amoadd.w{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmoxorW {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amoxor.w{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmoandW {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amoand.w{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmoorW {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amoor.w{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmominW {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amomin.w{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmomaxW {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amomax.w{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmominuW {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amominu.w{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmomaxuW {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amomaxu.w{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::LrD { rd, rs1, aq_rl } => write!(w, "lr.d{aq_rl} {rd}, ({rs1})"),
        Instr::ScD {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "sc.d{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmoswapD {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amoswap.d{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmoaddD {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amoadd.d{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmoxorD {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amoxor.d{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmoandD {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amoand.d{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmoorD {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amoor.d{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmominD {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amomin.d{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmomaxD {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amomax.d{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmominuD {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amominu.d{aq_rl} {rd}, {rs2}, ({rs1})"),
        Instr::AmomaxuD {
            rd,
            rs1,
            rs2,
            aq_rl,
        } => write!(w, "amomaxu.d{aq_rl} {rd}, {rs2}, ({rs1})"),
    }
}

/// Formats one compressed instruction into something like `c.addi x2, -0x10`. `pc` is used the same
/// way as in [`format_instr`].
fn format_cinstr(instr: CInstr, pc: u64, w: &mut impl Write) -> std::fmt::Result {
    let sp = RegNo::X2;
    match instr {
        CInstr::Addi4spn { rd, imm } => write!(w, "c.addi4spn {rd}, {sp}, {imm}"),
        CInstr::Lw { rd, rs1, imm } => write!(w, "c.lw {rd}, {imm}({rs1})"),
        CInstr::Ld { rd, rs1, imm } => write!(w, "c.ld {rd}, {imm}({rs1})"),
        CInstr::Sw { rs1, rs2, imm } => write!(w, "c.sw {rs2}, {imm}({rs1})"),
        CInstr::Sd { rs1, rs2, imm } => write!(w, "c.sd {rs2}, {imm}({rs1})"),
        CInstr::Nop { imm } if imm.get() == 0 => write!(w, "c.nop"),
        CInstr::Nop { imm } => write!(w, "c.nop {imm}"),
        CInstr::Addi { rd_rs1, imm } => write!(w, "c.addi {rd_rs1}, {imm}"),
        CInstr::Addiw { rd_rs1, imm } => write!(w, "c.addiw {rd_rs1}, {imm}"),
        CInstr::Li { rd, imm } => write!(w, "c.li {rd}, {imm}"),
        CInstr::Addi16sp { imm } => write!(w, "c.addi16sp {sp}, {imm}"),
        CInstr::Lui { rd, imm } => write!(w, "c.lui {rd}, {}", UTypeImm(imm)),
        CInstr::Srli { rd_rs1, shamt } => write!(w, "c.srli {rd_rs1}, {shamt}"),
        CInstr::Srai { rd_rs1, shamt } => write!(w, "c.srai {rd_rs1}, {shamt}"),
        CInstr::Andi { rd_rs1, imm } => write!(w, "c.andi {rd_rs1}, {imm}"),
        CInstr::Sub { rd_rs1, rs2 } => write!(w, "c.sub {rd_rs1}, {rs2}"),
        CInstr::Xor { rd_rs1, rs2 } => write!(w, "c.xor {rd_rs1}, {rs2}"),
        CInstr::Or { rd_rs1, rs2 } => write!(w, "c.or {rd_rs1}, {rs2}"),
        CInstr::And { rd_rs1, rs2 } => write!(w, "c.and {rd_rs1}, {rs2}"),
        CInstr::Subw { rd_rs1, rs2 } => write!(w, "c.subw {rd_rs1}, {rs2}"),
        CInstr::Addw { rd_rs1, rs2 } => write!(w, "c.addw {rd_rs1}, {rs2}"),
        CInstr::J { imm } => write!(w, "c.j {:#x}", target(pc, imm)),
        CInstr::Beqz { rs1, imm } => write!(w, "c.beqz {rs1}, {:#x}", target(pc, imm)),
        CInstr::Bnez { rs1, imm } => write!(w, "c.bnez {rs1}, {:#x}", target(pc, imm)),
        CInstr::Slli { rd_rs1, shamt } => write!(w, "c.slli {rd_rs1}, {shamt}"),
        CInstr::Lwsp { rd, imm } => write!(w, "c.lwsp {rd}, {imm}({sp})"),
        CInstr::Ldsp { rd, imm } => write!(w, "c.ldsp {rd}, {imm}({sp})"),
        CInstr::Jr { rs1 } => write!(w, "c.jr {rs1}"),
        CInstr::Mv { rd, rs2 } => write!(w, "c.mv {rd}, {rs2}"),
        CInstr::Ebreak => write!(w, "c.ebreak"),
        CInstr::Jalr { rs1 } => write!(w, "c.jalr {rs1}"),
        CInstr::Add { rd_rs1, rs2 } => write!(w, "c.add {rd_rs1}, {rs2}"),
        CInstr::Swsp { rs2, imm } => write!(w, "c.swsp {rs2}, {imm}({sp})"),
        CInstr::Sdsp { rs2, imm } => write!(w, "c.sdsp {rs2}, {imm}({sp})"),
    }
}

#[derive(Debug, Clone)]
pub struct Fmt<'a> {
    instr: &'a [u16],
    pc: u64,
}

impl Display for Fmt<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self.instr {
            [p] => decode_len2(p).map(|c| format_cinstr(c, self.pc, f)),
            [lo, hi] if instr_len(lo) == Some(2) => {
                decode_len4(u32::from(lo) | (u32::from(hi) << 16))
                    .map(|i| format_instr(i, self.pc, f))
            }
            _ => None,
        }
        .unwrap_or_else(|| write!(f, "<unknown>"))
    }
}

/// Formats one instruction's parcels into something like `addi x0, x0, 0x0`, or `<unknown>` if they
/// don't decode. Parcels are in memory order, so a 32-bit instruction has the low half first
/// (holding the length bits), then the high half following it. `pc` is the instruction's address,
/// and is used to mimic how objdump prints branch/jump targets as absolute `pc` numbers.
///
/// The format matches the instruction column of `llvm-objdump -M no-aliases,numeric`, except that:
/// - a reserved `fence` configuration (e.g. `fm` equal to neither `0000` nor `1000`, or `fm=1000`
///   and `pred`/`succ` not equal to `0011` i.e. `rw`) is treated as `fm=0000`, and `rd`/`rs1` on a
///   `fence` are ignored (the spec mandates this behavior, but `llvm-objdump` doesn't follow it);
/// - Zicsr instructions and Zicbop hints are treated as unknown and regular instructions
///   respectively, while `llvm-objdump` recognizes them regardless of disassembly options;
/// - a parcel of all 0s is printed as any other unknown 16-bit instruction, whereas `llvm-objdump`
///   prints that specifically as `c.unimp`;
/// - differences for instructions longer than 32 bits haven't been tested yet.
pub fn fmt(instr: &[u16], pc: u64) -> Fmt<'_> {
    Fmt { instr, pc }
}
