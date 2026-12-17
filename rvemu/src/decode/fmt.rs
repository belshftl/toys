// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Basic `llvm-objdump`-like string formatting capabilities for instructions (no pseudoinstruction
//! or register alias support).

use std::fmt::{Display, Write};

use super::decoder::decode_len4;
use crate::instr::{Imm, Instr};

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

/// Formats one instruction into something like `addi x0, x0, 0x0`. `pc` is used to mimic how
/// objdump prints branch/jump targets as absolute `pc` numbers.
fn format_instr(instr: Instr, pc: u64, w: &mut impl Write) -> std::fmt::Result {
    fn target(pc: u64, imm: Imm) -> u64 {
        pc.wrapping_add_signed(i64::from(imm.get()))
    }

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
    }
}

/// Formats a sequence of instruction words into a string, assuming the first one is at `pc=0`. The
/// format is similar to LLVM objdump with `-M no-aliases,numeric`, but not identical; notably:
/// - there are no symbol headers/suffixes, though jump targets still print as absolute `pc` numbers
///   like in `llvm-objdump`;
/// - the kind/amount of whitespace between columns differs;
/// - a reserved `fence` configuration (e.g. `fm` equal to neither `0000` nor `1000`, or `fm=1000`
///   and `pred`/`succ` not equal to `0011` i.e. `rw`) is treated as `fm=0000`, and `rd`/`rs1` on a
///   `fence` are ignored (the spec mandates this behavior, but `llvm-objdump` doesn't follow it);
/// - Zicsr instructions and Zicbop hints are treated as unknown and regular instructions
///   respectively, while `llvm-objdump` recognizes them regardless of disassembly options.
///
/// Returns `None` if `words` is empty.
pub fn format(words: &[u32]) -> Option<String> {
    #[track_caller]
    fn chk(r: std::fmt::Result) {
        match r {
            Ok(()) => {}
            Err(std::fmt::Error) => panic!("write! to string shouldn't fail"),
        }
    }

    if words.is_empty() {
        return None;
    }

    let mut out = String::with_capacity(words.len().saturating_mul(48));
    let mut pc = 0;
    // `words.len() * 4` can't overflow since the size of one element is 4
    let Ok(pc_max_digits) = usize::try_from((words.len() * 4).ilog2() / 4 + 1) else {
        // `ilog2(n * 4) / 4 + 1 <= n` for every positive integer `n`
        unreachable!()
    };

    for (raw, dec) in words.iter().map(|&w| (w, decode_len4(w))) {
        chk(write!(out, "  {pc:>pc_max_digits$x}: {raw:08x}        "));
        match dec {
            Some(instr) => chk(format_instr(instr, pc, &mut out)),
            _ => out.push_str("<unknown>"),
        }
        out.push('\n');
        pc += 4;
    }

    Some(out)
}
