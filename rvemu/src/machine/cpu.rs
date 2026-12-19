// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! CPU state and execution.

use std::io::Write;

use super::Reg;
use super::exceptions::{Exception, ExceptionCode};
use super::memory::Memory;
use crate::decode::decoder;
use crate::instr::{Imm, Instr, RegNo};
use crate::machine::memory::{MemPerms, MemRegion, ReadWriteLe};
use crate::uint::fit::FitFrom;
use crate::uint::trunc::TruncFrom;

// ----------------------------------------------------------------------------
// helper traits and functions

/// Trait for types that can be sign-extended into a [`Reg`].
trait Sext: Sized + Copy + 'static {
    fn sext(v: Self) -> Reg;
}

impl Sext for u8 {
    fn sext(v: Self) -> Reg {
        i64::from(v.cast_signed()).cast_unsigned()
    }
}

impl Sext for u16 {
    fn sext(v: Self) -> Reg {
        i64::from(v.cast_signed()).cast_unsigned()
    }
}

impl Sext for u32 {
    fn sext(v: Self) -> Reg {
        i64::from(v.cast_signed()).cast_unsigned()
    }
}

impl Sext for u64 {
    fn sext(v: Self) -> Reg {
        v
    }
}

impl Sext for Imm {
    fn sext(v: Self) -> Reg {
        i64::from(v.get()).cast_unsigned()
    }
}

fn sext<T: Sext>(v: T) -> Reg {
    T::sext(v)
}

fn lo32(v: Reg) -> Reg {
    v & 0xffff_ffff
}

fn word(v: Reg) -> Reg {
    sext(u32::trunc_from(v))
}

// ----------------------------------------------------------------------------
// cpu features
#[derive(Debug, Clone, Copy)]
pub struct CpuFeatures {
    /// Whether the C extension is enabled. If false, IALIGN is 32 bits and instructions shorter
    /// than 32 bits are treated as unknown.
    pub c: bool,
}

// ----------------------------------------------------------------------------
// cpu

/// A deferred write to an `x*` register.
struct Wr(RegNo, Reg);

/// A deferred write to `pc`.
struct PcWr(Reg);

type SideEffects = Result<(Option<Wr>, PcWr), Exception>;

#[derive(Debug)]
pub struct Cpu {
    /// `x1` through `x31`.
    regs: [Reg; 31],
    pc: Reg,
    features: CpuFeatures,
}

impl Cpu {
    pub fn new(pc: Reg, features: CpuFeatures) -> Self {
        Self {
            regs: [0; 31],
            pc,
            features,
        }
    }

    /// Gets the features enabled for this CPU.
    pub fn features(&self) -> CpuFeatures {
        self.features
    }

    /// Gets the value stored in an `x*` register.
    pub fn r(&self, no: RegNo) -> Reg {
        match no.get() {
            0 => 0,
            1..=31 => self.regs[usize::from(no.get() - 1)],
            _ => unreachable!(),
        }
    }

    /// Sets the value stored in an `x*` register.
    pub fn w(&mut self, no: RegNo, val: Reg) {
        match no.get() {
            0 => {}
            1..=31 => self.regs[usize::from(no.get() - 1)] = val,
            _ => unreachable!(),
        }
    }

    /// Gets the value stored in the `pc` register.
    pub fn r_pc(&self) -> Reg {
        self.pc
    }

    /// Sets the value stored in the `pc` register.
    pub fn w_pc(&mut self, val: Reg) {
        self.pc = val;
    }

    /// Advances `pc` to the next instruction. If the C extension is enabled, reads the instruction
    /// `pc` is currently on to find its length; otherwise, simply adds 4.
    pub fn advance_to_next(&mut self, mem: &Memory) -> Result<(), Exception> {
        self.pc = self.pc.wrapping_add({
            if self.features().c {
                let parcel = mem.instr_fetch::<u16>(self.pc)?;
                if parcel & 0b11 == 0b11 { 4 } else { 2 }
            } else {
                4
            }
        });
        Ok(())
    }

    /// Runs one instruction.
    pub fn step(&mut self, mem: &mut Memory) -> Result<(), Exception> {
        fn chk<I, V: Into<Reg>>(i: Option<I>, v: V) -> Result<I, Exception> {
            i.ok_or(Exception {
                code: ExceptionCode::InstrIllegal,
                tval: v.into(),
            })
        }

        let (instr, len) = if self.features().c {
            let parcel = mem.instr_fetch::<u16>(self.pc)?;
            if parcel & 0b11 == 0b11 {
                let second = mem.instr_fetch::<u16>(self.pc.wrapping_add(2))?;
                let word = u32::from(second) << 16 | u32::from(parcel);
                (chk(decoder::decode_len4(word), word)?, 4)
            } else {
                (chk(decoder::decode_len2(parcel), parcel)?.expand(), 2)
            }
        } else {
            let word = mem.instr_fetch::<u32>(self.pc)?;
            (chk(decoder::decode_len4(word), word)?, 4)
        };

        let (wr, pc_wr) = self.instr(mem, instr, len)?;

        // no exceptions can happen past this point
        if let Some(wr) = wr {
            self.w(wr.0, wr.1);
        }
        self.w_pc(pc_wr.0);

        Ok(())
    }

    fn instr(&self, mem: &mut Memory, instr: Instr, len: u64) -> SideEffects {
        fn n<T>(_: T) -> Option<Wr> {
            None
        }
        let next = self.pc.wrapping_add(len);
        let mut pc_wr = PcWr(next);
        #[expect(clippy::unit_arg)]
        let wr = match instr {
            Instr::Lui { rd, imm } => Some(Wr(rd, sext(imm))),
            Instr::Auipc { rd, imm } => Some(Wr(rd, self.pc.wrapping_add(sext(imm)))),
            Instr::Jal { rd, imm } => {
                let wr = Wr(rd, next);
                pc_wr = self.jump_rel(imm)?;
                Some(wr)
            }
            Instr::Jalr { rd, rs1, imm } => {
                let v = self.r(rs1);
                let wr = Wr(rd, next);
                pc_wr = self.jump(v.wrapping_add(sext(imm)) & !1)?;
                Some(wr)
            }
            Instr::Beq { rs1, rs2, imm } => {
                n(pc_wr = self.branch(self.r(rs1) == self.r(rs2), imm, next)?)
            }
            Instr::Bne { rs1, rs2, imm } => {
                n(pc_wr = self.branch(self.r(rs1) != self.r(rs2), imm, next)?)
            }
            Instr::Blt { rs1, rs2, imm } => n(pc_wr = self.branch(
                self.r(rs1).cast_signed() < self.r(rs2).cast_signed(),
                imm,
                next,
            )?),
            Instr::Bge { rs1, rs2, imm } => n(pc_wr = self.branch(
                self.r(rs1).cast_signed() >= self.r(rs2).cast_signed(),
                imm,
                next,
            )?),
            Instr::Bltu { rs1, rs2, imm } => {
                n(pc_wr = self.branch(self.r(rs1) < self.r(rs2), imm, next)?)
            }
            Instr::Bgeu { rs1, rs2, imm } => {
                n(pc_wr = self.branch(self.r(rs1) >= self.r(rs2), imm, next)?)
            }
            Instr::Lb { rd, rs1, imm } => Some(self.load_sext::<u8>(mem, rd, rs1, imm)?),
            Instr::Lh { rd, rs1, imm } => Some(self.load_sext::<u16>(mem, rd, rs1, imm)?),
            Instr::Lw { rd, rs1, imm } => Some(self.load_sext::<u32>(mem, rd, rs1, imm)?),
            Instr::Ld { rd, rs1, imm } => Some(self.load_sext::<u64>(mem, rd, rs1, imm)?),
            Instr::Lbu { rd, rs1, imm } => Some(self.load_zext::<u8>(mem, rd, rs1, imm)?),
            Instr::Lhu { rd, rs1, imm } => Some(self.load_zext::<u16>(mem, rd, rs1, imm)?),
            Instr::Lwu { rd, rs1, imm } => Some(self.load_zext::<u32>(mem, rd, rs1, imm)?),
            Instr::Sb { rs1, rs2, imm } => n(self.store::<u8>(mem, rs1, rs2, imm)?),
            Instr::Sh { rs1, rs2, imm } => n(self.store::<u16>(mem, rs1, rs2, imm)?),
            Instr::Sw { rs1, rs2, imm } => n(self.store::<u32>(mem, rs1, rs2, imm)?),
            Instr::Sd { rs1, rs2, imm } => n(self.store::<u64>(mem, rs1, rs2, imm)?),
            Instr::Addi { rd, rs1, imm } => Some(Wr(rd, self.r(rs1).wrapping_add(sext(imm)))),
            Instr::Addiw { rd, rs1, imm } => {
                // no need to mask rs1 since 64-bit wrapping addition then masked to the low 32 is
                // equivalent to 32-bit wrapping addition
                Some(Wr(rd, word(self.r(rs1).wrapping_add(sext(imm)))))
            }
            Instr::Slti { rd, rs1, imm } => {
                let v = self.r(rs1).cast_signed() < sext(imm).cast_signed();
                Some(Wr(rd, Reg::from(v)))
            }
            Instr::Sltiu { rd, rs1, imm } => Some(Wr(rd, Reg::from(self.r(rs1) < sext(imm)))),
            Instr::Xori { rd, rs1, imm } => Some(Wr(rd, self.r(rs1) ^ sext(imm))),
            Instr::Ori { rd, rs1, imm } => Some(Wr(rd, self.r(rs1) | sext(imm))),
            Instr::Andi { rd, rs1, imm } => Some(Wr(rd, self.r(rs1) & sext(imm))),
            Instr::Slli { rd, rs1, shamt } => Some(Wr(rd, self.r(rs1) << shamt.get())),
            Instr::Slliw { rd, rs1, shamt } => {
                // no need to mask rs1 since the high 32 bits cannot possibly make it into the low
                // 32 like they can with srliw
                Some(Wr(rd, word(self.r(rs1) << shamt.get())))
            }
            Instr::Srli { rd, rs1, shamt } => Some(Wr(rd, self.r(rs1) >> shamt.get())),
            Instr::Srliw { rd, rs1, shamt } => {
                // rs1 needs to be masked, consider rs1=0x0001_ffff_ffff and shamt=1 without masking:
                //   shifted = 0xffff_ffff
                //   sign-extended = 0xffff_ffff_ffff_ffff
                // versus with masking
                //   masked = 0xffff_ffff
                //   shifted = 0x7fff_ffff
                //   sign-extended = 0x0000_0000_7fff_ffff
                Some(Wr(rd, word(lo32(self.r(rs1)) >> shamt.get())))
            }
            Instr::Srai { rd, rs1, shamt } => {
                let v = (self.r(rs1).cast_signed() >> shamt.get()).cast_unsigned();
                Some(Wr(rd, v))
            }
            Instr::Sraiw { rd, rs1, shamt } => {
                // rs1 needs to be masked, see the comment on srliw; i32 arithmetic is natural here
                let lhs = u32::trunc_from(self.r(rs1)).cast_signed();
                Some(Wr(rd, i64::from(lhs >> shamt.get()).cast_unsigned()))
            }
            Instr::Add { rd, rs1, rs2 } => Some(Wr(rd, self.r(rs1).wrapping_add(self.r(rs2)))),
            Instr::Addw { rd, rs1, rs2 } => {
                // no need to mask rs1 or rs2 since 64-bit wrapping addition then masked to the low
                // 32 is equivalent to 32-bit wrapping addition
                Some(Wr(rd, word(self.r(rs1).wrapping_add(self.r(rs2)))))
            }
            Instr::Sub { rd, rs1, rs2 } => Some(Wr(rd, self.r(rs1).wrapping_sub(self.r(rs2)))),
            Instr::Subw { rd, rs1, rs2 } => {
                // no need to mask rs1 or rs2 since 64-bit wrapping subtraction then masked to the
                // low 32 is equivalent to 32-bit wrapping subtracttion
                Some(Wr(rd, word(self.r(rs1).wrapping_sub(self.r(rs2)))))
            }
            Instr::Sll { rd, rs1, rs2 } => Some(Wr(rd, self.r(rs1) << (self.r(rs2) & 0b0011_1111))),
            Instr::Sllw { rd, rs1, rs2 } => {
                // no need to mask rs1 since the high 32 bits cannot possibly make it into the low
                // 32 like they can with srlw
                Some(Wr(rd, word(self.r(rs1) << (self.r(rs2) & 0b0001_1111))))
            }
            Instr::Slt { rd, rs1, rs2 } => {
                let v = self.r(rs1).cast_signed() < self.r(rs2).cast_signed();
                Some(Wr(rd, Reg::from(v)))
            }
            Instr::Sltu { rd, rs1, rs2 } => Some(Wr(rd, Reg::from(self.r(rs1) < self.r(rs2)))),
            Instr::Xor { rd, rs1, rs2 } => Some(Wr(rd, self.r(rs1) ^ self.r(rs2))),
            Instr::Srl { rd, rs1, rs2 } => Some(Wr(rd, self.r(rs1) >> (self.r(rs2) & 0b0011_1111))),
            Instr::Srlw { rd, rs1, rs2 } => {
                // rs1 needs to be masked, see the comment at srliw
                Some(Wr(
                    rd,
                    word(lo32(self.r(rs1)) >> (self.r(rs2) & 0b0001_1111)),
                ))
            }
            Instr::Sra { rd, rs1, rs2 } => {
                let v = (self.r(rs1).cast_signed() >> (self.r(rs2) & 0b0011_1111)).cast_unsigned();
                Some(Wr(rd, v))
            }
            Instr::Sraw { rd, rs1, rs2 } => {
                // use i32 arithmetic to sign-extend
                let lhs = u32::trunc_from(self.r(rs1)).cast_signed();
                let rhs = self.r(rs2) & 0b0001_1111;
                Some(Wr(rd, i64::from(lhs >> rhs).cast_unsigned()))
            }
            Instr::Or { rd, rs1, rs2 } => Some(Wr(rd, self.r(rs1) | self.r(rs2))),
            Instr::And { rd, rs1, rs2 } => Some(Wr(rd, self.r(rs1) & self.r(rs2))),
            Instr::Fence { .. } => None, // no-op on a single hart with no dma/mmio
            Instr::Ecall => {
                return Err(Exception {
                    code: ExceptionCode::EcallUMode,
                    tval: 0,
                });
            }
            Instr::Ebreak => {
                return Err(Exception {
                    code: ExceptionCode::Breakpoint,
                    tval: self.pc,
                });
            }
            Instr::Mul { rd, rs1, rs2 } => Some(Wr(rd, self.r(rs1).wrapping_mul(self.r(rs2)))),
            Instr::Mulh { rd, rs1, rs2 } => {
                let x = i128::from(self.r(rs1).cast_signed());
                let y = i128::from(self.r(rs2).cast_signed());
                Some(Wr(rd, Reg::fit_from((x * y).cast_unsigned() >> 64)))
            }
            Instr::Mulw { rd, rs1, rs2 } => {
                let x = lo32(self.r(rs1));
                let y = lo32(self.r(rs2));
                Some(Wr(rd, word(x.wrapping_mul(y))))
            }
            Instr::Mulhu { rd, rs1, rs2 } => {
                Some(Wr(rd, self.r(rs1).carrying_mul(self.r(rs2), 0).1))
            }
            Instr::Mulhsu { rd, rs1, rs2 } => {
                let x = i128::from(self.r(rs1).cast_signed());
                let y = i128::from(self.r(rs2));
                Some(Wr(rd, Reg::fit_from((x * y).cast_unsigned() >> 64)))
            }
            Instr::Div { rd, rs1, rs2 } => {
                let lhs = self.r(rs1).cast_signed();
                let rhs = self.r(rs2).cast_signed();
                if rhs == 0 {
                    Some(Wr(rd, Reg::MAX))
                } else {
                    Some(Wr(rd, lhs.wrapping_div(rhs).cast_unsigned()))
                }
            }
            Instr::Divw { rd, rs1, rs2 } => {
                // rs1/rs2 need to be masked since the upper 32 bits affect the result; i32
                // arithmetic is natural here
                let lhs = u32::trunc_from(self.r(rs1)).cast_signed();
                let rhs = u32::trunc_from(self.r(rs2)).cast_signed();
                if rhs == 0 {
                    Some(Wr(rd, Reg::MAX))
                } else {
                    Some(Wr(rd, i64::from(lhs.wrapping_div(rhs)).cast_unsigned()))
                }
            }
            Instr::Divu { rd, rs1, rs2 } => {
                let lhs = self.r(rs1);
                let rhs = self.r(rs2);
                if rhs == 0 {
                    Some(Wr(rd, Reg::MAX))
                } else {
                    Some(Wr(rd, lhs.wrapping_div(rhs)))
                }
            }
            Instr::Divuw { rd, rs1, rs2 } => {
                // rs1/rs2 need to be masked since the upper 32 bits affect the result
                let lhs = lo32(self.r(rs1));
                let rhs = lo32(self.r(rs2));
                if rhs == 0 {
                    Some(Wr(rd, Reg::MAX))
                } else {
                    Some(Wr(rd, word(lhs.wrapping_div(rhs))))
                }
            }
            Instr::Rem { rd, rs1, rs2 } => {
                let lhs = self.r(rs1).cast_signed();
                let rhs = self.r(rs2).cast_signed();
                let v = if rhs == 0 { lhs } else { lhs.wrapping_rem(rhs) };
                Some(Wr(rd, v.cast_unsigned()))
            }
            Instr::Remw { rd, rs1, rs2 } => {
                // rs1/rs2 need to be masked since the upper 32 bits affect the result; i32
                // arithmetic is natural here
                let lhs = u32::trunc_from(self.r(rs1)).cast_signed();
                let rhs = u32::trunc_from(self.r(rs2)).cast_signed();
                let v = if rhs == 0 { lhs } else { lhs.wrapping_rem(rhs) };
                Some(Wr(rd, i64::from(v).cast_unsigned()))
            }
            Instr::Remu { rd, rs1, rs2 } => {
                let lhs = self.r(rs1);
                let rhs = self.r(rs2);
                let v = if rhs == 0 { lhs } else { lhs.wrapping_rem(rhs) };
                Some(Wr(rd, v))
            }
            Instr::Remuw { rd, rs1, rs2 } => {
                // rs1/rs2 need to be masked since the upper 32 bits affect the result
                let lhs = lo32(self.r(rs1));
                let rhs = lo32(self.r(rs2));
                let v = if rhs == 0 { lhs } else { lhs.wrapping_rem(rhs) };
                Some(Wr(rd, word(v)))
            }
        };
        Ok((wr, pc_wr))
    }

    fn jump(&self, pc: Reg) -> Result<PcWr, Exception> {
        if !self.features().c && pc & 0b11 != 0 {
            Err(Exception {
                code: ExceptionCode::InstrMisaligned,
                tval: pc,
            })
        } else {
            Ok(PcWr(pc))
        }
    }

    fn jump_rel(&self, offset: Imm) -> Result<PcWr, Exception> {
        self.jump(self.pc.wrapping_add(sext(offset)))
    }

    fn branch(&self, condition: bool, offset: Imm, next: Reg) -> Result<PcWr, Exception> {
        if condition {
            self.jump_rel(offset)
        } else {
            Ok(PcWr(next))
        }
    }

    fn load_sext<T: ReadWriteLe + Sext>(
        &self,
        mem: &Memory,
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    ) -> Result<Wr, Exception> {
        let addr = self.r(rs1).wrapping_add(sext(imm));
        let v = mem.load::<T>(addr)?;
        Ok(Wr(rd, sext(v)))
    }

    fn load_zext<T: ReadWriteLe + Into<Reg>>(
        &self,
        mem: &Memory,
        rd: RegNo,
        rs1: RegNo,
        imm: Imm,
    ) -> Result<Wr, Exception> {
        let addr = self.r(rs1).wrapping_add(sext(imm));
        let v = mem.load::<T>(addr)?;
        Ok(Wr(rd, v.into()))
    }

    fn store<T: ReadWriteLe + TruncFrom<Reg>>(
        &self,
        mem: &mut Memory,
        rs1: RegNo,
        rs2: RegNo,
        imm: Imm,
    ) -> Result<(), Exception> {
        let addr = self.r(rs1).wrapping_add(sext(imm));
        let v = T::trunc_from(self.r(rs2));
        mem.store::<T>(addr, v)
    }
}

// ----------------------------------------------------------------------------
// current stand-in for the run loop

/// Kludge.
///
/// # Panics
///
/// If `bytes` is larger than 65536 bytes, on an I/O error when printing to stdout, or if an `ecall`
/// with x17 not equal to either 0 or 1 is performed.
pub fn run(bytes: &[u8]) -> Result<u8, (Exception, Reg)> {
    fn x(no: u8) -> RegNo {
        match RegNo::new(no) {
            Some(r) => r,
            None => unreachable!(),
        }
    }

    assert!(bytes.len() <= 65536, "code bytes too large");
    let Some(mut code_region) = MemRegion::new(0x7000_0000, 65536, MemPerms::Rx) else {
        unreachable!()
    };
    code_region.data_mut()[..bytes.len()].copy_from_slice(bytes);
    let Some(data_region) = MemRegion::new(0x8000_0000, 1_048_576, MemPerms::Rw) else {
        unreachable!()
    };
    let Ok(mut mem) = Memory::new(vec![code_region, data_region]) else {
        unreachable!()
    };

    let mut cpu = Cpu::new(0x7000_0000, CpuFeatures { c: true });
    loop {
        if let Err(ex) = cpu.step(&mut mem) {
            if ex.code == ExceptionCode::EcallUMode {
                match cpu.r(x(17)) {
                    0 => break Ok(u8::trunc_from(cpu.r(x(10)))),
                    1 => {
                        let bytes = mem
                            .read_bytes(cpu.r(x(10)), usize::fit_from(cpu.r(x(11))))
                            .map_err(|e| (e, cpu.r_pc()))?;
                        if let Err(e) = std::io::stdout().write_all(&bytes) {
                            panic!("io error when printing to stdout: {e}");
                        }
                        cpu.advance_to_next(&mem).map_err(|e| (e, cpu.r_pc()))?;
                    }
                    no => panic!("unknown ecall: {no}"),
                }
            } else {
                break Err((ex, cpu.r_pc()));
            }
        }
    }
}
