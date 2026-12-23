// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

pub mod cpu;
pub mod exceptions;
pub mod memory;

/// A 64-bit CPU register.
pub type Reg = u64;

use std::borrow::Cow;

use crate::instr::RegNo;
use cpu::{Cpu, CpuFeatures};
use exceptions::Exception;
use memory::{Addr, MemPerms, Memory, ReadWriteLe};

/// A [`Cpu`] and [`Memory`], paired together.
#[derive(Debug)]
pub struct Machine {
    cpu: Cpu,
    mem: Memory,
}

impl Machine {
    pub const fn new(cpu: Cpu, mem: Memory) -> Self {
        Self { cpu, mem }
    }

    /// See [`Cpu::r`].
    pub fn r(&self, no: RegNo) -> Reg {
        self.cpu.r(no)
    }

    /// See [`Cpu::w`].
    pub fn w(&mut self, no: RegNo, val: Reg) {
        self.cpu.w(no, val);
    }

    /// See [`Cpu::r_pc`].
    pub fn r_pc(&self) -> Reg {
        self.cpu.r_pc()
    }

    /// See [`Cpu::w_pc`].
    pub fn w_pc(&mut self, val: Reg) {
        self.cpu.w_pc(val);
    }

    /// See [`Cpu::clear_reservation`].
    pub fn clear_reservation(&mut self) {
        self.cpu.clear_reservation();
    }

    /// See [`Cpu::features`].
    pub fn features(&self) -> CpuFeatures {
        self.cpu.features()
    }

    /// See [`Cpu::advance_to_next`].
    pub fn advance_to_next(&mut self) -> Result<(), Exception> {
        self.cpu.advance_to_next(&self.mem)
    }

    /// See [`Cpu::step`].
    pub fn step(&mut self) -> Result<(), Exception> {
        self.cpu.step(&mut self.mem)
    }

    /// See [`Memory::accessible`].
    pub fn accessible(&self, addr: Addr, len: usize, allowed: fn(MemPerms) -> bool) -> bool {
        self.mem.accessible(addr, len, allowed)
    }

    /// See [`Memory::read_bytes`].
    pub fn read_bytes(&self, addr: Addr, len: usize) -> Result<Cow<'_, [u8]>, Exception> {
        self.mem.read_bytes(addr, len)
    }

    /// See [`Memory::read_bytes_into`].
    pub fn read_bytes_into(&self, addr: Addr, buf: &mut [u8]) -> Result<(), Exception> {
        self.mem.read_bytes_into(addr, buf)
    }

    /// See [`Memory::write_bytes`].
    pub fn write_bytes(&mut self, addr: Addr, bytes: &[u8]) -> Result<(), Exception> {
        self.mem.write_bytes(addr, bytes)
    }

    /// See [`Memory::load`].
    pub fn load<T: ReadWriteLe>(&self, addr: Addr) -> Result<T, Exception> {
        self.mem.load(addr)
    }

    /// See [`Memory::store`].
    pub fn store<T: ReadWriteLe>(&mut self, addr: Addr, val: T) -> Result<(), Exception> {
        self.mem.store(addr, val)
    }

    /// See [`Memory::instr_fetch`].
    pub fn instr_fetch<T: ReadWriteLe>(&self, addr: Addr) -> Result<T, Exception> {
        self.mem.instr_fetch(addr)
    }
}
