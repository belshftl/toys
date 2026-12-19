// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

use std::error::Error;
use std::path::PathBuf;

use rvemu::machine::cpu;

fn main() {
    match run() {
        Ok(rv) => std::process::exit(rv),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

fn run() -> Result<i32, Box<dyn Error>> {
    let args: Vec<_> = std::env::args_os().collect();
    let Some(program) = args.get(1).map(PathBuf::from) else {
        return Err("usage: run_program PROGRAM".into());
    };
    let bytes = std::fs::read(program)?;
    match cpu::run(&bytes) {
        Ok(rv) => Ok(i32::from(rv)),
        Err((ex, pc)) => Err(format!(
            "exception raised: {:?} pc={pc:#x} tval={:#x}",
            ex.code, ex.tval
        )
        .into()),
    }
}
