// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

// only for the main module, not integration tests
#![forbid(clippy::expect_used)]

mod cli;

use owo_colors::{OwoColorize, Stream, SupportsColorsDisplay};
use std::borrow::Cow;
use std::fmt::{Display, Write as _};
use std::fs::File;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(windows)]
use std::os::windows::io::AsHandle;
use std::time::Duration;

use crate::cli::Cli;
use rvemu::decode::around::{Around, LineKind, around};
use rvemu::decode::fmt::fmt;
use rvemu::elf::load::load_executable;
use rvemu::instr::RegNo;
use rvemu::machine::exceptions::{Exception, ExceptionCode};
use rvemu::machine::memory::WantMemPerm;
use rvemu::machine::{Machine, Reg};
use rvemu::uint::fit::FitFrom;
use rvemu::uint::trunc::TruncFrom;

// ----------------------------------------------------------------------------
// constants
const CALL_EXIT: Reg = 93;
const CALL_READ: Reg = 63;
const CALL_WRITE: Reg = 64;
const CALL_NANOSLEEP: Reg = 101;

const EBADF: Reg = (-9i64).cast_unsigned();
const EFAULT: Reg = (-14i64).cast_unsigned();
const EINVAL: Reg = (-22i64).cast_unsigned();
const EIO: Reg = (-5i64).cast_unsigned();
const ENOSYS: Reg = (-38i64).cast_unsigned();

// ----------------------------------------------------------------------------
// epipe_eprint
#[track_caller]
fn epipe_eprint_impl(args: std::fmt::Arguments<'_>) {
    if let Err(e) = std::io::stderr().write_fmt(args)
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        panic!("io error while printing to stderr: {e}");
    }
}

macro_rules! epipe_eprint {
    ($($arg:tt)*) => {
        epipe_eprint_impl(std::format_args!($($arg)*))
    };
}

macro_rules! epipe_eprintln {
    () => {
        epipe_eprint_impl(std::format_args!("\n"))
    };
    ($($arg:tt)*) => {
        epipe_eprint_impl(std::format_args!("{}\n", std::format_args!($($arg)*)))
    };
}

// ----------------------------------------------------------------------------
// stdio struct
#[cfg(unix)]
fn clone(f: impl AsFd) -> std::io::Result<File> {
    Ok(File::from(f.as_fd().try_clone_to_owned()?))
}

#[cfg(windows)]
fn clone(h: impl AsHandle) -> std::io::Result<File> {
    Ok(File::from(h.as_handle().try_clone_to_owned()?))
}

struct Stdio {
    stdin: File,
    stdout: File,
    stderr: File,
}

// ----------------------------------------------------------------------------
// ecalls
enum EcallResult {
    Done,
    Exit(i32),
}

fn ecall(io: &mut Option<Stdio>, ma: &mut Machine) -> Result<EcallResult, Exception> {
    const MAX_RW_COUNT: usize = 1_048_576;

    fn ret(ma: &mut Machine, val: Reg) -> Result<EcallResult, Exception> {
        ma.clear_reservation();
        ma.w(RegNo::X10, val);
        ma.advance_to_next()?;
        Ok(EcallResult::Done)
    }

    match ma.r(RegNo::X17) {
        CALL_EXIT => {
            let status = u8::trunc_from(ma.r(RegNo::X10));
            Ok(EcallResult::Exit(i32::from(status)))
        }
        CALL_READ => {
            let fd = ma.r(RegNo::X10);
            let buf = ma.r(RegNo::X11);
            let count = ma.r(RegNo::X12);
            if fd != 0 {
                return ret(ma, EBADF);
            }
            if count == 0 {
                return ret(ma, 0);
            }
            if count > i64::MAX.cast_unsigned() {
                return ret(ma, EFAULT);
            }
            let Ok(count) = usize::try_from(count) else {
                return ret(ma, EFAULT);
            };
            if !ma.accessible(buf, count, WantMemPerm::Write) {
                return ret(ma, EFAULT);
            }
            let Some(io) = io else {
                // --fail-io set
                return ret(ma, EIO);
            };
            let mut r = vec![0u8; count.min(MAX_RW_COUNT)].into_boxed_slice();
            let Ok(read) = io.stdin.read(&mut r) else {
                return ret(ma, EIO);
            };
            if ma.write_bytes(buf, &r[..read]).is_err() {
                return ret(ma, EFAULT);
            }
            ret(ma, u64::fit_from(read))
        }
        CALL_WRITE => {
            let fd = ma.r(RegNo::X10);
            let buf = ma.r(RegNo::X11);
            let count = ma.r(RegNo::X12);
            let output = match fd {
                1 => io.as_mut().map(|i| &mut i.stdout),
                2 => io.as_mut().map(|i| &mut i.stderr),
                _ => return ret(ma, EBADF),
            };
            if count == 0 {
                return ret(ma, 0);
            }
            if count > i64::MAX.cast_unsigned() {
                return ret(ma, EFAULT);
            }
            let Ok(count) = usize::try_from(count) else {
                return ret(ma, EFAULT);
            };
            if !ma.accessible(buf, count, WantMemPerm::Read) {
                return ret(ma, EFAULT);
            }
            let Ok(w) = ma.read_bytes(buf, count.min(MAX_RW_COUNT)) else {
                return ret(ma, EFAULT);
            };
            let Some(output) = output else {
                // --fail-io set
                return ret(ma, EIO);
            };
            let Ok(written) = output.write(&w) else {
                return ret(ma, EIO);
            };
            ret(ma, u64::fit_from(written))
        }
        CALL_NANOSLEEP => {
            let ptr = ma.r(RegNo::X10);
            let Ok(tv_sec) = ma.load::<u64>(ptr) else {
                return ret(ma, EFAULT);
            };
            let Some(ptr) = ptr.checked_add(8) else {
                return ret(ma, EFAULT);
            };
            let Ok(tv_nsec) = ma.load::<u64>(ptr) else {
                return ret(ma, EFAULT);
            };
            // EFAULT before EINVAL
            if ma.r(RegNo::X11) != 0 {
                return ret(ma, EINVAL);
            }
            let Ok(tv_nsec) = u32::try_from(tv_nsec) else {
                return ret(ma, EINVAL);
            };
            if tv_sec.cast_signed() < 0 || tv_nsec > 999_999_999 {
                return ret(ma, EINVAL);
            }
            let dur = Duration::new(tv_sec, tv_nsec);
            std::thread::sleep(dur);
            ret(ma, 0)
        }
        _ => ret(ma, ENOSYS),
    }
}

// ----------------------------------------------------------------------------
// debug disassembly
fn print_around(ar: &Around) {
    fn c<'a, T: Display, U: Display, F: Fn(&'a T) -> U>(
        d: &'a T,
        f: F,
    ) -> SupportsColorsDisplay<'a, T, U, F> {
        d.if_supports_color(Stream::Stderr, f)
    }

    fn hex_digits(n: u64) -> usize {
        usize::fit_from(n.checked_ilog2().unwrap_or(0) / 4 + 1)
    }

    let dim_colon = c(&":", |s| s.dimmed());
    let pc_start = c(&" pc >  ", |s| s.bold());
    let uncertain = c(&" (?)   ", |s| s.yellow());
    let gap = "       ";
    let ellipsis = c(&"       ...", |s| s.dimmed());

    let width = ar
        .lines
        .iter()
        .map(|l| hex_digits(l.addr))
        .max()
        .unwrap_or(1);
    if ar.more_before {
        epipe_eprintln!("{ellipsis}");
    }
    for (i, line) in ar.lines.iter().enumerate() {
        let at_pc = i == ar.pc_index;
        let prefix: &dyn Display = match (at_pc, line.uncertain) {
            (true, _) => &pc_start,
            (false, true) => &uncertain,
            (false, false) => &gap,
        };
        let (parcels, note) = match &line.kind {
            LineKind::Instr(p) => (&p[..], None),
            LineKind::Truncated(p) => (&p[..], Some("(truncated)")),
            LineKind::NotExecutable => (&[][..], Some("(not executable)")),
            LineKind::Misaligned => (&[][..], Some("(misaligned)")),
        };
        let mut hex = String::new();
        for p in parcels.iter().rev() {
            _ = write!(hex, "{p:04x}");
        }
        if hex.is_empty() {
            hex.push('-');
        }
        match note {
            Some(note) => epipe_eprint!(
                "{prefix}{:>width$x}{dim_colon} {:<15} {}",
                c(&line.addr, |a| a.dimmed()),
                c(&hex, |h| h.red()),
                c(&note, |n| n.red()),
            ),
            None => epipe_eprint!(
                "{prefix}{:>width$x}{dim_colon} {hex:<15} {}",
                c(&line.addr, |a| a.dimmed()),
                fmt(parcels, line.addr),
            ),
        }
        epipe_eprintln!();
    }
    if ar.more_after {
        epipe_eprintln!("{ellipsis}");
    }
}

// ----------------------------------------------------------------------------
// main
fn run() -> Result<i32, Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().collect();
    let argv0 = args
        .first()
        .map_or(Cow::Borrowed("rvemu"), |s| s.to_string_lossy());

    let cli = Cli::parse()?;
    if cli.help {
        epipe_eprint!(
            "\
usage: {argv0} [options] executable
run a little-endian RV64IMAC ELF executable

options:
      --fail-io                make `read`/`write` calls always fail with EIO instead of succeeding
  -h, --help                   display this help and exit
  -V, --version                output version information and exit
"
        );
        return Ok(0);
    }
    if cli.version {
        epipe_eprintln!("rvemu v0.1.0");
        return Ok(0);
    }
    let Some(executable) = cli.executable else {
        epipe_eprint!(
            "\
usage: {argv0} [options] executable
try '--help' for more info
"
        );
        return Ok(2);
    };

    let mut stdio = (!cli.fail_io).then_some(Stdio {
        stdin: clone(std::io::stdin())?,
        stdout: clone(std::io::stdout())?,
        stderr: clone(std::io::stderr())?,
    });

    let mut ma = {
        let mut bytes = Vec::new();
        let file = File::open(executable)?;
        let read = file.take(10_485_760 + 1).read_to_end(&mut bytes)?;
        if read > 10_485_760 {
            return Err(
                "input executable is too large; the maximum allowed size is 10485760 bytes (10MiB)"
                    .into(),
            );
        }
        load_executable(&bytes)?
    };

    loop {
        if let Err(mut ex) = ma.step() {
            if ex.code == ExceptionCode::EcallUMode {
                match ecall(&mut stdio, &mut ma) {
                    Ok(r) => match r {
                        EcallResult::Done => continue,
                        EcallResult::Exit(rv) => break Ok(rv),
                    },
                    Err(e) => ex = e,
                }
            }
            epipe_eprintln!(
                "unhandled CPU exception: {}, tval = {:016x}",
                ex.code,
                ex.tval
            );
            epipe_eprintln!();
            epipe_eprintln!("registers:");
            epipe_eprintln!("  pc  = {:016x}", ma.r_pc());
            for x in 1u8..=31u8 {
                epipe_eprintln!("  x{:<2} = {:016x}", x, ma.r(RegNo::masked(x)));
            }
            let ar = around(
                |a| ma.instr_fetch::<u16>(a).ok(),
                ma.r_pc(),
                ma.features().c,
                8,
                8,
            );
            epipe_eprintln!();
            epipe_eprintln!("disassembly around pc:");
            print_around(&ar);
            break Ok(3);
        }
    }
}

fn main() {
    match run() {
        Ok(rv) => std::process::exit(rv),
        Err(e) => {
            epipe_eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
