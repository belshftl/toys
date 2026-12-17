// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Diffs [`rvemu::disasm::disasm`]'s output against `llvm-objdump`, accounting for some differences
//! between the two.
//!
//! Ignored by default, as all the tests need `llvm-objcopy` and `llvm-objdump` installed. If
//! they're not in `$PATH`, you can set the `RVEMU_TESTS_LLVM_ROOT` environment variable to the
//! directory the `llvm-objcopy` and `llvm-objdump` binaries are in. `RVEMU_TESTS_SEED` can be set
//! to set the RNG seed used by [`random_words`].
//!
//! Older versions of `llvm-objdump` seem to format their output differently, which may break this
//! test. It was written against LLVM version 23.1.6.

use duct::{IntoExecutablePath, cmd};
use fastrand::Rng;
use regex::Regex;
use std::iter::repeat_with;
use std::path::PathBuf;
use std::sync::LazyLock;

const fn decode_le_words<const N: usize>(b: &[u8]) -> [u32; N] {
    assert!(
        b.len() == N * 4,
        "test words byte length must be a multiple of 4"
    );
    let mut out = [0u32; N];
    let mut i = 0;
    while i < N {
        let j = i * 4;
        out[i] = u32::from_le_bytes([b[j], b[j + 1], b[j + 2], b[j + 3]]);
        i += 1;
    }
    out
}

static DUMPED_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s+(?<pc>[0-9a-f]+):\s+(?<word>[0-9a-f]{8})\s+(?<instr><unknown>|[a-z.]+)(?:\s+(?<operands>[\sa-z0-9()+\-,]+?))?(?:\s+<[^>]*>)?$").expect("regex should be correct")
});

// duct prepends `./` to `Path` program names, but keeps `OsStr`/`&str` ones unchanged
enum ToolPath {
    Path(PathBuf),
    Name(&'static str),
}

impl IntoExecutablePath for ToolPath {
    fn to_executable(self) -> std::ffi::OsString {
        match self {
            ToolPath::Path(path) => path.to_executable(),
            ToolPath::Name(name) => name.to_executable(),
        }
    }
}

fn llvm_tool_path(name: &'static str) -> ToolPath {
    if let Some(var) = std::env::var_os("RVEMU_TESTS_LLVM_ROOT") {
        ToolPath::Path(PathBuf::from(var).join(name))
    } else {
        ToolPath::Name(name)
    }
}

fn llvm_objdump(words: &[u32]) -> String {
    assert_ne!(words, [], "words to dump should be non-empty");
    let le_bytes: Vec<u8> = words.iter().flat_map(|&w| w.to_le_bytes()).collect();
    cmd!(
        llvm_tool_path("llvm-objcopy"),
        "-I",
        "binary",
        "-O",
        "elf64-littleriscv",
        "--rename-section",
        ".data=.text,alloc,load,readonly,code,contents",
        "-",
        "-",
    )
    .pipe(cmd!(
        llvm_tool_path("llvm-objdump"),
        "-d",
        "--triple=riscv64",
        "--mattr=+m",
        "-M",
        "no-aliases,numeric",
        "-",
    ))
    .stdin_bytes(le_bytes)
    .read()
    .expect("should've successfully spawned llvm-objcopy/llvm-objdump")
}

fn format(words: &[u32]) -> String {
    rvemu::decode::fmt::format(words).expect("words to dump should be non-empty")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DumpedLine<'a> {
    pub pc: &'a str,
    pub word: &'a str,
    pub instr: &'a str,
    pub operands: &'a str,
}

fn parse_dump(dump: &str) -> Vec<DumpedLine<'_>> {
    let mut result = Vec::new();
    for line in dump.lines() {
        if let Some(caps) = DUMPED_LINE_RE.captures(line) {
            result.push(DumpedLine {
                pc: caps
                    .name("pc")
                    .expect("regex should've matched a 'pc' capture group")
                    .as_str(),
                word: caps
                    .name("word")
                    .expect("regex should've matched a 'word' capture group")
                    .as_str(),
                instr: caps
                    .name("instr")
                    .expect("regex should've matched an 'instr' capture group")
                    .as_str(),
                operands: caps.name("operands").map_or("", |m| m.as_str()),
            });
        }
    }
    result
}

fn run_diff(words: &[u32]) {
    let llvm = llvm_objdump(words);
    let llvm_parsed = parse_dump(&llvm);

    let fmt = format(words);
    let fmt_parsed = parse_dump(&fmt);

    assert_eq!(
        llvm_parsed.len(),
        words.len(),
        "parsed only {} dumped instructions from llvm-objdump output, compared to the {} given to it; maybe the installed llvm-objdump version formats output differently?",
        llvm_parsed.len(),
        words.len()
    );
    assert_eq!(
        fmt_parsed.len(),
        words.len(),
        "fmt only printed {} instructions of the {} given to it",
        fmt_parsed.len(),
        words.len()
    );

    for (l, f) in llvm_parsed.iter().zip(fmt_parsed.iter()) {
        let ls = format!("{}: {}    {} {}", l.pc, l.word, l.instr, l.operands);
        let fs = format!("{}: {}    {} {}", f.pc, f.word, f.instr, f.operands);
        println!("{ls:<55} | {fs:<55}");
        assert_eq!(l, f);
    }
}

#[test]
#[ignore = "requires llvm-objcopy and llvm-objdump installed"]
fn coverage() {
    const BYTES: &[u8] = include_bytes!("fixtures/coverage.bin");
    const WORDS: [u32; BYTES.len() / 4] = decode_le_words(BYTES);
    run_diff(&WORDS);
}

#[test]
#[ignore = "requires llvm-objcopy and llvm-objdump installed"]
fn random_words() {
    // llvm objdump correctly disassembles zicsr with no option to treat it as unknown, while we
    // don't support zicsr, exclude it from the random input
    fn is_zicsr(w: u32) -> bool {
        (w & 0x7f) == 0x73 && (w & 0x3000) != 0
    }

    // same reason as above, it seems to always disassemble zicbop which we don't support
    fn is_zicbop(w: u32) -> bool {
        (w & 0x7fff) == 0x6013 && matches!((w >> 20) & 0x1f, 0b00000 | 0b00001 | 0b00011)
    }

    // normalize fences like:
    // - set rd=0 rs1=0
    // - set fm=0000, unless fm=1000 pred=rw succ=rw (fence.tso)
    // this is what we already do, and the spec requires, but llvm objdump prints some fences as
    // unknown without this
    fn normalize_fence(w: u32) -> u32 {
        if w & 0x707f != 0x000f {
            // not a fence
            return w;
        }
        let w = w & !0x000f_8f80; // mask out rd/rs1
        let fm = w >> 28;
        let pred_succ = (w >> 20) & 0xff;
        if fm == 0b1000 && pred_succ == 0x33 {
            w
        } else {
            w & 0x0fff_ffff
        }
    }

    let mut rng = if let Ok(seed_str) = std::env::var("RVEMU_TESTS_SEED")
        && let Ok(seed) = seed_str.parse::<u64>()
    {
        Rng::with_seed(seed)
    } else {
        Rng::new()
    };
    println!("using RNG seed {}", rng.get_seed());
    let words: Vec<u32> = repeat_with(|| {
        loop {
            let w = (rng.u32(..(1 << 27)) << 5) | (rng.u32(..7) << 2) | 0b11;
            if !is_zicsr(w) && !is_zicbop(w) {
                break normalize_fence(w);
            }
        }
    })
    .take(10_000)
    .collect();

    run_diff(&words);
}
