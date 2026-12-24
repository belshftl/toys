// SPDX-FileCopyrightText: 2026 belshftl
// SPDX-License-Identifier: MIT

//! Command-line arguments.

use lexopt::prelude::*;
use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub struct Cli {
    pub fail_io: bool,
    pub help: bool,
    pub version: bool,
    pub executable: Option<PathBuf>,
}

impl Cli {
    pub fn parse() -> Result<Self, lexopt::Error> {
        let mut parser = lexopt::Parser::from_env();

        let mut cli = Cli::default();

        while let Some(arg) = parser.next()? {
            match arg {
                Long("fail-io") => cli.fail_io = true,
                Short('h') | Long("help") => cli.help = true,
                Short('V') | Long("version") => cli.version = true,
                Value(v) if cli.executable.is_none() => {
                    cli.executable = Some(PathBuf::from(v));
                }
                _ => return Err(arg.unexpected()),
            }
        }

        Ok(cli)
    }
}
