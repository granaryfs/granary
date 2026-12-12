// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

mod selector;

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use granary_artifact_distribution::Catalog;

const USAGE: &str = "usage: granary-artifact-admin register CATALOG RECEIPT | select CATALOG SCOPE ADAPTER NAME EXPECTED_REVISION RECEIPT_ID | status CATALOG SCOPE ADAPTER NAME | credential-digest";

fn text(value: &OsStr) -> io::Result<&str> {
    value.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a text identifier or revision",
        )
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [command] if ["help", "--help", "-h"].iter().any(|flag| command == *flag) => {
            USAGE.to_owned()
        }
        [command] if command == "--version" => {
            concat!("granary-artifact-admin ", env!("CARGO_PKG_VERSION")).to_owned()
        }
        [command, directory, source] if command == "register" => {
            selector::register(Path::new(directory), Path::new(source))?
        }
        [command, directory, scope, adapter, name, expected, id] if command == "select" => {
            let selected = selector::select(
                Path::new(directory),
                text(scope)?,
                text(adapter)?,
                text(name)?,
                text(expected)?.parse()?,
                text(id)?,
            )?;
            serde_json::to_string(&selected)?
        }
        [command, directory, scope, adapter, name] if command == "status" => {
            let catalog = Catalog::new(PathBuf::from(directory));
            serde_json::to_string(&catalog.selector(text(scope)?, text(adapter)?, text(name)?)?)?
        }
        [command] if command == "credential-digest" => {
            let mut bytes = Vec::new();
            io::stdin().take(257).read_to_end(&mut bytes)?;
            if !(32..=256).contains(&bytes.len()) || !bytes.iter().all(u8::is_ascii_hexdigit) {
                return Err(
                    "expected 32–256 hexadecimal characters without a newline on stdin".into(),
                );
            }
            blake3::hash(&bytes).to_hex().to_string()
        }
        _ => return Err(USAGE.into()),
    };
    writeln!(io::stdout().lock(), "{result}")?;
    Ok(())
}
