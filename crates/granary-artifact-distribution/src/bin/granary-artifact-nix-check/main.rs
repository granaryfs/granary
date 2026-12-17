// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Check a Nix binary cache against a closure the way the publisher does,
//! without holding roots or publishing.
//!
//! The path-info answer is planned by [`preflight::plan_path_info`], the
//! publisher's planning step, and the cache is checked against that plan by
//! [`check_release`], the publisher's cache check. With
//! `--write-descriptor` the closure descriptor is first written into the
//! cache, as the publisher writes it after `nix copy`; nothing else is
//! written.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use granary_artifact_distribution::nix_release::narinfo::TrustedPublicKey;
use granary_artifact_distribution::nix_release::release::{DESCRIPTOR_FILE, check_release};
use granary_bench::json::Json;
use granary_bench::nix_closure::path_info::MAX_ANSWER_BYTES;
use granary_bench::nix_closure::preflight;
use granary_bench::nix_closure::store_path::StoreBasename;

const USAGE: &str = "\
Usage: granary-artifact-nix-check --cache DIR --path-info FILE
       --root /nix/store/PATH --trusted-public-key NAME:BASE64
       [--write-descriptor]

Repeat --root and --trusted-public-key as needed. FILE holds the answer of
nix path-info --json --json-format 2 --recursive for the roots. DIR is an
uncompressed cache written by nix copy, with the closure descriptor
granary-closure.json at its root as the publisher leaves it before
publication. With --write-descriptor the descriptor must be absent and is
written from the plan first, as the publisher does. The answer and the cache
are checked with the publisher's own planning and cache checks; nothing else
is written. On success a JSON object on stdout describes the checked
closure; on refusal the reason goes to stderr and the exit status is 1.";

#[derive(Debug, PartialEq, Eq)]
struct Args {
    cache: PathBuf,
    path_info: PathBuf,
    roots: Vec<StoreBasename>,
    trusted_public_keys: Vec<TrustedPublicKey>,
    write_descriptor: bool,
}

impl Args {
    fn parse(raw: Vec<OsString>) -> Result<Self, String> {
        let mut args = raw.into_iter();
        let mut single = BTreeMap::new();
        let mut roots = Vec::new();
        let mut trusted_public_keys = Vec::new();
        let mut write_descriptor = false;
        while let Some(flag) = args.next() {
            if flag == "--write-descriptor" {
                if write_descriptor {
                    return Err("duplicate --write-descriptor".into());
                }
                write_descriptor = true;
                continue;
            }
            let Some(name @ ("--cache" | "--path-info" | "--root" | "--trusted-public-key")) =
                flag.to_str()
            else {
                return Err("unknown check option. See --help".into());
            };
            let value = args
                .next()
                .filter(|arg| !arg.is_empty() && !arg.as_encoded_bytes().starts_with(b"--"))
                .ok_or_else(|| format!("{name} needs a value"))?;
            match name {
                "--trusted-public-key" => trusted_public_keys.push(
                    text(name, value)?
                        .parse()
                        .map_err(|e| format!("{name}: {e}"))?,
                ),
                "--root" => roots.push(
                    StoreBasename::from_store_path(&text(name, value)?)
                        .map_err(|e| format!("--root: {e}"))?,
                ),
                _ => {
                    if single.insert(name.to_owned(), value).is_some() {
                        return Err(format!("duplicate {name}"));
                    }
                }
            }
        }
        if roots.is_empty() || trusted_public_keys.is_empty() {
            return Err("at least one --root and --trusted-public-key are required".into());
        }
        TrustedPublicKey::validate_set(&trusted_public_keys)?;
        let mut need = |name: &str| {
            single
                .remove(name)
                .map(PathBuf::from)
                .ok_or_else(|| format!("{name} is required"))
        };
        Ok(Self {
            cache: need("--cache")?,
            path_info: need("--path-info")?,
            roots,
            trusted_public_keys,
            write_descriptor,
        })
    }
}

fn text(flag: &str, value: OsString) -> Result<String, String> {
    value
        .into_string()
        .map_err(|_| format!("{flag} needs a UTF-8 value"))
}

/// Read at most one byte past the answer limit, so an oversized answer is
/// refused by the parser's own size check.
fn read_answer(path: &Path) -> io::Result<Vec<u8>> {
    let mut answer = Vec::new();
    File::open(path)?
        .take(MAX_ANSWER_BYTES as u64 + 1)
        .read_to_end(&mut answer)?;
    Ok(answer)
}

fn check(args: &Args) -> Result<Json, String> {
    let answer = read_answer(&args.path_info)
        .map_err(|error| format!("read {}: {error}", args.path_info.display()))?;
    let plan = preflight::plan_path_info(&args.roots, &answer).map_err(|e| e.to_string())?;
    if args.write_descriptor {
        File::create_new(args.cache.join(DESCRIPTOR_FILE))
            .and_then(|mut file| file.write_all(&plan.descriptor_bytes()))
            .map_err(|e| format!("write descriptor: {e}"))?;
    }
    let report =
        check_release(&args.cache, &plan, &args.trusted_public_keys).map_err(|e| e.to_string())?;
    Ok(Json::Obj(vec![
        (
            "descriptor_id".into(),
            Json::s(plan.descriptor_id().to_string()),
        ),
        (
            "object_count".into(),
            Json::UInt(report.object_count as u64),
        ),
        (
            "nar_file_count".into(),
            Json::UInt(report.nar_file_count as u64),
        ),
        ("total_nar_bytes".into(), Json::UInt(plan.total_nar_bytes())),
    ]))
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if matches!(args.as_slice(), [flag] if flag == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match Args::parse(args).and_then(|args| check(&args)) {
        Ok(summary) => {
            print!("{}", summary.to_pretty());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("granary-artifact-nix-check: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
