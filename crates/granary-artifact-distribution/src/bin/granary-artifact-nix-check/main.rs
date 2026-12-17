// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Check a Nix binary cache against a closure the way the publisher does,
//! without holding roots or publishing.
//!
//! The path-info answer is planned by [`preflight::plan_path_info`], the
//! publisher's planning step, and the cache is checked against that plan by
//! [`check_release`], the publisher's cache check. With `--nix-bin` the
//! publisher's own dry run plans the same roots with the qualified client,
//! and its descriptor must equal the answer's. With `--write-descriptor`
//! the closure descriptor is first written into the cache by
//! [`write_descriptor`], as the publisher writes it after `nix copy`;
//! nothing else is written.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use granary_artifact_distribution::nix_release::cli::text;
use granary_artifact_distribution::nix_release::narinfo::TrustedPublicKey;
use granary_artifact_distribution::nix_release::regular_file::open_regular;
use granary_artifact_distribution::nix_release::release::{
    check_release, check_release_root, write_descriptor,
};
use granary_bench::json::Json;
use granary_bench::nix_closure::path_info::MAX_ANSWER_BYTES;
use granary_bench::nix_closure::plan::ClosurePlan;
use granary_bench::nix_closure::preflight::{self, NixHost, ProcessHost};
use granary_bench::nix_closure::store_path::StoreBasename;

const USAGE: &str = "\
Usage: granary-artifact-nix-check --cache DIR --path-info FILE
       --root /nix/store/PATH --trusted-public-key NAME:BASE64
       [--nix-bin DIR --roots-dir DIR] [--write-descriptor]

Repeat --root and --trusted-public-key as needed. FILE is a regular file
holding the answer of nix path-info --json --json-format 2 --recursive for
the roots. DIR is an uncompressed cache written by nix copy, with the
closure descriptor granary-closure.json at its root as the publisher leaves
it before publication. With --nix-bin and --roots-dir the publisher's dry
run holds the roots under the existing --roots-dir, plans them with the
qualified nix and nix-store in --nix-bin, as the publisher's --nix-bin
requires, and must plan the same descriptor as FILE. With
--write-descriptor the cache root must be a directory, the descriptor must
be absent, and it is written from the plan as the publisher writes it. The
answer and the cache are checked with the publisher's own planning and
cache checks; nothing else is written. On success a JSON object on stdout
describes the checked closure; on refusal the reason goes to stderr and the
exit status is 1.";

#[derive(Debug, PartialEq, Eq)]
struct Args {
    cache: PathBuf,
    path_info: PathBuf,
    roots: Vec<StoreBasename>,
    trusted_public_keys: Vec<TrustedPublicKey>,
    preflight: Option<Preflight>,
    write_descriptor: bool,
}

/// Where the publisher's dry run finds its clients and holds its roots.
#[derive(Debug, PartialEq, Eq)]
struct Preflight {
    nix_bin: PathBuf,
    roots_dir: PathBuf,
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
            let Some(
                name @ ("--cache"
                | "--path-info"
                | "--root"
                | "--trusted-public-key"
                | "--nix-bin"
                | "--roots-dir"),
            ) = flag.to_str()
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
        let preflight = match (single.remove("--nix-bin"), single.remove("--roots-dir")) {
            (Some(nix_bin), Some(roots_dir)) => Some(Preflight {
                nix_bin: nix_bin.into(),
                roots_dir: roots_dir.into(),
            }),
            (None, None) => None,
            _ => return Err("--nix-bin and --roots-dir go together".into()),
        };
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
            preflight,
            write_descriptor,
        })
    }
}

/// Read a regular file, at most one byte past the answer limit, so an
/// oversized answer is refused by the parser's own size check.
fn read_answer(path: &Path) -> io::Result<Vec<u8>> {
    let file = open_regular(path)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"))?;
    let mut answer = Vec::new();
    file.take(MAX_ANSWER_BYTES as u64 + 1)
        .read_to_end(&mut answer)?;
    Ok(answer)
}

/// Plan the roots with the publisher's own dry run and require the
/// descriptor the answer plans.
fn compare_with_preflight(
    host: &mut impl NixHost,
    roots_dir: &Path,
    roots: &[StoreBasename],
    plan: &ClosurePlan,
) -> Result<String, String> {
    let report = preflight::dry_run(host, roots_dir, roots);
    if !report.leaked_roots.is_empty() {
        return Err(format!(
            "publisher dry run left {} GC root link(s) or directories: {:?}",
            report.leaked_roots.len(),
            report.leaked_roots
        ));
    }
    let planned = report
        .outcome
        .map_err(|error| format!("publisher dry run: {error}"))?;
    let (expected, got) = (planned.descriptor_id(), plan.descriptor_id());
    if expected != got {
        return Err(format!(
            "publisher dry run planned {expected}, the path-info answer plans {got}"
        ));
    }
    Ok(expected.to_string())
}

fn check<H: NixHost>(
    args: &Args,
    publisher_host: impl FnOnce(&Path) -> Result<H, String>,
) -> Result<Json, String> {
    let answer = read_answer(&args.path_info)
        .map_err(|error| format!("read {}: {error}", args.path_info.display()))?;
    let plan = preflight::plan_path_info(&args.roots, &answer).map_err(|e| e.to_string())?;
    let preflight_descriptor = match &args.preflight {
        Some(preflight) => {
            let mut host = publisher_host(&preflight.nix_bin)?;
            Some(compare_with_preflight(
                &mut host,
                &preflight.roots_dir,
                &args.roots,
                &plan,
            )?)
        }
        None => None,
    };
    if args.write_descriptor {
        check_release_root(&args.cache).map_err(|e| e.to_string())?;
        write_descriptor(&args.cache, &plan)?;
    }
    let report =
        check_release(&args.cache, &plan, &args.trusted_public_keys).map_err(|e| e.to_string())?;
    let mut summary = vec![(
        "descriptor_id".into(),
        Json::s(plan.descriptor_id().to_string()),
    )];
    if let Some(descriptor) = preflight_descriptor {
        summary.push(("preflight_descriptor_id".into(), Json::s(descriptor)));
    }
    summary.extend([
        (
            "object_count".into(),
            Json::UInt(report.object_count as u64),
        ),
        (
            "nar_file_count".into(),
            Json::UInt(report.nar_file_count as u64),
        ),
        ("total_nar_bytes".into(), Json::UInt(plan.total_nar_bytes())),
    ]);
    Ok(Json::Obj(summary))
}

fn publisher_host(nix_bin: &Path) -> Result<ProcessHost, String> {
    ProcessHost::new(nix_bin.join("nix"), nix_bin.join("nix-store"))
        .map_err(|error| format!("nix client: {error}"))
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if matches!(args.as_slice(), [flag] if flag == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match Args::parse(args).and_then(|args| check(&args, publisher_host)) {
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
