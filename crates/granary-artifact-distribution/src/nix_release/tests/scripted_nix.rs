// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsString;
use std::io::{self, Write as _};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use granary_bench::nix_closure::preflight::{
    CommandOutput, NixHost, Program, argv, remove_root_link,
};
use granary_bench::nix_closure::store_path::StoreBasename;

use super::cache_fixture::{NAR_BYTES, NAR_SRI};

/// A path-info answer in which every object has [`NAR_BYTES`] as its NAR.
/// Each entry of `objects` is a name and its references.
pub(crate) fn path_info_answer(objects: &[(&str, &[&str])]) -> Vec<u8> {
    let info: serde_json::Map<_, _> = objects
        .iter()
        .map(|&(name, references)| {
            let record = serde_json::json!({
                "version": 2,
                "storeDir": "/nix/store",
                "narHash": NAR_SRI,
                "narSize": NAR_BYTES.len(),
                "references": references,
            });
            (name.to_owned(), record)
        })
        .collect();
    serde_json::json!({"version": 2, "storeDir": "/nix/store", "info": info})
        .to_string()
        .into_bytes()
}

/// What one test makes of the commands a [`ScriptedNix`] receives.
pub(crate) trait NixCase {
    /// Called for each command once its arguments are checked. An error is
    /// returned in place of the command's output.
    fn during(&mut self, _program: Program, _step: &str) -> io::Result<()> {
        Ok(())
    }

    /// Answers a command the preflight does not run.
    fn other(&mut self, program: Program, args: &[OsString]) {
        panic!("unexpected {program:?} command: {args:?}")
    }

    /// Writes the restaged copy of `object` at `dest`.
    fn restage(&mut self, object: &StoreBasename, dest: &Path) -> io::Result<()>;

    /// Removes a GC root link the host held.
    fn remove_root(&mut self, link: &Path) -> io::Result<()> {
        remove_root_link(link)
    }
}

/// The qualified client as the publisher's preflight drives it, with a
/// path-info answer chosen by the test. Every command must have the
/// preflight's pinned arguments, and every object restages to
/// [`NAR_BYTES`]'s size and hash.
#[derive(Clone)]
pub(crate) struct ScriptedNix<C> {
    roots: Vec<StoreBasename>,
    answer: Vec<u8>,
    held: Vec<(StoreBasename, PathBuf)>,
    restaged: Option<PathBuf>,
    case: C,
}

impl<C: NixCase> ScriptedNix<C> {
    pub(crate) fn new(roots: &[StoreBasename], answer: Vec<u8>, case: C) -> Self {
        Self {
            roots: roots.to_vec(),
            answer,
            held: Vec::new(),
            restaged: None,
            case,
        }
    }
}

impl<C: NixCase> NixHost for ScriptedNix<C> {
    fn run(&mut self, program: Program, args: &[OsString]) -> io::Result<CommandOutput> {
        let step = args
            .first()
            .and_then(|arg| arg.to_str())
            .unwrap_or_default();
        let stdout = match (program, step) {
            (_, "--version") => {
                assert_eq!(args, argv::version());
                format!("{}\n", program.qualified_version()).into_bytes()
            }
            (Program::NixStore, "--add-root") => {
                let link = PathBuf::from(args.get(1).unwrap());
                let root = self
                    .roots
                    .iter()
                    .find(|root| link.ends_with(root.as_str()))
                    .unwrap();
                assert_eq!(args, argv::add_root(&link, root));
                assert!(
                    self.held.iter().all(|(held, _)| held != root),
                    "{root:?} is held twice"
                );
                symlink(root.store_path(), &link)?;
                let stdout = format!("{}\n", link.display()).into_bytes();
                self.held.push((root.clone(), link));
                stdout
            }
            (Program::NixStore, "--query") => {
                let (root, _) = self.held.last().unwrap();
                assert_eq!(args, argv::query_roots(root));
                let mut links = Vec::new();
                for (root, link) in &self.held {
                    writeln!(links, "{} -> {}", link.display(), root.store_path())?;
                }
                links
            }
            (Program::Nix, "path-info") => {
                assert_eq!(args, argv::path_info(&self.roots));
                self.answer.clone()
            }
            (Program::Nix, "hash") => {
                assert_eq!(args, argv::hash_path(&self.restaged.take().unwrap()));
                format!("{NAR_SRI}\n").into_bytes()
            }
            _ => {
                self.case.other(program, args);
                Vec::new()
            }
        };
        self.case.during(program, step)?;
        Ok(CommandOutput {
            status: Some(0),
            stdout,
            stderr: Vec::new(),
        })
    }

    fn restage(&mut self, object: &StoreBasename, dest: &Path) -> io::Result<u64> {
        self.case.restage(object, dest)?;
        self.restaged = Some(dest.to_path_buf());
        Ok(u64::try_from(NAR_BYTES.len()).unwrap())
    }

    fn remove_root(&mut self, link: &Path) -> io::Result<()> {
        let held = self.held.iter().position(|(_, held)| held == link).unwrap();
        self.held.remove(held);
        self.case.remove_root(link)
    }
}
