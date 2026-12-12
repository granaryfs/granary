// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Prove a staged copy of a closure is representable as a Granary tree.
//!
//! The staging root holds exactly one entry per planned object, named by its
//! basename. A store object is one of three kinds at the top level: a
//! directory, a regular file or a symlink. A directory object is walked with
//! [`crate::corpus::load`], the same refuse-never-skip walker the benchmark
//! corpora use, so a name with the reserved `.gran` prefix, an unrepresentable
//! symlink target or a special file anywhere inside it refuses the object.
//! Nothing is renamed, skipped or rewritten: a refusal names the object and
//! the offending path relative to it, and the closure is not published.

use core::fmt;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use granary_core::manifest::SymlinkTarget;

use super::MAX_DIAGNOSTICS;
use super::plan::ClosurePlan;
use super::store_path::StoreBasename;
use crate::corpus::{self, CorpusError};

/// What a staged object is at its top level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectKind {
    /// A directory, with the totals of the regular files under it.
    Directory {
        /// Regular files under it.
        files: u64,
        /// Their summed sizes.
        bytes: u64,
    },
    /// A regular file.
    File {
        /// Any exec bit set.
        exec: bool,
        /// Size in bytes.
        len: u64,
    },
    /// A symlink, never followed.
    Symlink {
        /// The validated target.
        target: SymlinkTarget,
    },
}

/// One object found representable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedObject {
    /// Basename and staging name.
    pub name: StoreBasename,
    /// Its top-level kind.
    pub kind: ObjectKind,
}

/// One reason a staged closure is not representable.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum StagingProblem {
    /// A planned object is absent from the staging root.
    Missing(StoreBasename),
    /// The staging root has an entry no planned object accounts for.
    Extra(OsString),
    /// Something at `relative` inside `object` cannot be represented.
    /// An empty `relative` is the object itself.
    Unrepresentable {
        /// The store object.
        object: StoreBasename,
        /// Path relative to the object.
        relative: PathBuf,
        /// Why, as the validator or walker said it.
        why: String,
    },
    /// The staging root itself could not be read.
    Unreadable(String),
}

impl fmt::Display for StagingProblem {
    #[expect(
        clippy::unnecessary_debug_formatting,
        reason = "OsStr display loses invalid bytes, while Debug escapes them"
    )]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(n) => write!(f, "{n}: not staged"),
            Self::Extra(n) => write!(f, "{n:?}: staged but not in the plan"),
            Self::Unrepresentable {
                object,
                relative,
                why,
            } => {
                if relative.as_os_str().is_empty() {
                    write!(f, "{object}: {why}")
                } else {
                    write!(f, "{object}: {:?}: {why}", relative.as_os_str())
                }
            }
            Self::Unreadable(why) => write!(f, "staging root: {why}"),
        }
    }
}

/// A refused staging: the first [`MAX_DIAGNOSTICS`] problems in order, and
/// how many there were.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingError {
    /// The reported problems.
    pub problems: Vec<StagingProblem>,
    /// All problems found.
    pub total: usize,
}

impl fmt::Display for StagingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "staging refused: {} problem(s)", self.total)?;
        for p in &self.problems {
            write!(f, "; {p}")?;
        }
        let omitted = self.total.saturating_sub(self.problems.len());
        if omitted > 0 {
            write!(f, "; {omitted} more not shown")?;
        }
        Ok(())
    }
}

impl core::error::Error for StagingError {}

/// Check every planned object under `stage_root`.
///
/// # Errors
/// [`StagingError`] when an object is missing, an extra entry is present,
/// or any object holds something a Granary tree cannot represent.
pub fn check(stage_root: &Path, plan: &ClosurePlan) -> Result<Vec<StagedObject>, StagingError> {
    match fs::read_dir(stage_root) {
        Ok(reader) => check_entries(
            stage_root,
            plan,
            reader.map(|entry| entry.map(|e| e.file_name())),
        ),
        Err(error) => check_entries(stage_root, plan, [Err(error)]),
    }
}

fn check_entries(
    stage_root: &Path,
    plan: &ClosurePlan,
    entries: impl IntoIterator<Item = std::io::Result<OsString>>,
) -> Result<Vec<StagedObject>, StagingError> {
    let mut problems = std::collections::BTreeSet::new();
    let mut staged = Vec::with_capacity(plan.objects().len());

    for entry in entries {
        match entry {
            Ok(raw) => {
                let known = raw
                    .to_str()
                    .is_some_and(|s| plan.objects().iter().any(|o| o.name.as_str() == s));
                if !known {
                    problems.insert(StagingProblem::Extra(raw));
                }
            }
            Err(e) => {
                problems.insert(StagingProblem::Unreadable(e.to_string()));
            }
        }
    }

    for object in plan.objects() {
        let path = stage_root.join(OsStr::new(object.name.as_str()));
        match inspect(&object.name, &path) {
            Ok(kind) => staged.push(StagedObject {
                name: object.name.clone(),
                kind,
            }),
            Err(p) => {
                problems.insert(p);
            }
        }
    }

    if problems.is_empty() {
        Ok(staged)
    } else {
        Err(StagingError {
            total: problems.len(),
            problems: problems.into_iter().take(MAX_DIAGNOSTICS).collect(),
        })
    }
}

fn inspect(name: &StoreBasename, path: &Path) -> Result<ObjectKind, StagingProblem> {
    let top = |why: String| StagingProblem::Unrepresentable {
        object: name.clone(),
        relative: PathBuf::new(),
        why,
    };
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(StagingProblem::Missing(name.clone()));
        }
        Err(e) => return Err(top(e.to_string())),
    };
    if meta.is_symlink() {
        let target = fs::read_link(path).map_err(|e| top(e.to_string()))?;
        let target = SymlinkTarget::new(target.as_os_str().as_bytes().to_vec())
            .map_err(|e| top(format!("bad symlink target: {e}")))?;
        Ok(ObjectKind::Symlink { target })
    } else if meta.is_file() {
        Ok(ObjectKind::File {
            exec: meta.permissions().mode() & 0o111 != 0,
            len: meta.len(),
        })
    } else if meta.is_dir() {
        let c = corpus::load(path).map_err(|e| inside(name, path, &e))?;
        Ok(ObjectKind::Directory {
            files: c.file_count,
            bytes: c.file_bytes,
        })
    } else {
        Err(top("not a directory, regular file or symlink".to_owned()))
    }
}

/// Map a walker refusal to the object and the path relative to it.
fn inside(name: &StoreBasename, object_root: &Path, e: &CorpusError) -> StagingProblem {
    let (at, why) = match e {
        CorpusError::Io { path, source } => (path, source.to_string()),
        CorpusError::BadName { path, source } => (path, format!("bad name: {source}")),
        CorpusError::BadTarget { path, source } => (path, format!("bad symlink target: {source}")),
        CorpusError::Unsupported { path, what } => {
            (path, format!("unsupported file type ({what})"))
        }
    };
    StagingProblem::Unrepresentable {
        object: name.clone(),
        relative: at.strip_prefix(object_root).unwrap_or(at).to_path_buf(),
        why,
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "test scratch-dir naming; disallowed_methods has no allow-in-tests knob"
)]
#[cfg(test)]
mod tests;
