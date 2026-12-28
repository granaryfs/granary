// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Prepare a checked binary cache for publication.
//!
//! The preparation needs Nix. It ends before anything is sent, with every GC
//! root released, so that a publication can continue without Nix.

use std::ffi::OsString;
use std::fmt::{Display, Write as _};
use std::fs;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

use super::cache_url::file_cache_url;
use super::narinfo::TrustedPublicKey;
use super::plan::ClosurePlan;
use super::preflight::{self, LeakedRoot, NixHost, PreflightError, Program, argv, succeed};
use super::release::{check_release, finish_nix_copy};
use super::store_path::StoreBasename;

/// The paths of one preparation. Their parent exists, and they do not.
#[derive(Debug)]
pub struct Workspace {
    roots: PathBuf,
    stage: PathBuf,
    release: PathBuf,
}

impl Workspace {
    /// Use new directories in `parent`, an absolute path.
    #[must_use]
    pub fn new(parent: &Path) -> Self {
        Self {
            roots: parent.join("roots"),
            stage: parent.join("stage"),
            release: parent.join("release"),
        }
    }

    /// The checked binary cache.
    #[must_use]
    pub fn release(&self) -> &Path {
        &self.release
    }

    /// Hold the roots and plan their closure, without copying anything.
    ///
    /// # Errors
    /// The closure cannot be published, or a GC root could not be removed.
    pub fn plan(
        &self,
        nix: &mut impl NixHost,
        roots: &[StoreBasename],
    ) -> Result<ClosurePlan, String> {
        fs::create_dir(&self.roots)
            .and_then(|()| fs::create_dir(&self.stage))
            .map_err(|e| format!("create preflight directories: {e}"))?;
        let report = preflight::dry_run(nix, &self.roots, roots);
        finish("dry run", report.outcome, &report.leaked_roots)
    }

    /// Copy the closure of [`Self::plan`] and check the copy.
    ///
    /// Returns the answer of `nix path-info` that gives the same plan again.
    ///
    /// # Errors
    /// The closure changed, the copy failed or was refused, or a GC root could
    /// not be removed.
    pub fn copy(
        &self,
        nix: &mut impl NixHost,
        plan: &ClosurePlan,
        trusted_public_keys: &[TrustedPublicKey],
    ) -> Result<Vec<u8>, String> {
        if trusted_public_keys.is_empty() {
            return Err("expected one or more trusted Nix public keys".into());
        }
        TrustedPublicKey::validate_set(trusted_public_keys)?;
        let staged = preflight::stage(nix, &self.roots, &self.stage, plan.roots());
        let staged = finish("stage", staged.outcome, &staged.leaked_roots)?;
        if staged.plan != *plan {
            return Err("stage: the closure changed after the dry run".into());
        }
        // The preflight released its roots with its return. Hold them again,
        // so that a garbage collection cannot remove a path during the copy.
        let copied = preflight::with_roots(nix, &self.roots, plan.roots(), |nix| {
            self.copy_held(nix, plan, trusted_public_keys)
        });
        finish("release", copied.outcome, &copied.leaked_roots)
    }

    /// Copy the closure while its GC roots are held.
    fn copy_held(
        &self,
        nix: &mut impl NixHost,
        plan: &ClosurePlan,
        trusted_public_keys: &[TrustedPublicKey],
    ) -> Result<Vec<u8>, PreflightError> {
        let failed = |step| move |detail| PreflightError::Command { step, detail };
        let answer = succeed(
            nix,
            "path-info",
            Program::Nix,
            &argv::path_info(plan.roots()),
        )?
        .stdout;
        if preflight::plan_path_info(plan.roots(), &answer)? != *plan {
            return Err(failed("path-info")(
                "the closure changed after it was staged".into(),
            ));
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&self.release)
            .map_err(|e| failed("create fresh release directory")(e.to_string()))?;
        let mut args = vec![
            "copy".into(),
            "--to".into(),
            file_cache_url(&self.release).into(),
        ];
        args.extend(
            plan.roots()
                .iter()
                .map(|root| OsString::from(root.store_path())),
        );
        succeed(nix, "nix copy to release", Program::Nix, &args)?;
        // Local cache initialization may create empty directories for
        // auxiliary Nix data. Retain the exact release layout.
        finish_nix_copy(&self.release, plan).map_err(failed("finish nix copy"))?;
        nix.check_stop()
            .map_err(|e| failed("check release")(e.to_string()))?;
        check_release(&self.release, plan, trusted_public_keys)
            .map_err(|e| failed("check release")(e.to_string()))?;
        Ok(answer)
    }
}

/// Take the result of a step whose GC roots are all released.
fn finish<T>(
    step: &str,
    outcome: Result<T, impl Display>,
    leaked: &[LeakedRoot],
) -> Result<T, String> {
    let error = match outcome {
        Ok(value) if leaked.is_empty() => return Ok(value),
        Ok(_) => "GC root cleanup failed".into(),
        Err(error) => error.to_string(),
    };
    let mut message = format!("{step}: {error}");
    if !leaked.is_empty() {
        let _ = write!(
            message,
            ". {} leaked GC root link(s) or directories: {leaked:?}",
            leaked.len()
        );
    }
    Err(message)
}

#[cfg(test)]
mod tests;
