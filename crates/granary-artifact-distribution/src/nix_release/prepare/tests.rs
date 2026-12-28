// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;
use std::io;
use std::rc::Rc;

use super::super::preflight::{plan_path_info, remove_root_link};
use super::super::release::DESCRIPTOR_FILE;
use super::super::tests::{
    NAME, NAR_BYTES, NARINFO, NixCase, Scratch, ScriptedNix, closure, fake_nix_copy,
    path_info_answer, trusted_public_key,
};
use super::*;

/// What goes wrong in a preparation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    /// The copied cache lacks a file.
    BadCopy,
    /// The GC root that is held during the copy stays.
    Leak,
    /// A stop arrives when the copy has ended.
    Stop,
    /// A stop arrives when the tool begins to clean up the copy.
    LateStop,
}

struct Case {
    base: PathBuf,
    fault: Fault,
    copied: Rc<Cell<bool>>,
}

impl NixCase for Case {
    fn other(&mut self, program: Program, args: &[OsString]) {
        assert!(held_root(&self.base).is_symlink(), "no GC root is held");
        let release = self.base.join("release");
        fake_nix_copy(&release, program, args);
        if self.fault == Fault::BadCopy {
            fs::remove_file(release.join(NARINFO)).unwrap();
        }
        self.copied.set(true);
    }

    fn restage(&mut self, _: &StoreBasename, dest: &Path) -> io::Result<()> {
        fs::write(dest, NAR_BYTES)
    }

    fn remove_root(&mut self, link: &Path) -> io::Result<()> {
        if self.fault == Fault::Leak && self.copied.get() {
            return Err(io::Error::other("link is busy"));
        }
        remove_root_link(link)
    }
}

/// The GC root of [`NAME`] in the one directory of roots.
fn held_root(base: &Path) -> PathBuf {
    let mut scopes = fs::read_dir(base.join("roots")).unwrap();
    let scope = scopes.next().expect("no directory of GC roots");
    assert!(scopes.next().is_none());
    scope.unwrap().path().join(NAME)
}

/// A Nix with one path, and that path.
fn scripted(
    base: &Path,
    fault: Fault,
    copied: Rc<Cell<bool>>,
) -> (ScriptedNix<Case>, [StoreBasename; 1]) {
    let roots = [StoreBasename::parse(NAME).unwrap()];
    let case = Case {
        base: base.to_owned(),
        fault,
        copied,
    };
    let nix = ScriptedNix::new(&roots, path_info_answer(&[(NAME, &[NAME])]), case);
    (nix, roots)
}

/// Runs both steps of a preparation in `base`.
fn prepare(base: &Path, fault: Fault) -> Result<(ClosurePlan, Vec<u8>), String> {
    let copied = Rc::new(Cell::new(false));
    let (nix, roots) = scripted(base, fault, Rc::clone(&copied));
    let passed = Cell::new(false);
    let mut nix = super::super::stoppable_nix::StoppableNix::new(nix, || {
        let late = fault == Fault::LateStop && copied.get() && passed.replace(copied.get());
        if late || (fault == Fault::Stop && copied.get()) {
            return Err(super::super::stoppable_nix::stop_error());
        }
        Ok(())
    });
    let workspace = Workspace::new(base);
    let plan = workspace.plan(&mut nix, &roots)?;
    let path_info = workspace.copy(&mut nix, &plan, &[trusted_public_key()])?;
    Ok((plan, path_info))
}

#[test]
fn a_preparation_leaves_a_checked_release_and_no_gc_root() {
    let dir = Scratch::new();
    let (plan, path_info) = prepare(&dir.0, Fault::None).unwrap();
    assert_eq!(plan, closure());
    assert_eq!(plan_path_info(plan.roots(), &path_info).unwrap(), plan);
    let release = dir.0.join("release");
    check_release(&release, &plan, &[trusted_public_key()]).unwrap();
    assert_eq!(fs::read_dir(dir.0.join("roots")).unwrap().count(), 0);
}

#[test]
fn a_preparation_that_failed_releases_its_gc_roots() {
    for (fault, reason) in [
        (Fault::BadCopy, "missing file"),
        (Fault::Stop, "nix copy to release: stop requested"),
        (Fault::LateStop, "check release: stop requested"),
    ] {
        let dir = Scratch::new();
        let error = prepare(&dir.0, fault).unwrap_err();
        assert!(error.starts_with("release: "), "{error}");
        assert!(error.contains(reason), "{error}");
        assert!(!error.contains("leaked"), "{error}");
        assert_eq!(fs::read_dir(dir.0.join("roots")).unwrap().count(), 0);
        // The stop after the copy comes before the clean-up of the copy.
        let release = dir.0.join("release");
        let cleaned = fault != Fault::Stop;
        assert_eq!(release.join("realisations").exists(), !cleaned);
        if cleaned {
            assert_eq!(
                fs::read(release.join(DESCRIPTOR_FILE)).unwrap(),
                closure().descriptor_bytes()
            );
        }
    }
}

/// A store in which the closure changes at the path-info call `at`.
struct ChangingStore {
    nix: ScriptedNix<Case>,
    at: usize,
    calls: usize,
}

impl NixHost for ChangingStore {
    fn run(&mut self, program: Program, args: &[OsString]) -> io::Result<preflight::CommandOutput> {
        let mut output = self.nix.run(program, args)?;
        if args.first().is_some_and(|arg| arg == "path-info") {
            if self.calls == self.at {
                output.stdout = path_info_answer(&[(NAME, &[])]);
            }
            self.calls += 1;
        }
        Ok(output)
    }

    fn restage(&mut self, object: &StoreBasename, dest: &Path) -> io::Result<u64> {
        self.nix.restage(object, dest)
    }

    fn remove_root(&mut self, link: &Path) -> io::Result<()> {
        self.nix.remove_root(link)
    }
}

#[test]
fn a_closure_that_changes_during_the_preparation_is_refused() {
    for (at, expected) in [
        (1, "stage: the closure changed after the dry run"),
        (
            2,
            "release: path-info: the closure changed after it was staged",
        ),
    ] {
        let dir = Scratch::new();
        let (nix, roots) = scripted(&dir.0, Fault::None, Rc::default());
        let mut store = ChangingStore { nix, at, calls: 0 };
        let workspace = Workspace::new(&dir.0);
        let plan = workspace.plan(&mut store, &roots).unwrap();
        let error = workspace
            .copy(&mut store, &plan, &[trusted_public_key()])
            .unwrap_err();
        assert_eq!(error, expected);
        assert!(!workspace.release().exists());
    }
}

#[test]
fn a_gc_root_that_stays_fails_the_preparation() {
    let dir = Scratch::new();
    let error = prepare(&dir.0, Fault::Leak).unwrap_err();
    let link = held_root(&dir.0.canonicalize().unwrap());
    assert_eq!(
        error,
        format!(
            "release: GC root cleanup failed. 1 leaked GC root link(s) or directories: \
             [LeakedRoot {{ link: {link:?}, why: \"link is busy\" }}]"
        )
    );
    assert!(dir.0.join("release").join(DESCRIPTOR_FILE).is_file());
}
