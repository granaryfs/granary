// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The Nix command boundary and the order of a preflight.
//!
//! Every interaction with Nix goes through [`NixHost`]: running a pinned
//! command, re-dumping one object into the staging root, and removing a GC
//! root link. [`ProcessHost`] is the native implementation; tests drive the
//! same sequence with a scripted host.
//!
//! The order is the lifecycle contract:
//!
//! 1. Require at least one realized root and check both `nix --version`
//!    and `nix-store --version` against the qualified client release.
//! 2. Use an exclusive root directory for each invocation. For each
//!    requested store object, run `nix-store --add-root <link> --realise
//!    <path>` with substitution disabled. An object that is absent from
//!    the store fails. Confirm the root with `nix-store --query --roots`.
//!    The indirect root
//!    keeps the whole closure alive: Nix's collector keeps the closure of
//!    every root.
//! 3. `nix path-info --json --json-format 2 --recursive <roots>`, parsed and
//!    planned by [`plan_path_info`]. Enumeration happens only after every
//!    root is held.
//! 4. For a staged run only: each object is re-dumped as a canonical NAR and
//!    restored under the staging root (symlinks and exec bits as the NAR
//!    records them), its NAR length compared with `narSize`, and
//!    `nix hash path` of the restored copy compared with `narHash`. Then the
//!    staged tree is checked with [`super::staging::check`].
//! 5. Only then is the [`ClosurePublisher`] called, at most once. Its
//!    receipt must name the plan's descriptor.
//! 6. Release the roots after publication or on failure. Normal returns
//!    report cleanup failures in [`Report::leaked_roots`]. During panic
//!    unwinding, cleanup is best effort.

use core::fmt;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use granary_core::hash::GrainId;

use super::QUALIFIED_NIX_VERSION;
use super::path_info::{self, PathInfoError};
use super::plan::{self, ClosurePlan, PlanError};
use super::staging::{self, StagedObject, StagingError};
use super::store_path::{STORE_DIR, StoreBasename};

const QUALIFIED_NIX_STORE_VERSION: &str = "nix-store (Nix) 2.34.6";

/// How much of a command's stderr a diagnostic keeps.
pub const STDERR_KEEP: usize = 512;

/// Which Nix executable a command runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    /// `nix`.
    Nix,
    /// `nix-store`.
    NixStore,
}

impl Program {
    /// The qualified `--version` response without its trailing newline.
    #[must_use]
    pub fn qualified_version(self) -> &'static str {
        self.version_check().1
    }

    fn version_check(self) -> (&'static str, &'static str) {
        match self {
            Self::Nix => ("nix --version", QUALIFIED_NIX_VERSION),
            Self::NixStore => ("nix-store --version", QUALIFIED_NIX_STORE_VERSION),
        }
    }
}

/// What a finished command produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Exit code; `None` when a signal ended it.
    pub status: Option<i32>,
    /// Standard output.
    pub stdout: Vec<u8>,
    /// Standard error.
    pub stderr: Vec<u8>,
}

impl From<Output> for CommandOutput {
    fn from(out: Output) -> Self {
        Self {
            status: out.status.code(),
            stdout: out.stdout,
            stderr: out.stderr,
        }
    }
}

/// The boundary between the planner and Nix.
pub trait NixHost {
    /// Check whether the caller has asked this preflight to stop.
    ///
    /// # Errors
    /// The caller has requested interruption.
    fn check_stop(&self) -> io::Result<()> {
        Ok(())
    }

    /// Run `program` with `args` to completion.
    ///
    /// # Errors
    /// The command could not be started or waited for.
    fn run(&mut self, program: Program, args: &[OsString]) -> io::Result<CommandOutput>;

    /// Write `object`'s canonical NAR into a new entry at `dest` and return
    /// the NAR's length in bytes.
    ///
    /// # Errors
    /// The dump or restore failed.
    fn restage(&mut self, object: &StoreBasename, dest: &Path) -> io::Result<u64>;

    /// Remove one GC root link made by step 2. A link that does not exist
    /// counts as removed.
    ///
    /// # Errors
    /// The link could not be removed.
    fn remove_root(&mut self, link: &Path) -> io::Result<()>;
}

/// The publisher's report of the descriptor, volume, sequence and root.
/// Preflight checks the descriptor ID. The publishing integration supplies
/// and verifies the binding to the signed root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationReceipt {
    /// [`ClosurePlan::descriptor_id`] of the published plan.
    pub descriptor: GrainId,
    /// The `GranaryFS` volume.
    pub volume: String,
    /// The signed root's sequence number.
    pub seq: u64,
    /// The signed root's identity.
    pub root: GrainId,
}

/// Publishes a planned closure. The preflight calls it at most once, after the
/// checks of the staged copy passed, and then checks its receipt.
pub trait ClosurePublisher {
    /// Publish the objects of `plan`. `stage_root` holds their checked
    /// staged copy. A publisher may publish that copy, or the same objects
    /// in another form such as a binary cache.
    ///
    /// # Errors
    /// A description of why publication failed. The release may already
    /// have landed, for example when the publisher's report is unreadable or
    /// its exit status is unsuccessful, so an error does not mean that
    /// nothing was published.
    fn publish(
        &mut self,
        stage_root: &Path,
        plan: &ClosurePlan,
    ) -> Result<PublicationReceipt, String>;
}

/// Why a preflight stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreflightError {
    /// A preflight step failed or observed a stop request.
    Command {
        /// Which step.
        step: &'static str,
        /// A local failure such as path canonicalisation, GC root directory creation,
        /// or restaging I/O. For command failures, the launch error, or the exit
        /// status or signal termination with the start of stderr. A stop request
        /// is reported before a step or after a successful command.
        detail: String,
    },
    /// Derivations cannot be passed as roots to the pinning command.
    DerivationRoot(StoreBasename),
    /// The client is not the qualified one.
    UnsupportedClient {
        /// Which executable reported the unsupported version.
        program: Program,
        /// The version line it printed, cut to [`STDERR_KEEP`] bytes.
        found: String,
    },
    /// A command succeeded but printed something else than the contract.
    UnexpectedOutput {
        /// Which step.
        step: &'static str,
        /// What was expected.
        expected: String,
    },
    /// The path-info answer was not a format-2 document.
    PathInfo(PathInfoError),
    /// The closure was refused.
    Plan(PlanError),
    /// A restaged NAR has another length than `narSize`.
    NarSize {
        /// The object.
        object: StoreBasename,
        /// `narSize`.
        expected: u64,
        /// Bytes restaged.
        got: u64,
    },
    /// A restaged copy hashes to another value than `narHash`.
    NarHash {
        /// The object.
        object: StoreBasename,
        /// `narHash`.
        expected: String,
        /// `nix hash path` of the copy, cut to [`STDERR_KEEP`] bytes.
        got: String,
    },
    /// The staged tree is not representable.
    Staging(StagingError),
    /// The publisher reported failure.
    Publish(String),
    /// The publisher's receipt names another descriptor.
    ReceiptMismatch {
        /// The plan's descriptor.
        expected: GrainId,
        /// The receipt's.
        got: GrainId,
    },
}

impl fmt::Display for PreflightError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command { step, detail } => write!(f, "{step}: {detail}"),
            Self::DerivationRoot(root) => write!(f, "{root}: expected a realized store object"),
            Self::UnsupportedClient { program, found } => {
                let (step, expected) = program.version_check();
                write!(f, "{step}: expected {expected:?}, got {found:?}")
            }
            Self::UnexpectedOutput { step, expected } => {
                write!(f, "{step}: output is not {expected}")
            }
            Self::PathInfo(e) => write!(f, "path-info: {e}"),
            Self::Plan(e) => write!(f, "{e}"),
            Self::NarSize {
                object,
                expected,
                got,
            } => write!(
                f,
                "{object}: restaged nar is {got} bytes, narSize is {expected}"
            ),
            Self::NarHash {
                object,
                expected,
                got,
            } => write!(
                f,
                "{object}: restaged copy hashes to {got:?}, narHash is {expected}"
            ),
            Self::Staging(e) => write!(f, "{e}"),
            Self::Publish(e) => write!(f, "publish: {e}"),
            Self::ReceiptMismatch { expected, got } => {
                write!(f, "receipt names descriptor {got}, plan's is {expected}")
            }
        }
    }
}

impl core::error::Error for PreflightError {}

/// A GC root link or invocation directory that could not be removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeakedRoot {
    /// Path to the root link or invocation directory.
    pub link: PathBuf,
    /// Why removal failed.
    pub why: String,
}

/// The result of a preflight and the state of its GC roots. Both halves
/// matter: a landed publication can still leave a root behind.
#[derive(Debug)]
pub struct Report<T> {
    /// What the preflight produced, or why it stopped.
    pub outcome: Result<T, PreflightError>,
    /// Root links or their invocation directory that cleanup could not remove.
    pub leaked_roots: Vec<LeakedRoot>,
}

/// A staged and published closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// The plan.
    pub plan: ClosurePlan,
    /// What was staged.
    pub staged: Vec<StagedObject>,
    /// The publisher's receipt.
    pub receipt: PublicationReceipt,
}

/// Steps 1–3 and 6: hold the roots, enumerate and plan, release.
///
/// `roots_dir` is an existing, caller-controlled parent directory. Each run
/// creates and cleans up its own child.
#[must_use]
pub fn dry_run(
    host: &mut impl NixHost,
    roots_dir: &Path,
    roots: &[StoreBasename],
) -> Report<ClosurePlan> {
    with_roots(host, roots_dir, roots, |host| enumerate(host, roots))
}

/// A planned closure restaged and found representable, not published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staged {
    /// The plan.
    pub plan: ClosurePlan,
    /// What was staged.
    pub staged: Vec<StagedObject>,
}

/// Steps 1–4 and 6: hold the roots, plan, restage under `stage_root`,
/// check, release. This is [`stage_and_publish`] without the publisher:
/// both run the same steps in the same order, so a closure this refuses is
/// one the publisher refuses before publishing. `roots_dir` and
/// `stage_root` follow the [`stage_and_publish`] contract.
#[must_use]
pub fn stage(
    host: &mut impl NixHost,
    roots_dir: &Path,
    stage_root: &Path,
    roots: &[StoreBasename],
) -> Report<Staged> {
    with_roots(host, roots_dir, roots, |host| {
        restage_and_check(host, stage_root, roots)
    })
}

/// Steps 1–6: hold the roots, plan, restage under `stage_root`, check,
/// publish once, release. `roots_dir` follows the [`dry_run`] contract.
///
/// `stage_root` must be a caller-owned, fresh, empty directory. Preflight
/// leaves the staged tree in place. A failed run can leave both completed
/// objects and partial output. To retry, use a new empty directory or
/// discard the failed tree and recreate the directory first.
#[must_use]
pub fn stage_and_publish(
    host: &mut impl NixHost,
    roots_dir: &Path,
    stage_root: &Path,
    roots: &[StoreBasename],
    publisher: &mut impl ClosurePublisher,
) -> Report<Published> {
    with_roots(host, roots_dir, roots, |host| {
        let Staged { plan, staged } = restage_and_check(host, stage_root, roots)?;
        check_stop(host, "publish")?;
        let receipt = publisher
            .publish(stage_root, &plan)
            .map_err(PreflightError::Publish)?;
        let expected = plan.descriptor_id();
        if receipt.descriptor != expected {
            return Err(PreflightError::ReceiptMismatch {
                expected,
                got: receipt.descriptor,
            });
        }
        Ok(Published {
            plan,
            staged,
            receipt,
        })
    })
}

/// The pinned argv of the commands that the preflight runs through
/// [`NixHost::run`], for real runs and for scripted hosts. [`ProcessHost`] builds
/// the arguments of a restage itself.
pub mod argv {
    use std::ffi::OsString;
    use std::path::Path;

    use super::super::store_path::StoreBasename;

    /// `nix --version` or `nix-store --version`.
    #[must_use]
    pub fn version() -> Vec<OsString> {
        vec!["--version".into()]
    }

    /// `nix-store --add-root <link> --realise <path> --option substitute
    /// false --max-jobs 0`.
    #[must_use]
    pub fn add_root(link: &Path, object: &StoreBasename) -> Vec<OsString> {
        vec![
            "--add-root".into(),
            link.into(),
            "--realise".into(),
            object.store_path().into(),
            "--option".into(),
            "substitute".into(),
            "false".into(),
            "--max-jobs".into(),
            "0".into(),
        ]
    }

    /// `nix-store --query --roots <path>`.
    #[must_use]
    pub fn query_roots(object: &StoreBasename) -> Vec<OsString> {
        vec![
            "--query".into(),
            "--roots".into(),
            object.store_path().into(),
        ]
    }

    /// `nix path-info --json --json-format 2 --recursive <paths>`.
    #[must_use]
    pub fn path_info(roots: &[StoreBasename]) -> Vec<OsString> {
        let mut v: Vec<OsString> = ["path-info", "--json", "--json-format", "2", "--recursive"]
            .into_iter()
            .map(OsString::from)
            .collect();
        v.extend(roots.iter().map(|r| OsString::from(r.store_path())));
        v
    }

    /// `nix hash path --type sha256 --sri <path>`.
    #[must_use]
    pub fn hash_path(path: &Path) -> Vec<OsString> {
        vec![
            "hash".into(),
            "path".into(),
            "--type".into(),
            "sha256".into(),
            "--sri".into(),
            path.into(),
        ]
    }
}

/// Steps 2 and 6 around `body`: hold `roots` as GC roots while it runs.
///
/// Before `body`, the client is checked, and Nix must list every root that
/// was added. `roots_dir` follows the [`dry_run`] contract.
#[must_use]
pub fn with_roots<H: NixHost, T>(
    host: &mut H,
    roots_dir: &Path,
    roots: &[StoreBasename],
    body: impl FnOnce(&mut H) -> Result<T, PreflightError>,
) -> Report<T> {
    let prepared = (|| {
        check_roots(roots)?;
        check_client(host)?;
        root_scope(roots_dir).map_err(|error| PreflightError::Command {
            step: "create GC root directory",
            detail: error.to_string(),
        })
    })();
    let scope = match prepared {
        Ok(scope) => scope,
        Err(error) => {
            return Report {
                outcome: Err(error),
                leaked_roots: Vec::new(),
            };
        }
    };

    let mut guard = RootGuard {
        host,
        scope,
        held: Vec::new(),
        armed: true,
    };
    let outcome = (|| {
        for root in roots {
            let link = guard.scope.join(root.as_str());
            if !guard.held.contains(&link) {
                acquire(guard.host, &link, root, &mut guard.held)?;
            }
        }
        body(guard.host)
    })();
    Report {
        outcome,
        leaked_roots: guard.release(),
    }
}

struct RootGuard<'a, H: NixHost> {
    host: &'a mut H,
    scope: PathBuf,
    held: Vec<PathBuf>,
    armed: bool,
}

impl<H: NixHost> RootGuard<'_, H> {
    fn release(mut self) -> Vec<LeakedRoot> {
        let mut leaks = Vec::new();
        for link in &self.held {
            if let Err(error) = self.host.remove_root(link) {
                leaks.push(LeakedRoot {
                    link: link.clone(),
                    why: error.to_string(),
                });
            }
        }
        if leaks.is_empty()
            && let Err(error) = std::fs::remove_dir(&self.scope)
        {
            leaks.push(LeakedRoot {
                link: self.scope.clone(),
                why: error.to_string(),
            });
        }
        self.armed = false;
        leaks
    }
}

impl<H: NixHost> Drop for RootGuard<'_, H> {
    fn drop(&mut self) {
        if self.armed {
            for link in &self.held {
                // A panicking host must not abort unwinding or strand later links.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = self.host.remove_root(link);
                }));
            }
            let _ = std::fs::remove_dir(&self.scope);
        }
    }
}

fn root_scope(parent: &Path) -> io::Result<PathBuf> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    // Nix stores the absolute GC root path. Keep the same spelling for its
    // query output and our cleanup.
    let parent = parent.canonicalize()?;
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    loop {
        let ordinal = NEXT.fetch_add(1, Ordering::Relaxed);
        let scope = parent.join(format!("preflight-{ordinal}"));
        match builder.create(&scope) {
            Ok(()) => return Ok(scope),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
}

fn check_client(host: &mut impl NixHost) -> Result<(), PreflightError> {
    for program in [Program::Nix, Program::NixStore] {
        let (step, expected) = program.version_check();
        let out = succeed(host, step, program, &argv::version())?;
        let line = String::from_utf8_lossy(&out.stdout);
        if line.trim_end_matches('\n') != expected {
            return Err(PreflightError::UnsupportedClient {
                program,
                found: cut(line.as_bytes()),
            });
        }
    }
    Ok(())
}

/// Add one root and confirm Nix lists it. Record the link for cleanup before
/// the add command's stop check so cleanup also covers a partially failed add.
fn acquire(
    host: &mut impl NixHost,
    link: &Path,
    root: &StoreBasename,
    held: &mut Vec<PathBuf>,
) -> Result<(), PreflightError> {
    held.push(link.to_path_buf());
    let out = succeed(
        host,
        "add gc root",
        Program::NixStore,
        &argv::add_root(link, root),
    )?;
    let link_text = link.to_string_lossy();
    if String::from_utf8_lossy(&out.stdout) != format!("{link_text}\n") {
        return Err(PreflightError::UnexpectedOutput {
            step: "add gc root",
            expected: format!("the link path {link_text:?}"),
        });
    }
    let out = succeed(
        host,
        "query gc roots",
        Program::NixStore,
        &argv::query_roots(root),
    )?;
    let want = format!("{link_text} -> {}", root.store_path());
    if !String::from_utf8_lossy(&out.stdout)
        .lines()
        .any(|l| l == want)
    {
        return Err(PreflightError::UnexpectedOutput {
            step: "query gc roots",
            expected: format!("a line {want:?}"),
        });
    }
    Ok(())
}

/// Refuse an empty root request and a derivation root before any command
/// runs, so [`plan_path_info`] refuses them as the preflight does.
fn check_roots(roots: &[StoreBasename]) -> Result<(), PreflightError> {
    if roots.is_empty() {
        return Err(PreflightError::Plan(PlanError {
            problems: vec![plan::Problem::NoRoots],
            total: 1,
        }));
    }
    if let Some(root) = roots
        .iter()
        .find(|root| Path::new(root.as_str()).extension() == Some(OsStr::new("drv")))
    {
        return Err(PreflightError::DerivationRoot(root.clone()));
    }
    Ok(())
}

fn enumerate(
    host: &mut impl NixHost,
    roots: &[StoreBasename],
) -> Result<ClosurePlan, PreflightError> {
    let out = succeed(host, "path-info", Program::Nix, &argv::path_info(roots))?;
    plan_path_info(roots, &out.stdout)
}

/// Step 3 without the command: parse one [`argv::path_info`] answer and
/// plan the closure of `roots` from it.
///
/// The preflight plans every closure through this function, and a checker
/// that reads an answer captured elsewhere uses it to apply the same root,
/// schema and completeness rules to the same bytes. Roots are checked first,
/// as the preflight checks them before running any command.
///
/// # Errors
/// [`PreflightError::Plan`] when no root is requested,
/// [`PreflightError::DerivationRoot`] when a root is a derivation,
/// [`PreflightError::PathInfo`] when the answer is not a format-2 document
/// over the store directory, and [`PreflightError::Plan`] when the closure
/// is refused.
pub fn plan_path_info(
    roots: &[StoreBasename],
    answer: &[u8],
) -> Result<ClosurePlan, PreflightError> {
    check_roots(roots)?;
    let entries = path_info::parse(answer).map_err(PreflightError::PathInfo)?;
    plan::plan(roots, entries).map_err(PreflightError::Plan)
}

/// Steps 3 and 4 while the roots are held: plan, restage every object,
/// then check the staged tree.
fn restage_and_check(
    host: &mut impl NixHost,
    stage_root: &Path,
    roots: &[StoreBasename],
) -> Result<Staged, PreflightError> {
    let plan = enumerate(host, roots)?;
    for object in plan.objects() {
        restage_one(host, stage_root, object)?;
    }
    check_stop(host, "check staging")?;
    let staged = staging::check(stage_root, &plan).map_err(PreflightError::Staging)?;
    Ok(Staged { plan, staged })
}

fn restage_one(
    host: &mut impl NixHost,
    stage_root: &Path,
    object: &path_info::ObjectInfo,
) -> Result<(), PreflightError> {
    check_stop(host, "restage")?;
    let dest = stage_root.join(object.name.as_str());
    let got = host
        .restage(&object.name, &dest)
        .map_err(|e| PreflightError::Command {
            step: "restage",
            detail: format!("{}: {e}", object.name),
        })?;
    if got != object.nar_size {
        return Err(PreflightError::NarSize {
            object: object.name.clone(),
            expected: object.nar_size,
            got,
        });
    }
    let out = succeed(
        host,
        "hash restaged copy",
        Program::Nix,
        &argv::hash_path(&dest),
    )?;
    let hash = String::from_utf8_lossy(&out.stdout);
    if hash.trim_end_matches('\n') != object.nar_hash.as_str() {
        return Err(PreflightError::NarHash {
            object: object.name.clone(),
            expected: object.nar_hash.as_str().to_owned(),
            got: cut(hash.as_bytes()),
        });
    }
    Ok(())
}

/// Run a Nix command and require a successful exit.
///
/// # Errors
/// Returns a command error if the host cannot run it, it exits unsuccessfully,
/// or the host reports a stop request before execution or after a successful
/// exit.
pub fn succeed(
    host: &mut impl NixHost,
    step: &'static str,
    program: Program,
    args: &[OsString],
) -> Result<CommandOutput, PreflightError> {
    check_stop(host, step)?;
    let out = host
        .run(program, args)
        .map_err(|e| PreflightError::Command {
            step,
            detail: format!("could not run: {e}"),
        })?;
    if out.status == Some(0) {
        check_stop(host, step)?;
        Ok(out)
    } else {
        Err(PreflightError::Command {
            step,
            detail: command_failure(out.status, &out.stderr),
        })
    }
}

fn check_stop(host: &impl NixHost, step: &'static str) -> Result<(), PreflightError> {
    host.check_stop().map_err(|error| PreflightError::Command {
        step,
        detail: error.to_string(),
    })
}

/// Describes how a command ended: its exit status and the first [`STDERR_KEEP`]
/// bytes of its error output, decoded with replacement characters.
#[must_use]
pub fn command_failure(status: Option<i32>, stderr: &[u8]) -> String {
    let status = status.map_or_else(|| "ended by a signal".to_owned(), |c| format!("exit {c}"));
    format!("{status}: {}", cut(stderr))
}

/// The first [`STDERR_KEEP`] bytes, lossily decoded.
#[must_use]
pub fn cut(bytes: &[u8]) -> String {
    let keep = bytes.get(..STDERR_KEEP).unwrap_or(bytes);
    String::from_utf8_lossy(keep).into_owned()
}

/// Runs the real `nix` and `nix-store` executables named at construction.
#[derive(Debug, Clone)]
pub struct ProcessHost {
    nix: PathBuf,
    nix_store: PathBuf,
}

impl ProcessHost {
    /// Pin both clients to canonical paths in the immutable Nix store so
    /// upgrades cannot replace a checked executable between commands.
    ///
    /// # Errors
    /// Returns [`PreflightError::Command`] if either path fails to resolve
    /// or resolves outside a valid store object.
    pub fn new(nix: PathBuf, nix_store: PathBuf) -> Result<Self, PreflightError> {
        let host = Self::resolve(nix, nix_store)?;
        host.validate_store_paths()?;
        Ok(host)
    }

    /// Resolve controlled fixture executables outside the Nix store.
    ///
    /// # Panics
    /// Panics if either fixture path cannot be resolved.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[must_use]
    pub fn for_test(nix: PathBuf, nix_store: PathBuf) -> Self {
        #[expect(
            clippy::expect_used,
            reason = "a missing test executable is a fixture error"
        )]
        Self::resolve(nix, nix_store).expect("resolve test clients")
    }

    fn resolve(nix: PathBuf, nix_store: PathBuf) -> Result<Self, PreflightError> {
        let resolve = |step, path: PathBuf| {
            path.canonicalize().map_err(|e| PreflightError::Command {
                step,
                detail: format!("{}: {e}", path.display()),
            })
        };
        Ok(Self {
            nix: resolve("resolve nix", nix)?,
            nix_store: resolve("resolve nix-store", nix_store)?,
        })
    }

    fn validate_store_paths(&self) -> Result<(), PreflightError> {
        for (step, path) in [
            ("resolve nix", &self.nix),
            ("resolve nix-store", &self.nix_store),
        ] {
            let object = path
                .strip_prefix(STORE_DIR)
                .ok()
                .and_then(|rest| rest.iter().next())
                .and_then(OsStr::to_str);
            if object.is_none_or(|name| StoreBasename::parse(name).is_err()) {
                return Err(PreflightError::Command {
                    step,
                    detail: format!("{} must be in a valid {STORE_DIR} object", path.display()),
                });
            }
        }
        Ok(())
    }

    fn command(&self, program: Program) -> Command {
        // Both names can resolve to the same multicall binary.
        let (path, name) = match program {
            Program::Nix => (&self.nix, "nix"),
            Program::NixStore => (&self.nix_store, "nix-store"),
        };
        let mut command = Command::new(path);
        command.arg0(name);
        command
    }
}

/// Copy `from` to `to` until `from` ends, then close `to`, returning the
/// byte count.
///
/// This is a plain read and write loop on purpose. `io::copy` between two
/// pipes uses `splice` on Linux, and `splice` refuses with `EPIPE` once
/// `nix-store --restore` has read the end of the NAR and exited while
/// `nix-store --dump` still holds its stdout open, although every byte
/// arrived. Here a write only happens for bytes the dump actually produced,
/// so a broken pipe means the restore closed its input while the dump still
/// had bytes to give it. The caller's NAR length and hash checks decide
/// whether what was restored is complete.
fn copy_counted(mut from: impl io::Read, mut to: impl io::Write) -> io::Result<u64> {
    let mut buffer = vec![0; 64 << 10];
    let mut total: u64 = 0;
    loop {
        let read = match from.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let bytes = buffer
            .get(..read)
            .ok_or_else(|| io::Error::other("invalid read length"))?;
        to.write_all(bytes)?;
        total = total
            .checked_add(u64::try_from(read).map_err(io::Error::other)?)
            .ok_or_else(|| io::Error::other("NAR length overflows u64"))?;
    }
    drop(to);
    Ok(total)
}

#[cfg(test)]
use tests::start_client;

#[cfg(not(test))]
fn start_client<T>(start: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    start()
}

impl NixHost for ProcessHost {
    fn run(&mut self, program: Program, args: &[OsString]) -> io::Result<CommandOutput> {
        let mut command = self.command(program);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = start_client(|| command.spawn()?.wait_with_output())?;
        Ok(out.into())
    }

    /// `nix-store --dump <path> | nix-store --restore <dest>`, counting the
    /// NAR bytes as they pass.
    fn restage(&mut self, object: &StoreBasename, dest: &Path) -> io::Result<u64> {
        let mut dump = self.command(Program::NixStore);
        dump.args(["--dump".into(), OsString::from(object.store_path())])
            .stdin(Stdio::null())
            .stdout(Stdio::piped());
        let mut restore = self.command(Program::NixStore);
        restore.arg("--restore").arg(dest).stdin(Stdio::piped());
        let mut dump = start_client(|| dump.spawn())?;
        let mut restore = match start_client(|| restore.spawn()) {
            Ok(child) => child,
            Err(e) => {
                let _ = dump.kill();
                let _ = dump.wait();
                return Err(e);
            }
        };
        let copied = match (dump.stdout.take(), restore.stdin.take()) {
            (Some(from), Some(to)) => copy_counted(from, to),
            _ => Err(io::Error::other("pipe not available")),
        };
        if copied.is_err() {
            let _ = dump.kill();
            let _ = restore.kill();
        }
        let dumped = dump.wait();
        let restored = restore.wait();
        let total = copied.map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("copy to nix-store --restore: {e} (dump {dumped:?}, restore {restored:?})"),
            )
        })?;
        let dumped = dumped?;
        let restored = restored?;
        if !dumped.success() {
            return Err(io::Error::other(format!("nix-store --dump: {dumped}")));
        }
        if !restored.success() {
            return Err(io::Error::other(format!("nix-store --restore: {restored}")));
        }
        Ok(total)
    }

    fn remove_root(&mut self, link: &Path) -> io::Result<()> {
        remove_root_link(link)
    }
}

/// Remove an acquired GC root symlink. A missing link counts as released
/// because acquisition records the path before the stop check for the add
/// command, which can prevent the command from running.
///
/// # Errors
/// The path holds an entry other than a symlink, or inspecting or removing
/// the link fails.
pub fn remove_root_link(link: &Path) -> io::Result<()> {
    let meta = match std::fs::symlink_metadata(link) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.is_symlink() {
        return Err(io::Error::other("gc root link is not a symlink"));
    }
    std::fs::remove_file(link)
}

#[expect(
    clippy::disallowed_methods,
    reason = "test scratch-dir naming; disallowed_methods has no allow-in-tests knob"
)]
#[cfg(test)]
mod tests;
