// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Check a Nix binary cache against a closure the way the publisher does,
//! without publishing.
//!
//! The path-info answer is planned by [`preflight::plan_path_info`], the
//! publisher's planning step, and the cache is checked against that plan by
//! [`check_release`], the publisher's cache check. With `--nix-bin`, which
//! needs Linux as the publisher does, the checker holds GC roots while it
//! runs the publisher's own dry run and then its staging step,
//! [`preflight::stage`]: both plan the same roots with the qualified client
//! and must plan the answer's descriptor, and staging restages every object
//! and refuses a staged tree the publisher would refuse. A SIGINT or
//! SIGTERM while the roots are held stops after the current Nix command, as
//! the publisher stops, and the roots are released before the checker
//! exits. With `--write-descriptor` the cache is first finished by
//! [`finish_nix_copy`], as the publisher finishes it after `nix copy`;
//! nothing else is written into the cache.

#[cfg(target_os = "linux")]
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use granary_artifact_distribution::nix_release::cli::text;
use granary_artifact_distribution::nix_release::narinfo::TrustedPublicKey;
use granary_artifact_distribution::nix_release::regular_file::open_regular;
use granary_artifact_distribution::nix_release::release::{
    check_release, check_release_root, finish_nix_copy, has_parent_component,
};
use granary_bench::json::Json;
use granary_bench::nix_closure::path_info::MAX_ANSWER_BYTES;
use granary_bench::nix_closure::plan::ClosurePlan;
use granary_bench::nix_closure::preflight::{
    self, CommandOutput, LeakedRoot, NixHost, ProcessHost, Program, Report,
};
use granary_bench::nix_closure::store_path::StoreBasename;
use nix::sys::signal::Signal;
#[cfg(target_os = "linux")]
use nix::sys::signal::{SigSet, SigmaskHow};
#[cfg(target_os = "linux")]
use nix::sys::signalfd::{SfdFlags, SignalFd, siginfo};

const USAGE: &str = "\
Usage: granary-artifact-nix-check --cache DIR --path-info FILE
       --root /nix/store/PATH --trusted-public-key NAME:BASE64
       [--nix-bin DIR --roots-dir DIR --stage-dir NEW_DIR] [--write-descriptor]

Repeat --root and --trusted-public-key as needed. FILE is a regular file
holding the answer of nix path-info --json --json-format 2 --recursive for
the roots. DIR is an uncompressed cache written by nix copy, with the
closure descriptor granary-closure.json at its root as the publisher
leaves it before publication. DIR must have no .. component. --nix-bin,
--roots-dir and --stage-dir go together and need Linux: the checker then
runs the publisher's dry run and staging step, holding the roots under the
existing --roots-dir, planning them with the qualified nix and nix-store
in --nix-bin, as the publisher's --nix-bin requires, and restaging every
object under --stage-dir, which must not exist and is left with the staged
copy. Both must plan the same descriptor as FILE, and the staged copy must
be one the publisher would publish. A SIGINT or SIGTERM while the roots
are held stops after the current Nix command; the roots are released and
the exit status is 128 plus the signal number. With --write-descriptor the
cache root must be a directory, the empty log and realisations directories
nix copy may leave are removed and the descriptor, which must be absent,
is written from the plan, as the publisher does. The answer and the cache
are checked with the publisher's own planning and cache checks; nothing
else is written into the cache. On success a JSON object on stdout
describes the checked closure; on refusal the reason goes to stderr and
the exit status is 1.";

#[derive(Debug, PartialEq, Eq)]
struct Args {
    cache: PathBuf,
    path_info: PathBuf,
    roots: Vec<StoreBasename>,
    trusted_public_keys: Vec<TrustedPublicKey>,
    preflight: Option<Preflight>,
    write_descriptor: bool,
}

/// Where the publisher's dry run and staging find their clients, hold
/// their roots and restage the closure.
#[derive(Debug, PartialEq, Eq)]
struct Preflight {
    nix_bin: PathBuf,
    roots_dir: PathBuf,
    stage_dir: PathBuf,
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
                | "--roots-dir"
                | "--stage-dir"),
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
        let preflight = match (
            single.remove("--nix-bin"),
            single.remove("--roots-dir"),
            single.remove("--stage-dir"),
        ) {
            (Some(nix_bin), Some(roots_dir), Some(stage_dir)) => Some(Preflight {
                nix_bin: nix_bin.into(),
                roots_dir: roots_dir.into(),
                stage_dir: stage_dir.into(),
            }),
            (None, None, None) => None,
            _ => return Err("--nix-bin, --roots-dir and --stage-dir go together".into()),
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

/// Why the check refused, and the stop signal that ended it, if any.
#[derive(Debug, PartialEq, Eq)]
struct Failure {
    reason: String,
    stop: Option<Signal>,
}

impl From<String> for Failure {
    fn from(reason: String) -> Self {
        Self { reason, stop: None }
    }
}

/// SIGINT and SIGTERM held pending on this thread while the publisher's
/// preflight holds GC roots, and read without blocking at each of its stop
/// checks. The checker runs on one thread, so this is the process's mask.
#[cfg(target_os = "linux")]
struct StopSignals {
    signals: SignalFd,
    previous: SigSet,
    stop: Cell<Option<Signal>>,
}

#[cfg(target_os = "linux")]
impl StopSignals {
    fn hold() -> io::Result<Self> {
        let mut set = SigSet::empty();
        set.add(Signal::SIGINT);
        set.add(Signal::SIGTERM);
        let previous = set.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
        match SignalFd::with_flags(&set, SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC) {
            Ok(signals) => Ok(Self {
                signals,
                previous,
                stop: Cell::new(None),
            }),
            Err(error) => {
                let _ = previous.thread_set_mask();
                Err(error.into())
            }
        }
    }

    /// Keep `info` as the stop unless an earlier signal already is.
    fn record(&self, info: &siginfo) -> io::Result<()> {
        if self.stop.get().is_none() {
            let number = i32::try_from(info.ssi_signo).map_err(io::Error::other)?;
            self.stop.set(Some(Signal::try_from(number)?));
        }
        Ok(())
    }

    /// The first stop signal received so far.
    fn requested(&self) -> io::Result<Option<Signal>> {
        if self.stop.get().is_none()
            && let Some(info) = self.signals.read_signal()?
        {
            self.record(&info)?;
        }
        Ok(self.stop.get())
    }

    /// Take every pending stop signal, so none is delivered, and restore
    /// the previous mask. Returns the first stop signal received, counting
    /// one that arrives while the pending signals are read.
    fn release(self) -> io::Result<Option<Signal>> {
        let drained = (|| {
            while let Some(info) = self.signals.read_signal()? {
                self.record(&info)?;
            }
            Ok::<_, io::Error>(())
        })();
        self.previous.thread_set_mask()?;
        drained?;
        Ok(self.stop.get())
    }
}

/// The publisher's preflight is refused before it starts on other targets,
/// as the publisher itself requires Linux: the stop handling above reads
/// signals through signalfd.
#[cfg(not(target_os = "linux"))]
enum StopSignals {}

#[cfg(not(target_os = "linux"))]
impl StopSignals {
    fn hold() -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            PREFLIGHT_LINUX_ONLY,
        ))
    }

    fn requested(&self) -> io::Result<Option<Signal>> {
        match *self {}
    }

    fn release(self) -> io::Result<Option<Signal>> {
        match self {}
    }
}

/// Why a `--cache` path with a `..` component is refused before anything
/// is read or written: the directory before the `..` is resolved through
/// a symlink too, so the path could name a directory the operator did not
/// mean. The publisher's own release paths are not refused this way.
const PARENT_COMPONENT: &str = "--cache has a .. component, which could lead through a symlink";

/// Why a `--stage-dir` path with a `..` component is refused before
/// anything is read or written: the directory before the `..` is resolved
/// through a symlink too, so the stage directory could land somewhere the
/// separation check did not compare.
const STAGE_PARENT_COMPONENT: &str =
    "--stage-dir has a .. component, which could lead through a symlink";

/// Why a `--stage-dir` at or under `--cache` is refused: the checker
/// creates and fills the stage directory before it inspects the cache, so
/// a malformed cache could redirect those writes.
const STAGE_IN_CACHE: &str = "--stage-dir must not be --cache or lie under it";

/// Why a `--cache` under `--stage-dir` is refused: staging writes into the
/// stage directory before the cache is inspected.
const CACHE_IN_STAGE: &str = "--cache must not lie under --stage-dir";

/// Why a `--roots-dir` that is `--cache`, lies under it or holds it is
/// refused: the checker creates and removes GC roots there before it
/// inspects the cache.
const ROOTS_AND_CACHE: &str = "--roots-dir must not be --cache, lie under it or hold it";

/// Refuse a preflight whose stage directory or roots directory overlaps
/// the cache: a stage directory with a `..` component, a stage directory
/// that is the cache or lies under it, a cache under the stage directory,
/// and a roots directory that is the cache, lies under it or holds it.
/// The paths are compared both as spelled, made absolute, and as the
/// filesystem resolves them, symlinks included, so neither an alias of the
/// cache nor a symlink inside it, such as `nar`, can lead around the check.
fn refuse_overlapping_preflight(cache: &Path, preflight: &Preflight) -> Result<(), String> {
    if has_parent_component(&preflight.stage_dir) {
        return Err(STAGE_PARENT_COMPONENT.to_owned());
    }
    let spelled = |flag: &str, path: &Path| {
        std::path::absolute(path)
            .map(|absolute| absolute.components().collect::<PathBuf>())
            .map_err(|e| format!("resolve {flag} {}: {e}", path.display()))
    };
    let views = [
        (
            spelled("--cache", cache)?,
            spelled("--stage-dir", &preflight.stage_dir)?,
            spelled("--roots-dir", &preflight.roots_dir)?,
        ),
        (
            resolved("--cache", cache)?,
            resolved("--stage-dir", &preflight.stage_dir)?,
            resolved("--roots-dir", &preflight.roots_dir)?,
        ),
    ];
    for (cache, stage_dir, roots_dir) in &views {
        if stage_dir.starts_with(cache) {
            return Err(STAGE_IN_CACHE.to_owned());
        }
        if cache.starts_with(stage_dir) {
            return Err(CACHE_IN_STAGE.to_owned());
        }
        if roots_dir.starts_with(cache) || cache.starts_with(roots_dir) {
            return Err(ROOTS_AND_CACHE.to_owned());
        }
    }
    Ok(())
}

/// `path` as the filesystem resolves it: its longest existing ancestor
/// canonicalized, symlinks and `..` included, with the components that do
/// not exist yet appended. A component that exists but cannot be resolved,
/// such as a dangling symlink, and a `..` among the components that do not
/// exist, are refused.
fn resolved(flag: &str, path: &Path) -> Result<PathBuf, String> {
    let refuse =
        |reason: &dyn std::fmt::Display| format!("resolve {flag} {}: {reason}", path.display());
    let absolute = std::path::absolute(path).map_err(|e| refuse(&e))?;
    let mut existing = absolute.as_path();
    let mut missing = Vec::new();
    loop {
        match std::fs::canonicalize(existing) {
            Ok(mut resolved) => {
                for component in missing.into_iter().rev() {
                    match component {
                        Component::Normal(name) => resolved.push(name),
                        Component::CurDir => {}
                        _ => return Err(refuse(&"a .. follows a directory that does not exist")),
                    }
                }
                return Ok(resolved);
            }
            Err(error) => match std::fs::symlink_metadata(existing) {
                Err(missing_error) if missing_error.kind() == io::ErrorKind::NotFound => {
                    match (existing.parent(), existing.components().next_back()) {
                        (Some(parent), Some(component)) => {
                            missing.push(component);
                            existing = parent;
                        }
                        _ => return Err(refuse(&error)),
                    }
                }
                _ => return Err(refuse(&error)),
            },
        }
    }
}

const PREFLIGHT_LINUX_ONLY: &str =
    "--nix-bin requires Linux, where the checker holds stop signals with signalfd";

/// The publisher's Nix host, stopping at the preflight's own stop checks
/// when a stop signal arrives, as the publisher's host does.
struct Stoppable<'a, H> {
    host: H,
    stops: &'a StopSignals,
}

impl<H: NixHost> NixHost for Stoppable<'_, H> {
    fn check_stop(&self) -> io::Result<()> {
        if self.stops.requested()?.is_some() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "stop requested"));
        }
        self.host.check_stop()
    }

    fn run(&mut self, program: Program, args: &[OsString]) -> io::Result<CommandOutput> {
        self.host.run(program, args)
    }

    fn restage(&mut self, object: &StoreBasename, dest: &Path) -> io::Result<u64> {
        self.host.restage(object, dest)
    }

    fn remove_root(&mut self, link: &Path) -> io::Result<()> {
        self.host.remove_root(link)
    }
}

/// The outcome of one preflight whose roots were all released, or why not.
fn released<T>(step: &str, report: Report<T>) -> Result<T, String> {
    let leaked: &[LeakedRoot] = &report.leaked_roots;
    if !leaked.is_empty() {
        return Err(format!(
            "publisher {step} left {} GC root link(s) or directories: {leaked:?}",
            leaked.len(),
        ));
    }
    report
        .outcome
        .map_err(|error| format!("publisher {step}: {error}"))
}

/// Require the publisher's plan to be the answer's.
fn same_plan(step: &str, planned: &ClosurePlan, plan: &ClosurePlan) -> Result<(), String> {
    let (expected, got) = (planned.descriptor_id(), plan.descriptor_id());
    if expected == got {
        Ok(())
    } else {
        Err(format!(
            "publisher {step} planned {expected}, the path-info answer plans {got}"
        ))
    }
}

/// Run the publisher's dry run and then its staging step on the roots, as
/// the publisher runs them before publishing, and require both to plan the
/// answer's descriptor. Returns that descriptor and the staged object count.
fn publisher_preflight(
    host: &mut impl NixHost,
    preflight: &Preflight,
    roots: &[StoreBasename],
    plan: &ClosurePlan,
) -> Result<(String, usize), String> {
    let planned = released(
        "dry run",
        preflight::dry_run(host, &preflight.roots_dir, roots),
    )?;
    same_plan("dry run", &planned, plan)?;
    let staged = released(
        "staging",
        preflight::stage(host, &preflight.roots_dir, &preflight.stage_dir, roots),
    )?;
    same_plan("staging", &staged.plan, plan)?;
    Ok((plan.descriptor_id().to_string(), staged.staged.len()))
}

fn check<H: NixHost>(
    args: &Args,
    publisher_host: impl FnOnce(&Path) -> Result<H, String>,
) -> Result<Json, Failure> {
    if has_parent_component(&args.cache) {
        return Err(PARENT_COMPONENT.to_owned().into());
    }
    if let Some(preflight) = &args.preflight {
        refuse_overlapping_preflight(&args.cache, preflight)?;
    }
    let answer = read_answer(&args.path_info)
        .map_err(|error| format!("read {}: {error}", args.path_info.display()))?;
    let plan = preflight::plan_path_info(&args.roots, &answer).map_err(|e| e.to_string())?;
    let preflight = match &args.preflight {
        Some(preflight) => {
            if !cfg!(target_os = "linux") {
                return Err(PREFLIGHT_LINUX_ONLY.to_owned().into());
            }
            let host = publisher_host(&preflight.nix_bin)?;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&preflight.stage_dir)
                .map_err(|e| format!("create {}: {e}", preflight.stage_dir.display()))?;
            let stops = StopSignals::hold().map_err(|e| format!("hold stop signals: {e}"))?;
            let outcome = publisher_preflight(
                &mut Stoppable {
                    host,
                    stops: &stops,
                },
                preflight,
                &args.roots,
                &plan,
            );
            let stop = stops
                .release()
                .map_err(|e| format!("release stop signals: {e}"))?;
            if let Some(signal) = stop {
                return Err(Failure {
                    reason: outcome.err().unwrap_or_else(|| "stop requested".into()),
                    stop: Some(signal),
                });
            }
            Some(outcome?)
        }
        None => None,
    };
    if args.write_descriptor {
        check_release_root(&args.cache).map_err(|e| e.to_string())?;
        finish_nix_copy(&args.cache, &plan)?;
    }
    let report =
        check_release(&args.cache, &plan, &args.trusted_public_keys).map_err(|e| e.to_string())?;
    let mut summary = vec![(
        "descriptor_id".into(),
        Json::s(plan.descriptor_id().to_string()),
    )];
    if let Some((descriptor, staged)) = preflight {
        summary.push(("preflight_descriptor_id".into(), Json::s(descriptor)));
        summary.push(("staged_object_count".into(), Json::UInt(staged as u64)));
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
    match Args::parse(args)
        .map_err(Failure::from)
        .and_then(|args| check(&args, publisher_host))
    {
        Ok(summary) => {
            print!("{}", summary.to_pretty());
            ExitCode::SUCCESS
        }
        Err(Failure { reason, stop }) => {
            eprintln!("granary-artifact-nix-check: {reason}");
            // As the publisher reports a stop: 128 plus the signal number.
            stop.map_or(ExitCode::FAILURE, |signal| {
                ExitCode::from(u8::try_from(128 + signal as i32).unwrap_or(1))
            })
        }
    }
}

#[cfg(test)]
mod tests;
