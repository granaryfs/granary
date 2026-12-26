// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Publish a checked binary cache with the legacy server route and verify
//! the served tree in one mount authenticated by the publisher key.
//!
//! The verifier accounts for an untrusted or equivocating server, racing or
//! crashed writers, accidental concurrent changes to the release directory or
//! seed files, and hung or crashed child processes. A hostile process running
//! as the publisher's own UID is outside this threat model because it can
//! ptrace or replace this tool.

use core::fmt::Write as _;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use granary_core::hash::GrainId;
use granary_core::root::VolumeName;

use super::cache_url::file_cache_url;
use super::narinfo::TrustedPublicKey;
use super::plan::ClosurePlan;
use super::preflight::{
    ClosurePublisher, CommandOutput, NixHost, Program, PublicationReceipt, STDERR_KEEP, cut,
    run_to_completion, succeed,
};
use super::regular_file::open_regular;
use super::release::{ReleaseReport, check_release, finish_nix_copy};
use granary_bench::json::Json;

mod mount;

pub use mount::{MountHost, MountSession, MountedEntry, MountedTree, verify_mounted_release};

const PUBLISH_REPORT_LIMIT: usize = 1 << 20;

/// The command boundary for `GranaryFS` publication.
pub trait GranHost {
    /// Run gran with these arguments.
    ///
    /// # Errors
    /// The host refused startup after a stop request, or the command
    /// could not start or be waited for.
    fn run(&mut self, args: &[OsString]) -> io::Result<CommandOutput>;

    /// Run gran and read its stdout as it arrives.
    ///
    /// # Errors
    /// The host refused startup after a stop request, the command could not
    /// start or be waited for, or reading failed.
    fn read_stdout<T>(
        &mut self,
        args: &[OsString],
        read: impl FnOnce(&mut dyn io::Read) -> io::Result<T>,
    ) -> io::Result<StreamOutput<T>>;
}

/// What a streaming gran command produced.
#[derive(Debug)]
pub struct StreamOutput<T> {
    /// Exit code, or `None` when a signal ended the command.
    pub status: Option<i32>,
    /// The first [`STDERR_KEEP`] bytes of stderr.
    pub stderr: Vec<u8>,
    /// The result of reading stdout.
    pub value: T,
}

/// Runs the explicitly named gran executable.
#[derive(Debug)]
pub struct GranProcess {
    executable: PathBuf,
}

impl GranProcess {
    /// Use this gran executable for publication and verification.
    #[must_use]
    pub fn new(executable: PathBuf) -> Self {
        Self { executable }
    }
}

impl GranHost for GranProcess {
    fn run(&mut self, args: &[OsString]) -> io::Result<CommandOutput> {
        run_to_completion(&self.executable, args)
    }

    fn read_stdout<T>(
        &mut self,
        args: &[OsString],
        read: impl FnOnce(&mut dyn io::Read) -> io::Result<T>,
    ) -> io::Result<StreamOutput<T>> {
        let mut child = Command::new(&self.executable)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let result = match child.stdout.take().zip(child.stderr.take()) {
            Some((mut stdout, stderr)) => std::thread::Builder::new()
                .spawn(move || capture_stderr(stderr))
                .map(|stderr| (read(&mut stdout), stderr)),
            None => Err(io::Error::other("missing gran output pipe")),
        };
        if !matches!(&result, Ok((Ok(_), _))) {
            let _ = child.kill();
        }
        let status = child.wait();
        let (value, stderr) = result?;
        let stderr = stderr
            .join()
            .map_err(|_| io::Error::other("gran stderr reader panicked"))??;
        Ok(StreamOutput {
            status: status?.code(),
            stderr,
            value: value?,
        })
    }
}

fn capture_stderr(mut stderr: impl io::Read) -> io::Result<Vec<u8>> {
    let mut prefix = Vec::new();
    (&mut stderr)
        .take(STDERR_KEEP as u64)
        .read_to_end(&mut prefix)?;
    // Keep draining after the prefix so the child can finish writing.
    io::copy(&mut stderr, &mut io::sink())?;
    Ok(prefix)
}

/// Explicit endpoint and TLS pins passed through to both gran commands.
#[derive(Debug, Clone)]
pub struct Connection {
    endpoint: String,
    pins: Vec<String>,
}

impl Connection {
    /// Supply the endpoint and one or more explicit pin arguments. Gran
    /// parses the individual arguments, including comma-separated pins.
    ///
    /// # Errors
    /// The endpoint or pin set is missing or blank.
    pub fn new(endpoint: String, pins: Vec<String>) -> Result<Self, &'static str> {
        if endpoint.trim().is_empty() {
            return Err("a GranaryFS endpoint is required");
        }
        if pins.is_empty() || pins.iter().any(|pin| pin.trim().is_empty()) {
            return Err("at least one nonblank GranaryFS TLS pin is required");
        }
        Ok(Self { endpoint, pins })
    }

    fn append_to(&self, args: &mut Vec<OsString>) {
        args.extend(["--endpoint".into(), self.endpoint.as_str().into()]);
        for pin in &self.pins {
            args.extend(["--pin".into(), pin.as_str().into()]);
        }
    }
}

/// Which version of the volume a release may replace. `gran` makes the check.
///
/// The command line program has its own type for the same options. This crate
/// runs `gran` as a separate process and does not depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replace {
    /// `--expect-root`: this root is the newest one, or the volume is empty.
    Expected(Option<GrainId>),
    /// `--replace`: whichever version is the newest one.
    Newest,
}

impl Replace {
    /// Parse the value of `--expect-root`: `none` or a root id.
    ///
    /// # Errors
    /// The value is neither of them.
    pub fn parse_expected(value: &str) -> Result<Self, &'static str> {
        if value == "none" {
            return Ok(Self::Expected(None));
        }
        value
            .parse()
            .map(|id| Self::Expected(Some(id)))
            .map_err(|_| "--expect-root: expected none or blake3:<64 lowercase hex digits>")
    }

    /// Append the gran option for this choice. A gran that is too old to make
    /// the check refuses the option instead of replacing a version silently.
    fn append_to(self, args: &mut Vec<OsString>) {
        match self {
            Self::Expected(root) => {
                let root = root.map_or_else(|| "none".into(), |id| id.to_string());
                args.extend(["--expect-root".into(), root.into()]);
            }
            Self::Newest => args.push("--replace".into()),
        }
    }
}

/// Settings for a single publication.
#[derive(Debug)]
pub struct PublishConfig {
    /// `GranaryFS`'s writer directory.
    pub writer_dir: PathBuf,
    /// Fresh directory to create for the binary cache.
    pub release_dir: PathBuf,
    /// Destination `GranaryFS` volume.
    pub volume: VolumeName,
    /// Which version the release may replace.
    pub replace: Replace,
    /// Path to the seed file passed directly to gran.
    pub key_seed: PathBuf,
    /// Expected `GranaryFS` publisher key for publication and mount verification.
    pub publisher_key: String,
    /// Explicit connection used by the publisher.
    pub connection: Connection,
    /// Nix public keys trusted by the release check.
    pub trusted_public_keys: Vec<TrustedPublicKey>,
}

/// The checked cache and the manifest root supplied by the landed report.
#[derive(Debug)]
pub struct LandedRelease {
    manifest_root: GrainId,
    checked: ReleaseReport,
}

impl LandedRelease {
    /// Manifest root reported for the landed sequence.
    #[must_use]
    pub fn manifest_root(&self) -> GrainId {
        self.manifest_root
    }
}

/// Publishes a fresh, uncompressed Nix binary cache. Preflight uses
/// `stage_root` to restage and hash-check the store objects. While it holds
/// the GC roots, this publisher runs `nix copy` to create a separate cache
/// and verifies that cache against the plan with [`check_release`] before
/// publishing it.
///
/// The receipt records the landed sequence and the publisher's locally
/// computed root ID. The pinned mount verifier checks both after publication.
#[derive(Debug)]
pub struct GranPublisher<'a, N, G> {
    nix: &'a mut N,
    gran: &'a mut G,
    config: &'a PublishConfig,
    landed_release: Option<LandedRelease>,
    publish_stdout: Option<Vec<u8>>,
}

impl<'a, N: NixHost, G: GranHost> GranPublisher<'a, N, G> {
    /// Use a qualified Nix host and the supplied gran command boundary.
    pub fn new(nix: &'a mut N, gran: &'a mut G, config: &'a PublishConfig) -> Self {
        Self {
            nix,
            gran,
            config,
            landed_release: None,
            publish_stdout: None,
        }
    }

    /// Captured stdout from the most recent `gran publish`, including on
    /// refusal. At most 1 MiB plus one byte is retained.
    #[must_use]
    pub fn publish_stdout(&self) -> Option<&[u8]> {
        self.publish_stdout.as_deref()
    }

    /// Return the checked cache and manifest root from the most recent landing.
    #[must_use]
    pub fn into_landed_release(self) -> Option<LandedRelease> {
        self.landed_release
    }
}

impl<N: NixHost, G: GranHost> ClosurePublisher for GranPublisher<'_, N, G> {
    fn publish(
        &mut self,
        _stage_root: &Path,
        plan: &ClosurePlan,
    ) -> Result<PublicationReceipt, String> {
        self.landed_release = None;
        self.publish_stdout = None;
        let config = self.config;
        validate_key_seed(&config.key_seed)?;
        validate_publisher_key(&config.publisher_key)?;
        if config.trusted_public_keys.is_empty() {
            return Err("expected one or more trusted Nix public keys".into());
        }
        TrustedPublicKey::validate_set(&config.trusted_public_keys)?;
        let release = std::path::absolute(&config.release_dir)
            .map_err(|e| format!("resolve release path: {e}"))?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&release)
            .map_err(|e| format!("create fresh release directory: {e}"))?;
        let mut args = vec![
            "copy".into(),
            "--to".into(),
            file_cache_url(&release).into(),
        ];
        args.extend(
            plan.roots()
                .iter()
                .map(|root| OsString::from(root.store_path())),
        );
        succeed(self.nix, "nix copy to release", Program::Nix, &args).map_err(|e| e.to_string())?;

        // Local cache initialization may create empty directories for
        // auxiliary Nix data. Retain the exact release layout.
        finish_nix_copy(&release, plan)?;
        self.nix.check_stop().map_err(|e| e.to_string())?;
        let report = check_release(&release, plan, &config.trusted_public_keys)
            .map_err(|e| e.to_string())?;
        let mut args = vec![
            "publish".into(),
            config.writer_dir.as_os_str().into(),
            release.into(),
            config.volume.as_str().into(),
            "--publish-mode".into(),
            "legacy-server".into(),
            "--key-seed".into(),
            config.key_seed.as_os_str().into(),
            "--json".into(),
        ];
        config.connection.append_to(&mut args);
        config.replace.append_to(&mut args);
        // Minimize the interval between checking the sidecar and running gran.
        check_seed_public_key(&config.key_seed, &config.publisher_key)?;
        let StreamOutput { status, stderr, .. } = self
            .gran
            .read_stdout(&args, |stdout| {
                let bytes = self
                    .publish_stdout
                    .insert(Vec::with_capacity(PUBLISH_REPORT_LIMIT + 1));
                io::copy(
                    &mut (&mut *stdout).take((PUBLISH_REPORT_LIMIT + 1) as u64),
                    bytes,
                )?;
                // Drain the rest so the child can finish and report its status.
                io::copy(stdout, &mut io::sink())?;
                Ok(())
            })
            .map_err(|e| format!("run gran publish: {e}"))?;
        let (seq, root, manifest_root) = parse_report(
            self.publish_stdout().unwrap_or_default(),
            status,
            &stderr,
            &config.volume,
        )?;
        self.landed_release = Some(LandedRelease {
            manifest_root,
            checked: report,
        });
        // The landed report supplies `completion.seq` and the publisher's
        // locally computed `completion.id`. The verifier later compares these
        // and the manifest root with the pinned mount's startup report.
        Ok(PublicationReceipt {
            descriptor: plan.descriptor_id(),
            volume: config.volume.as_str().into(),
            seq,
            root,
        })
    }
}

/// Check that the key seed path names an existing regular file.
///
/// # Errors
/// The path cannot be inspected or does not name a regular file.
pub fn validate_key_seed(path: &Path) -> Result<(), String> {
    const SEED_ERROR: &str = "--key-seed must name an existing regular file";
    let seed = fs::symlink_metadata(path).map_err(|e| format!("{SEED_ERROR}: {e}"))?;
    if seed.is_file() {
        Ok(())
    } else {
        Err(SEED_ERROR.into())
    }
}

/// Check that the seed's public sidecar (`<seed>.pub`, the 32 raw public key
/// bytes gran writes beside the seed) names the expected publisher key.
///
/// The legacy server route cannot take an explicit `--publisher-key`, so this
/// is the check immediately before publication. If the seed pair is replaced
/// after this check, gran may bind a fresh volume to a different key. Verification
/// with the expected `--root-key` denies a receipt for that publication.
///
/// # Errors
/// The sidecar is missing, not a regular file, malformed, or names another key.
pub fn check_seed_public_key(seed: &Path, publisher_key: &str) -> Result<(), String> {
    const SIDECAR_ERROR: &str = "the key seed's .pub sidecar must be a regular 32-byte file";
    let mut name = seed.as_os_str().to_owned();
    name.push(".pub");
    let file = open_regular(Path::new(&name))
        .map_err(|e| format!("{SIDECAR_ERROR}: {e}"))?
        .ok_or(SIDECAR_ERROR)?;
    let mut bytes = Vec::with_capacity(33);
    file.take(33)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{SIDECAR_ERROR}: {e}"))?;
    if bytes.len() != 32 {
        return Err(SIDECAR_ERROR.into());
    }
    let mut hex = String::with_capacity(64);
    for byte in &bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    if publisher_key.strip_prefix("ed25519:") == Some(hex.as_str()) {
        Ok(())
    } else {
        Err("the key seed's public key is not the expected --publisher-key".into())
    }
}

/// Format the exit status and the first [`STDERR_KEEP`] bytes of stderr.
fn command_failure(code: Option<i32>, stderr: &[u8]) -> String {
    let status = code.map_or_else(|| "ended by a signal".to_owned(), |c| format!("exit {c}"));
    format!("{status}: {}", cut(stderr))
}

fn parse_report(
    stdout: &[u8],
    status: Option<i32>,
    stderr: &[u8],
    volume: &VolumeName,
) -> Result<(u64, GrainId, GrainId), String> {
    let coordinates = landed_coordinates(stdout, volume).and_then(|coordinates| {
        if status == Some(0) {
            Ok(coordinates)
        } else {
            Err("landed report with unsuccessful exit".into())
        }
    });
    coordinates.map_err(|error| {
        format!(
            "gran publish: {error} ({})",
            command_failure(status, stderr)
        )
    })
}

fn landed_coordinates(
    bytes: &[u8],
    volume: &VolumeName,
) -> Result<(u64, GrainId, GrainId), String> {
    if bytes.len() > PUBLISH_REPORT_LIMIT {
        return Err("report output too large".into());
    }
    let text = core::str::from_utf8(bytes).map_err(|_| "invalid JSON report")?;
    let mut lines = text
        .lines()
        .map(str::trim_start)
        .filter(|line| line.starts_with('{'));
    let line = lines.next().ok_or("missing JSON report")?;
    if lines.next().is_some() {
        return Err("multiple JSON report lines".into());
    }
    let report = Json::parse(line).map_err(|_| "invalid JSON report")?;
    if field(&report, "schema_version") != Some(&Json::UInt(1)) {
        return Err("unsupported report schema".into());
    }
    let Some(Json::Str(outcome)) = field(&report, "outcome") else {
        return Err("invalid report outcome".into());
    };
    if outcome != "landed" {
        // Only a landed report proves the outcome; gran's other outcomes,
        // including some refusals, can describe a publication that may still
        // land, so never claim that it did not.
        let mut detail = String::from("publication landing not confirmed");
        for key in ["outcome", "diagnostic", "uncertain"] {
            if let Some(value) = field(&report, key) {
                let _ = write!(detail, " {key}=");
                value.write(&mut detail);
            }
        }
        return Err(detail);
    }
    if !matches!(field(&report, "volume"), Some(Json::Str(s)) if s == volume.as_str()) {
        return Err("unexpected report volume".into());
    }
    let completion = field(&report, "completion").ok_or("missing completion")?;
    let seq = match field(completion, "seq") {
        Some(Json::UInt(seq)) if (1..u64::MAX).contains(seq) => *seq,
        _ => return Err("invalid completion sequence".into()),
    };
    let root: GrainId = match field(completion, "id") {
        Some(Json::Str(id)) => id.parse().ok(),
        _ => None,
    }
    .ok_or("invalid completion root")?;
    let manifest_root = match field(completion, "manifest_root") {
        Some(Json::Str(id)) => id.parse().ok(),
        _ => None,
    }
    .ok_or("invalid completion manifest root")?;
    Ok((seq, root, manifest_root))
}

fn field<'a>(json: &'a Json, key: &str) -> Option<&'a Json> {
    // `granary_bench::json` preserves duplicate fields. A required report
    // value has to occur exactly once before it can drive the receipt.
    let Json::Obj(fields) = json else { return None };
    let mut matches = fields.iter().filter(|(name, _)| name == key);
    let (_, value) = matches.next()?;
    matches.next().is_none().then_some(value)
}

/// Check the public key's canonical receipt spelling before publication.
///
/// # Errors
/// The key spelling is invalid.
pub fn validate_publisher_key(key: &str) -> Result<(), &'static str> {
    let valid = key.strip_prefix("ed25519:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if valid {
        Ok(())
    } else {
        Err("expected ed25519: followed by 64 lowercase hex digits")
    }
}

#[cfg(test)]
mod tests;
