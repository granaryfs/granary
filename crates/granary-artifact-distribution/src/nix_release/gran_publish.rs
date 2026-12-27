// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Publish a checked binary cache through a publication authority or with the
//! legacy server route, and verify the served tree in one mount authenticated
//! by the publisher key.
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

use granary_core::encoding::{hex, parse_hex};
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
    ) -> Result<StreamOutput<T>, StreamError>;

    /// The executable, as a message to the user names it.
    fn executable(&self) -> &Path;
}

/// Why a streaming gran command did not finish. A complete report can come
/// before a [`Self::Lost`] command.
#[derive(Debug)]
pub enum StreamError {
    /// The command did not start, so it changed nothing.
    NotStarted(io::Error),
    /// The command started. What it did is not known.
    Lost(io::Error),
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotStarted(error) | Self::Lost(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for StreamError {}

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
    ) -> Result<StreamOutput<T>, StreamError> {
        let mut child = Command::new(&self.executable)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(StreamError::NotStarted)?;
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
        let output = || {
            let (value, stderr) = result?;
            let stderr = stderr
                .join()
                .map_err(|_| io::Error::other("gran stderr reader panicked"))??;
            Ok(StreamOutput {
                status: status?.code(),
                stderr,
                value: value?,
            })
        };
        output().map_err(StreamError::Lost)
    }

    fn executable(&self) -> &Path {
        &self.executable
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

/// How a release reaches the server: the `--publish-mode` of `gran publish`.
///
/// The command line program has its own type for the same option. This crate
/// runs `gran` as a separate process and does not depend on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishMode {
    /// `authority`: a publication authority checks who writes.
    Authority(AuthorityWriter),
    /// `legacy-server`: nothing checks who writes, so the server must allow
    /// unauthenticated writes.
    LegacyServer,
}

impl PublishMode {
    /// Refuse a starting version that this route cannot check afterwards. An
    /// authority would publish on whichever version is the newest one, and the
    /// report could not be compared with the version that was expected.
    ///
    /// # Errors
    /// The route is the authority, and the version is [`Replace::Newest`].
    pub fn check_replace(&self, replace: Replace) -> Result<(), String> {
        match (self, replace) {
            (Self::Authority(_), Replace::Newest) => Err(
                "--replace is not available with --publish-mode authority. Give --expect-root \
                 with the root in report.json of the release that this one was built on"
                    .into(),
            ),
            _ => Ok(()),
        }
    }

    fn append_to(&self, args: &mut Vec<OsString>) {
        args.push("--publish-mode".into());
        match self {
            Self::Authority(writer) => {
                args.push("authority".into());
                writer.append_to(args);
            }
            Self::LegacyServer => args.push("legacy-server".into()),
        }
    }
}

/// The writer that a publication authority checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityWriter {
    /// Path to the enrolled client certificate, passed directly to gran.
    pub client_cert: PathBuf,
    /// Path to the key of the client certificate, passed directly to gran.
    pub client_key: PathBuf,
    /// Local name of the writer, under which gran files its saved work.
    pub credential_context: String,
}

impl AuthorityWriter {
    fn append_to(&self, args: &mut Vec<OsString>) {
        args.extend([
            "--client-cert".into(),
            self.client_cert.as_os_str().into(),
            "--client-key".into(),
            self.client_key.as_os_str().into(),
            "--credential-context".into(),
            self.credential_context.as_str().into(),
        ]);
    }
}

/// The trusted publisher keys of a release, and the one that signs it.
///
/// All of them verify the version that a release replaces. The signing key
/// verifies the release on its mount and is named in the receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublisherKeys {
    trusted: Vec<String>,
    /// Always one of `trusted`.
    signing: String,
}

impl PublisherKeys {
    /// Take the trusted keys and find the one that belongs to `seed`.
    ///
    /// # Errors
    /// A key is malformed, the seed's public sidecar cannot be used, or it
    /// names none of the keys.
    pub fn for_seed(seed: &Path, trusted: Vec<String>) -> Result<Self, String> {
        for key in &trusted {
            validate_publisher_key(key)?;
        }
        let signing = seed_public_key(seed)?;
        if !trusted.contains(&signing) {
            return Err(unexpected_seed_key(&signing));
        }
        Ok(Self { trusted, signing })
    }

    /// The key of the signing seed.
    #[must_use]
    pub fn signing(&self) -> &str {
        &self.signing
    }
}

/// Settings for a single publication.
#[derive(Debug)]
pub struct PublishConfig {
    /// The `gran` store of this publication. No other publication uses it.
    pub store_dir: PathBuf,
    /// Fresh directory to create for the binary cache.
    pub release_dir: PathBuf,
    /// Destination `GranaryFS` volume.
    pub volume: VolumeName,
    /// How the release reaches the server.
    pub mode: PublishMode,
    /// Which version the release may replace.
    pub replace: Replace,
    /// Path to the seed file passed directly to gran.
    pub key_seed: PathBuf,
    /// The trusted publisher keys, with the key of the seed among them.
    pub publisher_keys: PublisherKeys,
    /// Explicit connection used by the publisher.
    pub connection: Connection,
    /// Nix public keys trusted by the release check.
    pub trusted_public_keys: Vec<TrustedPublicKey>,
}

impl PublishConfig {
    /// The arguments that every `gran publish` call for this release shares.
    /// `release` is the absolute path of the checked release directory.
    fn publish_args(&self, release: &Path) -> Vec<OsString> {
        let mut args = vec![
            "publish".into(),
            self.store_dir.as_os_str().into(),
            release.as_os_str().into(),
            self.volume.as_str().into(),
        ];
        self.mode.append_to(&mut args);
        // The legacy server route takes only the key of the seed.
        if matches!(self.mode, PublishMode::Authority(_)) {
            for key in &self.publisher_keys.trusted {
                args.extend(["--publisher-key".into(), key.as_str().into()]);
            }
        }
        args.extend(["--key-seed".into(), self.key_seed.as_os_str().into()]);
        self.connection.append_to(&mut args);
        args
    }
}

/// What the landed report says beside the receipt's coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Publication {
    /// Manifest root reported for the landed sequence.
    pub manifest_root: GrainId,
    /// The ID of the publication. The legacy server route has none.
    pub id: Option<[u8; 16]>,
}

/// The checked cache and the publication that landed it.
#[derive(Debug)]
pub struct LandedRelease {
    publication: Publication,
    checked: ReleaseReport,
}

impl LandedRelease {
    /// The publication that landed this release.
    #[must_use]
    pub fn publication(&self) -> Publication {
        self.publication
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
        config.mode.check_replace(config.replace)?;
        validate_key_seed(&config.key_seed)?;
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
        let call = PublishCall {
            config,
            gran: self.gran.executable().to_owned(),
            args: config.publish_args(&release),
        };
        let mut args = call.args.clone();
        args.push("--json".into());
        config.replace.append_to(&mut args);
        // Minimize the interval between checking the sidecar and running gran.
        check_seed_public_key(&config.key_seed, config.publisher_keys.signing())?;
        let result = self.gran.read_stdout(&args, |stdout| {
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
        });
        let stdout = self.publish_stdout().unwrap_or_default();
        let landing = match result {
            Ok(StreamOutput { status, stderr, .. }) => parse_report(stdout, status, &stderr, &call),
            Err(error) => {
                let mut message = format!("run gran publish: {error}");
                if matches!(error, StreamError::Lost(_)) {
                    // The report can be complete, but nothing confirms it.
                    call.add_next_step(&mut message, read_report(stdout).ok().as_ref(), false);
                }
                Err(message)
            }
        }?;
        self.landed_release = Some(LandedRelease {
            publication: landing.publication,
            checked: report,
        });
        // The landed report supplies `completion.seq` and the publisher's
        // locally computed `completion.id`. The verifier later compares these
        // and the manifest root with the pinned mount's startup report.
        Ok(PublicationReceipt {
            descriptor: plan.descriptor_id(),
            volume: config.volume.as_str().into(),
            seq: landing.seq,
            root: landing.root,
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

/// Check that the client certificate and its key exist.
///
/// This only finds a wrong path before the closure is copied. Gran decides
/// which files it accepts when it opens them: the certificate must be a regular
/// file, and for the key it also checks the owner, the mode and the links.
///
/// # Errors
/// A path cannot be inspected.
pub fn check_client_credential(writer: &AuthorityWriter) -> Result<(), String> {
    for (option, path) in [
        ("--client-cert", &writer.client_cert),
        ("--client-key", &writer.client_key),
    ] {
        fs::metadata(path).map_err(|e| format!("{option}: {}: {e}", path.display()))?;
    }
    Ok(())
}

/// Read the public key of a seed from its sidecar, `<seed>.pub`: the 32 raw
/// public key bytes gran writes beside the seed.
fn seed_public_key(seed: &Path) -> Result<String, String> {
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
    Ok(format!("ed25519:{}", hex(&bytes)))
}

fn unexpected_seed_key(key: &str) -> String {
    format!("the key seed's public key {key} is not an expected --publisher-key")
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
    let key = seed_public_key(seed)?;
    if key == publisher_key {
        Ok(())
    } else {
        Err(unexpected_seed_key(&key))
    }
}

/// Format the exit status and the first [`STDERR_KEEP`] bytes of stderr.
fn command_failure(code: Option<i32>, stderr: &[u8]) -> String {
    let status = code.map_or_else(|| "ended by a signal".to_owned(), |c| format!("exit {c}"));
    format!("{status}: {}", cut(stderr))
}

/// What the landed report says about the new version.
#[derive(Debug, PartialEq, Eq)]
struct Landing {
    seq: u64,
    root: GrainId,
    publication: Publication,
}

/// A `gran publish` call of this run, for the messages after it.
struct PublishCall<'a> {
    config: &'a PublishConfig,
    /// The executable.
    gran: PathBuf,
    /// What [`PublishConfig::publish_args`] gave for this call.
    args: Vec<OsString>,
}

impl PublishCall<'_> {
    /// Add to a failure what is known about the landing and what to do next.
    ///
    /// Only the authority route keeps the record that this rests on. A failure
    /// of the legacy server route stays as it is.
    fn add_next_step(&self, message: &mut String, report: Option<&Json>, unpublished: bool) {
        if !matches!(self.config.mode, PublishMode::Authority(_)) {
            return;
        }
        message.push_str(". ");
        message.push_str(&match report {
            Some(report) if unpublished => next_attempt(report, self.config),
            _ => self.recovery(report),
        });
    }

    /// The next step after a publication that may have landed: the command that
    /// reports or continues it. With `--recover`, gran never begins another one.
    fn recovery(&self, report: Option<&Json>) -> String {
        let Some(id) = report
            .filter(|report| names_this_volume(report, self.config))
            .and_then(publication_id)
        else {
            return unknown_landing(self.config);
        };
        let id = hex(&id);
        let mut args = self.args.clone();
        args.extend(["--recover".into(), id.as_str().into()]);
        let options = "--publish-mode, --client-cert, --client-key, --credential-context, \
                       --key-seed, every --publisher-key, --endpoint and every --pin";
        let command = shell_command(&self.gran, &args).map_or_else(
            || {
                format!(
                    "run the gran of this run as `gran publish OUT/store OUT/release {} \
                     --recover {id}`, where OUT is the full path of the output directory, without \
                     links and without `..`. Add {options} with the \
                     values of this run. The whole command cannot be shown on one line. ",
                    self.config.volume.as_str()
                )
            },
            |command| format!("run:\n  {command}\n"),
        );
        format!(
            "The release may have landed. Keep the output directory. To find out, {command}This \
             reports or continues publication {id} and never begins another one"
        )
    }
}

/// Read the landing from a finished `gran publish`.
fn parse_report(
    stdout: &[u8],
    status: Option<i32>,
    stderr: &[u8],
    call: &PublishCall<'_>,
) -> Result<Landing, String> {
    let report = read_report(stdout);
    let unpublished = report
        .as_ref()
        .is_ok_and(|report| unpublished(report, status, call.config));
    let landing = report
        .as_ref()
        .map_err(|&error| error.to_owned())
        .and_then(|report| landed_coordinates(report, unpublished, call.config))
        .and_then(|landing| {
            if status == Some(0) {
                Ok(landing)
            } else {
                Err("landed report with unsuccessful exit".into())
            }
        });
    landing.map_err(|error| {
        let mut message = format!(
            "gran publish: {error} ({})",
            command_failure(status, stderr)
        );
        call.add_next_step(&mut message, report.ok().as_ref(), unpublished);
        message
    })
}

/// Whether the report is about a publication of this run on this volume.
fn names_this_volume(report: &Json, config: &PublishConfig) -> bool {
    field(report, "schema_version") == Some(&Json::UInt(1))
        && field(report, "volume") == Some(&Json::s(config.volume.as_str()))
}

/// Whether gran reported that this publication did not land and cannot land.
///
/// Gran reports a doubt whenever a request of the publication may have been
/// decided. Only the authority route keeps the record this rests on, and the
/// store of a run holds no other publication. Everything that this version
/// does not know counts as a doubt.
fn unpublished(report: &Json, status: Option<i32>, config: &PublishConfig) -> bool {
    let Some(Json::Str(outcome)) = field(report, "outcome") else {
        return false;
    };
    let this_volume = Json::s(config.volume.as_str());
    let (exit, volume) = match outcome.as_str() {
        "local-error" => (1, this_volume),
        // Gran refused its options before it read the volume from them.
        "usage-error" => (2, Json::Null),
        "refused" => (4, this_volume),
        "backend-error" => (6, this_volume),
        _ => return false,
    };
    // A refusal can come before gran chose a route.
    let route = field(report, "route");
    matches!(config.mode, PublishMode::Authority(_))
        && status == Some(exit)
        && field(report, "schema_version") == Some(&Json::UInt(1))
        && field(report, "volume") == Some(&volume)
        && (route == Some(&Json::s("authority")) || route == Some(&Json::Null))
        && field(report, "uncertain") == Some(&Json::Bool(false))
}

/// The token with which the server refused the publication, or already the
/// question about its status that comes first.
///
/// Gran also reports the status answer when it went on after it. Then that
/// answer is not why the publication failed.
fn server_answer(report: &Json) -> Option<&Json> {
    let stopped_at_status = field(report, "route") == Some(&Json::Null)
        && field(report, "outcome") != Some(&Json::s("local-error"));
    let answer = field(report, "response")
        .filter(|response| **response != Json::Null)
        .or_else(|| {
            let answer = field(report, "routing_evidence");
            answer.filter(|_| stopped_at_status)
        })?;
    field(answer, "token")
}

/// The next step after a publication that did not land.
fn next_attempt(report: &Json, config: &PublishConfig) -> String {
    let cause = match server_answer(report) {
        Some(Json::Str(token)) if token == "publish-work-limit" => {
            "The release needs more work than the authority accepts for one publication. Publish \
             a smaller closure"
                .into()
        }
        Some(Json::Str(token)) if token == "invalid-candidate" => format!(
            "Check that the authority trusts {} for this volume",
            config.publisher_keys.signing()
        ),
        Some(Json::Str(token)) if matches!(token.as_str(), "not-enrolled" | "no-principal") => {
            "Enroll the client certificate at the authority".into()
        }
        _ => String::from("Correct the cause"),
    };
    format!(
        "{cause}, then start again with a new --output-dir. If the volume has a newer version by \
         now, build the release on that version and name it with --expect-root"
    )
}

/// The next step if nothing names the publication. A command that could
/// publish would be wrong here.
fn unknown_landing(config: &PublishConfig) -> String {
    format!(
        "The release may have landed. Keep the output directory. Look at the store {} and at \
         publish.stdout first, and do not publish this release again before you know whether it \
         landed",
        config.store_dir.display()
    )
}

/// Render a command for a POSIX shell, or `None` if a word cannot be shown on
/// one line.
fn shell_command(program: &Path, args: &[OsString]) -> Option<String> {
    let words: Option<Vec<String>> = std::iter::once(program.as_os_str())
        .chain(args.iter().map(OsString::as_os_str))
        .map(|word| {
            let word = word.to_str()?;
            let breaks_line = |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
            if word.contains(breaks_line) {
                return None;
            }
            Some(format!("'{}'", word.replace('\'', "'\\''")))
        })
        .collect();
    Some(words?.join(" "))
}

/// Find and parse the one JSON report line in gran's stdout.
fn read_report(bytes: &[u8]) -> Result<Json, &'static str> {
    if bytes.len() > PUBLISH_REPORT_LIMIT {
        return Err("report output too large");
    }
    let text = core::str::from_utf8(bytes).map_err(|_| "invalid JSON report")?;
    let mut lines = text
        .lines()
        .map(str::trim_start)
        .filter(|line| line.starts_with('{'));
    let line = lines.next().ok_or("missing JSON report")?;
    if lines.next().is_some() {
        return Err("multiple JSON report lines");
    }
    Json::parse(line).map_err(|_| "invalid JSON report")
}

/// Read the landing from a report that proves one. `unpublished` says that the
/// report proves the opposite.
fn landed_coordinates(
    report: &Json,
    unpublished: bool,
    config: &PublishConfig,
) -> Result<Landing, String> {
    if field(report, "schema_version") != Some(&Json::UInt(1)) {
        return Err("unsupported report schema".into());
    }
    let Some(Json::Str(outcome)) = field(report, "outcome") else {
        return Err("invalid report outcome".into());
    };
    if outcome != "landed" {
        // Gran's other outcomes, including some refusals, can describe a
        // publication that may still land.
        let mut detail = String::from(if unpublished {
            "nothing was published:"
        } else {
            "publication landing not confirmed"
        });
        for (key, value) in [
            ("outcome", field(report, "outcome")),
            ("server_answer", server_answer(report)),
            ("diagnostic", field(report, "diagnostic")),
            ("uncertain", field(report, "uncertain")),
        ] {
            if let Some(value) = value.filter(|value| **value != Json::Null) {
                let _ = write!(detail, " {key}=");
                value.write(&mut detail);
            }
        }
        return Err(detail);
    }
    if field(report, "volume") != Some(&Json::s(config.volume.as_str())) {
        return Err("unexpected report volume".into());
    }
    let completion = field(report, "completion").ok_or("missing completion")?;
    let id = match config.mode {
        PublishMode::Authority(_) => {
            if field(report, "route") != Some(&Json::s("authority")) {
                return Err("the report does not name the authority route".into());
            }
            if field(report, "uncertain") != Some(&Json::Bool(false)) {
                return Err("the report does not exclude a doubt".into());
            }
            check_replaced(completion, config.replace)?;
            Some(publication_id(report).ok_or("missing or invalid publication_id")?)
        }
        PublishMode::LegacyServer => None,
    };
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
    Ok(Landing {
        seq,
        root,
        publication: Publication { manifest_root, id },
    })
}

/// The publication that the report names, if its id is well formed.
fn publication_id(report: &Json) -> Option<[u8; 16]> {
    match field(report, "publication_id") {
        Some(Json::Str(id)) => parse_hex(id).ok(),
        _ => None,
    }
}

/// Check that the landed version replaced the version this release was started
/// on. A report without that version proves nothing.
fn check_replaced(completion: &Json, replace: Replace) -> Result<(), String> {
    let Replace::Expected(start) = replace else {
        // `PublishMode::check_replace` refuses this before gran starts.
        return Err("the version this release was started on is not known".into());
    };
    let start = start.map_or_else(|| "none".into(), |id| id.to_string());
    if field(completion, "replaced") == Some(&Json::s(&start)) {
        Ok(())
    } else {
        Err(format!(
            "the report does not name {start} as the replaced version"
        ))
    }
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
