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
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use granary_core::encoding::{hex, parse_hex};
use granary_core::hash::GrainId;
use granary_core::root::VolumeName;
use granary_core::rootstore::is_reserved_seq;
use granary_net::endpoint::check_endpoint_userinfo;
use nix::fcntl::{AT_FDCWD, AtFlags};
use nix::unistd::{AccessFlags, faccessat};

use super::narinfo::TrustedPublicKey;
use super::plan::ClosurePlan;
use super::preflight::{PublicationReceipt, STDERR_KEEP, command_failure};
use super::regular_file::open_regular;
use super::release::{ReleaseReport, check_release};
use crate::{digest_hex, read_one_past};
use granary_bench::json::Json;

mod mount;
mod newest;

pub use mount::{MountHost, MountSession, MountedEntry, MountedTree, verify_mounted_release};
pub use newest::NewestError;

const PUBLISH_REPORT_LIMIT: usize = 1 << 20;

/// The command boundary for `GranaryFS` publication.
pub trait GranHost {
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

/// Explicit endpoint and TLS pins passed through to every gran command that
/// connects to a server.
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
    /// The endpoint or pin set is missing or blank, or the endpoint has a user
    /// name or a password. Such an endpoint would be saved and shown.
    pub fn new(endpoint: String, pins: Vec<String>) -> Result<Self, &'static str> {
        if endpoint.trim().is_empty() {
            return Err("a GranaryFS endpoint is required");
        }
        if check_endpoint_userinfo(&endpoint).is_err() {
            return Err("--endpoint must not have a user name or a password");
        }
        if pins.is_empty() || pins.iter().any(|pin| pin.trim().is_empty()) {
            return Err("at least one nonblank GranaryFS TLS pin is required");
        }
        Ok(Self { endpoint, pins })
    }

    /// The endpoint as it was given.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Every single pin, also of arguments that list several.
    pub fn pins(&self) -> impl Iterator<Item = &str> {
        self.pins
            .iter()
            .flat_map(|pins| pins.split(','))
            .map(str::trim)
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

    /// The version as `--expect-root` takes it, or `None` for whichever is the
    /// newest one. [`Self::parse_expected`] reads it back.
    #[must_use]
    pub fn to_expect_root(self) -> Option<String> {
        match self {
            Self::Expected(None) => Some("none".into()),
            Self::Expected(Some(root)) => Some(root.to_string()),
            Self::Newest => None,
        }
    }

    /// Append the gran option for this choice. A gran that is too old to make
    /// the check refuses the option instead of replacing a version silently.
    fn append_to(self, args: &mut Vec<OsString>) {
        match self.to_expect_root() {
            Some(root) => args.extend(["--expect-root".into(), root.into()]),
            None => args.push("--replace".into()),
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
            (Self::Authority(_), Replace::Newest) => {
                Err("a release through an authority must name the version that it replaces".into())
            }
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

    /// All trusted keys, in the order they were given.
    #[must_use]
    pub fn trusted(&self) -> &[String] {
        &self.trusted
    }

    /// Append the gran option for each trusted key, in their order.
    fn append_to(&self, args: &mut Vec<OsString>) {
        for key in &self.trusted {
            args.extend(["--publisher-key".into(), key.as_str().into()]);
        }
    }

    /// The key of the signing seed.
    #[must_use]
    pub fn signing(&self) -> &str {
        &self.signing
    }
}

/// The command that starts a release again in a new output directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartAgain {
    /// The release tool's arguments, without `--output-dir`.
    pub args: Vec<OsString>,
    /// The absolute output directory of this run.
    pub output_dir: PathBuf,
}

impl StartAgain {
    /// The command to restart from this run's working directory with a free
    /// output directory beside the old one.
    /// `None` if a terminal cannot show the command, the working directory cannot
    /// be read, this process cannot create a directory there, or no name up to
    /// `-99` can be used.
    fn command(&self, program: &Path) -> Option<String> {
        let name = self.output_dir.file_name()?;
        if !granary_client::can_create_in(self.output_dir.parent()?) {
            return None;
        }
        let free = (2_u32..100).find_map(|number| {
            let mut name = name.to_owned();
            name.push(format!("-{number}"));
            let next = self.output_dir.with_file_name(name);
            fs::symlink_metadata(&next)
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
                .then_some(next)
        })?;
        let mut args = self.args.clone();
        args.extend(["--output-dir".into(), free.into()]);
        let folder = shell_command(&std::env::current_dir().ok()?, &[])?;
        let command = shell_command(program, &args)?;
        Some(format!("cd {folder} && {command}"))
    }
}

/// Finds an executable invocation path that resolves to the path of the running
/// program. An upgrade during the run can have put a newer version there.
fn find_restart_program() -> Option<PathBuf> {
    let can_execute = |path: &Path| {
        path.is_file() && faccessat(AT_FDCWD, path, AccessFlags::X_OK, AtFlags::AT_EACCESS).is_ok()
    };
    let invoked = std::env::args_os().next()?;
    let path = if invoked.as_encoded_bytes().contains(&b'/') {
        let path = PathBuf::from(invoked);
        // realpath can drop a trailing /. even when stat rejects the name.
        if !can_execute(&path) {
            return None;
        }
        path
    } else {
        std::env::split_paths(&std::env::var_os("PATH")?)
            .map(|dir| dir.join(&invoked))
            .find(|path| can_execute(path))?
    };
    let invoked = fs::canonicalize(path).ok()?;
    let running = fs::canonicalize(std::env::current_exe().ok()?).ok()?;
    (invoked == running).then_some(invoked)
}

/// Settings for a single publication.
#[derive(Debug)]
pub struct PublishConfig {
    /// The `gran` store of this publication. No other publication uses it.
    pub store_dir: PathBuf,
    /// The binary cache that [`prepare`](super::prepare) checked.
    pub release_dir: PathBuf,
    /// Destination `GranaryFS` volume.
    pub volume: VolumeName,
    /// How the release reaches the server.
    pub mode: PublishMode,
    /// Which version the release may replace.
    pub replace: Replace,
    /// For a release that replaces the newest version: how to start again when
    /// it started from another one.
    pub start_again: Option<StartAgain>,
    /// Path to the seed file passed directly to gran.
    pub key_seed: PathBuf,
    /// The trusted publisher keys, with the key of the seed among them.
    pub publisher_keys: PublisherKeys,
    /// Explicit connection used for publication and mount verification.
    pub connection: Connection,
    /// Nix public keys trusted by the release check.
    pub trusted_public_keys: Vec<TrustedPublicKey>,
}

impl PublishConfig {
    fn has_authority(&self) -> bool {
        matches!(self.mode, PublishMode::Authority(_))
    }

    /// Only an authority keeps the record that settles a doubt.
    fn doubt(&self) -> &'static str {
        if self.has_authority() {
            DOUBT
        } else {
            UNKNOWN_LANDING
        }
    }

    /// Advises how to verify the newest version's signer and start again.
    /// With an authority, names `--replace` only if `start_again` is set.
    #[must_use]
    pub fn head_signer_advice(&self) -> String {
        let steps = if !self.has_authority() {
            "Build the release on that version. To publish again, use a new \
             --output-dir, that version in --expect-root, that key as the only --publisher-key and \
             its signing seed in --key-seed"
        } else if self.start_again.is_some() {
            "Start again with --replace, a new --output-dir and that key as one more --publisher-key"
        } else {
            "Build the release on that version. Start again with a new \
             --output-dir, that key as one more --publisher-key and that version in --expect-root"
        };
        format!(
            "Get the newest version's key from its owner over a channel you trust. \
             Verify the version with it. {steps}"
        )
    }

    /// The arguments that every `gran publish` call for this release has.
    /// `release` is the absolute path of the binary cache.
    fn publish_args(&self, release: &Path) -> Vec<OsString> {
        let mut args = vec![
            "publish".into(),
            self.store_dir.as_os_str().into(),
            release.as_os_str().into(),
            self.volume.as_str().into(),
        ];
        self.mode.append_to(&mut args);
        // The legacy server route takes only the key of the seed.
        if self.has_authority() {
            self.publisher_keys.append_to(&mut args);
        }
        args.extend(["--key-seed".into(), self.key_seed.as_os_str().into()]);
        self.connection.append_to(&mut args);
        args.push("--json".into());
        self.replace.append_to(&mut args);
        args
    }
}

/// How gran ends a diagnostic that asks for `--recover`. A change of these words
/// makes a repeat stop with a doubt.
const RECOVERY_REQUEST: &str = "; explicit recovery required";

/// Which call of a run this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    /// No earlier call started `gran publish` for this run.
    First,
    /// An earlier call can have published the release.
    Repeat {
        /// The publication that an earlier report named.
        publication_id: Option<[u8; 16]>,
    },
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

/// Publishes a checked, uncompressed Nix binary cache with `gran publish`.
///
/// A repeat uses the same store, where `gran` finds the publication of the first
/// call, and reports or continues it. If an earlier report named it, the repeat
/// asks for exactly this one. Otherwise it makes the same call again.
///
/// The receipt records the landed sequence and the publisher's locally
/// computed root ID. The pinned mount verifier checks both after publication.
#[derive(Debug)]
pub struct GranPublisher<'a, G> {
    gran: &'a mut G,
    config: &'a PublishConfig,
    publish_stdout: Option<Vec<u8>>,
    /// The publication that a call with `--recover` named.
    recovered: Option<[u8; 16]>,
}

impl<'a, G: GranHost> GranPublisher<'a, G> {
    /// Use the supplied gran command boundary.
    pub fn new(gran: &'a mut G, config: &'a PublishConfig) -> Self {
        Self {
            gran,
            config,
            publish_stdout: None,
            recovered: None,
        }
    }

    /// Captured stdout of `gran publish` in the latest attempt, including on
    /// refusal. `None` if the capture did not start; it can be empty after
    /// that. At most 1 MiB plus one byte is retained.
    #[must_use]
    pub fn publish_stdout(&self) -> Option<&[u8]> {
        self.publish_stdout.as_deref()
    }

    /// The publication of this release, as gran named it first. The answer to
    /// `--recover` can be lost or name another one, and does not change it.
    ///
    /// A refusal before gran chose a route can name a record that does not fit
    /// this release. It is not the publication of this release.
    #[must_use]
    pub fn publication_id(&self) -> Option<[u8; 16]> {
        if self.recovered.is_some() {
            return self.recovered;
        }
        let report = read_report(self.publish_stdout()?).ok()?;
        let refused = field(&report, "outcome") == Some(&Json::s("refused"));
        publication_id(&report).filter(|_| {
            names_this_volume(&report, self.config) && (!refused || chose_authority(&report))
        })
    }

    /// Publish the binary cache of `plan`, or finish the publication of an
    /// earlier call.
    ///
    /// # Errors
    /// Nothing was published, or the landing is not known. The message says
    /// which, and what to do next.
    pub fn publish(
        &mut self,
        plan: &ClosurePlan,
        call: Call,
    ) -> Result<(PublicationReceipt, LandedRelease), String> {
        self.publish_stdout = None;
        self.recovered = None;
        let config = self.config;
        config.mode.check_replace(config.replace)?;
        let failed = |error: String| match call {
            Call::First => error,
            Call::Repeat { .. } => format!(
                "{error}. An earlier call may have published this release. Put back what \
                 changed, then repeat the same command"
            ),
        };
        let release = std::path::absolute(&config.release_dir)
            .map_err(|e| failed(format!("resolve release path: {e}")))?;
        let checked = check_release(&release, plan, &config.trusted_public_keys)
            .map_err(|e| failed(e.to_string()))?;
        // Minimize the interval between checking the sidecar and running gran.
        validate_key_seed(&config.key_seed)
            .and_then(|()| check_seed_public_key(&config.key_seed, config.publisher_keys.signing()))
            .map_err(failed)?;
        // Gran also compares `--expect-root` with a record that `--recover` names.
        let args = config.publish_args(&release);
        let landing = if let Call::Repeat {
            publication_id: Some(id),
        } = call
        {
            // Naming the publication keeps gran from beginning another one.
            self.recover(args, id)
        } else {
            let landing = self.call_gran(&args, call);
            match self.waits_for_recovery() {
                Some(id) => self.recover(args, id),
                None => landing,
            }
        };
        let landing = landing?;
        // The landed report supplies `completion.seq` and the publisher's
        // locally computed `completion.id`. The verifier later compares these
        // and the manifest root with the pinned mount's startup report.
        let receipt = PublicationReceipt {
            descriptor: plan.descriptor_id(),
            volume: config.volume.as_str().into(),
            seq: landing.seq,
            root: landing.root,
        };
        let release = LandedRelease {
            publication: landing.publication,
            checked,
        };
        Ok((receipt, release))
    }

    /// Finish or report the publication `id`, and no other.
    fn recover(&mut self, mut args: Vec<OsString>, id: [u8; 16]) -> Result<Landing, String> {
        self.recovered = Some(id);
        args.extend(["--recover".into(), hex(&id).into()]);
        let publication_id = Some(id);
        self.call_gran(&args, Call::Repeat { publication_id })
    }

    /// Run `gran publish` once and read its report.
    fn call_gran(&mut self, args: &[OsString], call: Call) -> Result<Landing, String> {
        let result = self.gran.read_stdout(args, |stdout| {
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
        match result {
            Ok(StreamOutput { status, stderr, .. }) => parse_report(
                self.publish_stdout().unwrap_or_default(),
                status,
                &stderr,
                self.config,
                call,
            ),
            Err(error) => {
                let unpublished =
                    matches!(error, StreamError::NotStarted(_)) && call == Call::First;
                let mut message = format!("run gran publish: {error}");
                if !unpublished {
                    message.push_str(". ");
                    message.push_str(self.config.doubt());
                }
                Err(message)
            }
        }
    }

    /// The publication for which gran asks for `--recover`.
    ///
    /// Gran was stopped while it read what had landed. It then changes nothing
    /// until the caller names the publication: it is unresolved, and the
    /// diagnostic ends with this request. Every other report stands.
    fn waits_for_recovery(&self) -> Option<[u8; 16]> {
        let report = read_report(self.publish_stdout()?).ok()?;
        let asks = matches!(
            field(&report, "diagnostic"),
            Some(Json::Str(text)) if text.ends_with(RECOVERY_REQUEST)
        );
        let id = publication_id(&report)?;
        (self.config.has_authority()
            && asks
            && field(&report, "outcome") == Some(&Json::s("unresolved"))
            && names_this_volume(&report, self.config))
        .then_some(id)
    }
}

impl Call {
    /// Whether a report about `reported` can belong to this run.
    fn accepts(self, reported: Option<[u8; 16]>) -> bool {
        match self {
            Self::First
            | Self::Repeat {
                publication_id: None,
            } => true,
            Self::Repeat { publication_id } => publication_id == reported,
        }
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
    let bytes = read_one_past(file, 32).map_err(|e| format!("{SIDECAR_ERROR}: {e}"))?;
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

/// What the landed report says about the new version.
#[derive(Debug, PartialEq, Eq)]
struct Landing {
    seq: u64,
    root: GrainId,
    publication: Publication,
}

/// What a failure says when the release may have landed.
const DOUBT: &str = "The release may have landed. Keep the output directory, and repeat the same \
                     command to find out: it never publishes a second version";

/// What a failure says when nothing can show whether the release landed.
pub const UNKNOWN_LANDING: &str = "The release may have landed, and nothing here can show whether \
                                   it did. Look at the newest version of the volume before you \
                                   publish again with a new --output-dir. If that is another \
                                   version, this release can still have landed before it, and a \
                                   new run can then publish it a second time";

/// What a repeat says first when gran refused because of a finished publication
/// in the store of this run.
const FINISHED_BUT_REFUSED: &str = "The store of this run has a finished publication. Keep the \
                                    output directory. If you can correct the cause of the refusal, \
                                    repeat the same command after that";

/// Read the landing from a finished `gran publish`. A failure also says what is
/// known about the landing and what to do next.
fn parse_report(
    stdout: &[u8],
    status: Option<i32>,
    stderr: &[u8],
    config: &PublishConfig,
    call: Call,
) -> Result<Landing, String> {
    let report = read_report(stdout);
    let unpublished = report
        .as_ref()
        .is_ok_and(|report| unpublished(report, status, config, call));
    let landing = report
        .as_ref()
        .map_err(|&error| error.to_owned())
        .and_then(|report| landed_coordinates(report, unpublished, config))
        .and_then(|landing| {
            if status != Some(0) {
                Err("landed report with unsuccessful exit".into())
            } else if !call.accepts(landing.publication.id) {
                Err("the report names another publication than the first call".into())
            } else {
                Ok(landing)
            }
        });
    landing.map_err(|error| {
        let mut message = format!(
            "gran publish: {error} ({})",
            command_failure(status, stderr)
        );
        message.push_str(". ");
        match report {
            Ok(report)
                if status == Some(6)
                    && names_this_volume(&report, config)
                    && unknown_head_signer(&report)
                    && (unpublished
                        || !config.has_authority()
                        || repeat_without_record(&report, call)) =>
            {
                if !unpublished {
                    message.push_str(UNKNOWN_LANDING);
                    message.push_str(". ");
                }
                message.push_str(&config.head_signer_advice());
            }
            Ok(report) if unpublished => message.push_str(&next_attempt(&report, config)),
            Ok(report) if finished(&report, status, config, call) => {
                message.push_str(FINISHED_BUT_REFUSED);
                message.push_str(". ");
                message.push_str(UNKNOWN_LANDING);
            }
            // Gran has no live record of it, so a repeat finds out nothing.
            Ok(report) if archived(&report, status, config, call) => {
                message.push_str(UNKNOWN_LANDING);
            }
            _ => message.push_str(config.doubt()),
        }
        message
    })
}

/// Whether the report is about a publication of this run on this volume.
fn names_this_volume(report: &Json, config: &PublishConfig) -> bool {
    field(report, "schema_version") == Some(&Json::UInt(1))
        && field(report, "volume") == Some(&Json::s(config.volume.as_str()))
}

/// Whether gran chose the route to the authority. Before that, it knows only
/// its options and the record in its store.
fn chose_authority(report: &Json) -> bool {
    field(report, "route") == Some(&Json::s("authority"))
}

/// Whether gran refused because it has no live record of this publication.
fn archived(report: &Json, status: Option<i32>, config: &PublishConfig, call: Call) -> bool {
    config.has_authority()
        && names_this_volume(report, config)
        && field(report, "outcome") == Some(&Json::s("refused"))
        && status == Some(4)
        && field(report, "retention") == Some(&Json::s("archive"))
        && call.accepts(publication_id(report))
}

/// Whether gran asked the server for the status of the volume before anything
/// else. It asks only if its store has no publication of the volume for the same
/// server and credential context, also not a finished one. Both stay the same in
/// a run.
fn asked_status(report: &Json) -> bool {
    matches!(field(report, "routing_evidence"), Some(Json::Obj(_)))
}

/// Whether an authority report on a repeat shows that gran found no record.
/// Gran asks for status before reading the newest version on that path.
fn repeat_without_record(report: &Json, call: Call) -> bool {
    matches!(
        call,
        Call::Repeat {
            publication_id: None
        }
    ) && chose_authority(report)
        && asked_status(report)
        && field(report, "retention") == Some(&Json::s("none"))
        && field(report, "publication_id") == Some(&Json::Null)
}

/// Whether gran refused beside a finished publication in its store. Gran does
/// not name such a publication, because an ordinary call does not select it.
fn finished(report: &Json, status: Option<i32>, config: &PublishConfig, call: Call) -> bool {
    let unknown_id = Call::Repeat {
        publication_id: None,
    };
    config.has_authority()
        && call == unknown_id
        && names_this_volume(report, config)
        && field(report, "outcome") == Some(&Json::s("refused"))
        && status == Some(4)
        && chose_authority(report)
        && field(report, "retention") == Some(&Json::s("none"))
        && field(report, "routing_evidence") == Some(&Json::Null)
}

/// Whether gran reported that this publication did not land and cannot land.
///
/// Gran reports a doubt whenever a request of the publication may have been
/// decided. Only the authority route keeps the record this rests on, and the
/// store of a run holds no other publication. Everything that this version
/// does not know counts as a doubt.
///
/// After an earlier call, gran must have read that record: an error before it,
/// such as a store that another gran still uses, says nothing about the
/// landing. Gran also refuses before it read the record, or because the record
/// does not fit the call. It chooses the route only after both checks. Then it
/// found no record, a live one that did not land, or a finished one, which
/// [`finished`] tells from no record. No record proves nothing if an earlier
/// report named the publication, because then there was one. A publication in
/// the archive or one that gran cannot read may still land.
fn unpublished(report: &Json, status: Option<i32>, config: &PublishConfig, call: Call) -> bool {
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
    // Gran can refuse, or fail on this machine, before it chose a route.
    let chose_route = chose_authority(report);
    let retention = field(report, "retention");
    let live = retention == Some(&Json::s("live"));
    let ends_the_doubt = match call {
        Call::First => true,
        Call::Repeat { publication_id } => match outcome.as_str() {
            "refused" => {
                let none = retention == Some(&Json::s("none")) && asked_status(report);
                chose_route && (live || none && publication_id.is_none())
            }
            "backend-error" => chose_route && live,
            _ => live,
        },
    };
    config.has_authority()
        && ends_the_doubt
        && call.accepts(publication_id(report))
        && status == Some(exit)
        && field(report, "schema_version") == Some(&Json::UInt(1))
        && field(report, "volume") == Some(&volume)
        && (chose_route || field(report, "route") == Some(&Json::Null))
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

/// Whether the report refuses the release because the newest version is not the
/// one it started from, mostly because another release landed: by the token of
/// the authority, or by gran's own words. A change of these words only leaves out
/// the next command.
fn starts_from_another_version(report: &Json, config: &PublishConfig) -> bool {
    let volume = config.volume.as_str();
    match (server_answer(report), field(report, "diagnostic")) {
        (Some(token), _) if *token != Json::Null => *token == Json::s("stale-base"),
        (_, Some(Json::Str(text))) => [
            // At the start, because the name of another volume can end in this one.
            format!("{volume} has moved on to seq="),
            format!("{volume} is not empty. Its newest version is seq="),
        ]
        .iter()
        .any(|words| text.starts_with(words)),
        _ => false,
    }
}

/// Recognises gran's diagnostic for a newest version signed by an unknown key.
fn unknown_head_signer(report: &Json) -> bool {
    field(report, "outcome") == Some(&Json::s("backend-error"))
        && !refused_with_token(report)
        && matches!(field(report, "diagnostic"), Some(Json::Str(text)) if text.starts_with(
            "publication failed verifying remote state: the head root carries no signature \
             by this key; inspect verified remote state before retrying"
        ))
}

/// Whether the submission response carries a refusal token.
fn refused_with_token(report: &Json) -> bool {
    field(report, "response")
        .and_then(|response| field(response, "token"))
        .is_some_and(|token| *token != Json::Null)
}

/// The next step after a publication that did not land.
fn next_attempt(report: &Json, config: &PublishConfig) -> String {
    if !refused_with_token(report) && field(report, "outcome") != Some(&Json::s("refused")) {
        return "Correct the cause, then repeat the same command".into();
    }
    if let Some(again) = &config.start_again
        && starts_from_another_version(report, config)
    {
        let reason = "This release does not start from the newest version.";
        if let Some(command) = find_restart_program().and_then(|program| again.command(&program)) {
            return format!(
                "{reason} Start again with this command, which replaces the version \
                            that is the newest one then:\n  {command}"
            );
        }
        return format!(
            "{reason} Start again the same way as this run, with --replace and a new \
                        --output-dir"
        );
    }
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
    let start_again = format!("{cause}, then start again with a new --output-dir");
    if config.start_again.is_some() {
        return start_again;
    }
    format!(
        "{start_again}. If the volume has a newer version by now, build the release on that \
         version and name it with --expect-root"
    )
}

/// Render a command for a POSIX shell, or `None` if a word cannot be shown on
/// one line.
#[must_use]
pub fn shell_command(program: &Path, args: &[OsString]) -> Option<String> {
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
        Some(Json::UInt(seq)) if !is_reserved_seq(*seq) => *seq,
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
    // `PublishMode::check_replace` refuses this before gran starts.
    let start = replace
        .to_expect_root()
        .ok_or("the version this release was started on is not known")?;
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
    if key.strip_prefix("ed25519:").is_some_and(digest_hex) {
        Ok(())
    } else {
        Err("expected ed25519: followed by 64 lowercase hex digits")
    }
}

#[cfg(test)]
mod tests;
