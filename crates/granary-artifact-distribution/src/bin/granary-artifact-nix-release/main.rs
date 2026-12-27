// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Publish a realized Nix closure as a signed `GranaryFS` release.
//!
//! The pre-start stop check can refuse publication. A stop recorded between
//! that check and spawn lets the child start and finish, then withholds the receipt.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use granary_artifact_distribution::nix_release::cli::{AcceptedOptions, ReleaseOptions, into_text};
use granary_artifact_distribution::nix_release::gran_publish::{
    AuthorityWriter, Connection, GranHost, GranProcess, GranPublisher, LandedRelease, Publication,
    PublishConfig, PublishMode, PublisherKeys, Replace, StreamError, StreamOutput,
    check_client_credential, validate_key_seed, validate_publisher_key,
};
use granary_artifact_distribution::nix_release::narinfo::TrustedPublicKey;
use granary_artifact_distribution::nix_release::stoppable_nix::{
    StoppableNix, exit_status, process_host, stop_error,
};
use granary_bench::json::Json;
use granary_bench::nix_closure::plan::ClosurePlan;
use granary_bench::nix_closure::preflight::{
    self, CommandOutput, LeakedRoot, NixHost, ProcessHost, PublicationReceipt, Published,
};
use granary_bench::nix_closure::store_path::StoreBasename;
use granary_core::{encoding::hex, root::VolumeName};

mod interrupts;

use interrupts::Interrupts;

const USAGE: &str = "\
Usage: granary-artifact-nix-release --nix-bin DIR --gran PATH --volume NAME
       --key-seed FILE --publisher-key ed25519:HEX --endpoint URL --pin sha256/PIN
       --root /nix/store/PATH --trusted-public-key NAME:BASE64 --output-dir NEW_DIR
       [--publish-mode authority --client-cert FILE --client-key FILE
        --credential-context NAME | --publish-mode legacy-server]
       [--expect-root blake3:HEX|none | --replace]

With --publish-mode authority, a publication authority checks who writes. The
certificate must be enrolled there. The context is your own name for this
writer. Repeat --publisher-key to trust an old and a new key while a signing
key is replaced; one of them must be the key of --key-seed, and that key signs
the release. --replace is not available on this route.
The default is still legacy-server: the server must allow unauthenticated
writes, so use it only on a loopback or otherwise trusted network.

The volume must be empty, or say which version this release may replace:
--expect-root names the version it was built on, --replace replaces the newest
version whatever it holds. gran makes the check just before it publishes.
Repeat --root, --pin and --trusted-public-key as needed, and --publisher-key
with --publish-mode authority. --nix-bin is a directory whose nix and
nix-store resolve, after following symlinks, into the qualified Nix in the
Nix store (for example
/nix/store/HASH-nix-2.34.6/bin, or a profile bin directory that links
there); other locations are refused. Supply an
existing regular signing seed file for gran. The output directory must not
exist.
Requires Linux. One pinned mount observes the landed signed root and checks
every path and every file byte a client can be served from that root.
The first SIGINT or SIGTERM handler to record a stop requests exit after
the current step, with an attempt to remove every GC root and report any
that remain. A SIGINT or SIGTERM handler that observes a recorded stop
terminates the publisher immediately and can skip cleanup. Repeated sends
of the same signal can coalesce.
The command makes the store directory in the output directory, and gran keeps a
copy of the release there. With an authority gran also keeps its record of the
publication there. The command removes the store after the verification, the
written receipt and the removal of the GC roots. An error can come before the
store is made. After a later error it can still be there: keep it if the
release may have landed.
If removing the verification or the store directory fails, the command exits
nonzero and reports that the release was verified.";

const OPTIONS: AcceptedOptions = AcceptedOptions {
    single: &[
        "--nix-bin",
        "--gran",
        "--volume",
        "--key-seed",
        "--endpoint",
        "--output-dir",
        "--publish-mode",
        "--client-cert",
        "--client-key",
        "--credential-context",
        "--expect-root",
    ],
    repeated: &["--pin", "--publisher-key"],
    switches: &["--replace"],
    unknown: "unknown release option. See --help",
};

#[derive(Debug)]
struct Args {
    nix_bin: PathBuf,
    gran: PathBuf,
    volume: VolumeName,
    mode: PublishMode,
    replace: Replace,
    key_seed: PathBuf,
    publisher_keys: Vec<String>,
    connection: Connection,
    roots: Vec<StoreBasename>,
    trusted_public_keys: Vec<TrustedPublicKey>,
    output_dir: PathBuf,
}

impl Args {
    fn parse(raw: Vec<OsString>) -> Result<Self, String> {
        let mut options = ReleaseOptions::parse(raw, &OPTIONS)?;
        let pins = options.take_repeated("--pin");
        let publisher_keys = options.take_repeated("--publisher-key");
        if publisher_keys.is_empty() {
            return Err("--publisher-key is required".into());
        }
        for key in &publisher_keys {
            validate_publisher_key(key)?;
        }
        let replace = parse_replace(&mut options)?;
        let mode = parse_mode(&mut options, publisher_keys.len(), replace)?;
        let mut need = |name| options.take_required(name);
        let endpoint = into_text("--endpoint", need("--endpoint")?)?;
        let connection = Connection::new(endpoint, pins)?;
        let volume = VolumeName::new(into_text("--volume", need("--volume")?)?)
            .map_err(|e| format!("--volume: {e}"))?;
        Ok(Self {
            nix_bin: need("--nix-bin")?.into(),
            gran: {
                // The mount child runs with a fixed PATH, so a bare name could
                // publish with one gran and verify with another.
                let gran = PathBuf::from(need("--gran")?);
                if !gran.is_absolute() {
                    return Err("--gran must be an absolute path".into());
                }
                gran
            },
            volume,
            mode,
            replace,
            key_seed: need("--key-seed")?.into(),
            publisher_keys,
            connection,
            output_dir: need("--output-dir")?.into(),
            roots: options.roots,
            trusted_public_keys: options.trusted_public_keys,
        })
    }
}

/// Parses which version the release may replace: none, unless an option names
/// one. It is parsed here because gran sees the option only after the whole
/// closure was copied.
fn parse_replace(options: &mut ReleaseOptions) -> Result<Replace, String> {
    match (
        options.take("--expect-root"),
        options.has_switch("--replace"),
    ) {
        (Some(_), true) => Err("--expect-root conflicts with --replace".into()),
        (Some(root), false) => {
            Replace::parse_expected(&into_text("--expect-root", root)?).map_err(str::to_owned)
        }
        (None, true) => Ok(Replace::Newest),
        (None, false) => Ok(Replace::Expected(None)),
    }
}

/// The options that identify the writer to a publication authority.
const WRITER_OPTIONS: [&str; 3] = ["--client-cert", "--client-key", "--credential-context"];

/// Parses the route of the release and refuses options that do not belong to
/// it. Like the starting version, gran would see them only after the whole
/// closure was copied.
fn parse_mode(
    options: &mut ReleaseOptions,
    publisher_keys: usize,
    replace: Replace,
) -> Result<PublishMode, String> {
    let mode = options
        .take("--publish-mode")
        .map(|mode| into_text("--publish-mode", mode))
        .transpose()?;
    let [client_cert, client_key, context] = WRITER_OPTIONS.map(|name| (name, options.take(name)));
    match mode.as_deref() {
        Some("authority") => {
            let need = |(name, value): (&str, Option<OsString>)| {
                value.ok_or_else(|| {
                    format!(
                        "{name} is required with --publish-mode authority. Nothing was published"
                    )
                })
            };
            let writer = AuthorityWriter {
                client_cert: need(client_cert)?.into(),
                client_key: need(client_key)?.into(),
                credential_context: into_text("--credential-context", need(context)?)?,
            };
            let mode = PublishMode::Authority(writer);
            mode.check_replace(replace)?;
            Ok(mode)
        }
        None | Some("legacy-server") => {
            for (name, value) in [client_cert, client_key, context] {
                if value.is_some() {
                    return Err(format!("{name} needs --publish-mode authority"));
                }
            }
            if publisher_keys > 1 {
                return Err("more than one --publisher-key needs --publish-mode authority".into());
            }
            Ok(PublishMode::LegacyServer)
        }
        Some(_) => Err("--publish-mode needs authority or legacy-server".into()),
    }
}

/// Wraps a Nix host so that a recorded stop refuses the preflight's next step.
fn stoppable_nix<N: NixHost>(
    host: N,
    interrupts: &Interrupts,
) -> StoppableNix<N, impl Fn() -> io::Result<()> + Clone> {
    StoppableNix::new(host, move || {
        interrupts.check_stop()?;
        #[cfg(test)]
        tests::nix_stop_checked(interrupts);
        Ok(())
    })
}

/// The gran host, refusing to start a command once a stop is recorded.
struct Stoppable<'a, G> {
    host: G,
    interrupts: &'a Interrupts,
}

/// Check for a recorded stop before handing off to the gran host. A stop
/// recorded after this check leaves child startup and waiting to the host.
impl<G: GranHost> GranHost for Stoppable<'_, G> {
    fn run(&mut self, args: &[OsString]) -> io::Result<CommandOutput> {
        self.interrupts.check_stop()?;
        self.host.run(args)
    }

    fn read_stdout<T>(
        &mut self,
        args: &[OsString],
        read: impl FnOnce(&mut dyn io::Read) -> io::Result<T>,
    ) -> Result<StreamOutput<T>, StreamError> {
        self.interrupts
            .check_stop()
            .map_err(StreamError::NotStarted)?;
        self.host.read_stdout(args, read)
    }

    fn executable(&self) -> &Path {
        self.host.executable()
    }
}

struct Hosts<N, V> {
    nix: N,
    gran: GranProcess,
    verify: V,
}

type HostVerifier = fn(
    &mut GranProcess,
    &Path,
    &PublicationReceipt,
    &ClosurePlan,
    &LandedRelease,
    &PublishConfig,
) -> Result<Option<String>, String>;

fn native_hosts(args: &mut Args) -> Result<Hosts<ProcessHost, HostVerifier>, String> {
    validate_key_seed(&args.key_seed)?;
    if let PublishMode::Authority(writer) = &args.mode {
        check_client_credential(writer)?;
    }
    Ok(Hosts {
        nix: process_host(&args.nix_bin)?,
        gran: GranProcess::new(args.gran.clone()),
        verify: verify_on_host,
    })
}

fn run<N: NixHost + Clone>(
    mut args: Args,
    interrupts: &Interrupts,
    prepare_hosts: impl FnOnce(&mut Args) -> Result<Hosts<N, HostVerifier>, String>,
) -> Result<PublicationReceipt, String> {
    #[cfg(test)]
    if let Some(probe) = interrupts::tests::MAIN_PROBE.take() {
        return probe.run(interrupts);
    }
    let hosts = prepare_hosts(&mut args)?;
    run_with(args, hosts, interrupts)
}

fn run_with<N, V>(
    args: Args,
    hosts: Hosts<N, V>,
    interrupts: &Interrupts,
) -> Result<PublicationReceipt, String>
where
    N: NixHost + Clone,
    V: FnOnce(
        &mut GranProcess,
        &Path,
        &PublicationReceipt,
        &ClosurePlan,
        &LandedRelease,
        &PublishConfig,
    ) -> Result<Option<String>, String>,
{
    let publisher_keys = PublisherKeys::for_seed(&args.key_seed, args.publisher_keys)?;
    let mut nix = stoppable_nix(hosts.nix, interrupts);

    let out = &create_protected_output(&args.output_dir)?;
    let roots_dir = out.join("roots");
    let stage = out.join("stage");
    let store = out.join("store");
    fs::create_dir(&roots_dir)
        .and_then(|()| fs::create_dir(&stage))
        .and_then(|()| fs::DirBuilder::new().mode(0o700).create(&store))
        .map_err(|e| format!("create preflight directories: {e}"))?;

    let dry = preflight::dry_run(&mut nix, &roots_dir, &args.roots);
    dry.outcome
        .map_err(|error| format!("dry run: {error}{}", leaks(&dry.leaked_roots)))?;
    if !dry.leaked_roots.is_empty() {
        return Err(format!(
            "dry-run cleanup failed{}",
            leaks(&dry.leaked_roots)
        ));
    }

    // Both hosts run the same qualified binaries. The cache copy is called
    // from inside preflight while it still owns the GC roots.
    let mut copy_host = nix.clone();
    let mut gran = Stoppable {
        host: hosts.gran,
        interrupts,
    };
    let config = PublishConfig {
        store_dir: store,
        release_dir: out.join("release"),
        volume: args.volume,
        mode: args.mode,
        replace: args.replace,
        key_seed: args.key_seed,
        publisher_keys,
        connection: args.connection,
        trusted_public_keys: args.trusted_public_keys,
    };
    let mut publisher = GranPublisher::new(&mut copy_host, &mut gran, &config);
    let report =
        preflight::stage_and_publish(&mut nix, &roots_dir, &stage, &args.roots, &mut publisher);
    // Keep stdout before propagating any publication or verification failure.
    // An unresolved report can describe a publication that may have landed.
    if let Some(stdout) = publisher.publish_stdout() {
        fs::write(out.join("publish.stdout"), stdout).map_err(|e| {
            let publication = match &report.outcome {
                Ok(landed) => landed_summary(&landed.receipt),
                Err(error) => error.to_string(),
            };
            format!(
                "{publication}. Writing publish.stdout failed: {e}{}",
                leaks(&report.leaked_roots)
            )
        })?;
    }
    let release = publisher.into_landed_release();
    let landed = report
        .outcome
        .map_err(|error| format!("{error}{}", leaks(&report.leaked_roots)))?;
    let receipt = &landed.receipt;
    let release = require_landed_release(release, receipt, &report.leaked_roots)?;
    verify_and_write_receipt(
        out,
        &landed,
        release.publication(),
        config.publisher_keys.signing(),
        &report.leaked_roots,
        interrupts,
        || {
            (hosts.verify)(
                &mut gran.host,
                out,
                receipt,
                &landed.plan,
                &release,
                &config,
            )
        },
    )?;
    // The receipt and its directory entry are synced. Until then, on the
    // authority route, the store holds the only record of the publication.
    fs::remove_dir_all(&config.store_dir).map_err(|e| {
        format!(
            "{} and was verified on a pinned mount, and report.json was written, but removing \
             {} failed: {e}. Remove it by hand",
            landed_summary(&landed.receipt),
            config.store_dir.display()
        )
    })?;
    Ok(landed.receipt)
}

fn require_landed_release(
    release: Option<LandedRelease>,
    receipt: &PublicationReceipt,
    leaked_roots: &[LeakedRoot],
) -> Result<LandedRelease, String> {
    release.ok_or_else(|| {
        format!(
            "{} but release check is missing{}",
            landed_summary(receipt),
            leaks(leaked_roots)
        )
    })
}

fn verify_and_write_receipt(
    out: &Path,
    landed: &Published,
    publication: Publication,
    publisher: &str,
    leaked_roots: &[LeakedRoot],
    interrupts: &Interrupts,
    verify: impl FnOnce() -> Result<Option<String>, String>,
) -> Result<(), String> {
    let receipt = &landed.receipt;
    let stopped = |error| {
        format!(
            "{}: {error}{}",
            landed_summary(receipt),
            leaks(leaked_roots)
        )
    };
    interrupts.check_stop().map_err(stopped)?;
    let cleanup = verify().map_err(|error| {
        format!(
            "{} but mounted verification failed: {error}{}",
            landed_summary(receipt),
            leaks(leaked_roots)
        )
    })?;
    if let Some(error) = cleanup {
        return Err(format!(
            "{} and was verified on a pinned mount, but cleanup failed: {error}{}",
            landed_summary(receipt),
            leaks(leaked_roots)
        ));
    }

    interrupts.check_stop().map_err(stopped)?;
    let json = report_json(&landed.plan, receipt, publication, publisher, leaked_roots);
    let written = write_receipt(out, &json, interrupts).map_err(|e| {
        format!(
            "{} but report write failed: {e}{}",
            landed_summary(receipt),
            leaks(leaked_roots)
        )
    })?;
    if let ReceiptWrite::Stopped(cleanup) = written {
        let reason = stopped(stop_error());
        return Err(match cleanup {
            Ok(()) => reason,
            Err(error) => format!("{reason}. Removing {TEMP_RECEIPT_FILE} failed: {error}"),
        });
    }
    if !leaked_roots.is_empty() {
        return Err(format!(
            "{} and was verified on a pinned mount, but cleanup failed{}",
            landed_summary(receipt),
            leaks(leaked_roots)
        ));
    }
    Ok(())
}

enum ReceiptWrite {
    Written,
    Stopped(io::Result<()>),
}

const TEMP_RECEIPT_FILE: &str = "report.json.tmp";

fn write_receipt(out: &Path, report: &Json, interrupts: &Interrupts) -> io::Result<ReceiptWrite> {
    let temp = out.join(TEMP_RECEIPT_FILE);
    let mut file = fs::File::create(&temp)?;
    file.write_all(report.to_pretty().as_bytes())?;
    #[cfg(test)]
    tests::before_receipt_sync(&temp)?;
    file.sync_all()?;
    drop(file);
    #[cfg(test)]
    tests::receipt_prepared(&temp, interrupts);
    // After the bytes are ready, this claim and the signal handler compete
    // for the same state before the final path can become visible.
    if interrupts.claim_completion() {
        #[cfg(test)]
        tests::receipt_claimed(&temp);
        fs::rename(temp, out.join("report.json"))?;
        sync_output_directory(out)?;
        Ok(ReceiptWrite::Written)
    } else {
        Ok(ReceiptWrite::Stopped(fs::remove_file(temp)))
    }
}

/// Syncs the entries of a protected output directory or its parent.
fn sync_output_directory(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    tests::before_receipt_sync(path)?;
    fs::File::open(path)?.sync_all()
}

const LINUX_REQUIRED: &str =
    "granary-artifact-nix-release requires Linux for pinned mount verification";

#[cfg(target_os = "linux")]
use granary_artifact_distribution::nix_release::gran_publish::verify_mounted_release as verify_on_host;

#[cfg(not(target_os = "linux"))]
fn verify_on_host(
    _: &mut GranProcess,
    _: &Path,
    _: &PublicationReceipt,
    _: &ClosurePlan,
    _: &LandedRelease,
    _: &PublishConfig,
) -> Result<Option<String>, String> {
    Err(LINUX_REQUIRED.into())
}

fn landed_summary(receipt: &PublicationReceipt) -> String {
    format!(
        "landed {} seq={} root={}",
        receipt.volume, receipt.seq, receipt.root
    )
}

/// Create the output directory where only this user or root can rename
/// anything on its path, and return the path every later step uses.
///
/// The verifier and cleanup address the output tree by pathname, so the
/// stated threat model (a hostile process with the publisher's own UID is
/// out of scope) holds only if no other user can rename the directory or
/// an ancestor. The parent is canonicalized first and every directory from
/// it up to `/` must be owned by this effective UID or root and must not be
/// group- or world-writable unless sticky, as `/tmp` is. The directory is
/// then created under that canonical parent and must be a directory owned
/// by this effective UID; the canonical path is used from then on, so a
/// symlink in the argument cannot redirect later steps. This assumes local
/// Linux filesystems in one mount namespace and does not inspect POSIX ACLs
/// beyond the group mode bits or the provenance of bind mounts.
fn create_protected_output(requested: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt as _;

    let name = requested
        .file_name()
        .ok_or("--output-dir must end in a directory name")?;
    let parent = match requested.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent = fs::canonicalize(parent).map_err(|e| format!("resolve output parent: {e}"))?;
    let publisher = nix::unistd::geteuid().as_raw();
    check_protected_ancestors(&parent, publisher)?;
    let out = parent.join(name);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&out)
        .map_err(|e| format!("create fresh output directory: {e}"))?;
    let meta = fs::symlink_metadata(&out).map_err(|e| format!("inspect output directory: {e}"))?;
    if !meta.is_dir() || meta.uid() != publisher {
        return Err("the new output directory is not a directory owned by this user".into());
    }
    sync_output_directory(&parent).map_err(|e| format!("sync output parent: {e}"))?;
    Ok(out)
}

/// Refuse `dir` or any of its ancestors that another user could rename
/// entries in: owned by neither `publisher` nor root, or group- or
/// world-writable without the sticky bit.
fn check_protected_ancestors(dir: &Path, publisher: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;

    let mut current = Some(dir);
    while let Some(dir) = current {
        let meta =
            fs::symlink_metadata(dir).map_err(|e| format!("inspect {}: {e}", dir.display()))?;
        let owner_ok = meta.uid() == publisher || meta.uid() == 0;
        let others_can_rename = meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0;
        if !meta.is_dir() || !owner_ok || others_can_rename {
            return Err(format!(
                "output directory ancestor {} must be owned by this user or root and not \
                 writable by others unless sticky",
                dir.display()
            ));
        }
        current = dir.parent();
    }
    Ok(())
}

fn leaks(leaked: &[LeakedRoot]) -> String {
    if leaked.is_empty() {
        return String::new();
    }
    format!(
        ". {} leaked GC root link(s) or directories: {leaked:?}",
        leaked.len()
    )
}

fn report_json(
    plan: &ClosurePlan,
    receipt: &PublicationReceipt,
    publication: Publication,
    publisher: &str,
    leaked: &[LeakedRoot],
) -> Json {
    fn obj<const N: usize>(items: [(&str, Json); N]) -> Json {
        Json::Obj(
            items
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        )
    }

    let descriptor = receipt.descriptor.to_string();
    let root = receipt.root.to_string();
    obj([
        ("descriptor_id", Json::s(&descriptor)),
        ("object_count", Json::UInt(plan.objects().len() as u64)),
        ("total_nar_bytes", Json::UInt(plan.total_nar_bytes())),
        ("volume", Json::s(&receipt.volume)),
        ("seq", Json::UInt(receipt.seq)),
        ("root", Json::s(&root)),
        (
            "manifest_root",
            Json::s(publication.manifest_root.to_string()),
        ),
        (
            "publication_id",
            publication.id.map_or(Json::Null, |id| Json::s(hex(&id))),
        ),
        ("publisher", Json::s(publisher)),
        (
            "verification",
            obj([
                (
                    "root_identity",
                    Json::s(
                        "One publisher-key verified mount observed the landed volume, sequence, signed root and manifest root.",
                    ),
                ),
                (
                    "served_tree",
                    Json::s(
                        "The mounted tree matched the checked paths and types. Every file byte a client can be served from that root was checked by length and SHA-256, and the descriptor was compared byte for byte.",
                    ),
                ),
            ]),
        ),
        (
            "leaked_roots",
            Json::Arr(
                leaked
                    .iter()
                    .map(|entry| {
                        obj([
                            ("link", Json::s(entry.link.to_string_lossy())),
                            ("why", Json::s(&entry.why)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "receipt_fields",
            obj([
                ("volume", Json::s(&receipt.volume)),
                ("sequence", Json::UInt(receipt.seq)),
                ("publisher", Json::s(publisher)),
                ("root", Json::s(root)),
                ("evidence", Json::s(descriptor)),
            ]),
        ),
    ])
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(test)]
    let args = if interrupts::tests::MAIN_PROBE.get().is_some() {
        tests::flags()
    } else {
        args
    };
    main_with(args, native_hosts)
}

fn main_with<N: NixHost + Clone>(
    args: Vec<OsString>,
    prepare_hosts: impl FnOnce(&mut Args) -> Result<Hosts<N, HostVerifier>, String>,
) -> ExitCode {
    if matches!(args.as_slice(), [flag] if flag == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if !cfg!(any(target_os = "linux", test)) {
        eprintln!("granary-artifact-nix-release: {LINUX_REQUIRED}");
        return ExitCode::FAILURE;
    }
    match interrupts::install() {
        Ok(interrupts) => {
            let result = Args::parse(args).and_then(|args| run(args, interrupts, prepare_hosts));
            ExitCode::from(finish(interrupts, &result))
        }
        Err(error) => {
            eprintln!("granary-artifact-nix-release: install stop handlers: {error}");
            ExitCode::FAILURE
        }
    }
}

fn finish(interrupts: &Interrupts, result: &Result<PublicationReceipt, String>) -> u8 {
    let mut stderr = io::stderr().lock();
    if let Err(error) = result {
        let _ = writeln!(stderr, "granary-artifact-nix-release: {error}");
    }
    if let Some(signal) = interrupts.begin_exit() {
        if let Ok(receipt) = result {
            let _ = writeln!(
                stderr,
                "granary-artifact-nix-release: {}",
                landed_summary(receipt)
            );
        }
        let _ = writeln!(
            stderr,
            "granary-artifact-nix-release: interrupted by {signal}"
        );
        exit_status(signal)
    } else {
        u8::from(result.is_err())
    }
}

#[cfg(test)]
mod tests;
