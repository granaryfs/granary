// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Publish a realized Nix closure as a signed `GranaryFS` release.
//!
//! The pre-start stop check can refuse publication. A stop recorded between
//! that check and spawn lets the child start and finish, then withholds the receipt.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use granary_artifact_distribution::nix_release::cli::{AcceptedOptions, ReleaseOptions, into_text};
use granary_artifact_distribution::nix_release::gran_publish::{
    AuthorityWriter, Call, Connection, GranHost, GranProcess, GranPublisher, LandedRelease,
    NewestError, Publication, PublishConfig, PublishMode, PublisherKeys, Replace, StartAgain,
    StreamError, StreamOutput, UNKNOWN_LANDING, check_client_credential, validate_key_seed,
    validate_publisher_key,
};
use granary_artifact_distribution::nix_release::narinfo::TrustedPublicKey;
use granary_artifact_distribution::nix_release::prepare::Workspace;
use granary_artifact_distribution::nix_release::stoppable_nix::{
    StoppableNix, exit_status, process_host, stop_error,
};
use granary_bench::json::Json;
use granary_bench::nix_closure::plan::ClosurePlan;
use granary_bench::nix_closure::preflight::{
    NixHost, ProcessHost, PublicationReceipt, plan_path_info,
};
use granary_bench::nix_closure::store_path::StoreBasename;
use granary_core::encoding::hex;
use granary_core::root::VolumeName;

mod interrupts;
mod receipt;
mod run_folder;

use interrupts::Interrupts;
use run_folder::{
    Identity, LEGACY_SERVER, PUBLISH_STDOUT_FILE, RECEIPT_FILE, REPLACE_OPTION, RunFolder,
    RunState, STATE_FILE, Start, Step,
};

const USAGE: &str = "\
Usage: granary-artifact-nix-release --nix-bin DIR --gran PATH --volume NAME
       --key-seed FILE --publisher-key ed25519:HEX --endpoint URL --pin sha256/PIN
       --root /nix/store/PATH --trusted-public-key NAME:BASE64 --output-dir DIR
       ([--publish-mode authority] --client-cert FILE --client-key FILE
        --credential-context NAME | --publish-mode legacy-server)
       [--expect-root blake3:HEX|none | --replace]

A publication authority checks who writes. The client certificate must be
enrolled there. The context is your own name for this writer. Repeat
--publisher-key to trust an old and a new key while a signing key is replaced;
one of them must be the key of --key-seed, and that key signs the release.
--publish-mode legacy-server publishes without an authority: everyone who
reaches the server can write, so use it only on a loopback or otherwise trusted
network, for a release above the limits of the authority.

The volume must be empty, or say which version this release may replace:
--expect-root names the version it was built on, --replace replaces the newest
version whatever it holds. gran makes the check just before it publishes.
With an authority, --replace asks `gran newest` for that version before Nix runs.
As soon as the run has saved the version, no repeat asks again. If another
release lands meanwhile, this one is refused. On an empty volume, --replace
publishes the first version.
Repeat --root, --pin and --trusted-public-key as needed. --nix-bin is a directory whose nix and
nix-store resolve, after following symlinks, into the qualified Nix in the
Nix store (for example
/nix/store/HASH-nix-2.34.6/bin, or a profile bin directory that links
there); other locations are refused. Supply an
existing regular signing seed file for gran. The output directory must be new,
or belong to an earlier call of the same run.

If a run stops at any point, repeat the same command. It finds the state of the
run in the output directory and finishes this one release. If it cannot find out
whether the release landed, for example without the store, the message says so,
and nothing is published. A repeat after the release was submitted needs no Nix.
Without an authority, a run that may have started gran publish and has no receipt
can never be finished: a repeat cannot find out whether the release landed, so it
refuses.
Requires Linux. One pinned mount observes the landed signed root and checks
every path and every file byte a client can be served from that root.
The first SIGINT or SIGTERM handler to record a stop requests exit after
the current step, with an attempt to remove every GC root and report any
that remain. A SIGINT or SIGTERM handler that observes a recorded stop
terminates the publisher immediately and can skip cleanup. Repeated sends
of the same signal can coalesce.
The command makes the store directory in the output directory, and gran keeps a
copy of the release there. With an authority gran also keeps its record of the
publication there, which a repeat needs. The command removes the store after
the verification and the written receipt.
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
    /// The option that chose `replace`, as the user typed it.
    given_start: Option<String>,
    /// All arguments except `--output-dir` and `--replace`.
    kept: Vec<OsString>,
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
        let kept = std::mem::take(&mut options.given)
            .into_iter()
            .filter(|(name, _)| !matches!(*name, "--output-dir" | REPLACE_OPTION))
            .flat_map(|(name, value)| [Some(name.into()), value])
            .flatten()
            .collect();
        let pins = options.take_repeated("--pin");
        let publisher_keys = options.take_repeated("--publisher-key");
        if publisher_keys.is_empty() {
            return Err("--publisher-key is required".into());
        }
        for key in &publisher_keys {
            validate_publisher_key(key)?;
        }
        let (replace, given_start) = parse_replace(&mut options)?;
        let mode = parse_mode(&mut options, publisher_keys.len())?;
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
            given_start,
            kept,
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
/// closure was copied. Also returns the option as the user typed it.
fn parse_replace(options: &mut ReleaseOptions) -> Result<(Replace, Option<String>), String> {
    match (
        options.take("--expect-root"),
        options.has_switch(REPLACE_OPTION),
    ) {
        (Some(_), true) => Err("--expect-root conflicts with --replace".into()),
        (Some(root), false) => {
            let root = into_text("--expect-root", root)?;
            Ok((
                Replace::parse_expected(&root)?,
                Some(format!("--expect-root {root}")),
            ))
        }
        (None, true) => Ok((Replace::Newest, Some(REPLACE_OPTION.into()))),
        (None, false) => Ok((Replace::Expected(None), None)),
    }
}

/// The options that identify the writer to a publication authority.
const WRITER_OPTIONS: [&str; 3] = ["--client-cert", "--client-key", "--credential-context"];

/// Parses the route of the release and refuses options that do not belong to
/// it. Like the starting version, gran would see them only after the whole
/// closure was copied.
fn parse_mode(options: &mut ReleaseOptions, publisher_keys: usize) -> Result<PublishMode, String> {
    let mode = options
        .take("--publish-mode")
        .map(|mode| into_text("--publish-mode", mode))
        .transpose()?;
    let [client_cert, client_key, context] = WRITER_OPTIONS.map(|name| (name, options.take(name)));
    match mode.as_deref() {
        None | Some("authority") => {
            let need = |(name, value): (&str, Option<OsString>)| {
                value.ok_or_else(|| {
                    format!(
                        "{name} is required with --publish-mode authority, the default. Nothing \
                         was published. Give this option, or --publish-mode legacy-server for a \
                         server without an authority"
                    )
                })
            };
            let writer = AuthorityWriter {
                client_cert: need(client_cert)?.into(),
                client_key: need(client_key)?.into(),
                credential_context: into_text("--credential-context", need(context)?)?,
            };
            Ok(PublishMode::Authority(writer))
        }
        Some(LEGACY_SERVER) => {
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
}

/// `nix` finds the Nix client. A repeat after the submission never calls it.
struct Hosts<F, V> {
    nix: F,
    gran: GranProcess,
    verify: V,
}

const LEGACY_WARNING: &str = "warning: --publish-mode legacy-server does not check who writes, and \
                              after a stop nothing shows whether the release landed. Use it only \
                              on a trusted network";

type HostVerifier = fn(
    &mut GranProcess,
    &Path,
    &PublicationReceipt,
    &ClosurePlan,
    &LandedRelease,
    &PublishConfig,
) -> Result<Option<String>, String>;

fn native_hosts(
    args: &mut Args,
) -> Result<Hosts<impl FnOnce() -> Result<ProcessHost, String> + use<>, HostVerifier>, String> {
    validate_key_seed(&args.key_seed)?;
    if let PublishMode::Authority(writer) = &args.mode {
        check_client_credential(writer)?;
    }
    if args.mode == PublishMode::LegacyServer {
        eprintln!("granary-artifact-nix-release: {LEGACY_WARNING}");
    }
    let nix_bin = args.nix_bin.clone();
    Ok(Hosts {
        nix: move || process_host(&nix_bin),
        gran: GranProcess::new(args.gran.clone()),
        verify: verify_on_host,
    })
}

fn run<N: NixHost, F: FnOnce() -> Result<N, String>>(
    mut args: Args,
    interrupts: &Interrupts,
    prepare_hosts: impl FnOnce(&mut Args) -> Result<Hosts<F, HostVerifier>, String>,
) -> Result<PublicationReceipt, String> {
    #[cfg(test)]
    if let Some(probe) = interrupts::tests::MAIN_PROBE.take() {
        return probe.run(interrupts);
    }
    let hosts = prepare_hosts(&mut args)?;
    run_with(args, hosts, interrupts)
}

fn identity(args: &Args, publisher_keys: &PublisherKeys) -> Identity {
    let (publish_mode, credential_context) = match &args.mode {
        PublishMode::Authority(writer) => ("authority", Some(writer.credential_context.clone())),
        PublishMode::LegacyServer => (LEGACY_SERVER, None),
    };
    Identity {
        roots: args.roots.iter().map(StoreBasename::store_path).collect(),
        volume: args.volume.as_str().into(),
        endpoint: args.connection.endpoint().into(),
        pins: args.connection.pins().map(Into::into).collect(),
        publish_mode: publish_mode.into(),
        credential_context,
        signing_key: publisher_keys.signing().into(),
        publisher_keys: publisher_keys.trusted().iter().cloned().collect(),
        trusted_public_keys: args
            .trusted_public_keys
            .iter()
            .map(ToString::to_string)
            .collect(),
        start: Start {
            given: args.given_start.clone(),
            root: args.replace,
        },
    }
}

/// Finish the run in `args.output_dir`: prepare its release unless an earlier
/// call did, publish it or find its publication, verify it and write the
/// receipt.
fn run_with<N, F, V>(
    args: Args,
    hosts: Hosts<F, V>,
    interrupts: &Interrupts,
) -> Result<PublicationReceipt, String>
where
    N: NixHost,
    F: FnOnce() -> Result<N, String>,
    V: FnOnce(
        &mut GranProcess,
        &Path,
        &PublicationReceipt,
        &ClosurePlan,
        &LandedRelease,
        &PublishConfig,
    ) -> Result<Option<String>, String>,
{
    let publisher_keys = PublisherKeys::for_seed(&args.key_seed, args.publisher_keys.clone())?;
    let mut identity = identity(&args, &publisher_keys);
    // A new run finds a wrong --nix-bin before it makes its directory.
    let mut find_nix = Some(hosts.nix);
    let mut nix = match find_nix.take_if(|_| !args.output_dir.exists()) {
        Some(find_nix) => Some(find_nix()?),
        None => None,
    };
    let folder = RunFolder::open(&args.output_dir)?;
    let out = folder.path();
    let saved = folder.state(&identity)?;
    // A receipt that cannot be used is refused before anything changes.
    let finished = match &saved {
        Some(state) => receipt::finished(&folder, state)?,
        None => None,
    };
    folder.remove_attempts(&args.gran)?;
    let start = saved
        .as_ref()
        .map_or(&identity.start, |state| &state.run.start);
    let mut config = PublishConfig {
        store_dir: out.join("store"),
        release_dir: out.join("release"),
        volume: args.volume,
        replace: start.root,
        start_again: (args.mode != PublishMode::LegacyServer && start.with_replace())
            .then(|| start_again(args.kept, out)),
        mode: args.mode,
        key_seed: args.key_seed,
        publisher_keys,
        connection: args.connection,
        trusted_public_keys: args.trusted_public_keys,
    };
    let (mut state, plan, call) = match saved {
        Some(state) if state.step == Step::Publishing => {
            if let Some(receipt) = finished {
                // The store can only go when the receipt is there to stay.
                folder.sync(RECEIPT_FILE)?;
                remove_store(&config, &receipt)?;
                println!(
                    "This run was finished earlier: {}. The receipt is {}. Nothing new was \
                     published",
                    landed_summary(&receipt),
                    out.join(RECEIPT_FILE).display()
                );
                return Ok(receipt);
            }
            // `gran` can only start when this state is there to stay.
            folder.sync(STATE_FILE)?;
            let plan = saved_plan(&folder, &state, &args.roots, &config)?;
            let call = Call::Repeat {
                publication_id: state.publication_id,
            };
            (state, plan, call)
        }
        saved => {
            if let Some(find_nix) = find_nix {
                nix = Some(find_nix()?);
            }
            let nix = nix.ok_or("no Nix client")?;
            if config.mode != PublishMode::LegacyServer {
                config.replace = named_start(&hosts.gran, interrupts, &config)?;
                identity.start.root = config.replace;
            }
            let mut nix = stoppable_nix(nix, interrupts);
            let (state, plan) = prepare(
                &mut nix,
                &folder,
                saved,
                identity,
                &args.roots,
                &args.gran,
                &config,
            )?;
            (state, plan, Call::First)
        }
    };

    let mut gran = Stoppable {
        host: hosts.gran,
        interrupts,
    };
    let (receipt, release) = publish(&mut gran, &folder, &mut state, &plan, call, &config)?;
    verify_and_write_receipt(
        out,
        &plan,
        &receipt,
        release.publication(),
        config.publisher_keys.signing(),
        interrupts,
        || {
            let scratch = folder.new_attempt()?;
            (hosts.verify)(&mut gran.host, &scratch, &receipt, &plan, &release, &config)
        },
    )
    .map_err(|error| unfinished(&error, &config.mode))?;
    remove_store(&config, &receipt)?;
    folder.remove_attempts(&args.gran).map_err(|e| {
        format!(
            "{}, and {RECEIPT_FILE} was written: {e}",
            landed_summary(&receipt)
        )
    })?;
    Ok(receipt)
}

/// The version that `--replace` stands for with an authority. The run saves it,
/// so that a repeat publishes on the same version or not at all.
fn named_start(
    gran: &GranProcess,
    interrupts: &Interrupts,
    config: &PublishConfig,
) -> Result<Replace, String> {
    match config.replace {
        Replace::Newest => interrupts
            .check_stop()
            .map_err(not_published)
            .and_then(|()| {
                gran.newest_root(&config.volume, &config.connection, &config.publisher_keys)
                    .map_err(|error| match error {
                        // The same command would find the same gran.
                        NewestError::TooOld(_) => {
                            format!("{error}. Nothing was published. Give --gran a newer one")
                        }
                        NewestError::UnknownSigner(_) => {
                            format!(
                                "{error}. Nothing was published. {}",
                                config.head_signer_advice()
                            )
                        }
                        NewestError::Failed(_) => not_published(error),
                    })
            })
            .map(Replace::Expected),
        named @ Replace::Expected(_) => Ok(named),
    }
}

/// This call with `--replace`, for another output directory.
fn start_again(mut args: Vec<OsString>, output_dir: &Path) -> StartAgain {
    args.push(REPLACE_OPTION.into());
    StartAgain {
        args,
        output_dir: output_dir.to_owned(),
    }
}

fn not_published(error: impl std::fmt::Display) -> String {
    format!("{error}. Nothing was published. Repeat the same command when the cause is corrected")
}

/// Copy and check the closure, and save that `gran publish` can start.
fn prepare(
    nix: &mut impl NixHost,
    folder: &RunFolder,
    saved: Option<RunState>,
    identity: Identity,
    roots: &[StoreBasename],
    gran: &Path,
    config: &PublishConfig,
) -> Result<(RunState, ClosurePlan), String> {
    let workspace = Workspace::new(&folder.new_attempt()?);
    let plan = workspace.plan(nix, roots).map_err(not_published)?;
    let descriptor_id = plan.descriptor_id();
    let mut state = match saved {
        Some(state) if state.descriptor_id != descriptor_id => {
            return Err(format!(
                "the closure changed after this run began: its descriptor was {}, and it is \
                 {descriptor_id} now. Nothing was published. Give a new --output-dir",
                state.descriptor_id
            ));
        }
        Some(state) => state,
        None => {
            let state = RunState::preparing(descriptor_id, identity);
            folder.save(&state)?;
            state
        }
    };
    let path_info = workspace
        .copy(nix, &plan, &config.trusted_public_keys)
        .map_err(not_published)?;
    folder.take_release(workspace.release(), &config.release_dir)?;
    folder.create_store(&config.store_dir)?;
    folder.save_path_info(&path_info)?;
    // A stop here leaves a run that clearly published nothing.
    nix.check_stop().map_err(not_published)?;
    // The staged copy is not needed any more. If it cannot be removed, a repeat
    // can prepare again, also without an authority.
    folder.remove_attempts(gran)?;
    state.step = Step::Publishing;
    // The new state can be in place also after a failure.
    folder.save(&state).map_err(|error| match config.mode {
        PublishMode::Authority(_) => not_published(error),
        PublishMode::LegacyServer => {
            format!("{error}. Nothing was published. Start again with a new --output-dir")
        }
    })?;
    Ok((state, plan))
}

/// Read the plan of a run that can have started `gran publish`, and require
/// that its store is there. Without the store, nothing shows what landed.
fn saved_plan(
    folder: &RunFolder,
    state: &RunState,
    roots: &[StoreBasename],
    config: &PublishConfig,
) -> Result<ClosurePlan, String> {
    let unknown =
        |reason: String| format!("{reason}. Nothing was published now. {UNKNOWN_LANDING}");
    if config.mode == PublishMode::LegacyServer {
        return Err(unknown(
            "the run was interrupted, and it has no authority".into(),
        ));
    }
    run_folder::require_store(&config.store_dir, state.publication_id.is_some())
        .map_err(unknown)?;
    let plan = folder
        .path_info()
        .and_then(|answer| plan_path_info(roots, &answer).map_err(|e| e.to_string()))
        .map_err(unknown)?;
    if plan.descriptor_id() == state.descriptor_id {
        Ok(plan)
    } else {
        Err(unknown(
            "the saved closure is not the one of this run".into(),
        ))
    }
}

/// Call `gran publish`, and save what it says before anything uses it.
fn publish(
    gran: &mut impl GranHost,
    folder: &RunFolder,
    state: &mut RunState,
    plan: &ClosurePlan,
    call: Call,
    config: &PublishConfig,
) -> Result<(PublicationReceipt, LandedRelease), String> {
    let mut publisher = GranPublisher::new(gran, config);
    let result = publisher.publish(plan, call);
    let mut saved = Ok(());
    // The ID comes first: a repeat uses it, and only a person reads the report.
    if state.publication_id.is_none()
        && let Some(id) = publisher.publication_id()
    {
        state.publication_id = Some(id);
        saved = folder.save(state);
    }
    // Keep stdout before propagating a failure: it can describe a publication
    // that may have landed.
    if let Some(stdout) = publisher.publish_stdout() {
        let written = folder
            .write(PUBLISH_STDOUT_FILE, stdout)
            .map_err(|e| format!("save {PUBLISH_STDOUT_FILE}: {e}"));
        saved = saved.and(written);
    }
    saved.map_err(|e| match &result {
        Ok((receipt, _)) => unfinished(&format!("{}. {e}", landed_summary(receipt)), &config.mode),
        // The message can end with a command, so nothing may follow on its line.
        Err(error) => format!("{error}\n{e}"),
    })?;
    result
}

/// Say how a run that landed gets its receipt. Without an authority, a repeat
/// cannot find the landing.
fn unfinished(error: &str, mode: &PublishMode) -> String {
    match mode {
        PublishMode::Authority(_) => {
            format!("{error}. Repeat the same command to finish this run")
        }
        PublishMode::LegacyServer => error.to_owned(),
    }
}

/// Remove the store of a finished run. The receipt and its directory entry are
/// synced. Until then, on the authority route, the store has the only record of
/// the publication.
fn remove_store(config: &PublishConfig, receipt: &PublicationReceipt) -> Result<(), String> {
    #[cfg(test)]
    tests::pass_kill_point();
    match fs::remove_dir_all(&config.store_dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(format!(
            "{} and was verified on a pinned mount, and {RECEIPT_FILE} was written, but removing \
             {} failed: {e}. Repeat the same command, or remove it by hand",
            landed_summary(receipt),
            config.store_dir.display()
        )),
        _ => Ok(()),
    }
}

fn verify_and_write_receipt(
    out: &Path,
    plan: &ClosurePlan,
    receipt: &PublicationReceipt,
    publication: Publication,
    publisher: &str,
    interrupts: &Interrupts,
    verify: impl FnOnce() -> Result<Option<String>, String>,
) -> Result<(), String> {
    let landed = landed_summary(receipt);
    let stopped = |error| format!("{landed}: {error}");
    interrupts.check_stop().map_err(stopped)?;
    let cleanup =
        verify().map_err(|error| format!("{landed} but mounted verification failed: {error}"))?;
    if let Some(error) = cleanup {
        return Err(format!(
            "{landed} and was verified on a pinned mount, but cleanup failed: {error}"
        ));
    }

    interrupts.check_stop().map_err(stopped)?;
    let json = report_json(plan, receipt, publication, publisher);
    let written = write_receipt(out, &json, interrupts)
        .map_err(|e| format!("{landed} but report write failed: {e}"))?;
    if let ReceiptWrite::Stopped(cleanup) = written {
        let reason = stopped(stop_error());
        return Err(match cleanup {
            Ok(()) => reason,
            Err(error) => format!("{reason}. Removing {TEMP_RECEIPT_FILE} failed: {error}"),
        });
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
    let mut file = run_folder::create_private_file(&temp)?;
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
        fs::rename(temp, out.join(RECEIPT_FILE))?;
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

fn report_json(
    plan: &ClosurePlan,
    receipt: &PublicationReceipt,
    publication: Publication,
    publisher: &str,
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
        // Every GC root is released before the publication starts.
        ("leaked_roots", Json::Arr(Vec::new())),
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

fn main_with<N: NixHost, F: FnOnce() -> Result<N, String>>(
    args: Vec<OsString>,
    prepare_hosts: impl FnOnce(&mut Args) -> Result<Hosts<F, HostVerifier>, String>,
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
