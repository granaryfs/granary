// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Publication selection under one Store lock, checked routing, and winner repair.
// @file-disposition: STAYS — Publication admission and authority routing share the retained store lock, checked results, and report used by direct and saved publication routes.

use crate::{
    CacheOnDrop, PublishArgs, WallClock,
    admission::{ProcessCredentials, set_id_refusal},
    cache_origin,
    keys::{canonical_seed_paths, load_or_create_key_with_identity},
    path_separation::{
        refuse_cache_dir_nesting, refuse_key_seed_nesting, refuse_managed_paths, refuse_nesting,
        refuse_store_as_source, refuse_tls_key_directory,
    },
    publication_report::{
        Advisory, Identification, InvocationReport, Outcome, Retention, Route, Winner, hex,
    },
    publish_config::PublishConfiguration,
    recover::recover_command,
    terminal::{
        command_input_remedy, one_line, recorded_scope_settings, shell_quote, shell_word,
        write_recorded_tls_pins,
    },
    writer_identity,
};
use granary_client::publication_config::ConfigurationError;
use granary_client::{
    AuthorityConfiguration, AuthorityError, AuthorityTransport, Cache, ClientTotals, FileIdentity,
    HANDSHAKE_REFUSED_REMEDY, HarvestedPublicationStart, HarvestedSource, HintUpdate,
    LocalWorkRefusal, MayLandAcknowledgement, Overtaken, Policy, PublicationHandle,
    PublicationJournal, PublicationOutcome, PublicationResult, PublicationStore,
    PublicationStoreError, PublicationStoreErrorKind, PublishError, PublishFields, PublishRoute,
    RecoveryBackoff, RecoveryError, RecoveryIntent, RecoveryParts, RouteError, SEAM_DEADLINE_BASE,
    StatusRefusal, StatusResponse, Store, StoreError, VolumeVersion, WritableAuthority,
    begin_harvested_publication_on_parent, bootstrap_publication, check_source_directory, commit,
    harvest_source_directory, open_publish_route_with_client_credential, prepare_excluding_files,
    publication_uncertain, read_head_root, refetch_landing, resume_publication,
    verify_landing_at_head, write_client_snapshot,
};
use granary_core::{
    binstore::BinStore,
    clock::Clock as _,
    grainsource::{GrainSource, GrainSourceError},
    hash::GrainId,
    history_point::{HistoryBinding, HistoryPoint},
    retained_submission::{Completion, Phase, Scope, Submission},
    root::{RootDoc, VolumeName, decode_root},
    rootstore::{RootStore, RootStoreError},
};
use granary_net::{endpoint::check_base, pin::SpkiPin, secure_random::OsSecureRandom};
use granary_store::crypto::{HeadError, SigningKey, TrustedKeys, check_head};
use std::ffi::OsString;
use std::future::{Future, ready};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublishMode {
    #[default]
    Auto,
    Authority,
    LegacyServer,
}
impl PublishMode {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        match value {
            "auto" => Ok(Self::Auto),
            "authority" => Ok(Self::Authority),
            "legacy-server" => Ok(Self::LegacyServer),
            _ => Err("--publish-mode needs auto, authority or legacy-server".into()),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Selection {
    Ordinary,
    New,
    Recover([u8; 16]),
    Abandon([u8; 16]),
}
/// Parse a publication ID from exactly 32 lowercase hexadecimal digits.
pub(crate) fn parse_id(value: &str) -> Result<[u8; 16], String> {
    granary_core::encoding::parse_hex(value)
        .map_err(|_| "publication ID must contain exactly 32 lowercase hexadecimal digits".into())
}
/// What the caller said about the version this publication will replace.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Replace {
    /// Starts on an empty volume or implicitly replaces a finished publication
    /// when the newest version and the saved source and publisher match.
    /// A saved publication may also continue or be reported.
    #[default]
    Unstated,
    /// `--expect-root`: with an id, this root must be the newest one;
    /// with `none`, the volume must be empty.
    Expected(Option<GrainId>),
    /// `--replace`: whichever version is the newest one at the start.
    Newest,
}
impl Replace {
    /// Parse the value of `--expect-root`: `none` or a root id.
    pub(crate) fn parse_expected(value: &str) -> Result<Self, String> {
        if value == "none" {
            return Ok(Self::Expected(None));
        }
        value
            .parse()
            .map(|id| Self::Expected(Some(id)))
            .map_err(|_| "--expect-root: expected none or blake3:<64 lowercase hex digits>".into())
    }
}
/// The options that select a saved or a new publication.
const SELECTION: &[&str] = &["--new", "--recover", "--abandon", "--acknowledge-may-land"];
/// The options that say which version may be replaced.
const START: &[&str] = &["--expect-root", "--replace"];
/// The options that the parser refuses beside `--abandon`.
const OUTPUT: &[&str] = &[
    "--cache-dir",
    "--cache-size",
    "--wire-snapshot",
    "--wire-run-id",
    "--wire-role",
];
/// The plain sentence printed after an `--abandon` command.
const ABANDON_CONSENT_NOTE: &str =
    "Add --acknowledge-may-land to confirm that an earlier attempt may still land.";
/// The plain sentence printed after a publish command that follows `--abandon`.
const NEW_AFTER_ABANDON_NOTE: &str = "Add --new only if --abandon says that the publication may still land and you accept that possibility.";
const SAVED_SOURCE_REQUIRED: &str = "source '-' requires a saved publication to continue or report";
/// Placeholder for a folder in source-reading advice after an invocation with `-`.
const SOURCE_FOLDER: &str = "SOURCE_FOLDER";

/// The arguments of one `gran publish` call in their order, each option with
/// the value it took.
#[derive(Default)]
pub(crate) struct PublishWords(Vec<(OsString, Option<OsString>)>);
impl PublishWords {
    /// Adds a positional argument, or an option and its value.
    pub(crate) fn push(&mut self, first: &OsString, value: Option<&OsString>) {
        self.0.push((first.clone(), value.cloned()));
    }
    /// Renders this call as one shell command, without the options in
    /// `leave_out` and with `add` at its end, or returns the first input that
    /// cannot be shown safely on a terminal line. Only the last `--endpoint` is
    /// kept: it replaced the earlier ones, whose form nothing has checked.
    /// Source-reading advice substitutes `SOURCE_FOLDER` for the saved-only operand.
    fn command(
        &self,
        logging: &crate::logging::Flags,
        direct_s3: bool,
        leave_out: &[&[&str]],
        add: &str,
        reads_source: bool,
    ) -> Result<String, String> {
        let mut line = logging.command("publish")?;
        let mut positional = ["the store path", "the source folder", "the volume"].into_iter();
        let endpoint = self.0.iter().rposition(|(first, _)| first == "--endpoint");
        for (index, (first, value)) in self.0.iter().enumerate() {
            let option = first.to_str().filter(|word| word.starts_with("--"));
            if option == Some("--endpoint") && Some(index) != endpoint {
                continue;
            }
            if option.is_some_and(|option| leave_out.iter().any(|out| out.contains(&option))) {
                continue;
            }
            let name = option.or_else(|| positional.next()).unwrap_or("arguments");
            let unsafe_endpoint = option == Some("--endpoint")
                && value
                    .as_ref()
                    .and_then(|value| value.to_str())
                    .is_some_and(|value| {
                        if direct_s3 {
                            // S3 also accepts HTTP and endpoints ending in '/'.
                            value.contains(['@', '?', '#'])
                        } else {
                            check_base(value).is_err()
                        }
                    });
            if unsafe_endpoint {
                return Err(name.to_owned());
            }
            line.push(' ');
            match option {
                Some(option) => line.push_str(option),
                None if reads_source && name == "the source folder" && first == "-" => {
                    line.push_str(SOURCE_FOLDER);
                }
                None => line.push_str(&shell_word(first).ok_or(name)?),
            }
            if let Some(value) = value {
                line.push(' ');
                line.push_str(&shell_word(value).ok_or(name)?);
            }
        }
        if !add.is_empty() {
            line.push(' ');
            line.push_str(add);
        }
        Ok(line)
    }
}
impl PublishArgs {
    /// The next command for a message: this call without the options in
    /// `leave_out` and with `add` at its end. If the terminal cannot show one of
    /// its inputs, a sentence names that input instead.
    fn next_command(&self, leave_out: &[&[&str]], add: &str) -> String {
        self.render_next_command(leave_out, add, false)
    }

    /// Shows a retry that reads the source, even if the original call used `-`.
    fn next_source_command(&self, leave_out: &[&[&str]], add: &str) -> String {
        self.render_next_command(leave_out, add, true)
    }

    /// Renders a retry or names the first input that cannot be shown safely.
    fn render_next_command(&self, leave_out: &[&[&str]], add: &str, reads_source: bool) -> String {
        self.words
            .command(&self.logging, self.direct_s3, leave_out, add, reads_source)
            .unwrap_or_else(|input| {
                command_input_remedy(format!("gran publish {add}").trim_end(), &input)
            })
    }
    /// Continues the saved publication `id` through the authority, including
    /// when this call selected the legacy route.
    fn recover_command(&self, id: &str) -> String {
        if self.mode == PublishMode::LegacyServer {
            self.next_command(
                &[SELECTION, START, &["--publish-mode"]],
                &format!("--publish-mode authority --recover {id}"),
            )
        } else {
            self.next_command(&[SELECTION, START], &format!("--recover {id}"))
        }
    }
    /// Renders a local abandonment with the options its selection accepts.
    fn abandon_command(&self, id: &str) -> String {
        let mode: &[&str] = if self.mode == PublishMode::LegacyServer {
            &["--publish-mode"]
        } else {
            &[]
        };
        self.next_command(
            &[SELECTION, START, OUTPUT, mode],
            &format!("--abandon {id}"),
        )
    }

    /// Gives the next step when a local record prevents the requested route or selection.
    fn retained_route_step(&self, scope: &Scope, id: [u8; 16]) -> String {
        use std::fmt::Write as _;

        // The record can belong to another scope than the one this call names.
        let Some((endpoint, pins, context)) = recorded_scope_settings(scope) else {
            return "Supply the saved publication's --endpoint, --pin and --credential-context to continue through its authority.".into();
        };
        let id = hex(&id);
        let mut recorded = format!("--endpoint {}", shell_quote(endpoint));
        for pin in pins {
            let pin = granary_net::config::render_tls_pin(pin);
            let _ = write!(recorded, " --pin {}", shell_quote(&pin));
        }
        let _ = write!(
            recorded,
            " --credential-context {}",
            shell_quote(context.as_str())
        );
        let route = &[
            "--direct-s3",
            "--bucket",
            "--endpoint",
            "--pin",
            "--credential-context",
            "--publish-mode",
            // It can belong to another endpoint than the saved one.
            "--cache-dir",
            "--cache-size",
        ];
        let mut step = if self.configuration.certificate.is_none()
            || self.configuration.key.is_none()
        {
            "Supply --client-cert and --client-key to recover the saved publication through its authority.".into()
        } else {
            self.next_command(
                &[SELECTION, START, route],
                &format!("{recorded} --publish-mode authority --recover {id}"),
            )
        };
        if self.selection == Selection::New {
            let abandon = self.next_command(
                &[SELECTION, START, OUTPUT, route],
                &format!("{recorded} --abandon {id}"),
            );
            let _ = write!(
                step,
                "\nOnly if you want to give it up, run:\n  {abandon}\n{ABANDON_CONSENT_NOTE}"
            );
        }
        step
    }
}
/// What to change in a printed command that reads the source, if this call gave
/// `-` instead of a folder.
fn source_folder_hint(args: &PublishArgs) -> &'static str {
    if args.source.as_os_str() == "-" {
        " with the folder in place of SOURCE_FOLDER"
    } else {
        ""
    }
}
/// Refuses to start on `newest` unless the caller said that this version may be
/// replaced. The report names the newest version and the next command.
fn check_parent(
    args: &PublishArgs,
    report: &mut InvocationReport,
    newest: Option<VolumeVersion>,
    finished_here: bool,
) -> Result<(), ()> {
    match (args.replace, newest) {
        (Replace::Newest, _) | (Replace::Unstated | Replace::Expected(None), None) => Ok(()),
        (Replace::Expected(Some(id)), Some(newest)) if id == newest.id => Ok(()),
        (Replace::Unstated | Replace::Expected(None), Some(newest)) => {
            report.fail(
                Outcome::Refused,
                format!(
                    "{} is not empty. Its newest version is seq={} id={}. Nothing was published.",
                    args.volume.as_str(),
                    newest.seq,
                    newest.id
                ),
            );
            report.next_step = Some(format!(
                "Use --replace only if your source is the complete new content, whatever the volume holds.\n\
                 If your source was made from that version, run:\n  {}",
                args.next_source_command(&[START], &expected_root_option(newest, finished_here))
            ));
            Err(())
        }
        (Replace::Expected(Some(_)), Some(newest)) if finished_here => {
            refuse_finished_replacement(
                args,
                report,
                Some("the version in --expect-root does not permit this publication"),
                newest.id,
                newest,
            );
            Err(())
        }
        (Replace::Expected(Some(_)), newest) => {
            moved_before_saving(args, report, newest);
            Err(())
        }
    }
}
fn acknowledgement(selection: Selection) -> Option<MayLandAcknowledgement> {
    (selection == Selection::New).then_some(MayLandAcknowledgement::Acknowledged)
}

/// Only explicit-new begin changes the coordinator's internal load semantics.
/// Begin/replace and the source surface remain the guarded Store operations.
struct NewJournal<'a, 's> {
    store: &'a mut PublicationStore<'s>,
    scope: &'a Scope,
    volume: &'a VolumeName,
}
impl GrainSource for NewJournal<'_, '_> {
    fn get(&self, id: &GrainId) -> Result<Vec<u8>, GrainSourceError> {
        self.store.get(id)
    }
    fn has(&self, id: &GrainId) -> bool {
        self.store.has(id)
    }
}
impl PublicationJournal for NewJournal<'_, '_> {
    fn load(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
    ) -> Result<Option<Submission>, PublicationStoreError> {
        if scope != self.scope || volume != self.volume {
            return Err(PublicationStoreError {
                path: std::path::PathBuf::new(),
                reason: "explicit new scope mismatch".into(),
                kind: PublicationStoreErrorKind::Selection,
            });
        }
        self.store
            .load_for_new(scope, volume, MayLandAcknowledgement::Acknowledged)
    }
    fn begin(&mut self, record: &Submission) -> Result<(), PublicationStoreError> {
        self.store.begin(record)
    }
    async fn replace(
        &mut self,
        generation: u64,
        record: &Submission,
    ) -> Result<(), PublicationStoreError> {
        self.store.replace(generation, record)
    }
    fn now(&self) -> tokio::time::Instant {
        self.store.now()
    }
    async fn load_history(&mut self, binding: HistoryBinding) -> Option<HistoryPoint> {
        self.store.load_history(binding).await
    }
    async fn put_history(&mut self, binding: HistoryBinding, point: HistoryPoint) {
        self.store.put_history(binding, point).await;
    }
}

/// Reports a saved publication that could not be read or written.
fn unusable_store(report: &mut InvocationReport) {
    report.fail(
        Outcome::LocalError,
        "publication storage validation or persistence failed",
    );
    report.retention = Retention::Unknown;
    report.uncertain = true;
}

/// Reports a store refusal and its available next step.
fn selected_store_error(
    report: &mut InvocationReport,
    args: &PublishArgs,
    error: &PublicationStoreError,
) {
    match &error.kind {
        PublicationStoreErrorKind::Abandoned => {
            report.fail(
                Outcome::Refused,
                "publishing again after abandonment requires explicit acknowledgement",
            );
            report.retention = Retention::Archive;
            report.archive = Some(error.path.clone());
            report.remedy("to publish again, use --new only if you accept that the archived publication may still land");
            report.next_step = Some(format!(
                "If you accept that, run{}:\n  {}",
                source_folder_hint(args),
                args.next_source_command(&[SELECTION], "--new")
            ));
        }
        PublicationStoreErrorKind::MissingPublication => {
            report.fail(
                Outcome::Refused,
                "no matching retained publication to give up",
            );
            report.retention = Retention::Archive;
            report.archive = Some(error.path.clone());
        }
        PublicationStoreErrorKind::Selection | PublicationStoreErrorKind::TlsPinsMismatch => {
            let diagnostic = if error.kind == PublicationStoreErrorKind::TlsPinsMismatch {
                "the TLS pins differ from the saved publication; this command needs the saved publication's TLS pins"
            } else {
                "retained publication prevents the requested selection; use the original store and exact scope"
            };
            report.fail(Outcome::Refused, diagnostic);
            report.retention = Retention::Unknown;
            report.uncertain = true;
            report.archive = Some(error.path.clone());
        }
        PublicationStoreErrorKind::AuthorityRecovery(handle) => {
            report.fail(Outcome::Refused, "retained publication prevents the requested selection; it requires authority recovery");
            report.retention = Retention::Live;
            report.uncertain = true;
            report.publication_id = Some(handle.publication_id);
            report.next_step = Some(args.retained_route_step(&handle.scope, handle.publication_id));
        }
        PublicationStoreErrorKind::LocalWork(refusal) => {
            let (diagnostic, step) = local_work_text(refusal, error, args);
            report.fail(Outcome::Refused, diagnostic);
            report.next_step = step;
        }
        PublicationStoreErrorKind::MountStateIo => {
            report.fail(
                Outcome::LocalError,
                format!("mount state I/O failed at {}", one_line(&error.to_string())),
            );
        }
        PublicationStoreErrorKind::Refused
        | PublicationStoreErrorKind::PathLimit
        | PublicationStoreErrorKind::Corrupt
        | PublicationStoreErrorKind::RemoteIntegrity
        | PublicationStoreErrorKind::Conflict
        | PublicationStoreErrorKind::Fenced
        | PublicationStoreErrorKind::Unavailable
        | PublicationStoreErrorKind::Io => {
            unusable_store(report);
            report.archive = Some(error.path.clone());
        }
    }
}

/// Renders the consent-free `gran recover` command for `writer` with the
/// supplied pins and this call's other options, or the remedy for an input
/// that cannot be included in the command.
fn writer_recovery_command(args: &PublishArgs, writer: [u8; 16], pins: &[SpkiPin]) -> String {
    recover_command(
        &args.logging,
        Some(&args.store_dir),
        &args.volume,
        writer,
        &args.endpoint,
        pins,
        Some(&args.key_seed),
        args.configuration.context.as_ref(),
        args.configuration.certificate.as_deref(),
        args.configuration.key.as_deref(),
        args.configuration.publishers.explicit_keys(),
        granary_client::SyncOptions::default().workspace_bytes,
        crate::attach::DEFAULT_OVERLAY_CAP_BYTES,
        false,
        false,
    )
    .unwrap_or_else(|input| command_input_remedy("gran recover", input))
}

/// Describes the mount state that blocks a new publication and its next step.
fn local_work_text(
    refusal: &LocalWorkRefusal,
    error: &PublicationStoreError,
    args: &PublishArgs,
) -> (String, Option<String>) {
    use std::fmt::Write as _;

    const KEEP: &str = "keep this store. Publish from a fresh one only if you can go on without the unfinished changes in this one.";
    const REPLACES: &str = "That replaces the newest version, which can then hold changes that are not in your source, so bring your source up to date first.";
    const RECOVERY_FAILURE: &str = "If recovery fails, follow its message and the recovery guide.";
    let (reason, keep_when, writer) = match *refusal {
        LocalWorkRefusal::Unfinished { writer } => (
            "this store has unfinished work of a mount or recovery; stop any mount using it before running recovery.".into(),
            "If publishing is still refused",
            writer,
        ),
        LocalWorkRefusal::GivenUp { writer } => (
            "a writer recovery was started in this store and not finished; run recovery to inspect the registration before any takeover.".into(),
            "If publishing is still refused or the writer was recovered elsewhere",
            writer,
        ),
        LocalWorkRefusal::OwnershipMissing { writer } => (
            format!("{} is missing; run recovery to inspect the writer registration before any takeover. If a recovery was interrupted in this store, finish it.", one_line(&error.path.display().to_string())),
            "If publishing is still refused or no recovery was interrupted in this store",
            writer,
        ),
        LocalWorkRefusal::Damaged => return (format!(
            "publication stopped while checking mount state at {}.\n\
             To go on, {KEEP}",
            one_line(&error.to_string())
        ), None),
        LocalWorkRefusal::OtherPins { ref recorded, writer } => {
            let mut diagnostic = format!(
                "the mount state in this store was written with other TLS pins. Nothing was published. Writer {}.",
                hex(&writer)
            );
            if granary_client::publication_config::validate_publication_pins(&recorded.pins).is_err() {
                let _ = write!(
                    diagnostic,
                    "\nNo usable TLS pins were recorded in this store, so recovery from this store cannot proceed. To go on, {KEEP} {REPLACES}"
                );
                return (diagnostic, None);
            }
            diagnostic.push_str("\nThese values were recorded in this store by an earlier use.");
            write_recorded_tls_pins(&mut diagnostic, &recorded.pins);
            let _ = write!(
                diagnostic,
                "\nIf you recognise these values, stop any mount using this store and run recovery with the recorded TLS pins. Otherwise, {KEEP}\n\
                 {RECOVERY_FAILURE} After successful recovery, publish from this store with the recorded TLS pins and --expect-root or --replace. \
                 {REPLACES} If the server no longer accepts the recorded pins, publish from a fresh store when it is safe to do so."
            );
            return (diagnostic, Some(writer_recovery_command(args, writer, &recorded.pins)));
        }
    };
    (
        format!(
            "{reason} Nothing was published. Writer {}.\n\
             {RECOVERY_FAILURE} \
             When it is safe to publish, publish again with --expect-root or --replace. \
             {REPLACES}\n\
             {keep_when}, {KEEP}",
            hex(&writer)
        ),
        Some(writer_recovery_command(
            args,
            writer,
            args.tls_pins.as_deref().unwrap_or(&[]),
        )),
    )
}
fn scope(args: &PublishArgs) -> Result<Option<Scope>, String> {
    args.configuration
        .context
        .as_ref()
        .map(|context| {
            granary_client::publication_config::publication_scope(
                &args.endpoint,
                args.tls_pins.as_deref().unwrap_or(&[]),
                context,
            )
            .map_err(|e| e.to_string())
        })
        .transpose()
}
/// Checks the expected starting version before continuing incomplete work.
fn check_saved_parent(
    args: &PublishArgs,
    record: &Submission,
    expected: Option<GrainId>,
    report: &mut InvocationReport,
) -> Result<(), ()> {
    let id = hex(&record.publication_id);
    let started = match decode_root(&record.frozen.initial_root) {
        Ok(root) if root.parent == expected => return Ok(()),
        Ok(root) => root
            .parent
            .map_or_else(|| "an empty volume".into(), |parent| parent.to_string()),
        Err(_) => {
            unusable_store(report);
            return Err(());
        }
    };
    note_selected_publication(args, Some(record), report);
    let next = format!(
        "It is not finished. Finishing it does not read the source. {}",
        saved_commands(args, &id)
    );
    report.fail(
        Outcome::Refused,
        format!(
            "this store holds publication {id}, which was started on {started}, not on the \
             version in --expect-root. The source was not read."
        ),
    );
    report.next_step = Some(next);
    Err(())
}

/// Inspect resumable records and check mount state before signer admission.
/// With a publication scope and a source folder, `--new` writes a selected
/// completion back with the next generation when its store checks pass.
/// The coordinator reloads a selected handle before continuing incomplete work.
fn select(
    args: &PublishArgs,
    store: &mut Store,
    euid: u32,
    scope: Option<&Scope>,
    report: &mut InvocationReport,
) -> Result<Option<Submission>, ()> {
    let mut journal = store
        .publications(euid)
        .map_err(|e| selected_store_error(report, args, &e))?;
    let retained = if let Some(scope) = scope {
        let result = match args.selection {
            Selection::New if args.source.as_os_str() != "-" => {
                journal.load_for_new(scope, &args.volume, MayLandAcknowledgement::Acknowledged)
            }
            Selection::Ordinary | Selection::New => journal.inspect_for_begin(scope, &args.volume),
            _ => journal.inspect_selected(scope, &args.volume),
        };
        result.map_err(|e| selected_store_error(report, args, &e))?
    } else {
        journal
            .select_direct(
                &args.volume,
                if args.source.as_os_str() == "-" {
                    None
                } else {
                    acknowledgement(args.selection)
                },
            )
            .map_err(|e| selected_store_error(report, args, &e))?;
        None
    };
    if let Some(record) = &retained {
        if args.selection == Selection::New && !record.is_complete() {
            report.publication_id = Some(record.publication_id);
            report.retention = Retention::Live;
            report.uncertain = publication_uncertain(record);
            report.fail(
                Outcome::Refused,
                "--new refuses an incomplete live publication",
            );
            report.remedy("resume the same publication");
            report.next_step = Some(args.retained_route_step(&record.scope, record.publication_id));
            return Err(());
        }
        if args.direct_s3 || args.mode == PublishMode::LegacyServer {
            report_retained_route(args, report, record);
            return Err(());
        }
    }
    if let Selection::Recover(id) = args.selection
        && retained.as_ref().is_none_or(|r| r.publication_id != id)
    {
        report.publication_id = Some(id);
        report.fail(
            Outcome::Refused,
            "no matching live publication; archived IDs cannot be resumed",
        );
        report.retention = Retention::Archive;
        return Err(());
    }
    if args.source.as_os_str() == "-" && retained.is_none() {
        report.fail(Outcome::UsageError, SAVED_SOURCE_REQUIRED);
        return Err(());
    }
    if let (Some(record), Replace::Expected(expected)) = (&retained, args.replace)
        && !record.is_complete()
        && selects_saved_publication(args, record)
    {
        check_saved_parent(args, record, expected, report)?;
    }
    Ok(retained)
}

/// Offers authority publication when the selection reads the source and
/// authority recovery when it continues or reports a saved publication.
fn report_retained_route(args: &PublishArgs, report: &mut InvocationReport, record: &Submission) {
    if record.is_complete() && !selects_saved_publication(args, record) {
        report.fail(
            Outcome::Refused,
            "the finished publication requires the authority route to publish from the source",
        );
        if let Err(error) = write_admission(args, true, true) {
            report.next_step = Some(error.into());
            return;
        }
        report.next_step = Some(format!(
            "To read the source and publish it when authorised, run:\n  {}",
            args.next_source_command(&[&["--publish-mode"]], "--publish-mode authority")
        ));
    } else {
        report.fail(
            Outcome::Refused,
            "retained publication requires authority recovery",
        );
        report.publication_id = Some(record.publication_id);
        report.retention = Retention::Live;
        report.uncertain = publication_uncertain(record);
        report.remedy("resume the same publication through the authority");
        report.next_step = Some(args.retained_route_step(&record.scope, record.publication_id));
    }
}

/// Select key custody after journal selection and route admission.
fn load_publication_key(
    args: &PublishArgs,
    credentials: &ProcessCredentials,
    retained: Option<&Submission>,
) -> Result<granary_client::LoadedSigningKey, String> {
    if retained.is_some() {
        canonical_seed_paths(&args.key_seed, credentials)
            .and_then(|paths| paths.load_for_publish())
            .map_err(|e| {
                format!("cannot load an existing signing seed for the retained publication: {e}")
            })
    } else {
        load_or_create_key_with_identity(&args.key_seed, credentials, args.json)
    }
}

/// Admits a publication or abandonment under the store lock.
pub(crate) fn invoke(args: &PublishArgs, credentials: &ProcessCredentials) -> InvocationReport {
    let mut report = InvocationReport::new(Some(args.volume.clone()));
    report.action = if matches!(args.selection, Selection::Abandon(_)) {
        "abandon"
    } else {
        "publish"
    };
    if let Some(error) = set_id_refusal(credentials) {
        report.fail(Outcome::LocalError, error);
        return report;
    }
    let scope = match scope(args) {
        Ok(s) => s,
        Err(e) => {
            report.fail(Outcome::LocalError, e);
            return report;
        }
    };
    let Some(mut store) = open_publication_store(args, &mut report) else {
        return report;
    };
    if let Selection::Abandon(id) = args.selection {
        abandon_publication(
            args,
            credentials.euid,
            &mut store,
            scope.as_ref(),
            id,
            &mut report,
        );
    } else {
        invoke_publish(args, credentials, &mut store, scope, &mut report);
    }
    report
}

/// Checks the paths that can initialize a store and opens it for writing.
fn open_publication_store(args: &PublishArgs, report: &mut InvocationReport) -> Option<Store> {
    if args.source.as_os_str() == SOURCE_FOLDER {
        report.fail(
            Outcome::UsageError,
            "replace SOURCE_FOLDER with the source folder",
        );
        return None;
    }
    let saved_source = args.source.as_os_str() == "-";
    if saved_source && args.selection == Selection::New {
        report.fail(Outcome::UsageError, "--new requires a source folder");
        return None;
    }
    let explicit_selection = matches!(
        args.selection,
        Selection::Abandon(_) | Selection::Recover(_)
    );
    let existing_only = saved_source || explicit_selection;
    // Abandonment uses the journal alone. Explicit recovery resumes retained
    // state and checks for an identifying store marker before writer preparation.
    // Fresh source checks protect the path that can initialize a store.
    if !matches!(args.selection, Selection::Abandon(_)) {
        let checks = managed_path_checks(args).and_then(|()| {
            if existing_only
                || granary_client::is_store_marker(
                    &args.store_dir.join(granary_client::MARKER_NAME),
                )
            {
                Ok(())
            } else {
                fresh_source_checks(args)
            }
        });
        if let Err(error) = checks {
            report.fail(Outcome::LocalError, error);
            return None;
        }
    }
    let opened = if existing_only {
        Store::open_existing_for_write(&args.store_dir)
    } else {
        Store::open(&args.store_dir)
    };
    match opened {
        Ok(store) => Some(store),
        Err(StoreError::MissingStore { .. }) if saved_source && !explicit_selection => {
            report.fail(Outcome::UsageError, SAVED_SOURCE_REQUIRED);
            None
        }
        Err(error) => {
            report.fail(Outcome::LocalError, one_line(&error.to_string()));
            None
        }
    }
}

/// Gives up a locally selected publication without opening a transport.
fn abandon_publication(
    args: &PublishArgs,
    euid: u32,
    store: &mut Store,
    scope: Option<&Scope>,
    id: [u8; 16],
    report: &mut InvocationReport,
) {
    report.route = Some(Route::Local);
    report.publication_id = Some(id);
    let Some(scope) = scope else {
        report.fail(
            Outcome::LocalError,
            "abandonment requires credential context",
        );
        return;
    };
    let result = store.publications(euid).and_then(|mut j| {
        j.abandon_and_settle(
            scope,
            &args.volume,
            id,
            MayLandAcknowledgement::Acknowledged,
        )
    });
    match result {
        Ok(done) => {
            #[cfg(feature = "publish-restart-tests")]
            {
                report.restart_record = Some(done.archive.submission.clone());
            }
            report.outcome = Outcome::Abandoned;
            report.retention = Retention::Archive;
            report.uncertain = done.archive.uncertain;
            report.settled = done.archive.settled;
            report.archive = Some(done.archive.path);
            report.pin_difference = done.pin_difference;
        }
        Err(e) => selected_store_error(report, args, &e),
    }
}

/// Selects saved work, admits the route and loads the signing key.
fn invoke_publish(
    args: &PublishArgs,
    credentials: &ProcessCredentials,
    store: &mut Store,
    scope: Option<Scope>,
    report: &mut InvocationReport,
) {
    let Ok(retained) = select(args, store, credentials.euid, scope.as_ref(), report) else {
        return;
    };
    if args.selection == Selection::New {
        report.previous_completion_id = retained.as_ref().map(|r| r.publication_id);
        warn_new();
    }
    let resuming = retained.is_some() && args.selection != Selection::New;
    note_selected_publication(args, retained.as_ref(), report);
    let credential = match args.configuration.load(credentials.euid) {
        Ok(c) => c,
        Err(e) => {
            report.fail(Outcome::LocalError, e.to_string());
            return;
        }
    };
    let tls_identity = credential
        .as_ref()
        .map(granary_client::ClientCredential::key_file_identity);
    let route = match open_publish_route_with_client_credential(
        &args.endpoint,
        args.tls_pins.clone(),
        args.direct_s3,
        args.bucket.as_deref(),
        credential,
        &|name| std::env::var(name).ok(),
    ) {
        Ok(route) => route,
        Err(error) => {
            report.fail(Outcome::LocalError, route_diagnostic(&error));
            return;
        }
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        report.fail(Outcome::LocalError, "runtime could not be created");
        return;
    };
    // These checks of the paths send no request, so they come first.
    if !resuming && let Err(error) = fresh_source_checks(args) {
        report.fail(Outcome::LocalError, error);
        return;
    }
    let status = if !resuming && let PublishRoute::Server(remote) = &route {
        match runtime.block_on(remote.status_once(args.volume.as_str())) {
            Ok(status) => {
                report.routing_evidence = Some(Identification::status(&status));
                if preflight(args.mode, &status) == Preflight::Stop {
                    stopped_status(report, &status);
                    return;
                }
                Some(status)
            }
            Err(error) => {
                authority_error(report, &error);
                return;
            }
        }
    } else {
        None
    };
    let signer = load_publication_key(args, credentials, retained.as_ref());
    let key = match signer {
        Ok(key) => key,
        Err(error) => {
            report.fail(Outcome::LocalError, error);
            return;
        }
    };
    dispatch_publish(
        args,
        credentials.euid,
        &runtime,
        route,
        store,
        &key,
        tls_identity,
        scope,
        retained,
        status,
        report,
    );
}

/// Records saved work only when the invocation can continue or report that work.
fn note_selected_publication(
    args: &PublishArgs,
    retained: Option<&Submission>,
    report: &mut InvocationReport,
) {
    if let Some(record) = retained
        && selects_saved_publication(args, record)
    {
        report.publication_id = Some(record.publication_id);
        report.retention = Retention::Live;
        report.uncertain = publication_uncertain(record);
    }
}

/// Checks whether this selection continues or reports the record without reading the source.
fn selects_saved_publication(args: &PublishArgs, record: &Submission) -> bool {
    args.selection != Selection::New
        && (!record.is_complete()
            || args.source.as_os_str() == "-"
            || matches!(args.selection, Selection::Recover(_)))
}

/// Runs the admitted route with the selected store, credentials and publication.
#[expect(
    clippy::too_many_arguments,
    reason = "dispatch uses the already admitted route, store, keys and publication selection"
)]
fn dispatch_publish(
    args: &PublishArgs,
    euid: u32,
    runtime: &tokio::runtime::Runtime,
    route: PublishRoute,
    store: &mut Store,
    key: &granary_client::LoadedSigningKey,
    tls_identity: Option<FileIdentity>,
    scope: Option<Scope>,
    retained: Option<Submission>,
    status: Option<StatusResponse>,
    report: &mut InvocationReport,
) {
    let trust = args.configuration.publishers.build(*key.key.public_key());
    let protected = PublishConfiguration::protected_files(key.seed_identity, tls_identity);
    let mut cache = CacheOnDrop(None);
    match route {
        PublishRoute::Server(remote) => {
            // Reading the source leaves the preflight's connection undriven,
            // so the server may close it before the client can see that. The
            // requests after it use new connections, and the old one must not
            // keep a second server slot. The newest version is the last thing
            // that the old connection reads. Saved-only selections skip that
            // read unless redisplay must compare an expectation with the head.
            let publishing = WritableAuthority::read_facade(remote.as_ref())
                .with_upload_retry(announce_upload_wait);
            let start = async move {
                let newest = read_head_verified(remote.as_ref(), &args.volume, trust).await;
                drop(remote);
                newest
            };
            runtime.block_on(server(
                args,
                euid,
                &publishing,
                store,
                &key.key,
                &protected,
                scope,
                retained,
                status,
                start,
                &mut cache,
                report,
            ));
            if let Some(elapsed) = publishing.upload_retry_exhausted_after() {
                report_upload_retry_exhausted(args, report, elapsed);
            }
            report.response_bytes = publishing.wire_bytes().total();
            snapshot(args, report, publishing.wire_bytes().total());
        }
        PublishRoute::DirectS3(remote) => {
            report.route = Some(Route::DirectS3);
            runtime.block_on(direct(
                args,
                euid,
                remote.as_ref(),
                store,
                &key.key,
                &protected,
                &mut cache,
                report,
                head_version_only(read_head_verified(remote.as_ref(), &args.volume, trust)),
            ));
            if args.wire.is_some() {
                let _ = std::io::Write::write_all(
                    &mut std::io::stderr(),
                    b"wire-snapshot not written: --direct-s3 has no wire-byte counter\n",
                );
            }
        }
    }
}

/// The version and exact bytes returned by a verified head read.
type VerifiedHead = (VolumeVersion, Vec<u8>);

/// The read of the newest version, which starts only when it is awaited.
trait HeadRead<H = VerifiedHead>: Future<Output = Result<Option<H>, HeadReadError>> {}
impl<F, H> HeadRead<H> for F where F: Future<Output = Result<Option<H>, HeadReadError>> {}

/// Why the newest version is not known.
#[derive(Debug)]
enum HeadReadError {
    /// The configured keys cannot verify any version; nothing was read.
    Keys(ConfigurationError),
    Read(PublishError),
}

const UNTRUSTED_HEAD: &str = "the newest version was signed by an unknown publisher, so ask the volume administrator for the matching verified publisher public key";

/// Reports an unavailable head when checking an explicit expected root.
fn report_unavailable_expected_root(
    args: &PublishArgs,
    report: &mut InvocationReport,
    error: &PublishError,
) {
    report.fail(
        Outcome::Refused,
        with_handshake_remedy(
            "the newest version is unavailable, so --expect-root could not be checked".into(),
            publish_met_refused_handshake(error),
        ),
    );
    report.next_step = Some(format!(
        "When the store is available, run:\n  {}",
        args.next_command(&[], "")
    ));
}

/// Reads the newest version and verifies it with the configured keys.
async fn read_head_verified<T: RootStore>(
    remote: &T,
    volume: &VolumeName,
    trust: Result<impl std::borrow::Borrow<TrustedKeys>, ConfigurationError>,
) -> Result<Option<VerifiedHead>, HeadReadError> {
    let trust = trust.map_err(HeadReadError::Keys)?;
    read_head_root(remote, volume, trust.borrow())
        .await
        .map(|head| {
            head.map(|(bytes, doc)| {
                (
                    VolumeVersion {
                        seq: doc.seq,
                        id: GrainId::of(&bytes),
                    },
                    bytes,
                )
            })
        })
        .map_err(HeadReadError::Read)
}
/// Reads a checked head and keeps only its version for the direct route.
async fn head_version_only(start: impl HeadRead) -> Result<Option<VolumeVersion>, HeadReadError> {
    Ok(start.await?.map(|(version, _)| version))
}

/// Checks the source path and the newest version before harvesting on a
/// direct route or attempting an authority bootstrap that may fall back to one.
async fn head_before_source(
    args: &PublishArgs,
    start: impl HeadRead<VolumeVersion>,
    report: &mut InvocationReport,
) -> Result<Option<VolumeVersion>, ()> {
    let newest = read_head_before_source(args, start, report, None).await?;
    check_parent(args, report, newest, false)?;
    Ok(newest)
}

/// Checks the source path and reads the verified newest version before harvest.
async fn read_head_before_source<H>(
    args: &PublishArgs,
    start: impl HeadRead<H>,
    report: &mut InvocationReport,
    finished_trust: Option<&TrustedKeys>,
) -> Result<Option<H>, ()> {
    fresh_source_checks(args).map_err(|error| report.fail(Outcome::LocalError, error))?;
    let newest = match check_source_directory(&args.source) {
        Ok(()) => start.await,
        Err(error) => Err(HeadReadError::Read(PublishError::Harvest(error))),
    };
    newest.map_err(|error| match error {
        HeadReadError::Keys(error) => report.fail(Outcome::LocalError, error.to_string()),
        HeadReadError::Read(error)
            if finished_trust.is_some()
                && args.selection == Selection::Ordinary
                && matches!(args.replace, Replace::Expected(_))
                && unreadable_head(&error) =>
        {
            report_unavailable_expected_root(args, report, &error);
        }
        HeadReadError::Read(PublishError::UnknownSigner { .. })
            if let Some(trust) = finished_trust =>
        {
            report.fail(Outcome::Refused, UNTRUSTED_HEAD);
            report.next_step = inspect_finished_head(args, trust);
        }
        HeadReadError::Read(error) => {
            direct_error(report, args, &error, false);
            if let Some(trust) = finished_trust
                && matches!(
                    error,
                    PublishError::Decode { .. }
                        | PublishError::BadSignature { .. }
                        | PublishError::VolumeMismatch { .. }
                        | PublishError::SeqMismatch { .. }
                )
            {
                report.next_step = inspect_finished_head(args, trust);
            }
        }
    })
}
fn fresh_source_checks(args: &PublishArgs) -> Result<(), String> {
    refuse_store_as_source(&args.source)?;
    refuse_nesting(&args.source, &args.store_dir)?;
    refuse_cache_dir_nesting(args.cache_dir.as_deref(), &args.source, &args.store_dir)?;
    refuse_key_seed_nesting(
        &args.key_seed,
        &args.source,
        &args.store_dir,
        args.cache_dir.as_deref(),
    )?;
    refuse_tls_key_directory(&args.source, args.configuration.key.as_deref())
}
fn managed_path_checks(args: &PublishArgs) -> Result<(), String> {
    refuse_managed_paths(
        &args.key_seed,
        args.configuration.key.as_deref(),
        &args.store_dir,
        args.cache_dir.as_deref(),
    )
}
fn route_diagnostic(error: &RouteError) -> String {
    match error {
        // Provider errors may include endpoint or credential values. Preserve
        // only the known configuration name from a missing-variable refusal.
        RouteError::Store(message) => match message.as_str() {
            "Generic S3 error: Missing AccessKeyId" => {
                "object store: missing AWS_ACCESS_KEY_ID".into()
            }
            "Generic S3 error: Missing SecretAccessKey" => {
                "object store: missing AWS_SECRET_ACCESS_KEY".into()
            }
            _ => "object store configuration is invalid".into(),
        },
        _ => error.to_string(),
    }
}

/// Open the optional publication cache once and report local failures.
fn open_cache(
    args: &PublishArgs,
    signer: &SigningKey,
    cache: &mut CacheOnDrop,
    report: &mut InvocationReport,
) -> Result<(), ()> {
    if cache.0.is_some() {
        return Ok(());
    }
    if let Some(dir) = &args.cache_dir {
        report.cache = Advisory::new("not-attempted", None);
        cache.0 = Some(
            Cache::open(
                dir,
                args.cache_size.bytes(),
                &cache_origin(
                    &args.endpoint,
                    args.tls_pins.as_deref().unwrap_or(&[]),
                    Some(signer.public_key()),
                ),
            )
            .map_err(|error| {
                report.fail(
                    Outcome::LocalError,
                    match &error {
                        // A marker mismatch can include file contents and endpoint
                        // URLs. Keep them out of both stderr and the JSON report.
                        granary_client::CacheError::Incompatible { .. } => "incompatible cache. \
                        If another GranaryFS process is starting here, try again. \
                        Use a matching cache or an empty folder. Keep the old cache \
                        for its saved minimum versions"
                            .into(),
                        granary_client::CacheError::Io { .. } => error.to_string(),
                    },
                );
            })?,
        );
    }
    Ok(())
}
#[derive(Debug, PartialEq, Eq)]
enum Preflight {
    Coordinator,
    Seam,
    Stop,
}
fn preflight(mode: PublishMode, status: &StatusResponse) -> Preflight {
    match (mode, status) {
        (PublishMode::Auto | PublishMode::Authority, StatusResponse::Observed(_))
        | (PublishMode::Auto, StatusResponse::Refused(StatusRefusal::UnknownVolume)) => {
            Preflight::Coordinator
        }
        (
            PublishMode::LegacyServer,
            StatusResponse::Refused(StatusRefusal::UnknownVolume | StatusRefusal::UnknownTarget),
        ) => Preflight::Seam,
        _ => Preflight::Stop,
    }
}
fn write_admission(
    args: &PublishArgs,
    configured: bool,
    authority: bool,
) -> Result<(), &'static str> {
    if configured && args.configuration.certificate.is_none() {
        return Err("authority-configured writes require --client-cert and --client-key");
    }
    if authority && args.configuration.context.is_none() {
        return Err("authority publication requires --credential-context");
    }
    Ok(())
}
fn stopped_status(report: &mut InvocationReport, status: &StatusResponse) {
    report.routing_evidence = Some(Identification::status(status));
    match status {
        StatusResponse::ServiceUnavailable(_) => {
            report.fail(
                Outcome::Pending,
                "authority unavailable; no submission started",
            );
            report.remedy("re-run the invocation");
        }
        StatusResponse::Internal => report.fail(
            Outcome::BackendError,
            "authority returned internal failure; no submission started",
        ),
        StatusResponse::Refused(StatusRefusal::UnknownTarget) => {
            report.fail(Outcome::Refused, "authority endpoint is unknown; verify endpoint or explicitly choose --publish-mode legacy-server");
            report.remedy("verify endpoint or choose --publish-mode legacy-server");
        }
        StatusResponse::Refused(StatusRefusal::NoLog) => {
            report.fail(
                Outcome::Refused,
                "served volume requires authority initialisation",
            );
            report.remedy("initialise the authority log");
        }
        _ => {
            report.fail(
                Outcome::Refused,
                "checked status refuses the selected publication route",
            );
            report.remedy("verify mode, volume and authority configuration");
        }
    }
}
/// Reports the authority error and the recovery advice allowed by its outcome.
fn authority_error(report: &mut InvocationReport, error: &AuthorityError) {
    match error {
        AuthorityError::Backend(_) => report.fail(
            Outcome::BackendError,
            "authority peer response failed validation",
        ),
        AuthorityError::AlternateCandidate(_) => {
            report.retention = Retention::Live;
            report.uncertain = true;
            report.alternate_candidate = true;
            report.fail(
                Outcome::Unresolved,
                "the authority replied with a different signed root for this publication, so ask the volume administrator to check the decision",
            );
        }
        AuthorityError::Elapsed => report.fail(
            Outcome::LocalError,
            "authority call deadline elapsed before submission",
        ),
        AuthorityError::Transport(error) => report.fail(
            Outcome::LocalError,
            with_handshake_remedy(
                "authority TLS or connection failed before submission".into(),
                error.is_handshake_refused(),
            ),
        ),
        AuthorityError::Request(_) => report.fail(
            Outcome::LocalError,
            "authority request configuration is invalid",
        ),
    }
}
/// Adds [`HANDSHAKE_REFUSED_REMEDY`] to a fixed phrase after a refused handshake.
fn with_handshake_remedy(mut phrase: String, handshake_refused: bool) -> String {
    if handshake_refused {
        phrase.push_str(". ");
        phrase.push_str(HANDSHAKE_REFUSED_REMEDY);
    }
    phrase
}
/// Says that another version is now the newest one of `volume`.
fn moved_on(volume: &VolumeName, newest: VolumeVersion) -> String {
    format!(
        "{} has moved on to seq={} id={}.",
        volume.as_str(),
        newest.seq,
        newest.id
    )
}
/// The refusal of a whole tree whose starting version is not the newest one.
/// The retry keeps the original selection because nothing was saved.
fn moved_before_saving(
    args: &PublishArgs,
    report: &mut InvocationReport,
    newest: Option<VolumeVersion>,
) {
    let (diagnostic, step) = match newest {
        Some(newest) => (
            format!("{} Nothing was published.", moved_on(&args.volume, newest)),
            format!(
                "Update your source from that version. Then run:\n  {}",
                args.next_source_command(&[START], "--expect-root")
            ),
        ),
        None => (
            format!(
                "{} has no version. Nothing was published.",
                args.volume.as_str()
            ),
            format!(
                "To publish its first version, run:\n  {}",
                args.next_source_command(&[START], "")
            ),
        ),
    };
    report.fail(Outcome::Refused, diagnostic);
    report.next_step = Some(step);
}

/// Gives a first-version retry when a finished record cannot authorize an empty head.
fn first_version_after_completion(args: &PublishArgs) -> String {
    format!(
        "Run this command only if this is the server where you want to create the first version and you accept that a publication you gave up earlier may still land:\n  {}",
        args.next_source_command(&[SELECTION, START], "--new --expect-root none")
    )
}

/// Adds the diagnosis and next commands to an overtaken publication's report.
fn report_overtaken(
    args: &PublishArgs,
    report: &mut InvocationReport,
    handle: &PublicationHandle,
    newest: Option<VolumeVersion>,
) {
    let id = hex(&handle.publication_id);
    report.diagnostic = Some(match newest {
        Some(newest) => {
            let moved = moved_on(&handle.volume, newest);
            if report.outcome == Outcome::Refused {
                format!("{moved} This publication was not published.")
            } else {
                format!("{moved} An earlier attempt may have landed or may still land.")
            }
        }
        None => RecoveryError::ParentChanged(None).to_string(),
    });
    if report.outcome == Outcome::Refused {
        if newest.is_none() {
            report.remedy("give up the saved publication, then publish again");
        }
        report.next_step = Some(abandon_then_publish(
            args,
            &id,
            "To give it up, run",
            newest.is_some(),
        ));
    } else {
        report.next_step = Some(saved_commands(args, &id));
    }
}

/// Gives the commands that give up a saved publication and then publish the source.
fn abandon_then_publish(args: &PublishArgs, id: &str, advice: &str, newer_version: bool) -> String {
    let (publish, expect_root) = if newer_version {
        (
            "Then update your source from that version and run",
            "--expect-root",
        )
    } else {
        ("Then publish your source", "")
    };
    format!(
        "{advice}:\n  {}\n\
         {ABANDON_CONSENT_NOTE}\n\
         {publish}{}:\n  {}\n\
         {NEW_AFTER_ABANDON_NOTE}",
        args.abandon_command(id),
        source_folder_hint(args),
        args.next_source_command(&[SELECTION, START], expect_root)
    )
}

/// The next commands for the saved publication `id`: one that checks and
/// finishes it, and one that gives it up.
fn saved_commands(args: &PublishArgs, id: &str) -> String {
    format!(
        "To check it, and finish it if that is possible, run:\n  {}\n\
         Only if you want to give it up, run:\n  {}\n\
         {ABANDON_CONSENT_NOTE}",
        args.recover_command(id),
        args.abandon_command(id)
    )
}

/// Prints the publishing facade's one notice before it waits.
fn announce_upload_wait() {
    crate::terminal::write_line(format_args!(
        "gran publish: waiting for the server to accept more uploads"
    ));
}

/// Reports an upload stop and gives the command that can continue.
fn report_upload_retry_exhausted(
    args: &PublishArgs,
    report: &mut InvocationReport,
    elapsed: std::time::Duration,
) {
    report.fail(
        Outcome::BackendError,
        format!(
            "the server limits uploads, and the next attempt would come after at least {} minutes without progress (now {:.1}s); no version was published by this attempt",
            granary_client::UPLOAD_PROGRESS_BUDGET.as_secs() / 60,
            elapsed.as_secs_f64()
        ),
    );
    report_publication_retry(args, report);
}

/// Shows how to retry the source command or continue a retained publication.
fn report_publication_retry(args: &PublishArgs, report: &mut InvocationReport) {
    let command = if report.retention == Retention::Live
        && let Some(id) = report.publication_id
    {
        report.remedy("recover the saved publication");
        args.recover_command(&hex(&id))
    } else {
        report.remedy("run the same publication command again");
        args.next_source_command(&[], "")
    };
    report.next_step = Some(format!("To continue, run:\n  {command}"));
}

/// Reports the saved publication's outcome and available next steps.
fn apply_result(args: &PublishArgs, report: &mut InvocationReport, result: PublicationResult) {
    #[cfg(feature = "publish-restart-tests")]
    {
        report.restart_record.clone_from(&result.restart_record);
    }
    report.publication_id = Some(result.handle.publication_id);
    report.retention = Retention::Live;
    report.uncertain = result.uncertain;
    report.response = result.response.as_ref().map(Identification::response);
    let lost = result
        .lost_object
        .map(|id| PublishError::LocalObjectChanged { id }.to_string());
    report.diagnostic = lost.or_else(|| result.diagnostic.map(|message| match message.as_str() {
        "candidate capacity exhausted" | "probe unresolved" | "probe interrupted; explicit recovery required"
        | "probe unresolved; explicit recovery required" | "loaded rebase; explicit recovery required"
        | "unresolved retired candidate is not at target" | "stale retry release was not proven"
        | "open entry under foreign occupancy: possible wedge, repaired out of band" => message,
        "the authority replied with a different signed root, and the numbered store proves this publication did not land" => {
            report.alternate_candidate = true;
            message
        }
        _ => "publication work stopped; inspect checked response and explicitly recover retained content".into(),
    }));
    report.outcome = match result.outcome {
        PublicationOutcome::Landed(done) => {
            report.completion = Some(Winner::authority(&done));
            Outcome::Landed
        }
        PublicationOutcome::Pending => Outcome::Pending,
        PublicationOutcome::Refused => Outcome::Refused,
        PublicationOutcome::Unresolved | PublicationOutcome::Exhausted => Outcome::Unresolved,
        PublicationOutcome::BackendError => Outcome::BackendError,
    };
    if let Some(Overtaken { newest }) = result.overtaken_by {
        report_overtaken(args, report, &result.handle, newest);
    } else if report.outcome != Outcome::Landed && !report.alternate_candidate {
        report.remedy("continue or explicitly recover the retained publication; abandonment stops local recovery but cannot repair a wedged volume");
        report.next_step = Some(saved_commands(args, &hex(&result.handle.publication_id)));
    }
}
/// Reports the coordinator's error with the retention and landing doubt it implies.
fn recovery_error(report: &mut InvocationReport, args: &PublishArgs, error: &RecoveryError) {
    match error {
        RecoveryError::ParentChanged(newest) => {
            moved_before_saving(args, report, *newest);
        }
        RecoveryError::Bootstrap(s) => stopped_status(report, s),
        RecoveryError::Authority(e) => authority_error(report, e),
        RecoveryError::Journal(e) => {
            selected_store_error(report, args, e);
            // Mount state is checked before the new record is saved, and
            // before any upload or publication POST. Status reads may precede it.
            if !matches!(
                e.kind,
                PublicationStoreErrorKind::LocalWork(_) | PublicationStoreErrorKind::MountStateIo
            ) {
                report.retention = Retention::Unknown;
                report.uncertain = true;
            }
        }
        RecoveryError::Preparation(e) => direct_error(report, args, e, false),
        RecoveryError::RemoteIntegrity(rule) => report.fail(
            Outcome::BackendError,
            format!("remote publication history failed verification: {rule}"),
        ),
        RecoveryError::LandingConflict(seq) => report.fail(
            Outcome::Refused,
            format!("the store has a conflicting root at version {seq}"),
        ),
        RecoveryError::MissingHeadSigner(missing) => {
            report_missing_signer(report, *missing, "verify the newest version", Outcome::Unresolved);
        }
        RecoveryError::UntrustedHead(seq, _, missing) => {
            report_missing_signer(report, *missing, &format!("verify version {seq}"), Outcome::Refused);
        }
        RecoveryError::Remote(e) => report.fail(
            Outcome::BackendError,
            with_handshake_remedy(
                "remote verification evidence is unusable".into(),
                is_handshake_refused(e),
            ),
        ),
        RecoveryError::Record(e) => report.fail(
            Outcome::LocalError,
            format!(
                "publication could not be prepared or persisted: {}",
                record_kind(e)
            ),
        ),
        RecoveryError::Entropy(_) => report.fail(
            Outcome::LocalError,
            "publication could not be prepared or persisted: no cryptographic randomness was available",
        ),
        RecoveryError::Invalid(rule) => report.fail(
            Outcome::LocalError,
            format!("publication could not be prepared or persisted: invalid state: {rule}"),
        ),
        RecoveryError::Refused(rule) => report.fail(Outcome::Refused, *rule),
    }
}
/// A retained-record failure, rendered without the decode detail: every
/// other arm's own text is a fixed phrase or a static rule.
fn record_kind(error: &granary_core::retained_submission::Error) -> String {
    use granary_core::retained_submission::Error;
    match error {
        Error::Decode(_) => "retained submission could not be decoded".into(),
        other => other.to_string(),
    }
}
/// A remote-store failure named by kind only. The backend's own text can
/// carry an endpoint, a key or server-supplied bytes, so it is never
/// rendered. A call that carries a status names the call and the number;
/// every other variant is its [`RootStoreError::kind`] label, except the
/// `PeerRefused`, `HandshakeRefused`, `Transport` and `Backend`, which use the fixed phrase
/// "backend error".
///
/// The server keeps the labels it logs and this diagnostic reuses them, so
/// one vocabulary names a store failure on both sides.
fn remote_kind(error: &RootStoreError) -> String {
    match error {
        RootStoreError::Unavailable { operation, status }
        | RootStoreError::UnexpectedStatus {
            operation, status, ..
        } => format!("{operation}: status {status}"),
        RootStoreError::Elapsed { operation, after } => {
            format!("{operation}: no answer within {}s", after.as_secs())
        }
        RootStoreError::PeerRefused(_)
        | RootStoreError::HandshakeRefused(_)
        | RootStoreError::Transport { .. }
        | RootStoreError::Backend(_) => "backend error".into(),
        other => other.kind().into(),
    }
}

const fn is_handshake_refused(error: &RootStoreError) -> bool {
    matches!(error, RootStoreError::HandshakeRefused(_))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FinishedDecision {
    Repeat,
    Publish,
    Refuse,
}

/// Checks whether the expected original parent still describes the completed tree.
fn matches_finished_parent(replace: Replace, initial: &RootDoc, completed: &RootDoc) -> bool {
    replace == Replace::Expected(initial.parent)
        && completed.parent == initial.parent
        && completed.manifest_root == initial.manifest_root
}

/// Chooses whether to repeat a completion or publish on a verified newest version.
fn finished_decision(
    replace: Replace,
    unchanged: bool,
    repeat_on_original_parent: bool,
    completion: VolumeVersion,
    newest: Option<VolumeVersion>,
    same_source: bool,
) -> FinishedDecision {
    if unchanged && (replace == Replace::Unstated || repeat_on_original_parent) {
        return FinishedDecision::Repeat;
    }
    let Some(newest) = newest else {
        return FinishedDecision::Refuse;
    };
    if replace == Replace::Newest
        || replace == Replace::Expected(Some(newest.id))
        || (replace == Replace::Unstated && newest == completion && same_source)
    {
        if unchanged && newest == completion {
            FinishedDecision::Repeat
        } else {
            FinishedDecision::Publish
        }
    } else {
        FinishedDecision::Refuse
    }
}

/// Checks whether the captured tree repeats or may replace the saved publication.
#[expect(
    clippy::too_many_arguments,
    reason = "compares the captured tree with the verified record and the current scope and signer"
)]
fn compare_finished_tree(
    args: &PublishArgs,
    report: &mut InvocationReport,
    record: &Submission,
    done: &Completion,
    from_chain: bool,
    trust: &TrustedKeys,
    signer: &SigningKey,
    scope: &Scope,
    newest: VolumeVersion,
    source: HarvestedSource,
) -> Result<bool, ()> {
    let completion = VolumeVersion {
        seq: done.seq,
        id: done.id,
    };
    let checked = if from_chain {
        decode_root(&done.root).map_err(|_| CompletionError::Invalid)
    } else {
        verify_completion(done, &args.volume, trust)
    };
    let completed = match checked {
        Ok(completed) => completed,
        Err(CompletionError::Untrusted) => {
            if args.replace == Replace::Newest || args.replace == Replace::Expected(Some(newest.id))
            {
                return Ok(true);
            }
            refuse_finished_replacement(
                args,
                report,
                Some(CompletionError::Untrusted.diagnostic()),
                done.id,
                newest,
            );
            return Err(());
        }
        Err(CompletionError::Invalid) => {
            report.fail(Outcome::Refused, CompletionError::Invalid.diagnostic());
            return Err(());
        }
    };
    let initial = decode_root(&record.frozen.initial_root).map_err(|_| unusable_store(report))?;
    let candidate = record
        .completion_candidate()
        .and_then(|candidate| decode_root(&candidate.root).ok())
        .ok_or_else(|| unusable_store(report))?;
    let mismatch = scope_mismatch(&record.scope, scope).or_else(|| {
        if initial.sigs.len() > 1 || candidate.sigs.len() > 1 {
            Some("automatic replacement requires the current signing key to be the sole signer of both saved roots")
        } else if !has_single_signer(&initial, signer) || !has_single_signer(&candidate, signer) {
            Some("the signing key differs from the saved publication")
        } else if record.frozen.source_directory.is_none()
            || record.frozen.source_directory != source.directory
        {
            Some("the source changed and the store cannot verify the same folder")
        } else if initial.manifest_root != completed.manifest_root {
            Some("the saved publication's original and finished trees differ")
        } else {
            None
        }
    });
    match finished_decision(
        args.replace,
        completed.manifest_root == source.manifest,
        matches_finished_parent(args.replace, &initial, &completed),
        completion,
        Some(newest),
        mismatch.is_none(),
    ) {
        FinishedDecision::Repeat => Ok(false),
        FinishedDecision::Publish => Ok(true),
        FinishedDecision::Refuse => {
            let reason = match args.replace {
                Replace::Unstated => mismatch,
                _ => Some("the version in --expect-root does not permit this publication"),
            };
            refuse_finished_replacement(
                args,
                report,
                if newest == completion { reason } else { None },
                done.id,
                newest,
            );
            Err(())
        }
    }
}

/// Describes a changed server address or credential context without printing
/// its value. The journal refuses a TLS pin mismatch for the selected record
/// before the source comparison.
fn scope_mismatch(saved: &Scope, current: &Scope) -> Option<&'static str> {
    if saved.authority_base != current.authority_base {
        Some("the server address differs from the saved publication")
    } else if saved.credential_context != current.credential_context {
        Some("the credential context differs from the saved publication")
    } else {
        None
    }
}

/// Checks the signer named by a root with exactly one signature.
fn has_single_signer(root: &RootDoc, signer: &SigningKey) -> bool {
    matches!(root.sigs.as_slice(), [signature] if signature.key_id == signer.key_id())
}

/// Refuses replacement and fills in the expected root only for this store's saved landing.
fn refuse_finished_replacement(
    args: &PublishArgs,
    report: &mut InvocationReport,
    reason: Option<&str>,
    saved_id: GrainId,
    newest: VolumeVersion,
) {
    let (reason, expect) = if newest.id == saved_id {
        (
            reason
                .unwrap_or("the saved publication cannot be replaced")
                .to_owned(),
            expected_root_option(newest, true),
        )
    } else {
        let moved = moved_on(&args.volume, newest);
        let diagnostic = if let Some(reason) = reason {
            format!("{reason}. {moved}")
        } else {
            moved
        };
        (diagnostic, expected_root_option(newest, false))
    };
    report.fail(Outcome::Refused, reason);
    report.next_step = Some(format!(
        "Nothing was published. If your source was made from the newest version, run:\n  {}",
        args.next_source_command(&[START], &expect)
    ));
}

/// Supplies the expected root only when a store completion matches the verified head.
fn expected_root_option(newest: VolumeVersion, finished_here: bool) -> String {
    if finished_here {
        format!("--expect-root {}", newest.id)
    } else {
        "--expect-root".into()
    }
}

/// Captures the source manifest and its content into the locked store.
fn harvest_source(
    args: &PublishArgs,
    store: &Store,
    protected: &[FileIdentity],
    report: &mut InvocationReport,
) -> Result<HarvestedSource, ()> {
    harvest_source_directory(&args.source, store, protected)
        .map_err(|error| direct_error(report, args, &PublishError::Harvest(error), false))
}

/// Routes a server publication and keeps its checked parent through any fallback.
#[expect(
    clippy::too_many_arguments,
    reason = "dispatch borrows the transport, store and source inputs from the invocation"
)]
async fn server<T: AuthorityTransport, S: HeadRead>(
    args: &PublishArgs,
    euid: u32,
    remote: &T,
    store: &mut Store,
    signer: &SigningKey,
    protected: &[FileIdentity],
    scope: Option<Scope>,
    retained: Option<Submission>,
    status: Option<StatusResponse>,
    start: S,
    cache: &mut CacheOnDrop,
    report: &mut InvocationReport,
) {
    let resuming = retained.is_some() && args.selection != Selection::New;
    let Some((start, unknown_volume)) = server_preflight(
        args, euid, remote, store, signer, protected, status, start, cache, report, resuming,
    )
    .await
    else {
        return;
    };
    if let Err(error) = write_admission(args, true, false) {
        report.fail(Outcome::LocalError, error);
        return;
    }
    let Some(scope) = scope else {
        server_without_scope(
            args,
            euid,
            remote,
            store,
            signer,
            protected,
            start,
            cache,
            report,
            resuming,
            unknown_volume,
        )
        .await;
        return;
    };
    server_with_scope(
        args,
        euid,
        remote,
        store,
        signer,
        protected,
        scope,
        retained,
        start,
        cache,
        report,
        resuming,
        unknown_volume,
    )
    .await;
}

/// Selects and drives an authority publication under the admitted scope.
#[expect(
    clippy::too_many_arguments,
    reason = "the coordinator and its route fallback share the admitted invocation inputs"
)]
async fn server_with_scope<T: AuthorityTransport, S: HeadRead>(
    args: &PublishArgs,
    euid: u32,
    remote: &T,
    store: &mut Store,
    signer: &SigningKey,
    protected: &[FileIdentity],
    scope: Scope,
    retained: Option<Submission>,
    start: S,
    cache: &mut CacheOnDrop,
    report: &mut InvocationReport,
    resuming: bool,
    unknown_volume: bool,
) {
    if let Err(error) = write_admission(args, true, true) {
        report.fail(Outcome::LocalError, error);
        return;
    }
    let trust = match args.configuration.publishers.build(*signer.public_key()) {
        Ok(t) => t,
        Err(e) => {
            report.fail(Outcome::LocalError, e.to_string());
            return;
        }
    };
    report.route = Some(Route::Authority);
    let Some(source) = select_authority_source(
        args,
        euid,
        remote,
        store,
        protected,
        &trust,
        signer,
        &scope,
        retained.as_ref(),
        start,
        report,
    )
    .await
    else {
        return;
    };
    if open_cache(args, signer, cache, report).is_err() {
        return;
    }
    let saved_completion = retained.as_ref().and_then(|record| match &record.phase {
        Phase::Complete(done) => Some(done.id),
        _ => None,
    });
    let Some(result) = drive_authority(
        args, euid, remote, store, signer, &trust, &scope, retained, &source, report,
    )
    .await
    else {
        return;
    };
    if let Err(RecoveryError::Bootstrap(status)) = &result
        && bootstrap_seam(args.mode, resuming, unknown_volume, status)
    {
        if let Err(error) = write_admission(
            args,
            status.authority_configuration() == AuthorityConfiguration::Configured,
            false,
        ) {
            report.fail(Outcome::LocalError, error);
            return;
        }
        seam(
            args,
            euid,
            remote,
            store,
            signer,
            protected,
            cache,
            report,
            status,
            ready(Ok(match source {
                AuthoritySource::Publish { parent, .. } => parent,
                AuthoritySource::Saved { .. } => None,
            })),
        )
        .await;
        return;
    }
    report_authority_result(
        args,
        remote,
        PublicationKeys {
            signer,
            trust: &trust,
        },
        cache,
        report,
        result,
        source,
        saved_completion,
    )
    .await;
}

/// Checks the route for fresh work, or dispatches directly if the server permits fallback.
#[expect(
    clippy::too_many_arguments,
    reason = "the direct route uses the same checked invocation inputs"
)]
async fn server_preflight<T: AuthorityTransport, S: HeadRead>(
    args: &PublishArgs,
    euid: u32,
    remote: &T,
    store: &mut Store,
    signer: &SigningKey,
    protected: &[FileIdentity],
    status: Option<StatusResponse>,
    start: S,
    cache: &mut CacheOnDrop,
    report: &mut InvocationReport,
    resuming: bool,
) -> Option<(S, bool)> {
    let mut preflight_unknown_volume = false;
    if !resuming {
        let status = match status {
            Some(s) => s,
            None => match remote.status_once(args.volume.as_str()).await {
                Ok(s) => s,
                Err(e) => {
                    authority_error(report, &e);
                    return None;
                }
            },
        };
        report.routing_evidence = Some(Identification::status(&status));
        preflight_unknown_volume = matches!(
            status,
            StatusResponse::Refused(StatusRefusal::UnknownVolume)
        );
        match preflight(args.mode, &status) {
            Preflight::Stop => {
                stopped_status(report, &status);
                return None;
            }
            Preflight::Seam => {
                if let Err(error) = write_admission(
                    args,
                    status.authority_configuration() == AuthorityConfiguration::Configured,
                    false,
                ) {
                    report.fail(Outcome::LocalError, error);
                    return None;
                }
                seam(
                    args,
                    euid,
                    remote,
                    store,
                    signer,
                    protected,
                    cache,
                    report,
                    &status,
                    head_version_only(start),
                )
                .await;
                return None;
            }
            Preflight::Coordinator => {}
        }
    }
    Some((start, preflight_unknown_volume))
}

/// Allows fallback without a credential context only through checked auto routing.
#[expect(
    clippy::too_many_arguments,
    reason = "the direct route uses the same checked invocation inputs"
)]
async fn server_without_scope<T: AuthorityTransport, S: HeadRead>(
    args: &PublishArgs,
    euid: u32,
    remote: &T,
    store: &mut Store,
    signer: &SigningKey,
    protected: &[FileIdentity],
    start: S,
    cache: &mut CacheOnDrop,
    report: &mut InvocationReport,
    resuming: bool,
    preflight_unknown_volume: bool,
) {
    if args.mode == PublishMode::Auto {
        // invoke has already checked direct selection under this Store lock.
        // Only an unserved volume reaches the seam. Either way the
        // preflight's connection is closed before the next request.
        let start = if preflight_unknown_volume {
            if let Err(e) = args.configuration.publishers.require_authority() {
                report.fail(Outcome::LocalError, e.to_string());
                return;
            }
            let Ok(start) = head_before_source(args, head_version_only(start), report).await else {
                return;
            };
            start
        } else {
            drop(start);
            None
        };
        match bootstrap_publication(remote, &args.volume).await {
            Err(RecoveryError::Bootstrap(status))
                if bootstrap_seam(args.mode, resuming, preflight_unknown_volume, &status) =>
            {
                seam(
                    args,
                    euid,
                    remote,
                    store,
                    signer,
                    protected,
                    cache,
                    report,
                    &status,
                    ready(Ok(start)),
                )
                .await;
            }
            Err(error) => recovery_error(report, args, &error),
            Ok(_) => report.fail(
                Outcome::LocalError,
                "authority publication requires --credential-context",
            ),
        }
    } else {
        report.fail(
            Outcome::LocalError,
            "authority publication requires --credential-context",
        );
    }
}

/// The signing key and the trusted publisher keys for this invocation.
struct PublicationKeys<'a> {
    signer: &'a SigningKey,
    trust: &'a TrustedKeys,
}

enum AuthoritySource {
    Publish {
        parent: Option<VolumeVersion>,
        source: HarvestedSource,
    },
    Saved {
        unchanged: bool,
        redisplay: bool,
        stored_root: Option<Vec<u8>>,
    },
}

/// Selects a saved operation or captures a tree on the checked newest version.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "selection keeps the saved identity, chain evidence and source admission in order"
)]
async fn select_authority_source<S: HeadRead>(
    args: &PublishArgs,
    euid: u32,
    remote: &impl RootStore,
    store: &mut Store,
    protected: &[FileIdentity],
    trust: &TrustedKeys,
    signer: &SigningKey,
    scope: &Scope,
    retained: Option<&Submission>,
    start: S,
    report: &mut InvocationReport,
) -> Option<AuthoritySource> {
    if let Some(record) = retained.filter(|_| args.selection != Selection::New) {
        let start = async {
            match start.await {
                Err(HeadReadError::Read(error)) if unreadable_head(&error) => {
                    read_head_verified(remote, &args.volume, Ok(trust)).await
                }
                result => result,
            }
        };
        if let Phase::Complete(done) = &record.phase
            && args.selection == Selection::Ordinary
            && args.source.as_os_str() != "-"
        {
            // Borrow the lazy read so the source check does not store it in its own future.
            let head = read_head_before_source(args, std::pin::pin!(start), report, Some(trust))
                .await
                .ok()?;
            let newest = head.as_ref().map(|(version, _)| *version);
            let at_completion = head.as_ref().filter(|(version, _)| version.seq == done.seq);
            let replacing_newer = newest.is_some_and(|version| {
                version.seq > done.seq
                    && (args.replace == Replace::Newest
                        || args.replace == Replace::Expected(Some(version.id)))
            });
            let stored = if (done.receipt.is_none() && !replacing_newer)
                || at_completion.is_some_and(|(version, _)| version.id != done.id)
            {
                verify_saved_completion(remote, record, done, at_completion, trust, args, report)
                    .await
                    .ok()?
            } else {
                None
            };
            let compared = stored.as_ref().unwrap_or(done);
            let Some(newest) = newest.filter(|head| {
                head.seq > done.seq || (head.seq == done.seq && head.id == compared.id)
            }) else {
                report.fail(
                    Outcome::Refused,
                    "the server does not show the saved publication or a later version",
                );
                if newest.is_none() {
                    report.next_step = Some(first_version_after_completion(args));
                }
                return None;
            };
            let source = harvest_source(args, store, protected, report).ok()?;
            let publish = compare_finished_tree(
                args,
                report,
                record,
                compared,
                stored.is_some(),
                trust,
                signer,
                scope,
                newest,
                source,
            );
            if publish.is_err() && newest.id != compared.id && report.next_step.is_some() {
                check_changed_scope(args, euid, store, scope, newest, report).ok()?;
            }
            let publish = publish.ok()?;
            #[cfg(test)]
            tests::after_finished_comparison();
            return Some(if publish {
                AuthoritySource::Publish {
                    parent: Some(newest),
                    source,
                }
            } else {
                AuthoritySource::Saved {
                    unchanged: true,
                    redisplay: true,
                    stored_root: stored.map(|done| done.root),
                }
            });
        }
        let stored_root = if let Phase::Complete(done) = &record.phase {
            select_saved_completion(args, remote, record, done, trust, start, report)
                .await
                .ok()?
        } else {
            None
        };
        return Some(AuthoritySource::Saved {
            unchanged: false,
            redisplay: record.is_complete(),
            stored_root,
        });
    }
    let finished_trust = retained
        .filter(|record| record.is_complete())
        .map(|_| trust);
    let head = read_head_before_source(args, start, report, finished_trust)
        .await
        .ok()?;
    let parent = head.as_ref().map(|(version, _)| *version);
    let finished_here = match parent {
        Some(newest)
            if retained.is_some_and(
                |record| matches!(&record.phase, Phase::Complete(done) if done.id == newest.id),
            ) =>
        {
            true
        }
        Some(newest)
            if args.replace != Replace::Newest
                && args.replace != Replace::Expected(Some(newest.id)) =>
        {
            check_changed_scope(args, euid, store, scope, newest, report).ok()?
        }
        _ => false,
    };
    check_parent(args, report, parent, finished_here).ok()?;
    let source = harvest_source(args, store, protected, report).ok()?;
    Some(AuthoritySource::Publish { parent, source })
}

/// Verifies a saved-only completion and checks any explicit expected root.
async fn select_saved_completion(
    args: &PublishArgs,
    remote: &impl RootStore,
    record: &Submission,
    done: &Completion,
    trust: &TrustedKeys,
    start: impl HeadRead,
    report: &mut InvocationReport,
) -> Result<Option<Vec<u8>>, ()> {
    let explicit = matches!(args.replace, Replace::Expected(_));
    let repeat_on_original_parent = if explicit {
        let initial =
            decode_root(&record.frozen.initial_root).map_err(|_| unusable_store(report))?;
        let completed = decode_root(&done.root).map_err(|_| unusable_store(report))?;
        matches_finished_parent(args.replace, &initial, &completed)
    } else {
        false
    };
    let mut completion = VolumeVersion {
        seq: done.seq,
        id: done.id,
    };
    let head = if explicit
        && finished_decision(
            args.replace,
            true,
            repeat_on_original_parent,
            completion,
            None,
            false,
        ) != FinishedDecision::Repeat
    {
        match start.await {
            Ok(head) => head,
            Err(HeadReadError::Read(error)) if unreadable_head(&error) => {
                report_unavailable_expected_root(args, report, &error);
                return Err(());
            }
            Err(HeadReadError::Read(PublishError::UnknownSigner { .. })) => {
                report.fail(Outcome::Refused, UNTRUSTED_HEAD);
                report.next_step = inspect_finished_head(args, trust);
                return Err(());
            }
            Err(HeadReadError::Read(error)) => {
                direct_error(report, args, &error, false);
                report.next_step = inspect_finished_head(args, trust);
                return Err(());
            }
            Err(HeadReadError::Keys(error)) => {
                report.fail(Outcome::LocalError, error.to_string());
                return Err(());
            }
        }
    } else {
        drop(start);
        None
    };
    let at_completion = head.as_ref().filter(|(version, _)| version.seq == done.seq);
    let stored =
        verify_saved_completion(remote, record, done, at_completion, trust, args, report).await?;
    if let Some(stored) = &stored {
        completion.id = stored.id;
    }
    let newest = head.as_ref().map(|(version, _)| *version);
    if explicit
        && finished_decision(
            args.replace,
            true,
            repeat_on_original_parent,
            completion,
            newest,
            false,
        ) != FinishedDecision::Repeat
    {
        report.fail(
            Outcome::Refused,
            "the version in --expect-root does not permit reporting the saved publication",
        );
        report.next_step = inspect_finished_head(args, trust);
        return Err(());
    }
    Ok(stored.map(|done| done.root))
}

/// Checks whether this scope finished the verified head and explains a foreign-scope refusal.
fn check_changed_scope(
    args: &PublishArgs,
    euid: u32,
    store: &mut Store,
    scope: &Scope,
    newest: VolumeVersion,
    report: &mut InvocationReport,
) -> Result<bool, ()> {
    let saved = store
        .observe_completion_scope(euid, &args.volume, newest.id)
        .map_err(|error| selected_store_error(report, args, &error))?;
    if let Some(reason) = saved
        .as_ref()
        .and_then(|saved| scope_mismatch(saved, scope))
    {
        refuse_finished_replacement(args, report, Some(reason), newest.id, newest);
        return Err(());
    }
    Ok(saved.is_some())
}

/// Opens the guarded journal and drives the selected authority publication.
#[expect(
    clippy::too_many_arguments,
    reason = "journal admission and coordination use the same store, scope and keys"
)]
async fn drive_authority<T: AuthorityTransport>(
    args: &PublishArgs,
    euid: u32,
    remote: &T,
    store: &mut Store,
    signer: &SigningKey,
    trust: &TrustedKeys,
    scope: &Scope,
    retained: Option<Submission>,
    source: &AuthoritySource,
    report: &mut InvocationReport,
) -> Option<Result<PublicationResult, RecoveryError>> {
    let mut journal = match store.publications(euid) {
        Ok(journal) => journal,
        Err(error) => {
            selected_store_error(report, args, &error);
            return None;
        }
    };
    let mut secure = OsSecureRandom::new();
    let mut delay = RecoveryBackoff {
        rng: granary_core::rng::ProcessRng::new(),
    };
    let result = coordinate_authority(
        args,
        RecoveryParts {
            transport: remote,
            journal: &mut journal,
            publisher_keys: trust,
            signer,
            secure: &mut secure,
            clock: &WallClock,
            delay: &mut delay,
        },
        scope.clone(),
        retained,
        source,
    )
    .await;
    if report.publication_id.is_none()
        && matches!(
            result,
            Err(RecoveryError::Authority(
                AuthorityError::AlternateCandidate(_)
            ))
        )
        && let Ok(Some(saved)) = journal.observe(scope, &args.volume)
    {
        report.publication_id = Some(saved.publication_id);
    }
    drop(journal);
    if let Err(RecoveryError::ParentChanged(Some(newest))) = &result {
        check_changed_scope(args, euid, store, scope, *newest, report).ok()?;
    }
    Some(result)
}

/// Drives the selected record or starts a new one on the checked parent.
async fn coordinate_authority<T: AuthorityTransport>(
    args: &PublishArgs,
    p: RecoveryParts<'_, T, PublicationStore<'_>>,
    scope: Scope,
    retained: Option<Submission>,
    selection: &AuthoritySource,
) -> Result<PublicationResult, RecoveryError> {
    let AuthoritySource::Publish { parent, source } = selection else {
        let record = retained.ok_or(RecoveryError::Invalid("no selected publication"))?;
        let handle = PublicationHandle {
            scope: record.scope.clone(),
            volume: record.volume.clone(),
            publication_id: record.publication_id,
        };
        if let Phase::Complete(done) = &record.phase {
            // A resume load can advance the generation even for a completed record.
            let result = PublicationResult::new(
                handle,
                PublicationOutcome::Landed(done.clone()),
                None,
                false,
                None,
            );
            #[cfg(feature = "publish-restart-tests")]
            let result = PublicationResult {
                restart_record: Some(record),
                ..result
            };
            return Ok(result);
        }
        let intent = if matches!(args.selection, Selection::Recover(_)) {
            RecoveryIntent::ExplicitRecovery
        } else {
            RecoveryIntent::Continue
        };
        return resume_publication(p, &handle, intent).await;
    };
    let parent = parent.map(|version| version.id);
    if args.selection == Selection::New {
        let mut journal = NewJournal {
            store: p.journal,
            scope: &scope,
            volume: &args.volume,
        };
        begin_harvested_publication_on_parent(
            RecoveryParts {
                transport: p.transport,
                journal: &mut journal,
                publisher_keys: p.publisher_keys,
                signer: p.signer,
                secure: p.secure,
                clock: p.clock,
                delay: p.delay,
            },
            scope.clone(),
            args.volume.clone(),
            *source,
            Policy::default(),
            parent,
            HarvestedPublicationStart::New,
        )
        .await
    } else {
        begin_harvested_publication_on_parent(
            p,
            scope,
            args.volume.clone(),
            *source,
            Policy::default(),
            parent,
            if retained.is_some_and(|record| record.is_complete()) {
                HarvestedPublicationStart::ReplaceCompletion
            } else {
                HarvestedPublicationStart::New
            },
        )
        .await
    }
}

/// Reports the authority result and repairs verified completions, skipping hint writes on redisplay.
#[expect(
    clippy::too_many_arguments,
    reason = "repair uses the remote, trusted keys, cache and invocation report"
)]
async fn report_authority_result<T: AuthorityTransport>(
    args: &PublishArgs,
    remote: &T,
    keys: PublicationKeys<'_>,
    cache: &mut CacheOnDrop,
    report: &mut InvocationReport,
    result: Result<PublicationResult, RecoveryError>,
    source: AuthoritySource,
    saved_completion: Option<GrainId>,
) {
    let trust = keys.trust;
    let (published, unchanged, redisplay, stored_root) = match source {
        AuthoritySource::Publish { .. } => (true, false, false, None),
        AuthoritySource::Saved {
            unchanged,
            redisplay,
            stored_root,
        } => (false, unchanged, redisplay, stored_root),
    };
    match result {
        Ok(mut result) => {
            let stored_root = stored_root.or_else(|| result.stored_root.take());
            let from_chain = stored_root.is_some();
            let completion = if let PublicationOutcome::Landed(done) = &mut result.outcome {
                if let Some(root) = stored_root {
                    done.id = GrainId::of(&root);
                    done.root = root;
                }
                Some(done.clone())
            } else {
                None
            };
            apply_result(args, report, result);
            if let Some(done) = completion {
                if let Some(winner) = &mut report.completion {
                    winner.signers = crate::publication_report::verified_signers(&done.root, trust);
                }
                let saved_copy = redisplay && done.receipt.is_none() && !from_chain;
                let verified = if saved_copy {
                    if cache.0.is_some() {
                        report.cache = Advisory::new(
                            "skipped",
                            Some("the saved copy was not compared with the store"),
                        );
                    }
                    report.hint =
                        Advisory::new("not-attempted", Some("redisplaying a saved completion"));
                    true
                } else {
                    repair(
                        (!redisplay).then_some(remote),
                        cache.0.as_mut(),
                        &args.volume,
                        keys,
                        from_chain,
                        &done,
                        report,
                    )
                    .await
                };
                if published {
                    report.source_result = Some("published");
                } else {
                    report.source_result = Some(if unchanged { "unchanged" } else { "not-read" });
                }
                if !published && verified {
                    note_saved_source(args, report, unchanged, saved_copy);
                }
            }
        }
        Err(RecoveryError::ParentChanged(newest)) if published => {
            if let (Some(saved_id), Some(newest)) = (saved_completion, newest) {
                refuse_finished_replacement(args, report, None, saved_id, newest);
            } else {
                moved_before_saving(args, report, newest);
                if saved_completion.is_some() {
                    report.next_step = Some(first_version_after_completion(args));
                }
            }
        }
        Err(error @ RecoveryError::MissingHeadSigner(_)) => {
            recovery_error(report, args, &error);
            report.next_step = inspect_finished_head(args, trust);
        }
        Err(error) => recovery_error(report, args, &error),
    }
    if let (true, Some(id)) = (report.alternate_candidate, report.publication_id) {
        let advice = if report.uncertain {
            "After the volume administrator checks the decision, give up this local publication only if you accept that it may have landed or may still land"
        } else {
            "The volume has a newer version. To give up this local publication, run"
        };
        let recovery = abandon_then_publish(args, &hex(&id), advice, !report.uncertain);
        if let Some(step) = &mut report.next_step {
            step.push('\n');
            step.push_str(&recovery);
        } else {
            report.next_step = Some(recovery);
        }
    }
}
/// Checks whether bootstrap may fall back to direct publication.
fn bootstrap_seam(
    mode: PublishMode,
    resuming: bool,
    preflight_unknown_volume: bool,
    status: &StatusResponse,
) -> bool {
    mode == PublishMode::Auto
        && !resuming
        && preflight_unknown_volume
        && matches!(
            status,
            StatusResponse::Refused(StatusRefusal::UnknownVolume)
        )
}
/// Explains when a successful result reports the saved publication.
fn note_saved_source(
    args: &PublishArgs,
    report: &mut InvocationReport,
    unchanged: bool,
    saved_copy: bool,
) {
    let note = if unchanged {
        "this repeats an earlier publication; the source is unchanged."
    } else {
        "this is an earlier publication; the source was not read."
    };
    let note = if saved_copy {
        format!("{note} the ID is from the saved copy and was not compared with the store.")
    } else {
        note.to_owned()
    };
    let mut step = format!("gran publish: {note}");
    report.diagnostic = Some(note);
    if !unchanged {
        step.push('\n');
        step.push_str(&repeat_source_step(args));
    }
    report.next_step = Some(step);
}
/// Shows how to repeat a publication with its source after reporting saved work.
fn repeat_source_step(args: &PublishArgs) -> String {
    let folder = source_folder_hint(args);
    format!(
        "If files changed since the saved publication, repeat the command{folder}:\n  {}",
        args.next_source_command(&[SELECTION, START], "")
    )
}
fn warn_new() {
    let _ = std::io::Write::write_all(&mut std::io::stderr(), b"gran publish: explicit new publication: an archived publication that is not settled may still land; identical content can become another committed version\n");
}
/// Publishes directly on a checked server route.
#[expect(
    clippy::too_many_arguments,
    reason = "seam admission uses the same selected store and configured transport"
)]
async fn seam<T: RootStore + BinStore, S: HeadRead<VolumeVersion>>(
    args: &PublishArgs,
    euid: u32,
    remote: &T,
    store: &mut Store,
    signer: &SigningKey,
    protected: &[FileIdentity],
    cache: &mut CacheOnDrop,
    report: &mut InvocationReport,
    status: &StatusResponse,
    start: S,
) {
    if let Err(e) = args.configuration.publishers.require_authority() {
        report.fail(Outcome::LocalError, e.to_string());
        return;
    }
    report.routing_evidence = Some(Identification::status(status));
    report.route = Some(Route::ServerSeam);
    let (code, token) = status.identification();
    let _ = std::io::Write::write_fmt(
        &mut std::io::stderr(),
        format_args!(
            "route=server-seam status={code} token={} reason=checked unserved or explicitly selected legacy endpoint\n",
            token.unwrap_or("none")
        ),
    );
    direct(
        args, euid, remote, store, signer, protected, cache, report, start,
    )
    .await;
}
/// Checks the volume's mount state and publishes directly under the store lock.
#[expect(
    clippy::too_many_arguments,
    reason = "direct publication preserves exact prepared bytes under the selected Store lock"
)]
async fn direct<T: RootStore + BinStore, S: HeadRead<VolumeVersion>>(
    args: &PublishArgs,
    euid: u32,
    remote: &T,
    store: &mut Store,
    signer: &SigningKey,
    protected: &[FileIdentity],
    cache: &mut CacheOnDrop,
    report: &mut InvocationReport,
    start: S,
) {
    let scope = match scope(args) {
        Ok(scope) => scope,
        Err(error) => {
            report.fail(Outcome::LocalError, error);
            return;
        }
    };
    let mut journal = match store.publications(euid) {
        Ok(journal) => journal,
        Err(error) => {
            selected_store_error(report, args, &error);
            return;
        }
    };
    if let Err(e) = journal.select_direct(&args.volume, acknowledgement(args.selection)) {
        selected_store_error(report, args, &e);
        return;
    }
    if let Some(scope) = scope
        && let Err(error) = journal.check_no_local_work(&scope, &args.volume)
    {
        selected_store_error(report, args, &error);
        return;
    }
    let Ok(identity) = writer_identity(&mut OsSecureRandom::new()) else {
        report.fail(Outcome::LocalError, "writer entropy unavailable");
        return;
    };
    let Ok(start) = head_before_source(args, start, report).await else {
        return;
    };
    if report.route == Some(Route::ServerSeam) && open_cache(args, signer, cache, report).is_err() {
        return;
    }
    let prepared = match prepare_excluding_files(
        remote,
        journal.content_store(),
        &args.source,
        protected,
        &args.volume,
        signer,
        &identity,
        WallClock.now(),
        Policy::default(),
    )
    .await
    {
        Ok(p) => p,
        Err(e) => {
            direct_error(report, args, &e, false);
            return;
        }
    };
    if prepared.parent() != start {
        moved_before_saving(args, report, prepared.parent());
        return;
    }
    let root = prepared.root_bytes.clone();
    match commit(remote, prepared).await {
        Ok(summary) => report_direct_landing(
            &args.volume,
            cache.0.as_mut(),
            report,
            start,
            &root,
            summary,
            signer,
        ),
        Err(error) => {
            direct_error(report, args, &error, true);
            if let PublishError::LostRace { attempted, .. } = error {
                report_lost_race(args, remote, signer, report, attempted).await;
            }
        }
    }
    // Keep the publication borrow live until commit and its reporting finish.
    let _ = journal.content_store();
}
/// Reports a landed direct publication and caches its exact root.
fn report_direct_landing(
    volume: &VolumeName,
    cache: Option<&mut Cache>,
    report: &mut InvocationReport,
    parent: Option<VolumeVersion>,
    root: &[u8],
    summary: granary_client::PublishSummary,
    signer: &SigningKey,
) {
    report.outcome = Outcome::Landed;
    report.source_result = Some("published");
    report.retention = Retention::None;
    report.uncertain = false;
    report.completion = Some(Winner {
        seq: summary.seq,
        id: GrainId::of(root),
        manifest_root: Some(summary.manifest_root),
        root_epoch: Some(summary.epoch),
        evidence: "direct",
        signers: TrustedKeys::new([*signer.public_key()]).map_or_else(
            |_| Vec::new(),
            |trust| crate::publication_report::verified_signers(root, &trust),
        ),
        receipt: None,
        replaced: Some(parent.map(|version| version.id).into()),
    });
    cache_winner(cache, volume, summary.seq, root, None, report);
    report.hint = if summary.hint_written {
        Advisory::new("written", None)
    } else {
        Advisory::new("failed", Some("readers forward-probe"))
    };
    report.summary = Some(summary);
}
/// Adds a verified newest version and an open expected root to a direct lost-race report.
async fn report_lost_race<T: RootStore>(
    args: &PublishArgs,
    remote: &T,
    signer: &SigningKey,
    report: &mut InvocationReport,
    attempted: u64,
) {
    // The listing carried by LostRace is unverified. Read the root
    // before naming a version for the user's next publication. Give the
    // listing and root read one budget so this advice cannot take two full
    // store calls' timeouts.
    let trust = args.configuration.publishers.build(*signer.public_key());
    if let Ok(Ok(Some((newest, _)))) = tokio::time::timeout(
        SEAM_DEADLINE_BASE,
        read_head_verified(remote, &args.volume, trust),
    )
    .await
        && newest.seq >= attempted
    {
        if let Some(diagnostic) = &mut report.diagnostic {
            diagnostic.push(' ');
            diagnostic.push_str(&moved_on(&args.volume, newest));
        }
        report.next_step = Some(format!(
            "After the update, run:\n  {}",
            args.next_source_command(&[START], "--expect-root")
        ));
    } else {
        if let Some(diagnostic) = &mut report.diagnostic {
            diagnostic.push_str(" The newest version could not be verified.");
        }
        report.next_step =
            Some("Check the endpoint and signing key before publishing again.".into());
    }
}
/// Whether a remote store call of a failed publish ended in a refused handshake.
const fn publish_met_refused_handshake(error: &PublishError) -> bool {
    match error {
        PublishError::Remote(e) | PublishError::Unresolved { put_error: e } => {
            is_handshake_refused(e)
        }
        PublishError::ProbeUnresolved {
            put_error,
            probe_error,
        } => is_handshake_refused(put_error) || is_handshake_refused(probe_error),
        _ => false,
    }
}
/// Classifies a direct publication error and reports uncertainty or a lost-object retry.
fn direct_error(
    report: &mut InvocationReport,
    args: &PublishArgs,
    error: &PublishError,
    commit_started: bool,
) {
    // Every variant is classified here and no arm is a wildcard: a new
    // `PublishError` variant must choose its outcome and its text.
    let (outcome, text): (Outcome, String) = match error {
        PublishError::LostRace { .. } => (
            Outcome::Refused,
            "publication lost the race because the attempted sequence is occupied by other data. Check the newest version and update your source before you publish again.".into(),
        ),
        PublishError::Unresolved { put_error } => (
            Outcome::Unresolved,
            format!(
                "publication outcome unknown: the put failed ({}) and the settling probe found nothing at the attempted seq; it may have landed, inspect verified remote state",
                remote_kind(put_error)
            ),
        ),
        PublishError::ProbeUnresolved {
            put_error,
            probe_error,
        } => (
            Outcome::Unresolved,
            format!(
                "publication outcome unknown: the put failed ({}) and the settling probe failed ({}); it may have landed, inspect verified remote state",
                remote_kind(put_error),
                remote_kind(probe_error)
            ),
        ),
        PublishError::Remote(e) => (
            Outcome::BackendError,
            format!(
                "publication failed at a remote store call ({}); inspect verified remote state before retrying",
                remote_kind(e)
            ),
        ),
        PublishError::Decode { what, .. } => remote_state(&format!("{what} failed to decode")),
        PublishError::MissingRoot { .. } => remote_state("a listed root is missing"),
        PublishError::MissingMeta { .. } => remote_state("a metadata object is missing"),
        PublishError::VolumeMismatch { .. } => remote_state("the head root names another volume"),
        PublishError::SeqMismatch { .. } => remote_state("a root's seq differs from its key"),
        PublishError::UnknownSigner { .. } => {
            remote_state("the head root carries no signature by this key")
        }
        PublishError::BadSignature { .. } => remote_state("a root signature failed verification"),
        PublishError::CorruptMeta { .. } => {
            remote_state("a metadata object does not hash to its id")
        }
        PublishError::NotAManifestNode { .. } => {
            remote_state("an object is not a manifest node")
        }
        PublishError::Harvest(granary_client::HarvestError::Store(_)) => (
            Outcome::LocalError,
            one_line(&error.to_string()),
        ),
        PublishError::Source(GrainSourceError::Backend(_)) => (
            Outcome::LocalError,
            "publication failed reading the local store (backend error)".into(),
        ),
        PublishError::Harvest(_)
        | PublishError::Source(GrainSourceError::Missing(_) | GrainSourceError::Corrupt(_))
        | PublishError::Codec(_)
        | PublishError::EncodeBin(_)
        | PublishError::EncodeBinmap(_)
        | PublishError::EncodeSheaf(_)
        | PublishError::EncodeRoot(_)
        | PublishError::MissingObject { .. }
        | PublishError::LocalObjectChanged { .. }
        | PublishError::RootTooLarge { .. }
        | PublishError::MetadataBudgetExceeded { .. }
        | PublishError::FrameTooLong { .. }
        | PublishError::Coordination(_)
        | PublishError::CounterOverflow { .. } => (Outcome::LocalError, error.to_string()),
        PublishError::BadPlan => (
            Outcome::LocalError,
            "publication failed: internal bin plan does not cover its frames".into(),
        ),
        PublishError::BinmapConstruction => (
            Outcome::LocalError,
            "publication failed: internal binmap construction integrity failure".into(),
        ),
        PublishError::ReservedVolumeName { .. } => (
            Outcome::LocalError,
            "publication refused: the volume does not exist and its name is reserved; nothing was uploaded, but the source tree was already harvested into the local store".into(),
        ),
    };
    report.fail(
        outcome,
        with_handshake_remedy(text, publish_met_refused_handshake(error)),
    );
    report.uncertain |= commit_started
        && matches!(
            error,
            PublishError::Unresolved { .. } | PublishError::ProbeUnresolved { .. }
        );
    if report.uncertain {
        report.remedy("read the newest version back before you publish again");
    }
    if matches!(error, PublishError::LocalObjectChanged { .. }) {
        report_publication_retry(args, report);
    }
}
/// A remote-integrity failure: the remote state read back is not what a
/// verified chain holds. Named by a fixed phrase, never by peer bytes.
fn remote_state(what: &str) -> (Outcome, String) {
    (
        Outcome::BackendError,
        format!(
            "publication failed verifying remote state: {what}; inspect verified remote state before retrying"
        ),
    )
}
/// Attempts cache repair for the winner and reports the read-back result.
fn cache_winner(
    cache: Option<&mut Cache>,
    volume: &VolumeName,
    seq: u64,
    root: &[u8],
    trust: Option<&TrustedKeys>,
    report: &mut InvocationReport,
) {
    if let Some(cache) = cache {
        if cache.is_read_only_degraded() {
            report.cache = Advisory::new(
                "skipped",
                Some("cache lock is held; warm the cache after the lock is released"),
            );
        } else {
            #[cfg(feature = "publish-restart-tests")]
            report.restart_point("cache-repair", "before");
            if let Some(trust) = trust
                && let Some(existing) = cache.get_root_bytes(volume, seq)
                && existing != root
                && matches!(
                    granary_store::crypto::compare_signed_roots(&existing, root, trust),
                    Ok(granary_store::crypto::RootComparison::Same)
                )
            {
                cache.evict_root_bytes(volume, seq);
            }
            cache.put_root_bytes(volume, seq, root);
            cache.raise_anchor(volume, Some(seq), HintUpdate::Unchanged);
            report.cache = match cache.get_root_bytes(volume, seq) {
                Some(existing) if existing != root => Advisory {
                    result: "failed",
                    reason: Some(format!("the cache has a different root at version {seq}").into()),
                },
                Some(_) if matches!(cache.read_anchor(volume), Ok(Some(a)) if a.seq >= seq) => {
                    Advisory::new("written", None)
                }
                _ => Advisory::new("failed", Some("root or anchor admission failed")),
            };
            #[cfg(feature = "publish-restart-tests")]
            report.restart_point("cache-repair", "after");
        }
    }
}
/// A saved completion may have lost its trusted signer or failed another check.
enum CompletionError {
    Untrusted,
    Invalid,
}

impl CompletionError {
    /// Describes why the saved publication cannot be reported.
    fn diagnostic(self) -> &'static str {
        match self {
            Self::Untrusted => "the saved publication was signed by a key that is not trusted now",
            Self::Invalid => "the saved publication could not be verified",
        }
    }
}

/// Verifies the retained completion's exact root, signature, volume and sequence.
fn verify_completion(
    done: &Completion,
    volume: &VolumeName,
    trust: &TrustedKeys,
) -> Result<RootDoc, CompletionError> {
    if GrainId::of(&done.root) != done.id {
        return Err(CompletionError::Invalid);
    }
    check_head(&done.root, volume.as_str(), done.seq, trust).map_err(|error| match error {
        HeadError::NoTrustedSlot => CompletionError::Untrusted,
        _ => CompletionError::Invalid,
    })
}

/// A receipt pins the local ID. Otherwise check the store before reporting or caching its envelope.
async fn verify_saved_completion(
    remote: &impl RootStore,
    record: &Submission,
    done: &Completion,
    head: Option<&VerifiedHead>,
    trust: &TrustedKeys,
    args: &PublishArgs,
    report: &mut InvocationReport,
) -> Result<Option<Completion>, ()> {
    let local = verify_completion(done, &record.volume, trust);
    if matches!(local, Err(CompletionError::Invalid)) {
        report.fail(Outcome::Refused, CompletionError::Invalid.diagnostic());
        return Err(());
    }
    let fetched = match (done.receipt, head) {
        (_, Some((version, _))) if version.id != done.id && done.receipt.is_some() => {
            Err(RecoveryError::LandingConflict(version.seq))
        }
        (Some(_), _) if local.is_ok() => return Ok(None),
        (_, Some((version, bytes))) => {
            verify_landing_at_head(record, bytes, trust).map(|()| Some((bytes.clone(), version.id)))
        }
        _ => refetch_landing(remote, record, None, trust).await,
    };
    match fetched {
        Ok(Some((root, id))) => Ok(Some(Completion {
            root,
            id,
            seq: done.seq,
            receipt: done.receipt,
        })),
        Ok(None) if done.receipt.is_none() => {
            report.fail(
                Outcome::Refused,
                "the store does not list the saved version",
            );
            report.next_step = inspect_finished_head(args, trust);
            Err(())
        }
        Err(RecoveryError::Remote(error)) if local.is_ok() && unreadable_store(&error) => Ok(None),
        Err(error @ (RecoveryError::LandingConflict(_) | RecoveryError::UntrustedHead(..))) => {
            recovery_error(report, args, &error);
            report.next_step = inspect_finished_head(args, trust);
            Err(())
        }
        _ => {
            let diagnostic = if local.is_err() {
                report.saved_signer_step = inspect_finished_head(args, trust).map(|step| {
                    format!("Ask the volume administrator for the matching verified publisher public key.\n{step}")
                });
                CompletionError::Untrusted.diagnostic()
            } else {
                report.next_step = inspect_finished_head(args, trust);
                "the store could not verify the envelope for the saved publication"
            };
            report.fail(Outcome::Refused, diagnostic);
            Err(())
        }
    }
}

/// Reports the verification step that needs another trusted publisher key.
fn report_missing_signer(
    report: &mut InvocationReport,
    missing: granary_store::crypto::MissingRootSigner,
    purpose: &str,
    outcome: Outcome,
) {
    report.retention = Retention::Live;
    report.uncertain = outcome == Outcome::Unresolved;
    report.missing_signer = true;
    report.fail(outcome, format!(
        "publisher key ID {} is needed to {purpose}, so ask the volume administrator for the matching verified public key",
        hex(&missing.0)
    ));
}

/// Builds an inspection command that uses the current connection and publisher keys.
fn inspect_finished_head(args: &PublishArgs, trust: &TrustedKeys) -> Option<String> {
    crate::command::newest::inspection_command(
        &args.volume,
        &args.endpoint,
        args.tls_pins.as_deref().unwrap_or_default(),
        trust,
        &args.logging,
    )
    .map(|command| format!("To inspect the current version, run:\n  {command}"))
}

/// Checks whether the newest version could not be read from the store.
fn unreadable_head(error: &PublishError) -> bool {
    match error {
        PublishError::MissingRoot { .. } => true,
        PublishError::Remote(error) => unreadable_store(error),
        _ => false,
    }
}

/// A failed store call can leave the envelope unavailable for comparison.
fn unreadable_store(error: &RootStoreError) -> bool {
    matches!(
        error,
        RootStoreError::NotFound
            | RootStoreError::Unavailable { .. }
            | RootStoreError::Elapsed { .. }
            | RootStoreError::UnexpectedStatus { .. }
            | RootStoreError::PeerRefused(_)
            | RootStoreError::HandshakeRefused(_)
            | RootStoreError::Transport { .. }
            | RootStoreError::Backend(_)
    )
}

/// Repairs the cache for a verified completion and writes the hint when
/// given a remote. Only chain evidence can replace an equivalent cached envelope.
async fn repair<T: RootStore>(
    hint_remote: Option<&T>,
    cache: Option<&mut Cache>,
    volume: &VolumeName,
    keys: PublicationKeys<'_>,
    from_chain: bool,
    done: &Completion,
    report: &mut InvocationReport,
) -> bool {
    // Completion's owned binding is checked independently of the cache origin.
    if !from_chain && verify_completion(done, volume, keys.trust).is_err() {
        report.cache = Advisory::new("skipped", Some("winner binding could not be verified"));
        report.hint = Advisory::new(
            "not-attempted",
            Some("winner binding could not be verified"),
        );
        return false;
    }
    let origin = TrustedKeys::new([*keys.signer.public_key()]);
    if origin
        .as_ref()
        .is_ok_and(|keys| check_head(&done.root, volume.as_str(), done.seq, keys).is_ok())
    {
        cache_winner(
            cache,
            volume,
            done.seq,
            &done.root,
            from_chain.then_some(keys.trust),
            report,
        );
    } else if cache.is_some() {
        report.cache = Advisory::new(
            "skipped",
            Some("winner is excluded by the cache root-key origin"),
        );
    }
    // This backend cannot guard a hint write against a newer sequence.
    let Some(remote) = hint_remote else {
        report.hint = Advisory::new("not-attempted", Some("redisplaying a saved completion"));
        return true;
    };
    #[cfg(feature = "publish-restart-tests")]
    report.restart_point("hint-repair", "before");
    let hint_result = remote.write_hint(volume.as_str(), done.seq).await;
    #[cfg(feature = "publish-restart-tests")]
    report.restart_point("hint-repair", "after");
    report.hint = if hint_result.is_ok() {
        Advisory::new("written", None)
    } else {
        Advisory::new("failed", Some("readers forward-probe"))
    };
    true
}
fn snapshot(args: &PublishArgs, report: &InvocationReport, response_bytes: Option<u64>) {
    let Some(wire) = &args.wire else {
        return;
    };
    let publish = report.completion.as_ref().map(|winner| PublishFields {
        seq: winner.seq,
        novel_objects: report.summary.map(|s| s.novel_objects),
        novel_bytes: report.summary.map(|s| s.novel_bytes),
        bins_uploaded: report.summary.map(|s| s.bins_uploaded),
        bin_bytes_uploaded: report.summary.map(|s| s.bin_bytes_uploaded),
        manifest_root: winner.manifest_root.map(|id| id.to_string()),
    });
    if write_client_snapshot(
        &wire.path,
        &wire.run_id,
        &wire.role,
        &ClientTotals {
            response_bytes,
            endpoint: Some(args.endpoint.clone()),
            pinned_seq: None,
            publish,
        },
    )
    .is_err()
    {
        let _ = std::io::Write::write_all(
            &mut std::io::stderr(),
            b"wire-snapshot not written (advisory)\n",
        );
    }
}

#[cfg(test)]
mod tests;
