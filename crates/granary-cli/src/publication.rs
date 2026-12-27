// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Publication selection under one Store lock, checked routing, and winner repair.

use crate::{
    CacheOnDrop, DEFAULT_CACHE_QUOTA_BYTES, PublishArgs, WallClock,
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
    HintUpdate, LocalWorkRefusal, MayLandAcknowledgement, Overtaken, Policy, PublicationHandle,
    PublicationJournal, PublicationOutcome, PublicationResult, PublicationStore,
    PublicationStoreError, PublicationStoreErrorKind, PublishError, PublishFields, PublishRoute,
    RecoveryBackoff, RecoveryError, RecoveryIntent, RecoveryParts, RouteError, SEAM_DEADLINE_BASE,
    StatusRefusal, StatusResponse, Store, VolumeVersion, WritableAuthority,
    begin_publication_on_parent, bootstrap_publication, check_source_directory, commit,
    harvest_excluding_files, open_publish_route_with_client_credential, prepare_excluding_files,
    read_head_version, resume_publication, write_client_snapshot,
};
use granary_core::{
    binstore::BinStore,
    clock::Clock as _,
    grainsource::{GrainSource, GrainSourceError},
    hash::GrainId,
    history_point::{HistoryBinding, HistoryPoint},
    retained_submission::{Completion, Scope, Submission},
    root::{VolumeName, decode_root},
    rootstore::{RootStore, RootStoreError},
};
use granary_net::{endpoint::check_base, pin::SpkiPin, secure_random::OsSecureRandom};
use granary_store::crypto::{SigningKey, TrustedKeys, check_head};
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
    /// A new publication requires an empty volume. A saved one may continue.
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
    "--wire-snapshot",
    "--wire-run-id",
    "--wire-role",
];
/// The plain sentence printed after an `--abandon` command.
const ABANDON_CONSENT_NOTE: &str =
    "Add --acknowledge-may-land to confirm that an earlier attempt may still land.";
/// The plain sentence printed after a publish command that follows `--abandon`.
const NEW_AFTER_ABANDON_NOTE: &str = "Add --new if --abandon says that the publication may still land: it reads only the saved answers.";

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
    fn command(
        &self,
        logging: &crate::logging::Flags,
        direct_s3: bool,
        leave_out: &[&[&str]],
        add: &str,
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
        self.words
            .command(&self.logging, self.direct_s3, leave_out, add)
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
    /// Gives up the saved publication `id` with the options accepted for
    /// abandonment and without its consent flag.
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
        " with its folder instead of '-'"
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
                args.next_command(&[START], &format!("--expect-root {}", newest.id))
            ));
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
        PublicationStoreErrorKind::Abandoned | PublicationStoreErrorKind::MissingPublication => {
            report.fail(
                Outcome::Refused,
                "abandoned or missing publication; explicit new acknowledgement required",
            );
            report.retention = Retention::Archive;
            report.archive = Some(error.path.clone());
            report.remedy("--new (archived publication may still land)");
        }
        PublicationStoreErrorKind::Selection => {
            report.fail(Outcome::Refused, "retained publication prevents the requested selection; use the original store and exact scope");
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
                 {RECOVERY_FAILURE} After successful recovery, publish from this store with the recorded TLS pins and --new. \
                 {REPLACES} If the server no longer accepts the recorded pins, publish from a fresh store when it is safe to do so."
            );
            return (diagnostic, Some(writer_recovery_command(args, writer, &recorded.pins)));
        }
    };
    (
        format!(
            "{reason} Nothing was published. Writer {}.\n\
             {RECOVERY_FAILURE} \
             When it is safe to publish, publish again with --new. \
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
/// Refuses `--expect-root` when the saved publication was started on another
/// version: it can continue only on the version it was started on.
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
    report.publication_id = Some(record.publication_id);
    report.retention = Retention::Live;
    report.uncertain = !record.is_complete()
        && record
            .candidates
            .iter()
            .any(|c| !c.evidence.never_decided());
    let folder = source_folder_hint(args);
    let next = if record.is_complete() {
        format!(
            "It is finished. To publish your source, run{folder}:\n  {}",
            args.next_command(&[SELECTION], "--new")
        )
    } else {
        format!(
            "It is not finished. {}\n\
             Then publish your source{folder}:\n  {}\n\
             Add --new if --recover finishes the saved publication.\n\
             {NEW_AFTER_ABANDON_NOTE}",
            saved_commands(args, &id),
            args.next_command(&[SELECTION], "")
        )
    };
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
/// With a publication scope, `--new` writes a selected record back with the
/// next generation when its store checks pass. Other selections do not
/// advance a generation here.
/// The coordinator loads the selected handle before using its retained state.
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
            Selection::New => {
                journal.load_for_new(scope, &args.volume, MayLandAcknowledgement::Acknowledged)
            }
            Selection::Ordinary => journal.inspect_for_begin(scope, &args.volume),
            _ => journal.inspect_selected(scope, &args.volume),
        };
        result.map_err(|e| selected_store_error(report, args, &e))?
    } else {
        journal
            .select_direct(&args.volume, acknowledgement(args.selection))
            .map_err(|e| selected_store_error(report, args, &e))?;
        None
    };
    if let Some(record) = &retained {
        if args.selection == Selection::New && !record.is_complete() {
            report.publication_id = Some(record.publication_id);
            report.retention = Retention::Live;
            report.uncertain = record
                .candidates
                .iter()
                .any(|c| !c.evidence.never_decided());
            report.fail(
                Outcome::Refused,
                "--new refuses an incomplete live publication",
            );
            report.remedy("resume the same publication");
            report.next_step = Some(args.retained_route_step(&record.scope, record.publication_id));
            return Err(());
        }
        if args.direct_s3 || args.mode == PublishMode::LegacyServer {
            report.fail(
                Outcome::Refused,
                "retained publication requires authority recovery",
            );
            report.publication_id = Some(record.publication_id);
            report.retention = Retention::Live;
            report.remedy("resume the same publication through the authority");
            report.next_step = Some(args.retained_route_step(&record.scope, record.publication_id));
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
        report.remedy("--new (archived publication may still land)");
        return Err(());
    }
    if args.selection != Selection::New
        && let (Some(record), Replace::Expected(expected)) = (&retained, args.replace)
    {
        check_saved_parent(args, record, expected, report)?;
    }
    Ok(retained)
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

/// Admit one publication or abandonment under the store lock and dispatch its route.
#[expect(
    clippy::too_many_lines,
    reason = "selection, local abandonment and transport construction form one ordered admission sequence"
)]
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
    let existing_only = matches!(
        args.selection,
        Selection::Abandon(_) | Selection::Recover(_)
    );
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
            return report;
        }
    }
    let opened = if existing_only {
        Store::open_existing_for_write(&args.store_dir)
    } else {
        Store::open(&args.store_dir)
    };
    let mut store = match opened {
        Ok(store) => store,
        Err(error) => {
            report.fail(
                Outcome::LocalError,
                match &error {
                    granary_client::StoreError::Incompatible { .. } => {
                        "incompatible store marker; use a store compatible with this build".into()
                    }
                    _ => error.to_string(),
                },
            );
            return report;
        }
    };
    // Abandonment bypasses ordinary selection, signer and credential loading,
    // runtime construction, transport, cache and source work.
    if let Selection::Abandon(id) = args.selection {
        report.route = Some(Route::Local);
        report.publication_id = Some(id);
        let Some(scope) = scope else {
            report.fail(
                Outcome::LocalError,
                "abandonment requires credential context",
            );
            return report;
        };
        let result = store.publications(credentials.euid).and_then(|mut j| {
            j.abandon_and_settle(
                &scope,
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
            Err(e) => selected_store_error(&mut report, args, &e),
        }
        return report;
    }
    let Ok(retained) = select(
        args,
        &mut store,
        credentials.euid,
        scope.as_ref(),
        &mut report,
    ) else {
        return report;
    };
    if args.selection == Selection::New {
        report.previous_completion_id = retained.as_ref().map(|r| r.publication_id);
        warn_new();
    }
    let resuming = retained.is_some() && args.selection != Selection::New;
    if resuming && let Some(record) = &retained {
        report.publication_id = Some(record.publication_id);
        report.retention = Retention::Live;
        report.uncertain = record
            .candidates
            .iter()
            .any(|c| !c.evidence.never_decided());
    }
    let credential = match args.configuration.load(credentials.euid) {
        Ok(c) => c,
        Err(e) => {
            report.fail(Outcome::LocalError, e.to_string());
            return report;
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
            return report;
        }
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        report.fail(Outcome::LocalError, "runtime could not be created");
        return report;
    };
    // These checks of the paths send no request, so they come first.
    if !resuming && let Err(error) = fresh_source_checks(args) {
        report.fail(Outcome::LocalError, error);
        return report;
    }
    let status = if !resuming && let PublishRoute::Server(remote) = &route {
        match runtime.block_on(remote.status_once(args.volume.as_str())) {
            Ok(status) => {
                report.routing_evidence = Some(Identification::status(&status));
                if preflight(args.mode, &status) == Preflight::Stop {
                    stopped_status(&mut report, &status);
                    return report;
                }
                Some(status)
            }
            Err(error) => {
                authority_error(&mut report, &error);
                return report;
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
            return report;
        }
    };
    let trust = args.configuration.publishers.build(*key.key.public_key());
    let protected = PublishConfiguration::protected_files(key.seed_identity, tls_identity);
    let mut cache = CacheOnDrop(None);
    match route {
        PublishRoute::Server(remote) => {
            // Reading the source leaves the preflight's connection undriven,
            // so the server may close it before the client can see that. The
            // requests after it use new connections, and the old one must not
            // keep a second server slot. The newest version is the last thing
            // that the old connection reads. A resumed publication sends no
            // preflight and reads no version, so `remote` never connects.
            let publishing = WritableAuthority::read_facade(remote.as_ref())
                .with_upload_retry(announce_upload_wait);
            let start = async move {
                let newest = read_head_verified(remote.as_ref(), &args.volume, trust).await;
                drop(remote);
                newest
            };
            runtime.block_on(server(
                args,
                credentials.euid,
                &publishing,
                &mut store,
                &key.key,
                &protected,
                scope,
                retained,
                status,
                start,
                &mut cache,
                &mut report,
            ));
            if let Some(elapsed) = publishing.upload_retry_exhausted_after() {
                report_upload_retry_exhausted(args, &mut report, elapsed);
            }
            report.response_bytes = publishing.wire_bytes().total();
            snapshot(args, &report, publishing.wire_bytes().total());
        }
        PublishRoute::DirectS3(remote) => {
            report.route = Some(Route::DirectS3);
            runtime.block_on(direct(
                args,
                credentials.euid,
                remote.as_ref(),
                &mut store,
                &key.key,
                &protected,
                &mut cache,
                &mut report,
                read_head_verified(remote.as_ref(), &args.volume, trust),
            ));
            if args.wire.is_some() {
                let _ = std::io::Write::write_all(
                    &mut std::io::stderr(),
                    b"wire-snapshot not written: --direct-s3 has no wire-byte counter\n",
                );
            }
        }
    }
    report
}
/// The read of the newest version, which starts only when it is awaited. The tree
/// replaces that version and lands on no other.
trait HeadRead: Future<Output = Result<Option<VolumeVersion>, HeadReadError>> {}
impl<F: Future<Output = Result<Option<VolumeVersion>, HeadReadError>>> HeadRead for F {}

/// Why the newest version is not known.
enum HeadReadError {
    /// The configured keys cannot verify any version; nothing was read.
    Keys(ConfigurationError),
    Read(PublishError),
}

/// Reads the newest version and verifies it with the configured keys.
async fn read_head_verified<T: RootStore>(
    remote: &T,
    volume: &VolumeName,
    trust: Result<TrustedKeys, ConfigurationError>,
) -> Result<Option<VolumeVersion>, HeadReadError> {
    let trust = trust.map_err(HeadReadError::Keys)?;
    read_head_version(remote, volume, &trust)
        .await
        .map_err(HeadReadError::Read)
}
/// Checks the source path, reads the newest version, and refuses a version that
/// the caller did not say it may replace. Every fresh route calls this, so a
/// source that this machine refuses costs no read here. The caller reads the
/// source after this.
async fn head_before_source(
    args: &PublishArgs,
    start: impl HeadRead,
    report: &mut InvocationReport,
) -> Result<Option<VolumeVersion>, ()> {
    fresh_source_checks(args).map_err(|error| report.fail(Outcome::LocalError, error))?;
    let newest = match check_source_directory(&args.source) {
        Ok(()) => start.await,
        Err(error) => Err(HeadReadError::Read(PublishError::Harvest(error))),
    };
    let newest = newest.map_err(|error| match error {
        HeadReadError::Keys(error) => report.fail(Outcome::LocalError, error.to_string()),
        HeadReadError::Read(error) => direct_error(report, &error, false),
    })?;
    check_parent(args, report, newest)?;
    Ok(newest)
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
                DEFAULT_CACHE_QUOTA_BYTES,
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
fn authority_error(report: &mut InvocationReport, error: &AuthorityError) {
    match error {
        AuthorityError::Backend(_) => report.fail(
            Outcome::BackendError,
            "authority peer response failed validation",
        ),
        AuthorityError::Elapsed => report.fail(
            Outcome::LocalError,
            "authority call deadline elapsed before submission",
        ),
        AuthorityError::Transport(_) => report.fail(
            Outcome::LocalError,
            "authority TLS or connection failed before submission",
        ),
        AuthorityError::Request(_) => report.fail(
            Outcome::LocalError,
            "authority request configuration is invalid",
        ),
    }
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
                args.next_command(&[START], &format!("--expect-root {}", newest.id))
            ),
        ),
        None => (
            format!(
                "{} has no version. Nothing was published.",
                args.volume.as_str()
            ),
            format!(
                "To publish its first version, run:\n  {}",
                args.next_command(&[START], "")
            ),
        ),
    };
    report.fail(Outcome::Refused, diagnostic);
    report.next_step = Some(step);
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
        let (publish, expect_root) = if let Some(newest) = newest {
            (
                "Then update your source from that version and run",
                format!("--expect-root {}", newest.id),
            )
        } else {
            report.remedy("give up the saved publication, then publish again");
            ("Then publish your source", String::new())
        };
        report.next_step = Some(format!(
            "To give it up, run:\n  {}\n\
             {ABANDON_CONSENT_NOTE}\n\
             {publish}{}:\n  {}\n\
             {NEW_AFTER_ABANDON_NOTE}",
            args.abandon_command(&id),
            source_folder_hint(args),
            args.next_command(&[SELECTION, START], &expect_root)
        ));
    } else {
        report.next_step = Some(saved_commands(args, &id));
    }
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
    let command = if report.retention == Retention::Live
        && let Some(id) = report.publication_id
    {
        report.remedy("recover the saved publication");
        args.recover_command(&hex(&id))
    } else {
        report.remedy("run the same publication command again");
        args.next_command(&[], "")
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
    report.diagnostic = result.diagnostic.map(|message| match message.as_str() {
        "candidate capacity exhausted" | "probe unresolved" | "probe interrupted; explicit recovery required"
        | "probe unresolved; explicit recovery required" | "loaded rebase; explicit recovery required"
        | "unresolved retired candidate is not at target" | "stale retry release was not proven"
        | "open entry under foreign occupancy: possible wedge, repaired out of band" => message,
        _ => "publication work stopped; inspect checked response and explicitly recover retained content".into(),
    });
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
    } else if report.outcome != Outcome::Landed {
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
        RecoveryError::Preparation(e) => direct_error(report, e, false),
        RecoveryError::RemoteIntegrity(rule) => report.fail(
            Outcome::BackendError,
            format!("remote publication history failed verification: {rule}"),
        ),
        RecoveryError::Remote(_) => report.fail(
            Outcome::BackendError,
            "remote verification evidence is unusable",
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
/// free-text `Backend`, which stays the fixed phrase "backend error".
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
        RootStoreError::Backend(_) => "backend error".into(),
        other => other.kind().into(),
    }
}

/// Routes a server publication after admission and keeps its starting version
/// through any fallback to direct publication.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one authority dispatch carries the selected record, owned lock, protected identities and checked report"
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
    let was_complete = resuming && retained.as_ref().is_some_and(Submission::is_complete);
    let mut preflight_unknown_volume = false;
    if !resuming {
        let status = match status {
            Some(s) => s,
            None => match remote.status_once(args.volume.as_str()).await {
                Ok(s) => s,
                Err(e) => {
                    authority_error(report, &e);
                    return;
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
                return;
            }
            Preflight::Seam => {
                if let Err(error) = write_admission(
                    args,
                    status.authority_configuration() == AuthorityConfiguration::Configured,
                    false,
                ) {
                    report.fail(Outcome::LocalError, error);
                    return;
                }
                seam(
                    args, euid, remote, store, signer, protected, cache, report, &status, start,
                )
                .await;
                return;
            }
            Preflight::Coordinator => {}
        }
    }
    if let Err(error) = write_admission(args, true, false) {
        report.fail(Outcome::LocalError, error);
        return;
    }
    if scope.is_none() {
        if args.mode == PublishMode::Auto {
            // invoke has already checked direct selection under this Store lock.
            // Only an unserved volume reaches the seam. Either way the
            // preflight's connection is closed before the next request.
            let start = if preflight_unknown_volume {
                if let Err(e) = args.configuration.publishers.require_authority() {
                    report.fail(Outcome::LocalError, e.to_string());
                    return;
                }
                let Ok(start) = head_before_source(args, start, report).await else {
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
        return;
    }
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
    if open_cache(args, signer, cache, report).is_err() {
        return;
    }
    report.route = Some(Route::Authority);
    let mut secure = OsSecureRandom::new();
    let mut delay = RecoveryBackoff {
        rng: granary_core::rng::ProcessRng::new(),
    };
    let mut replaced = None;
    let result = if let Some(record) = retained.filter(|_| resuming) {
        let handle = PublicationHandle {
            scope: record.scope,
            volume: record.volume,
            publication_id: record.publication_id,
        };
        let mut journal = match store.publications(euid) {
            Ok(j) => j,
            Err(e) => {
                selected_store_error(report, args, &e);
                return;
            }
        };
        resume_publication(
            RecoveryParts {
                transport: remote,
                journal: &mut journal,
                publisher_keys: &trust,
                signer,
                secure: &mut secure,
                clock: &WallClock,
                delay: &mut delay,
            },
            &handle,
            if matches!(args.selection, Selection::Recover(_)) {
                RecoveryIntent::ExplicitRecovery
            } else {
                RecoveryIntent::Continue
            },
        )
        .await
    } else {
        let Ok(start) = head_before_source(args, start, report).await else {
            return;
        };
        replaced = start;
        let manifest = match harvest_excluding_files(&args.source, store, protected) {
            Ok((manifest, _)) => manifest,
            Err(error) => {
                direct_error(report, &PublishError::Harvest(error), false);
                return;
            }
        };
        let Some(scope) = scope else {
            report.fail(
                Outcome::LocalError,
                "authority publication requires --credential-context",
            );
            return;
        };
        let mut journal = match store.publications(euid) {
            Ok(j) => j,
            Err(e) => {
                selected_store_error(report, args, &e);
                return;
            }
        };
        if args.selection == Selection::New {
            let mut journal = NewJournal {
                store: &mut journal,
                scope: &scope,
                volume: &args.volume,
            };
            begin_publication_on_parent(
                RecoveryParts {
                    transport: remote,
                    journal: &mut journal,
                    publisher_keys: &trust,
                    signer,
                    secure: &mut secure,
                    clock: &WallClock,
                    delay: &mut delay,
                },
                scope.clone(),
                args.volume.clone(),
                manifest,
                Policy::default(),
                start.map(|version| version.id),
            )
            .await
        } else {
            begin_publication_on_parent(
                RecoveryParts {
                    transport: remote,
                    journal: &mut journal,
                    publisher_keys: &trust,
                    signer,
                    secure: &mut secure,
                    clock: &WallClock,
                    delay: &mut delay,
                },
                scope,
                args.volume.clone(),
                manifest,
                Policy::default(),
                start.map(|version| version.id),
            )
            .await
        }
    };
    match result {
        Err(RecoveryError::Bootstrap(status))
            if bootstrap_seam(args.mode, resuming, preflight_unknown_volume, &status) =>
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
                &status,
                ready(Ok(replaced)),
            )
            .await;
        }
        Ok(result) => {
            let completion = if let PublicationOutcome::Landed(done) = &result.outcome {
                Some(done.clone())
            } else {
                None
            };
            apply_result(args, report, result);
            if let Some(done) = completion {
                let verified = repair(
                    remote,
                    cache.0.as_mut(),
                    &args.volume,
                    signer,
                    &trust,
                    &done,
                    report,
                )
                .await;
                if verified && was_complete && report.outcome == Outcome::Landed {
                    note_finished(args, report, done.id);
                }
            }
        }
        Err(error) => recovery_error(report, args, &error),
    }
}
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
/// Adds a note and a retry pinned to the retained and verified completion.
fn note_finished(args: &PublishArgs, report: &mut InvocationReport, root: GrainId) {
    let folder = source_folder_hint(args);
    let note = "this is an earlier publication; the source was not read.";
    report.diagnostic = Some(note.into());
    report.next_step = Some(format!(
        "gran publish: {note}\n\
         If your source was made from the version of that publication, run{folder}:\n  {}",
        args.next_command(&[SELECTION, START], &format!("--new --expect-root {root}"))
    ));
}
fn warn_new() {
    let _ = std::io::Write::write_all(&mut std::io::stderr(), b"gran publish: explicit new publication: an archived publication that is not settled may still land; identical content can become another committed version\n");
}
/// Publishes directly on a checked server route.
#[expect(
    clippy::too_many_arguments,
    reason = "seam admission uses the same selected store and configured transport"
)]
async fn seam<T: RootStore + BinStore, S: HeadRead>(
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
    if open_cache(args, signer, cache, report).is_err() {
        return;
    }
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
async fn direct<T: RootStore + BinStore, S: HeadRead>(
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
            direct_error(report, &e, false);
            return;
        }
    };
    if prepared.parent() != start {
        moved_before_saving(args, report, prepared.parent());
        return;
    }
    let root = prepared.root_bytes.clone();
    match commit(remote, prepared).await {
        Ok(summary) => {
            report.outcome = Outcome::Landed;
            report.retention = Retention::None;
            report.uncertain = false;
            report.completion = Some(Winner {
                seq: summary.seq,
                id: GrainId::of(&root),
                manifest_root: Some(summary.manifest_root),
                root_epoch: Some(summary.epoch),
                evidence: "direct",
                receipt: None,
                replaced: Some(start.map(|version| version.id).into()),
            });
            cache_winner(cache.0.as_mut(), &args.volume, summary.seq, &root, report);
            report.hint = if summary.hint_written {
                Advisory::new("written", None)
            } else {
                Advisory::new("failed", Some("readers forward-probe"))
            };
            report.summary = Some(summary);
        }
        Err(error) => {
            direct_error(report, &error, true);
            if let PublishError::LostRace { attempted, .. } = error {
                report_lost_race(args, remote, signer, report, attempted).await;
            }
        }
    }
    // Keep the publication borrow live until commit and its reporting finish.
    let _ = journal.content_store();
}
/// Adds a verified newest version and a pinned retry to a direct lost-race report.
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
    if let Ok(Ok(Some(newest))) = tokio::time::timeout(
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
            args.next_command(&[START], &format!("--expect-root {}", newest.id))
        ));
    } else {
        if let Some(diagnostic) = &mut report.diagnostic {
            diagnostic.push_str(" The newest version could not be verified.");
        }
        report.next_step =
            Some("Check the endpoint and signing key before publishing again.".into());
    }
}
/// Classifies a direct publication error and records any landing uncertainty.
fn direct_error(report: &mut InvocationReport, error: &PublishError, commit_started: bool) {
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
        PublishError::Harvest(granary_client::HarvestError::Store(
            granary_client::StoreError::Incompatible { .. },
        )) => (
            Outcome::LocalError,
            "harvest: incompatible store marker".into(),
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
    report.fail(outcome, text);
    report.uncertain |= commit_started
        && matches!(
            error,
            PublishError::Unresolved { .. } | PublishError::ProbeUnresolved { .. }
        );
    if report.uncertain {
        report.remedy("read the newest version back before you publish again");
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
            cache.put_root_bytes(volume, seq, root);
            cache.raise_anchor(volume, Some(seq), HintUpdate::Unchanged);
            report.cache = if cache.get_root_bytes(volume, seq).as_deref() == Some(root)
                && matches!(cache.read_anchor(volume), Ok(Some(a)) if a.seq >= seq)
            {
                Advisory::new("written", None)
            } else {
                Advisory::new(
                    "failed",
                    Some("root or anchor admission failed; repeat completion to repair"),
                )
            };
            #[cfg(feature = "publish-restart-tests")]
            report.restart_point("cache-repair", "after");
        }
    }
}
/// Attempts cache and hint repair, returning whether the completion verified.
async fn repair<T: RootStore>(
    remote: &T,
    cache: Option<&mut Cache>,
    volume: &VolumeName,
    signer: &SigningKey,
    trust: &TrustedKeys,
    done: &Completion,
    report: &mut InvocationReport,
) -> bool {
    // Completion's owned binding is checked independently of the cache origin.
    if GrainId::of(&done.root) != done.id
        || check_head(&done.root, volume.as_str(), done.seq, trust).is_err()
    {
        report.cache = Advisory::new("skipped", Some("winner binding could not be verified"));
        report.hint = Advisory::new(
            "not-attempted",
            Some("winner binding could not be verified"),
        );
        return false;
    }
    let origin = TrustedKeys::new([*signer.public_key()]);
    if origin
        .as_ref()
        .is_ok_and(|keys| check_head(&done.root, volume.as_str(), done.seq, keys).is_ok())
    {
        cache_winner(cache, volume, done.seq, &done.root, report);
    } else if cache.is_some() {
        report.cache = Advisory::new(
            "skipped",
            Some("winner is excluded by the cache root-key origin"),
        );
    }
    #[cfg(feature = "publish-restart-tests")]
    report.restart_point("hint-repair", "before");
    let hint_result = remote.write_hint(volume.as_str(), done.seq).await;
    #[cfg(feature = "publish-restart-tests")]
    report.restart_point("hint-repair", "after");
    report.hint = if hint_result.is_ok() {
        Advisory::new("written", None)
    } else {
        Advisory::new(
            "failed",
            Some("readers forward-probe; repeat completion to repair"),
        )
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
