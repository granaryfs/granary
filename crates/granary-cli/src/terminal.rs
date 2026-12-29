// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Direct terminal diagnostics, independent of the telemetry and protected queues.

use std::fmt;
use std::fs::File;
use std::io::{self, IsTerminal as _, Write};
use std::os::fd::AsFd as _;
use std::os::unix::fs::FileTypeExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use granary_client::publication_config::CredentialContext;
use granary_client::{InstantClock, MonotonicClock as _};
use granary_net::pin::SpkiPin;

/// Match the sink's shutdown allowance: enough for an ordinary stderr drain,
/// without letting a stalled destination hold process termination indefinitely.
const WRITE_BOUND: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum Color {
    #[default]
    Auto,
    Always,
    Never,
}

impl Color {
    pub(crate) const VALUES: &[&str] = &["auto", "always", "never"];

    pub(crate) fn parse(value: &std::ffi::OsStr) -> Result<Self, String> {
        match value.to_str() {
            Some("auto") => Ok(Self::Auto),
            Some("always") => Ok(Self::Always),
            Some("never") => Ok(Self::Never),
            _ => Err("--color: expected auto, always, or never".into()),
        }
    }

    pub(crate) fn enabled(self, terminal: bool) -> bool {
        self.enabled_with(terminal, |name| std::env::var_os(name))
    }

    /// `auto` colors a terminal unless a nonempty `NO_COLOR` or `TERM=dumb`
    /// is set; `always` and `never` ignore both.
    fn enabled_with(
        self,
        terminal: bool,
        env: impl Fn(&str) -> Option<std::ffi::OsString>,
    ) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto => {
                terminal
                    && env("NO_COLOR").is_none_or(|value| value.is_empty())
                    && env("TERM").as_deref() != Some(std::ffi::OsStr::new("dumb"))
            }
        }
    }
}

/// Quote one POSIX shell word if it can be rendered literally on a
/// single terminal line.
pub(crate) fn shell_word(value: &std::ffi::OsStr) -> Option<String> {
    let value = value.to_str()?;
    (one_line(value) == value).then(|| shell_quote(value))
}

/// Quote text already known to fit on a single terminal line, such as
/// the fields of a validated connection card.
pub(crate) fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// Explains which input the operator needs to supply to run the command.
pub(crate) fn command_input_remedy(command: &str, input: &str) -> String {
    format!(
        "Supply {input} when running {command}; its value cannot be included in a terminal command."
    )
}

/// Ends a remedy sentence with its guide identifier and escapes control characters.
pub(crate) fn named_refusal_sentence(sentence: &str, name: &str) -> String {
    let sentence = sentence.strip_suffix('.').unwrap_or(sentence);
    one_line(&format!("{sentence} ({name})."))
}

/// Gives the named sentence and retry decision for a writable mount or recovery refusal.
pub(crate) fn recovery_remedy(error: &str, reason: Option<&str>) -> Option<(String, bool)> {
    let name = error
        .strip_prefix("intent refused: ")
        .or_else(|| error.strip_prefix("overlay refused: "))
        .unwrap_or(error);
    let (sentence, can_retry) = match name {
        "RecoveryUnpublishedCommit" => {
            return Some((unpublished_commit_sentence(reason?), true));
        }
        "RecoveryJournalBlocked" | "WritableRecoveryRequired" if reason.is_some() => {
            journal_blocked_remedy(reason)
        }
        "RecoveryJournalBlocked" => journal_blocked_remedy(None),
        "WritableRecoveryRequired" => (
            "GranaryFS could not finish checking or publishing saved work and the store keeps your saved files, so check the disk-loss recovery guide before trying recovery.",
            false,
        ),
        "WritableRefusalReportsPending" => (
            "Some earlier publication refusals still need to be reported and the store keeps your saved files, so run recovery where it can write to standard error.",
            true,
        ),
        "RecoveryLandedUnowned" => (
            "The store has a landed commit that still needs local recovery but has no confirmed writer ownership, so keep the store, stop other processes using it and inspect the server's writer selection before approving takeover.",
            false,
        ),
        "IntentCarrierBinding" => (
            "The saved writer settings differ from this call and the store keeps your saved files, so check the endpoint, TLS pins, credential context and volume against the original settings.",
            false,
        ),
        "IntentPendingSignature" => (
            "A saved request failed verification and the store keeps your saved files, so ask the volume administrator to check the request and publisher keys.",
            false,
        ),
        "IntentSelectionBinding" => (
            "The saved request and the server's writer selection disagree and the store keeps your saved files, so ask the volume administrator to check the selection.",
            false,
        ),
        "IntentReplayPending" => (
            "An earlier request still needs to finish and the store keeps your saved files, so try again once the server and store are available.",
            true,
        ),
        "RefusalReportBoundaryBinding" => (
            "Recovery could not match a saved publication refusal to the changes it describes and the store keeps your saved files, so ask the volume administrator to inspect them.",
            false,
        ),
        "journal fenced" => (
            "Recovery could not validate the saved record of file changes and the store keeps your saved files, so ask the volume administrator to check them against a matching intact copy.",
            false,
        ),
        "IntentFreshInstanceRequired" => (
            "Recovery could not take control of the writer and the store keeps your saved files, so retry when the server is reachable.",
            true,
        ),
        "RecoveryConflict" => (
            "Saved and published changes conflict and the store keeps your saved files, so inspect the conflicting files before trying to resolve them.",
            false,
        ),
        "WritableStoreOlder" => (
            "The saved files are older than the last work recorded for this store, so keep them and locate the matching newer files before trying recovery.",
            false,
        ),
        "WritableStoreReplaced" => (
            "GranaryFS stopped because the store directory changed while it was in use, so mount the disk with the original store before retrying.",
            true,
        ),
        _ => publication_remedy(name).or_else(|| writable_start_remedy(name))?,
    };
    let label;
    let name = if let Some(reason) = reason
        && matches!(name, "RecoveryJournalBlocked" | "WritableRecoveryRequired")
    {
        label = format!("{name}: {reason}");
        &label
    } else {
        name
    };
    Some((named_refusal_sentence(sentence, name), can_retry))
}

/// Names the refused publication whose changes are missing from the mount state.
fn unpublished_commit_sentence(publication: &str) -> String {
    named_refusal_sentence(
        &format!(
            "The changes from refused commit {publication} are missing from the mount state, so restore the matching overlay and repeat your original command."
        ),
        "RecoveryUnpublishedCommit",
    )
}

/// Renders the refusal and retry for a refused commit missing from the mount state.
/// `other_writer` owns the other changes when the original command named another writer.
pub(crate) fn unpublished_commit_diagnostic(
    publication_id: [u8; 16],
    other_changes: bool,
    other_writer: Option<[u8; 16]>,
    admission_refusal: Option<&granary_client::CoordinationError>,
    command: &str,
    retry: Result<String, &str>,
) -> String {
    let id = granary_core::encoding::hex(&publication_id);
    let detail = admission_refusal.map(|error| format!("{id} ({error})"));
    let sentence = unpublished_commit_sentence(detail.as_deref().unwrap_or(&id));
    let notice = if other_changes {
        let writer = other_writer.map_or_else(String::new, |writer| {
            format!("--writer {} and ", granary_core::encoding::hex(&writer))
        });
        format!(
            "To publish only the changes still in the mount state, repeat the original command with {writer}--acknowledge-missing-commit {id}."
        )
    } else {
        "To recover only the registered version, use a new store directory and approve writer takeover. After restoring the overlay, repeat the original command.".to_owned()
    };
    refusal_diagnostic(&sentence, true, command, Some(&notice), || {
        retry.map(|mut next| {
            if other_changes {
                next.push_str(" --acknowledge-missing-commit ");
                next.push_str(&shell_quote(&id));
            }
            next
        })
    })
}

/// Gives the remedy for a retained or archived publication refusal.
fn publication_remedy(name: &str) -> Option<(&'static str, bool)> {
    Some(match name {
        "SyncCommitUnresolved" | "RecoveryPublicationUnresolved" => (
            "Recovery could not confirm the outcome of a saved publication and the store keeps your saved files, so try again once the server is reachable.",
            true,
        ),
        "SyncCommitNotRetained" | "RecoveryPublicationMissing" => (
            "Recovery could not find the record for a saved publication and the store keeps your saved files, so restore the matching record if you have it.",
            false,
        ),
        "SyncCommitRecoveryRequired" => (
            "GranaryFS cannot safely settle the saved commit state, so keep the store and have the volume administrator inspect the journal and retained publication records.",
            false,
        ),
        "SyncCommitIdentity" => (
            "The publication identity does not match the saved commit state, so keep the store and have the volume administrator inspect the journal and retained publication records.",
            false,
        ),
        "RecoveryStale" => (
            "The published history no longer reaches the version the saved work was based on and the store keeps your saved files, so ask the volume administrator to check the volume's history.",
            false,
        ),
        "RecoveryArchivedLanded" => (
            "An archived publication was found in the published history and the store keeps your saved files, so stop processes using the volume and follow the archived-store instructions in the disk-loss recovery guide.",
            false,
        ),
        "RecoveryArchivedUnresolved" => (
            "The outcome of an archived publication is still unknown and the store keeps your saved files, so stop processes using the volume and follow the archived-store instructions in the disk-loss recovery guide.",
            false,
        ),
        "RecoveryRemoteIntegrity: archived non-landing contradicted" => (
            "The published history contradicts a saved publication outcome and the store keeps your saved files, so keep the volume read-only and ask the volume administrator to verify the history.",
            false,
        ),
        "RecoveryUnresolved" => (
            "The outcome of a saved publication is still unknown, so keep the store and follow the unresolved-publication instructions in the disk-loss recovery guide before approving another send.",
            false,
        ),
        "RecoveryResendUnanswered"
        | "RecoveryResendNoWrite"
        | "RecoveryResendPending"
        | "RecoveryResendInvalidAnswer" => (
            "Recovery tried sending the saved publication again and its outcome is still unsettled and the store keeps your saved files, so check the publication's outcome before deciding whether to try again.",
            false,
        ),
        name if name == "RecoveryRemoteIntegrity"
            || name.starts_with("RecoveryRemoteIntegrity: ") =>
        {
            (
                "Recovery could not verify the published history and the store keeps your saved files, so ask the volume administrator to check the history before retrying.",
                false,
            )
        }
        _ => return None,
    })
}

/// Gives the remedy for the start and admission refusals in the mount guide.
fn writable_start_remedy(name: &str) -> Option<(&'static str, bool)> {
    Some(match name {
        "NoTrustMode" | "ConflictingTrustModes" => ("Choose exactly one trust mode.", false),
        "WritableTrustServerRefused" | "WritableManifestRootRefused" => (
            "A writable mount requires the matching publisher key, so use it with --root-key.",
            false,
        ),
        "WritableAllowOtherRefused" => (
            "A writable mount is private to its owner, so remove the sharing option.",
            false,
        ),
        "WritableSeqRefused" => (
            "A writable mount discovers its own base version, so remove --seq.",
            true,
        ),
        "WritableSigningKeyRequired" => ("Supply the existing seed with --key-seed.", false),
        "WritableCredentialsRequired" => (
            "The writable mount needs a client certificate, private key and credential context, so supply all three.",
            false,
        ),
        "WritableStoreRequired" => ("Supply the writable store with --store-dir.", false),
        "CacheDirRequired" => (
            "Supply the mount's cache directory with --cache-dir.",
            false,
        ),
        "WritableKeyInputRefused" | "WritableCredentialInputRefused" => (
            "GranaryFS could not use the signing or client credential files, so check their permissions, contents and locations.",
            false,
        ),
        "WritableKeyMismatch" => (
            "The signing seed does not match the publisher key, so use the seed for the configured root key.",
            false,
        ),
        "WritableAuthorityRequired"
        | "WritableVolumeUnserved"
        | "WritableAuthorityUninitialised" => (
            "The authority is not ready for this volume, so ask the volume administrator to check that it serves the volume and has initialized its log.",
            false,
        ),
        "WritableAuthorityUnavailable" | "WritableIntentUnavailable" => (
            "GranaryFS could not reach the authority or get its answer, so restore service before retrying.",
            true,
        ),
        "WritableDiscoveryInvalid" | "WritableIntentDiscoveryInvalid" => (
            "GranaryFS could not verify the authority's answer, so ask the volume administrator to check the authority and publisher trust.",
            false,
        ),
        "WritableIntentResourcesMissing"
        | "WritableIntentAccessRefused"
        | "IntentNotImplemented" => (
            "GranaryFS could not use the authority's writer service, so ask the volume administrator to check its support and your access.",
            false,
        ),
        "NoHead" => (
            "The volume has no published version, so ask the publisher to publish one before mounting.",
            false,
        ),
        "StaleHead" => (
            "The server head is older than this cache allows, so ask the volume administrator to check the published history.",
            false,
        ),
        "CachedRootEquivocation" => (
            "Published roots disagree for the same version, so ask the volume administrator to check the published history.",
            false,
        ),
        "DegradedCacheRefused" => (
            "Another writer holds the cache lock, so give this mount its own cache directory.",
            false,
        ),
        "IntentSelectionChanged" => (
            "The writer selection changed, so inspect the new selection before approving recovery.",
            false,
        ),
        "IntentSelectedWriterMissing" => (
            "Recovery has no confirmed ownership for the selected writer, so keep the store and inspect the authority's writer selection.",
            false,
        ),
        "IntentRetryDeadline" => (
            "The writer request did not settle in time, so check the authority before retrying.",
            true,
        ),
        "SyncDeadline" => (
            "Recovery ran out of time while checking or finishing saved work, so retry with the same store.",
            true,
        ),
        "IntentFenced (ESTALE)" => (
            "The store no longer holds the writer grant for this mount, so stop the displaced instance and inspect the writer before approving takeover.",
            false,
        ),
        "WritableCacheCloseFailed" => (
            "GranaryFS could not close the cache after finishing the interrupted mount, so check the cache disk before retrying.",
            true,
        ),
        "WritableFinishLeaked" => (
            "GranaryFS could not detach the engine after finishing the interrupted mount, so retry and report the error if it recurs.",
            true,
        ),
        _ => return None,
    })
}

/// Uses the recorded cause to distinguish a retry from an evidence repair.
fn journal_blocked_remedy(reason: Option<&str>) -> (&'static str, bool) {
    match reason {
        Some("publication-answer") => (
            "Recovery has no answer for a saved publication attempt, so retry when the server is reachable.",
            true,
        ),
        Some("release") => (
            "Recovery could not confirm that the writer was released, so retry when the server is reachable.",
            true,
        ),
        Some("selected-root-content-missing") => (
            "Recovery needs missing file data or journal evidence, which can happen when an unpublished change set a file to the same size, so keep the store and retry after restoring the matching data.",
            false,
        ),
        Some("selected-root-content-damaged") => (
            "Recovery found staged bytes that disagree with the saved check, so keep the store and ask the volume administrator to inspect it.",
            false,
        ),
        Some("selected-root-damaged") => (
            "Recovery could not verify the saved evidence, so keep the store and have the volume administrator inspect it.",
            false,
        ),
        Some("selected-root-other-history") => (
            "The saved request describes a different history from the local journal, so keep the store and inspect the matching evidence.",
            false,
        ),
        Some("selected-root-no-matching-request") => (
            "The store has no saved request matching the selected version, so keep the store and inspect the writer's saved requests.",
            false,
        ),
        Some("selected-root-no-journal-prefix") => (
            "The saved request has no record binding it to the local changes, so keep the store and inspect the saved request and journal.",
            false,
        ),
        Some("selected-root-not-proved-published") => (
            "Recovery could not prove the selected version was published, so keep the store and have the volume administrator check the published history.",
            false,
        ),
        _ => (
            "Recovery could not finish checking or publishing saved work, so keep the store and check the recovery log and disk-loss recovery guide.",
            false,
        ),
    }
}

/// Appends a complete retry or the input remedy when the refusal permits a retry.
fn refusal_diagnostic<'a>(
    sentence: &str,
    can_retry: bool,
    command: &str,
    notice: Option<&str>,
    retry: impl FnOnce() -> Result<String, &'a str>,
) -> String {
    use std::fmt::Write as _;

    let mut diagnostic = sentence.to_owned();
    if can_retry {
        if let Some(notice) = notice {
            let _ = write!(diagnostic, "\n{notice}");
        }
        let next = retry().unwrap_or_else(|input| command_input_remedy(command, input));
        let _ = write!(diagnostic, "\n{next}");
    }
    diagnostic
}

/// The recovery step after the store could not be read or written.
const RECOVERY_STORE_IO_REMEDY: &str = "GranaryFS could not read or write the saved work and the store keeps your saved files, so check that its disk is mounted, accessible and has free space before retrying.";

/// Gives the terminal sentence and retry decision for coordination errors.
/// Damaged selected evidence uses the startup identifier when supplied.
pub(crate) fn coordination_remedy(
    error: &granary_client::CoordinationError,
    damage_name: Option<&str>,
) -> Option<(String, bool)> {
    use granary_client::{
        CoordinationError, OverlayError, RecoveryError, SelectedProofError, SyncRefusalKind,
    };

    match error {
        CoordinationError::SyncRefusal(kind) => {
            let sentence = match kind {
                SyncRefusalKind::MissingReference { .. } => {
                    "The server could not find a publication reference and the store keeps your saved files, so fix the missing reference before retrying."
                }
                SyncRefusalKind::InvalidReference { .. } => {
                    "The server could not validate a publication reference and the store keeps your saved files, so fix the invalid reference before retrying."
                }
                SyncRefusalKind::PublishWorkLimit { uncertain: true } => {
                    "The server refused the publication because the work exceeded its limit and the store keeps your saved files, so inspect the publication work before retrying."
                }
                _ => return None,
            };
            Some((named_refusal_sentence(sentence, &error.to_string()), true))
        }
        CoordinationError::Overlay(OverlayError::Io(error))
            if error.kind() != io::ErrorKind::InvalidData =>
        {
            Some((RECOVERY_STORE_IO_REMEDY.to_owned(), true))
        }
        // The remaining I/O error is invalid saved data, which a retry cannot repair.
        CoordinationError::Overlay(
            OverlayError::SelectedProof(SelectedProofError::Damaged)
            | OverlayError::ContentCorrupt
            | OverlayError::Io(_),
        )
        | CoordinationError::Recovery(RecoveryError::Journal(
            granary_client::PublicationStoreError {
                kind: granary_client::PublicationStoreErrorKind::RemoteIntegrity,
                ..
            },
        )) => {
            let reason = SelectedProofError::Damaged.to_string();
            let (sentence, can_retry) = journal_blocked_remedy(Some(&reason));
            let selected = matches!(
                error,
                CoordinationError::Overlay(OverlayError::SelectedProof(
                    SelectedProofError::Damaged
                ))
            );
            let label = match (damage_name, selected) {
                (Some(name), true) => format!("{name}: {reason}"),
                (None, true) => reason,
                (name, false) => name.unwrap_or("WritableRecoveryRequired").to_owned(),
            };
            Some((named_refusal_sentence(sentence, &label), can_retry))
        }
        CoordinationError::Recovery(RecoveryError::RemoteIntegrity(detail)) => {
            recovery_remedy(&format!("RecoveryRemoteIntegrity: {detail}"), None)
        }
        CoordinationError::Refused(name)
        | CoordinationError::Overlay(OverlayError::Refused(name))
        | CoordinationError::Recovery(RecoveryError::Refused(name)) => recovery_remedy(name, None),
        CoordinationError::Fenced { .. } => recovery_remedy("IntentFenced (ESTALE)", None),
        CoordinationError::RefusalReportsPending { .. } => {
            recovery_remedy("WritableRefusalReportsPending", None)
        }
        _ => None,
    }
}

/// Gives the next step after a journal path-limit refusal, ending with a safe retry.
pub(crate) fn path_limit_diagnostic(
    error: &impl fmt::Display,
    command: &str,
    retry: Result<String, &str>,
) -> String {
    let refusal = one_line(&error.to_string());
    match retry {
        Ok(next) => format!(
            "{refusal}. The store keeps any saved local changes, so use another store to publish a version that fits the journal limits, then run:\n{next}"
        ),
        Err(input) => format!(
            "{refusal}. The store keeps any saved local changes, so use another store to publish a version that fits the journal limits, then run {command} again.\n{}",
            command_input_remedy(command, input)
        ),
    }
}

/// Appends the recorded TLS pins using the spelling accepted by `--pin`.
pub(crate) fn write_recorded_tls_pins(diagnostic: &mut String, pins: &[SpkiPin]) {
    use std::fmt::Write as _;

    for pin in pins {
        let _ = write!(
            diagnostic,
            "\n  TLS pin {}",
            granary_net::config::render_tls_pin(pin)
        );
    }
}

/// Returns the exact recorded scope as settings that can be used in a command.
pub(crate) fn recorded_scope_settings(
    scope: &granary_core::retained_submission::Scope,
) -> Option<(&str, &[SpkiPin], CredentialContext)> {
    use granary_client::publication_config::publication_scope;

    let endpoint = std::str::from_utf8(&scope.authority_base).ok()?;
    let context =
        CredentialContext::new(std::str::from_utf8(&scope.credential_context).ok()?).ok()?;
    if context.as_str().starts_with('-')
        || one_line(endpoint) != endpoint
        || &publication_scope(endpoint, &scope.pins, &context).ok()? != scope
    {
        return None;
    }
    Some((endpoint, &scope.pins, context))
}

/// Renders a writable store refusal with safe recorded values and a retry or remedy.
pub(crate) fn writable_store_diagnostic<'a>(
    error: &granary_client::WritableStartError,
    command: &str,
    retry_notice: Option<&str>,
    retry: impl FnOnce(Option<(&str, &[SpkiPin], &CredentialContext)>) -> Result<String, &'a str>,
) -> Option<String> {
    use granary_client::WritableStartError;
    use std::fmt::Write as _;

    // These two formatters supply their own advice. Keep the extra notice
    // directly above the command when they can render one.
    let with_notice = |next| match retry_notice {
        Some(notice) => format!("{notice}\n{next}"),
        None => next,
    };
    if let WritableStartError::UnpublishedCommit {
        publication_id,
        other_changes,
    } = error
    {
        return Some(unpublished_commit_diagnostic(
            *publication_id,
            *other_changes,
            None,
            None,
            command,
            retry(None).map(with_notice),
        ));
    }
    if error.name() == "path bounds" {
        let next = retry(None).map(with_notice);
        return Some(path_limit_diagnostic(error, command, next));
    }
    if let WritableStartError::ReadView(_) = error
        && error.name() == "WritableReadViewRefused"
        && let Some((_, cause)) = error.to_string().split_once(": ")
    {
        let sentence = named_refusal_sentence(
            &format!(
                "GranaryFS could not open the published view ({cause}), so correct the cause before retrying."
            ),
            error.name(),
        );
        return Some(refusal_diagnostic(
            &sentence,
            true,
            command,
            retry_notice,
            || retry(None),
        ));
    }
    let remedy = match error {
        WritableStartError::Coordination(cause) => coordination_remedy(cause, Some(error.name())),
        WritableStartError::RefusedBecause { name, reason, .. } => {
            recovery_remedy(name, Some(reason))
        }
        WritableStartError::Refused(..) | WritableStartError::ReadView(_) => {
            recovery_remedy(error.name(), None)
        }
        _ => None,
    };
    if let Some((sentence, can_retry)) = remedy {
        return Some(refusal_diagnostic(
            &sentence,
            can_retry,
            command,
            retry_notice,
            || retry(None),
        ));
    }
    let WritableStartError::WritableStoreScopeDiffers { recorded, .. } = error else {
        return None;
    };

    let description = error.to_string();
    let mut diagnostic = one_line(description.strip_prefix("WritableStoreScopeDiffers: ")?);
    if let Some(first) = diagnostic.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    diagnostic = named_refusal_sentence(&diagnostic, error.name());
    let settings = recorded.as_deref().and_then(recorded_scope_settings);
    if let Some((endpoint, pins, context)) = &settings {
        let _ = write!(
            diagnostic,
            "\nThese values were recorded in this store by an earlier use.\n  Endpoint {endpoint}"
        );
        write_recorded_tls_pins(&mut diagnostic, pins);
        let _ = write!(diagnostic, "\n  Credential context {}", context.as_str());
    }
    diagnostic.push_str("\nFor a deliberate change, use a new store directory and keep this one.");
    if let Some(notice) = retry_notice {
        let _ = write!(diagnostic, "\n{notice}");
    }
    if let Some((endpoint, pins, context)) = settings {
        match retry(Some((endpoint, pins, &context))) {
            Ok(command) => {
                let _ = write!(
                    diagnostic,
                    "\nIf you recognise these values, run:\n{command}"
                );
            }
            Err(input) => {
                let _ = write!(diagnostic, "\n{}", command_input_remedy(command, input));
            }
        }
    } else {
        diagnostic.push_str("\nRecorded values are unavailable.\nCheck --endpoint and --credential-context before retrying.");
    }
    Some(diagnostic)
}

/// `text` with every control character (newline, carriage return, escape,
/// next line U+0085, and the rest) and the Unicode line and paragraph
/// separators (U+2028, U+2029) written as their Rust escapes, so it prints
/// as one line for terminals and for Unicode-aware line splitting alike, and
/// cannot drive the terminal. Printable text, non-ASCII included, is kept.
pub(crate) fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Set once a [`write_line`] does not finish within its bound: stderr is
/// stalled for the rest of the process, as far as a caller that checks
/// [`stderr_stalled`] is concerned.
static STDERR_STALLED: AtomicBool = AtomicBool::new(false);

/// Write a terminal diagnostic to stderr, including its trailing newline.
pub(crate) fn write_line(message: fmt::Arguments<'_>) {
    let finished = write_line_to(std::io::stderr(), message, WRITE_BOUND);
    if !finished {
        STDERR_STALLED.store(true, Ordering::Relaxed);
    }
}

/// Whether a [`write_line`] in this process has missed its bound.
pub(crate) fn stderr_stalled() -> bool {
    STDERR_STALLED.load(Ordering::Relaxed)
}

/// Write complete, pre-rendered recovery report lines directly to the OS.
/// Return the confirmed prefix and the reason delivery stopped, if any. The
/// output worker keeps its share of the delivery lease even after a timeout.
pub(crate) fn write_recovery_reports(
    lines: Vec<String>,
    lease: impl Send + 'static,
) -> (usize, Option<&'static str>) {
    write_recovery_reports_to(checked_recovery_stderr, lines, lease, WRITE_BOUND)
}

fn checked_recovery_stderr() -> io::Result<File> {
    let fd = std::io::stderr().as_fd().try_clone_to_owned()?;
    let file = File::from(fd);
    let kind = file.metadata()?.file_type();
    if kind.is_file() || kind.is_fifo() || (kind.is_char_device() && file.is_terminal()) {
        Ok(file)
    } else {
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn write_recovery_reports_to<W: Write>(
    destination: impl FnOnce() -> io::Result<W> + Send + 'static,
    lines: Vec<String>,
    lease: impl Send + 'static,
    bound: Duration,
) -> (usize, Option<&'static str>) {
    const UNSUPPORTED: &str = "stderr destination unsupported";
    const FAILED: &str = "stderr write failed";
    const EXPIRED: &str = "stderr deadline expired";

    let total = lines.len();
    if total == 0 {
        return (0, None);
    }
    let clock = InstantClock::default();
    let Some(started) = clock.start() else {
        return (0, Some(EXPIRED));
    };
    let remaining = Arc::new(move || {
        clock
            .elapsed(&started)
            .map_or(Duration::ZERO, |elapsed| bound.saturating_sub(elapsed))
    });
    let worker_remaining = Arc::clone(&remaining);
    let (confirmed, confirmations) = mpsc::channel();
    let worker = std::thread::Builder::new().spawn(move || {
        let _lease = lease;
        let Ok(mut destination) = destination() else {
            let _ = confirmed.send(Err(UNSUPPORTED));
            return;
        };
        for line in lines {
            let result = loop {
                if worker_remaining().is_zero() {
                    break Err(EXPIRED);
                }
                match destination.write(line.as_bytes()) {
                    Ok(count) if count == line.len() => break Ok(()),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    _ => break Err(FAILED),
                }
            };
            if confirmed.send(result).is_err() || result.is_err() {
                return;
            }
        }
    });
    if worker.is_err() {
        return (0, Some(FAILED));
    }

    for prefix in 0..total {
        let confirmation = confirmations.recv_timeout(remaining());
        // A queued confirmation can be received after the deadline. Freeze
        // the prefix before counting any such confirmation.
        if remaining().is_zero() {
            return (prefix, Some(EXPIRED));
        }
        match confirmation {
            Ok(Ok(())) => {}
            Ok(Err(reason)) => return (prefix, Some(reason)),
            Err(mpsc::RecvTimeoutError::Disconnected) => return (prefix, Some(FAILED)),
            Err(mpsc::RecvTimeoutError::Timeout) => return (prefix, Some(EXPIRED)),
        }
    }
    (total, None)
}

/// Attempt a complete diagnostic directly, waiting at most `bound` for its I/O.
///
/// A dedicated thread owns the destination and performs both the write and flush;
/// the caller waits on completion, never queue admission. On timeout the worker
/// is detached, so exit can proceed even if stderr's lock or write blocks forever.
/// Missing or partial output is an accepted outcome when the destination cannot
/// drain within the bound. Write errors and failure to start a worker also lose
/// the diagnostic; none may change the caller's exit code or trigger a panic.
/// No join follows the timeout. Returns whether the worker finished within the
/// bound (a failed write that returned in time counts as finished).
pub(crate) fn write_line_to<W: Write + Send + 'static>(
    mut destination: W,
    message: fmt::Arguments<'_>,
    bound: Duration,
) -> bool {
    let bytes = format!("{message}\n").into_bytes();
    let (done, finished) = mpsc::channel();
    // Builder returns an error instead of panicking if a thread cannot start,
    // which also makes this usable from inside the process's panic hook.
    if std::thread::Builder::new()
        .spawn(move || {
            let _ = destination
                .write_all(&bytes)
                .and_then(|()| destination.flush());
            let _ = done.send(());
        })
        .is_ok()
    {
        return finished.recv_timeout(bound).is_ok();
    }
    false
}

/// Hand each complete line to `report` without its newline, decoding
/// diagnostics lossily. `flush` reports a final partial line. With
/// [`write_line`], each attempt has its own timeout. Once `report` returns
/// false, the writer drops all later lines without waiting again.
pub(crate) struct BoundedLines<R: FnMut(fmt::Arguments<'_>) -> bool> {
    pending: Vec<u8>,
    stalled: bool,
    report: R,
}

impl<R: FnMut(fmt::Arguments<'_>) -> bool> BoundedLines<R> {
    pub(crate) fn new(report: R) -> Self {
        Self {
            pending: Vec::new(),
            stalled: false,
            report,
        }
    }

    fn send(&mut self, line: &[u8]) {
        if !self.stalled {
            let text = String::from_utf8_lossy(line);
            self.stalled = !(self.report)(format_args!("{text}"));
        }
    }
}

impl<R: FnMut(fmt::Arguments<'_>) -> bool> Write for BoundedLines<R> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.pending.extend_from_slice(bytes);
        while let Some(end) = self.pending.iter().position(|&byte| byte == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=end).collect();
            self.send(line.strip_suffix(b"\n").unwrap_or(&line));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.pending.is_empty() {
            let line = std::mem::take(&mut self.pending);
            self.send(&line);
        }
        Ok(())
    }
}

/// Replace the synchronous default hook before startup can hold any senders.
/// Returning leaves Rust's configured unwind/abort behavior and exit status intact.
pub(crate) fn install_panic_hook() {
    std::panic::set_hook(panic_hook(write_line));
}

/// The hook `install_panic_hook` installs, with its reporter as a parameter so a
/// test can install the real closure and observe what a panic reports.
pub(crate) fn panic_hook(
    report: fn(fmt::Arguments<'_>),
) -> Box<dyn Fn(&std::panic::PanicHookInfo<'_>) + Sync + Send + 'static> {
    Box::new(move |_| report_panic(report))
}

/// Report only the failure class. The hook takes no panic input: payloads,
/// thread names, locations and backtraces can carry operator data.
/// The reporter remains injectable to verify bounded delivery before unwinding.
pub(crate) fn report_panic(report: impl FnOnce(fmt::Arguments<'_>)) {
    report(format_args!("gran: panic: internal failure"));
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use tests::{shell_command, shell_command_args};
