// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Explicit writer recovery, with publication's credential and key custody.

mod cut_files;

use crate::{
    NoPinsRemedy, WallClock,
    admission::{ProcessCredentials, process_credentials, set_id_refusal},
    path_separation::refuse_managed_paths,
    pins_from,
    publish_config::{self, PublishConfiguration},
    terminal,
};
use granary_client::{
    ClientEvent, CoordinationError, LocalReport, LogPaths, OverlayConfig, OverlayDisk,
    PublishRoute, RecoveryCommand, RecoveryCommandError, RecoveryConflictInventory,
    RecoveryOutcome, Store, open_publish_route_with_client_credential,
    publication_config::{CredentialContext, publication_scope},
};
use granary_core::{encoding::hex, retained_submission::Scope, rng::ProcessRng, root::VolumeName};
use granary_net::{
    config::{ENV_TLS_PINS, render_tls_pin},
    endpoint::check_base,
    pin::SpkiPin,
    secure_random::OsSecureRandom,
};
use std::{
    ffi::{OsStr, OsString},
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

pub(crate) const HELP: &str = "gran recover <store-dir> <volume> --writer <32 lowercase hex> --key-seed <file>\n         --endpoint <url> --pin sha256/... --credential-context <name>\n         [--construction-workspace-mib N] [--overlay-cap-bytes N] [--acknowledge-takeover <writer>] [--acknowledge-resend <publication-id>]\n         [--client-cert FILE --client-key FILE] [--publisher-key ed25519:<64 lowercase hex>]\n\
         \x20        Repeat --publisher-key to trust multiple public keys.\n\
         \x20        Without the flag, trust only the signing key. An explicit set must\n\
         \x20        include that key.";

pub(crate) struct RecoverArgs {
    pub(crate) logging: crate::logging::Flags,
    construction_workspace_bytes: u64,
    overlay_cap_bytes: u64,
    explicit_workspace_default: bool,
    explicit_overlay_cap_default: bool,
    store_dir: PathBuf,
    volume: VolumeName,
    writer: [u8; 16],
    acknowledge_takeover: Option<[u8; 16]>,
    acknowledge_resend: Option<[u8; 16]>,
    endpoint: String,
    pins: Vec<SpkiPin>,
    key_seed: PathBuf,
    configuration: PublishConfiguration,
}

/// Parses explicit recovery options and records whether capacity defaults were typed.
#[expect(
    clippy::too_many_lines,
    reason = "keep the option grammar and its final validation together"
)]
pub(crate) fn parse(
    args: &[OsString],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<RecoverArgs, String> {
    let mut positional = Vec::new();
    let mut writer = None;
    let mut construction_workspace_bytes = None;
    let mut overlay_cap_bytes = None;
    let mut acknowledge_takeover = None;
    let mut acknowledge_resend = None;
    let mut endpoint = None;
    let mut pins = None;
    let mut key_seed = None;
    let mut configuration = PublishConfiguration::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let text = arg.to_str().unwrap_or_default();
        let mut value = || it.next().ok_or_else(|| format!("{text} needs a value"));
        let utf8 = |value: &OsString| {
            value
                .to_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{text}: value is not valid UTF-8"))
        };
        match text {
            "--construction-workspace-mib" => {
                construction_workspace_bytes = Some(crate::attach::parse_construction_workspace(
                    &utf8(value()?)?,
                )?);
            }
            "--overlay-cap-bytes" => {
                overlay_cap_bytes = Some(crate::attach::parse_overlay_cap(&utf8(value()?)?)?);
            }
            "--writer" | "--acknowledge-takeover" | "--acknowledge-resend" => {
                let raw = utf8(value()?)?;
                let id = crate::publication::parse_id(&raw).map_err(|_| {
                    format!("{text} must contain exactly 32 lowercase hexadecimal digits")
                })?;
                if text == "--writer" {
                    writer = Some(id);
                } else if text == "--acknowledge-takeover" {
                    acknowledge_takeover = Some(id);
                } else {
                    acknowledge_resend = Some(id);
                }
            }
            "--endpoint" => endpoint = Some(utf8(value()?)?),
            "--key-seed" => key_seed = Some(PathBuf::from(value()?)),
            "--pin" => pins.get_or_insert_with(Vec::new).extend(pins_from(
                "--pin",
                &utf8(value()?)?,
                NoPinsRemedy::RecoverHasNoSecondRoute,
            )?),
            flag if publish_config::FLAGS.contains(&flag) => {
                configuration.option(flag, Some(value()?.as_os_str()))?;
            }
            flag if flag.starts_with("--") => return Err("unknown recover option".into()),
            _ => positional.push(arg),
        }
    }
    configuration.validate(false)?;
    if configuration.context.is_none() {
        return Err("--credential-context is required for recovery".into());
    }
    let [store_dir, volume] = positional.as_slice() else {
        return Err(format!(
            "expected 2 positional arguments (store-dir, volume), got {}",
            positional.len()
        ));
    };
    if pins.is_none()
        && let Some(raw) = env(ENV_TLS_PINS)
    {
        pins = Some(pins_from(
            ENV_TLS_PINS,
            &raw,
            NoPinsRemedy::RecoverHasNoSecondRoute,
        )?);
    }
    let pins =
        pins.ok_or_else(|| "recovery requires --pin sha256/... (or GRANARY_TLS_PINS)".to_owned())?;
    granary_net::pin::PinnedServerVerifier::new(
        pins.clone(),
        granary_net::crypto_provider().into(),
    )
    .map_err(|error| granary_client::HttpStoreError::Pins(error).to_string())?;
    let workspace_default = granary_client::SyncOptions::default().workspace_bytes;
    let overlay_cap_default = crate::attach::DEFAULT_OVERLAY_CAP_BYTES;
    Ok(RecoverArgs {
        logging: crate::logging::Flags::default(),
        construction_workspace_bytes: construction_workspace_bytes.unwrap_or(workspace_default),
        overlay_cap_bytes: overlay_cap_bytes.unwrap_or(overlay_cap_default),
        explicit_workspace_default: construction_workspace_bytes == Some(workspace_default),
        explicit_overlay_cap_default: overlay_cap_bytes == Some(overlay_cap_default),
        store_dir: PathBuf::from(store_dir),
        volume: VolumeName::new(
            volume
                .to_str()
                .ok_or("volume name is not valid UTF-8")?
                .to_owned(),
        )
        .map_err(|error| error.to_string())?,
        writer: writer.ok_or("--writer is required")?,
        acknowledge_takeover,
        acknowledge_resend,
        endpoint: endpoint.ok_or("--endpoint is required")?,
        pins,
        key_seed: key_seed.ok_or("--key-seed is required")?,
        configuration,
    })
}

/// Renders a consent-free recovery command or returns the first input to supply manually.
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is one input of the recovery command line"
)]
pub(crate) fn recover_command(
    logging: &crate::logging::Flags,
    store: Option<&Path>,
    volume: &VolumeName,
    writer: [u8; 16],
    endpoint: &str,
    pins: &[SpkiPin],
    key_seed: Option<&Path>,
    context: Option<&CredentialContext>,
    certificate: Option<&Path>,
    key: Option<&Path>,
    publisher_keys: &[[u8; 32]],
    construction_workspace_bytes: u64,
    overlay_cap_bytes: u64,
    explicit_workspace_default: bool,
    explicit_overlay_cap_default: bool,
) -> Result<String, &'static str> {
    let mut command = logging.command("recover")?;
    let mut append = |name, flag: Option<&str>, value: &OsStr| {
        let word = terminal::shell_word(value).ok_or(name)?;
        if let Some(flag) = flag {
            command.push(' ');
            command.push_str(flag);
        }
        command.push(' ');
        command.push_str(&word);
        Ok::<_, &'static str>(())
    };

    let store = store.ok_or("the store path")?;
    // Recovery parses option-like positionals as flags even when quoted.
    let relative_store = store
        .as_os_str()
        .as_encoded_bytes()
        .starts_with(b"--")
        .then(|| Path::new(".").join(store));
    let store = relative_store.as_deref().unwrap_or(store);
    append("the store path", None, store.as_os_str())?;
    append("the volume", None, OsStr::new(volume.as_str()))?;
    append("--writer", Some("--writer"), OsStr::new(&hex(&writer)))?;

    // A caller can refuse before route admission, so check before echoing the endpoint.
    let endpoint = check_base(endpoint).map_err(|_| "--endpoint")?;
    append("--endpoint", Some("--endpoint"), OsStr::new(endpoint))?;
    if pins.is_empty() {
        return Err("--pin");
    }
    for pin in pins {
        append("--pin", Some("--pin"), OsStr::new(&render_tls_pin(pin)))?;
    }
    let key_seed = key_seed.ok_or("--key-seed")?;
    append("--key-seed", Some("--key-seed"), key_seed.as_os_str())?;
    let context = context.ok_or("--credential-context")?;
    append(
        "--credential-context",
        Some("--credential-context"),
        OsStr::new(context.as_str()),
    )?;
    for (flag, path) in [("--client-cert", certificate), ("--client-key", key)] {
        if let Some(path) = path {
            append(flag, Some(flag), path.as_os_str())?;
        }
    }
    for key in publisher_keys {
        append(
            "--publisher-key",
            Some("--publisher-key"),
            OsStr::new(&format!("ed25519:{}", hex(key))),
        )?;
    }
    if explicit_workspace_default
        || construction_workspace_bytes != granary_client::SyncOptions::default().workspace_bytes
    {
        if !construction_workspace_bytes.is_multiple_of(1_048_576) {
            return Err("--construction-workspace-mib");
        }
        let mib = construction_workspace_bytes / 1_048_576;
        append(
            "--construction-workspace-mib",
            Some("--construction-workspace-mib"),
            OsStr::new(&mib.to_string()),
        )?;
    }
    if explicit_overlay_cap_default || overlay_cap_bytes != crate::attach::DEFAULT_OVERLAY_CAP_BYTES
    {
        append(
            "--overlay-cap-bytes",
            Some("--overlay-cap-bytes"),
            OsStr::new(&overlay_cap_bytes.to_string()),
        )?;
    }
    Ok(command)
}

impl RecoverArgs {
    /// Supplies this call's settings to the consent-free recovery renderer.
    fn retry_command(
        &self,
        logging: &crate::logging::Flags,
        writer: [u8; 16],
        recorded: Option<(&str, &[SpkiPin], &CredentialContext)>,
    ) -> Result<String, &'static str> {
        self.retry_command_with_workspace(
            logging,
            writer,
            recorded,
            self.construction_workspace_bytes,
        )
    }

    /// Renders a consent-free retry using the supplied construction workspace.
    fn retry_command_with_workspace(
        &self,
        logging: &crate::logging::Flags,
        writer: [u8; 16],
        recorded: Option<(&str, &[SpkiPin], &CredentialContext)>,
        workspace_bytes: u64,
    ) -> Result<String, &'static str> {
        let (endpoint, pins, context) = match recorded {
            Some((endpoint, pins, context)) => (endpoint, pins, Some(context)),
            None => (
                &*self.endpoint,
                self.pins.as_slice(),
                self.configuration.context.as_ref(),
            ),
        };
        recover_command(
            logging,
            Some(&self.store_dir),
            &self.volume,
            writer,
            endpoint,
            pins,
            Some(&self.key_seed),
            context,
            self.configuration.certificate.as_deref(),
            self.configuration.key.as_deref(),
            self.configuration.publishers.explicit_keys(),
            workspace_bytes,
            self.overlay_cap_bytes,
            self.explicit_workspace_default,
            self.explicit_overlay_cap_default,
        )
    }

    /// Reminds a caller who gave consent that a printed retry leaves it out.
    fn consent_notice(&self) -> Option<&'static str> {
        (self.acknowledge_takeover.is_some() || self.acknowledge_resend.is_some())
            .then_some("If recovery asks for consent, give it again for the new call.")
    }
}

/// Reports workspace exhaustion and returns any applicable retry or input remedy.
fn retry_advice(error: &RecoverRunError, error_text: &str, args: &RecoverArgs) -> Option<String> {
    let (workspace, larger) = match (error, error_text) {
        (
            RecoverRunError::Command(RecoveryCommandError::Coordination(
                CoordinationError::Refused("SyncWorkspaceExhausted"),
            )),
            _,
        ) => {
            let (sentence, larger) =
                crate::attach::construction_workspace_diagnostic(args.construction_workspace_bytes);
            terminal::write_line(format_args!("{sentence}"));
            (larger?.checked_mul(1_048_576)?, larger)
        }
        (
            _,
            "intent refused: RecoveryJournalBlocked"
            | "intent refused: IntentFreshInstanceRequired",
        ) => (args.construction_workspace_bytes, None),
        _ => return None,
    };
    let next = args
        .retry_command_with_workspace(&args.logging, args.writer, None, workspace)
        .unwrap_or_else(|input| {
            if let Some(mib) = larger {
                crate::attach::construction_workspace_input_remedy("gran recover", input, mib)
            } else {
                terminal::command_input_remedy("gran recover", input)
            }
        });
    Some(match args.consent_notice() {
        Some(notice) => format!("{notice}\n{next}"),
        None => next,
    })
}

/// Renders a consent-free retry with full paths and the effective recovery values.
fn full_paths_retry_command(args: &RecoverArgs) -> Option<String> {
    args.retry_command(&args.logging.with_full_paths(), args.writer, None)
        .ok()
}

pub(crate) fn invoke(args: &RecoverArgs, paths: LogPaths) -> ExitCode {
    let mut pending = None;
    let result = run(args, &process_credentials(), &mut pending);
    let stdout = std::io::stdout();
    invoke_result(result, pending, paths, &mut stdout.lock(), Some(args))
}

/// Emits the recovery outcome and cut-file advice, with any retry last.
#[expect(
    deprecated,
    reason = "accept the retained legacy recovery enum variants"
)]
fn invoke_result(
    result: Result<RecoveryOutcome, RecoverRunError>,
    pending: Option<&'static str>,
    paths: LogPaths,
    stdout: &mut impl Write,
    args: Option<&RecoverArgs>,
) -> ExitCode {
    let failed = result.is_err() || pending.is_some();
    let completion = if pending.is_some() {
        ""
    } else {
        " Start the writable mount with this store."
    };
    let mut cut_advice = Vec::new();
    let mut store_diagnostic = None;
    let mut retry = None;
    match result {
        Ok(RecoveryOutcome::NothingOwed) => {}
        Ok(RecoveryOutcome::Released { landed_seq }) => match landed_seq {
            Some(seq) => terminal::write_line(format_args!(
                "Released: A recovery publication landed at seq {seq} and recovery released the writer row.{completion}"
            )),
            None => terminal::write_line(format_args!(
                "Released: Recovery released the writer row; no publication landed in this run.{completion}"
            )),
        },
        Ok(
            RecoveryOutcome::JournalFinished { .. }
            | RecoveryOutcome::JournalFinishedAfterRefusal { .. }
            | RecoveryOutcome::JournalFinishedWithUnavailableRefusalReport { .. },
        ) => terminal::write_line(format_args!(
            "JournalFinished: Journal recovery completed and the writer row was released.{completion}"
        )),
        Err(error) => {
            if matches!(error, RecoverRunError::SigningKeyRefused(_)) {
                ClientEvent::recovery_signing_key_refused().emit();
            }
            if let Some(inventory) = error.conflict_inventory() {
                if write_inventory(stdout, inventory, paths).is_err() {
                    terminal::write_line(format_args!(concat!(
                        "gran recover: RecoveryConflictInventoryOutput: B5 inventory output failed. ",
                        "Treat the capture as incomplete and preserve the store."
                    )));
                }
                if let Some(args) = args {
                    let connection = cut_files::Connection {
                        volume: &args.volume,
                        endpoint: &args.endpoint,
                        pins: &args.pins,
                    };
                    let retry = (paths == LogPaths::Redacted)
                        .then(|| full_paths_retry_command(args))
                        .flatten();
                    cut_advice = cut_files::lines(inventory, &connection, paths, retry.as_deref());
                }
            }
            store_diagnostic = args.and_then(|args| error.store_diagnostic(args));
            if store_diagnostic.is_none() {
                let error_text = error.to_string();
                terminal::write_line(format_args!("{}", refusal_line(&error_text)));
                if let Some(remedy) = remedy(&error_text) {
                    terminal::write_line(format_args!("{remedy}"));
                }
                retry = args.and_then(|args| retry_advice(&error, &error_text, args));
            }
        }
    }
    if let Some(reason) = pending {
        terminal::write_line(format_args!(
            "gran recover: archived publication refusal reports pending: {reason}"
        ));
        if reason.starts_with("stderr ") {
            terminal::write_line(format_args!("Retry gran recover with writable stderr."));
        }
    }
    for line in cut_advice {
        terminal::write_line(format_args!("gran recover: {line}"));
    }
    // Keep the retry as the last line even when report delivery failed.
    if let Some(diagnostic) = store_diagnostic.or(retry) {
        terminal::write_line(format_args!("{diagnostic}"));
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn write_inventory(
    stdout: &mut impl Write,
    inventory: &RecoveryConflictInventory,
    paths: LogPaths,
) -> std::io::Result<()> {
    let bytes = inventory.stdout_bytes(paths)?;
    write_inventory_buffer(stdout, &bytes)
}

fn write_inventory_buffer(stdout: &mut impl Write, bytes: &[u8]) -> std::io::Result<()> {
    stdout.write_all(bytes)?;
    stdout.flush()
}

#[derive(Debug)]
enum RecoverRunError {
    Message(String),
    Command(RecoveryCommandError),
    SigningKeyRefused(&'static str),
}

impl RecoverRunError {
    /// Renders a local store or writer refusal and a safe retry when available.
    fn store_diagnostic(&self, args: &RecoverArgs) -> Option<String> {
        use granary_client::{
            OverlayError, PublicationStoreError, PublicationStoreErrorKind, RecoveryError,
            WritableStartError,
        };

        let Self::Command(error) = self else {
            return None;
        };
        match error {
            RecoveryCommandError::Coordination(
                CoordinationError::Overlay(OverlayError::PathLimit(_))
                | CoordinationError::Recovery(RecoveryError::Journal(PublicationStoreError {
                    kind: PublicationStoreErrorKind::PathLimit,
                    ..
                })),
            )
            | RecoveryCommandError::Publication(RecoveryError::Journal(PublicationStoreError {
                kind: PublicationStoreErrorKind::PathLimit,
                ..
            })) => {
                let diagnostic = terminal::path_limit_diagnostic(
                    error,
                    "gran recover",
                    args.retry_command(&args.logging, args.writer, None),
                );
                return Some(format!("gran recover: {diagnostic}"));
            }
            RecoveryCommandError::Coordination(CoordinationError::Overlay(
                OverlayError::CutOperationAcrossOwedCommit(blocked),
            )) => {
                let error = WritableStartError::Coordination(CoordinationError::Overlay(
                    OverlayError::CutOperationAcrossOwedCommit(*blocked),
                ));
                return Some(refusal_line(&error.to_string()));
            }
            RecoveryCommandError::Coordination(CoordinationError::Overlay(
                OverlayError::Refused("cut operation beside unmatched mark"),
            )) => {
                let error = WritableStartError::Coordination(CoordinationError::Overlay(
                    OverlayError::Refused("cut operation beside unmatched mark"),
                ));
                return Some(refusal_line(&error.to_string()));
            }
            _ => (),
        }
        if matches!(error, RecoveryCommandError::UnpublishedCommit { .. }) {
            let refusal = refusal_line(&error.to_string());
            let next = args
                .retry_command(&args.logging, args.writer, None)
                .unwrap_or_else(|input| terminal::command_input_remedy("gran recover", input));
            return Some(format!(
                "{refusal}.\n\
                 Preserve this store. To recover only the registered version, use a new store directory and \
                 approve writer takeover. To retry recovery of the saved changes, put its overlay directory or mount \
                 journal back.\n{next}"
            ));
        }
        if let RecoveryCommandError::WriterMismatch { volume, writer, .. } = error {
            let mut diagnostic = refusal_line(&error.to_string());
            if *volume == args.volume {
                let next = args
                    .retry_command(&args.logging, *writer, None)
                    .unwrap_or_else(|input| terminal::command_input_remedy("gran recover", input));
                diagnostic.push_str(".\n");
                diagnostic.push_str(&next);
            }
            return Some(diagnostic);
        }
        let RecoveryCommandError::Start(error) = error else {
            return None;
        };
        let diagnostic = terminal::writable_store_diagnostic(
            error,
            "gran recover",
            args.consent_notice(),
            |recorded| args.retry_command(&args.logging, args.writer, recorded),
        )?;
        Some(format!("gran recover: {diagnostic}"))
    }

    fn conflict_inventory(&self) -> Option<&RecoveryConflictInventory> {
        match self {
            Self::Command(error) => error.conflict_inventory(),
            Self::Message(_) | Self::SigningKeyRefused(_) => None,
        }
    }
}

impl std::fmt::Display for RecoverRunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Message(error) => f.write_str(error),
            Self::Command(error) => error.fmt(f),
            Self::SigningKeyRefused(detail) => write!(f, "RecoverySigningKeyRefused: {detail}"),
        }
    }
}

impl From<String> for RecoverRunError {
    fn from(error: String) -> Self {
        Self::Message(error)
    }
}

impl From<&'static str> for RecoverRunError {
    fn from(error: &'static str) -> Self {
        Self::Message(error.to_owned())
    }
}

/// The refusal as one terminal line, with control characters escaped.
fn refusal_line(error: &str) -> String {
    format!("gran recover: {}", terminal::one_line(error))
}

/// Gives the operator action for a named recovery refusal.
fn remedy(error: &str) -> Option<&'static str> {
    match error {
        "intent refused: RecoveryJournalBlocked" => Some(
            "Preserve this store. Journal recovery is incomplete; inspect the reported reason before retrying. Restore authenticated access or service before retrying transient failures; free space outside retained recovery files for capacity failures. Missing evidence, namespace mismatch or retained debt requires inspection or restoration of matching evidence. For release uncertainty, restore service and run gran recover again with this store; it can still finish the release after its deadline.",
        ),
        "intent refused: IntentFreshInstanceRequired" => Some(
            "Preserve this store; do not delete its overlay area. This run does not hold the writer's grant. Restore service, then run gran recover again with this store; it can still finish an earlier run's release after that release's deadline.",
        ),
        "intent refused: RecoveryConflict" | "RecoveryConflict" => Some(
            "Preserve this store and inspect the reported collision. Recovery requires a supported resolution that changes the conflict or head before retrying.",
        ),
        "intent refused: RecoveryArchivedLanded" => Some(
            "stop every process using the volume; preserve <old-store> unchanged: do not delete it, reuse it as cache/store, or run recover/resend against it. Read each known published file with gran cat <volume> <path> --seq <published-seq> --root-key ... --endpoint ... --pin ... --cache-dir <separate-read-cache>, using the recover.archived_landed seq. If service may proceed without the old unpublished changes, use empty separate <fresh-store> and <fresh-cache> paths: gran mount <volume> <mountpoint> --writable --endpoint ... --pin ... --root-key ... --key-seed ... --store-dir <fresh-store> --client-cert ... --client-key ... --credential-context ... --cache-dir <fresh-cache>. This acquires a fresh writer; retry a cursor race with that same fresh store. If admission or row quota still refuses, preserve the old store and use gran cat until it clears. No command currently reapplies the preserved residual; the planned overlay-discard verb owns its in-place disposition",
        ),
        "intent refused: RecoveryArchivedUnresolved" => Some(
            "stop every process using the volume; preserve <old-store> unchanged: do not delete it, reuse it as cache/store, or run recover/resend against it. The unresolved seq is not claimed published: read each known published file with gran cat <volume> <path> --seq <independently-known-published-seq> --root-key ... --endpoint ... --pin ... --cache-dir <separate-read-cache>. If service may proceed without the old unpublished changes, use empty separate <fresh-store> and <fresh-cache> paths: gran mount <volume> <mountpoint> --writable --endpoint ... --pin ... --root-key ... --key-seed ... --store-dir <fresh-store> --client-cert ... --client-key ... --credential-context ... --cache-dir <fresh-cache>. This acquires a fresh writer; retry a cursor race with that same fresh store. If admission or row quota still refuses, preserve the old store and use gran cat until it clears. No command currently reapplies the preserved residual; the planned overlay-discard verb owns its in-place disposition",
        ),
        "RecoveryRemoteIntegrity: archived non-landing contradicted" => Some(
            "the authority/storage administrator must investigate the numbered root, decision log and trusted storage history; no authority repair command exists. Keep the volume read-only and preserve <old-store> unchanged until the administrator restores or validates the authoritative chain. Then read each known published file with gran cat <volume> <path> --seq <verified-published-seq> --root-key ... --endpoint ... --pin ... --cache-dir <separate-read-cache>. If service may proceed without the old unpublished changes, use empty separate <fresh-store> and <fresh-cache> paths: gran mount <volume> <mountpoint> --writable --endpoint ... --pin ... --root-key ... --key-seed ... --store-dir <fresh-store> --client-cert ... --client-key ... --credential-context ... --cache-dir <fresh-cache>. Retry a cursor race with that same fresh store; if admission or row quota still refuses, use gran cat until it clears. Do not delete or reuse the old store, or run recover/resend against it; no command currently reapplies its residual, whose in-place disposition belongs to the planned overlay-discard verb",
        ),
        "intent refused: RecoveryUnresolved" => Some(
            "inspect the retained publication; --acknowledge-resend <publication-id> permits one exact send and keeps the fence until evidence settles it",
        ),
        "intent refused: RecoveryResendUnanswered"
        | "intent refused: RecoveryResendNoWrite"
        | "intent refused: RecoveryResendPending"
        | "intent refused: RecoveryResendInvalidAnswer" => Some(
            "one exact resend was sent; inspect its retained answer and fence before deciding what to do next",
        ),
        _ => None,
    }
}

/// Runs recovery with the admitted route, signing key and publisher trust.
fn run(
    args: &RecoverArgs,
    credentials: &ProcessCredentials,
    pending: &mut Option<&'static str>,
) -> Result<RecoveryOutcome, RecoverRunError> {
    if let Some(error) = set_id_refusal(credentials) {
        return Err(error.into());
    }
    refuse_managed_paths(&args.key_seed, args.configuration.key.as_deref(), &args.store_dir, None)
        .map_err(|_| "RecoveryManagedPaths: signing material and store must not nest; inspect the configured paths")?;
    let context = args
        .configuration
        .context
        .as_ref()
        .ok_or("--credential-context is required for recovery")?;
    let scope = publication_scope(&args.endpoint, &args.pins, context)
        .map_err(|error| error.to_string())?;
    let credential = args
        .configuration
        .load(credentials.euid)
        .map_err(|error| error.to_string())?;
    let route = open_publish_route_with_client_credential(
        &args.endpoint,
        Some(args.pins.clone()),
        false,
        None,
        credential,
        &|name| std::env::var(name).ok(),
    )
    .map_err(|error| error.to_string())?;
    let PublishRoute::Server(remote) = route else {
        return Err("recovery requires server authority".into());
    };
    let key =
        granary_client::load_existing_signing_key_with_spare(&args.key_seed, credentials.euid)
            .map_err(|_| {
                RecoverRunError::SigningKeyRefused(
                    "signing seed failed custody or could not be loaded",
                )
            })?;
    let spare = key.spare.ok_or(RecoverRunError::SigningKeyRefused(
        "signing seed did not yield an engine key",
    ))?;
    let trusted = args
        .configuration
        .publishers
        .build(*key.key.public_key())
        .map_err(|error| error.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "runtime could not be created")?;
    let (outcome, reports) = RecoveryCommand {
        construction_workspace_bytes: args.construction_workspace_bytes,
        local: local(args, credentials.euid)?,
        config: overlay_config(args, scope, credentials.euid),
        transport: remote.as_ref(),
        runtime: &runtime,
        signer: &key.key,
        publisher_keys: &trusted,
        writer: args.writer,
        acknowledge_takeover: args.acknowledge_takeover,
        acknowledge_resend: args.acknowledge_resend,
        faults: granary_client::FaultControl::default(),
    }
    .run_with_refusal_reports(
        &std::sync::Arc::new(WallClock),
        spare,
        &mut OsSecureRandom::new(),
        ProcessRng::new(),
        |reports, delivery_lock| {
            let lines = reports.iter().map(archived_refusal_line).collect();
            terminal::write_recovery_reports(lines, delivery_lock)
        },
    );
    // A timed-out blocking task can retain the store. Let the command
    // return its result while the task still holds its original lock.
    runtime.shutdown_background();
    *pending = reports;
    if let Some(report) = no_local_state_report(args, &outcome) {
        report.emit_before_output();
    }
    outcome.map_err(RecoverRunError::Command)
}

/// The report that the store has no local state for the volume, if recovery
/// stopped for takeover consent and found none.
fn no_local_state_report(
    args: &RecoverArgs,
    outcome: &Result<RecoveryOutcome, RecoveryCommandError>,
) -> Option<LocalReport> {
    let Err(RecoveryCommandError::Acknowledgement {
        no_local_state: true,
        ..
    }) = outcome
    else {
        return None;
    };
    let store = std::path::absolute(&args.store_dir).unwrap_or_else(|_| args.store_dir.clone());
    Some(LocalReport::no_local_state(&args.volume, &store))
}

fn archived_refusal_line(report: &granary_core::overlay_ownership::RefusalReport) -> String {
    let token = report.refusal.token();
    let publication = crate::publication_report::hex(&report.publication_id);
    format!("gran recover: archived publication refusal {token} (publication {publication})\n")
}

fn overlay_config(args: &RecoverArgs, scope: Scope, euid: u32) -> OverlayConfig {
    OverlayConfig {
        scope,
        volume: args.volume.clone(),
        euid,
        cap: args.overlay_cap_bytes,
        ownership_completion_reserve: granary_core::overlay_ownership::REPLACEMENT_RESERVE,
        instance: [0; 16],
    }
}

/// Open the locked store and its overlay I/O at the root the store resolved.
/// A missing store leaves recovery with no local store unless takeover was acknowledged.
fn local(args: &RecoverArgs, euid: u32) -> Result<Option<(Store, OverlayDisk)>, RecoverRunError> {
    let acknowledged = args.acknowledge_takeover == Some(args.writer);
    // A missing path needs no parent open, which may require read permission
    // on a parent that the process can only search.
    let missing = std::fs::symlink_metadata(&args.store_dir)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
    let existing = if missing {
        None
    } else {
        match Store::open_existing_for_write(&args.store_dir) {
            Err(granary_client::StoreError::MissingStore { .. }) => None,
            result => Some(result),
        }
    };
    let store = match existing {
        Some(result) => result,
        None if acknowledged => Store::open(&args.store_dir),
        None => return Ok(None),
    }
    .map_err(|error| error.unquoted())?;
    let io = OverlayDisk::new(store.publication_root(), euid);
    Ok(Some((store, io)))
}

#[cfg(test)]
pub(crate) use tests::assert_recovery_arguments;
#[cfg(test)]
mod tests;
