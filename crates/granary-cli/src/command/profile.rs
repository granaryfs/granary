// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Local installation of public connection settings from a trusted card.

use std::ffi::OsString;
use std::io::{self, BufRead as _, IsTerminal as _, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use granary_client::{
    ProfileLocation, ProfileMatches, ProfileStore, ProfileStoreError, open_regular_read,
};
use granary_core::overlay_discard::hex;
use granary_net::{
    config::render_tls_pin,
    connection_card::{CARD_RAW_MAX, ConnectionCard, DecodedCard, ProfileName, decode},
};
use granary_store::crypto::key_id;

use crate::{
    ProcessCredentials,
    command::split_attached_long_option,
    process_credentials, set_id_refusal,
    terminal::{self, shell_quote},
    usage,
};

#[cfg(test)]
mod tests;

const IMPORT_HELP_COMMAND: &str = "gran profile import --help";
const INVALID_OVERRIDE: &str = "GRANARY_PROFILE_DIR must be an absolute path";
const INVALID_HOME: &str = "the default profile store needs an absolute HOME";
pub(super) const HELP: &str = "\
gran profile import [--name <profile>] [--replace] [[--] <source>]\n\
\n\
Omit the source to paste a card, give a file path, or use - to read stdin.\n\
Use one unbroken public card from a trusted source, all lowercase or all uppercase.\n\
Use a file or redirected stdin if the card exceeds your terminal's line limit.";

#[derive(Debug, PartialEq, Eq)]
enum Source {
    Paste,
    Stdin,
    File(PathBuf),
}

#[derive(Debug)]
struct Args {
    source: Source,
    name: Option<ProfileName>,
    replace: bool,
}

/// Whether `word` can be the separate value of an option.
pub(super) fn is_name_value(word: &OsString) -> bool {
    !word.as_encoded_bytes().starts_with(b"--")
}

fn parse(args: &[OsString]) -> Result<Args, &'static str> {
    let mut source = None;
    let mut name = None;
    let mut replace = false;
    let mut operands_only = false;
    let mut args = args.iter().peekable();
    while let Some(arg) = args.next() {
        if !operands_only && arg == "--" {
            operands_only = true;
            continue;
        }
        if !operands_only && arg.as_encoded_bytes().starts_with(b"-") && arg != "-" {
            let (option, attached) = split_attached_long_option(arg)
                .map_or((arg.to_str().unwrap_or_default(), None), |(name, value)| {
                    (name, Some(value))
                });
            match option {
                "--name" => {
                    if name.is_some() {
                        return Err("--name given more than once");
                    }
                    let value = attached
                        .or_else(|| {
                            args.next_if(|value| is_name_value(value))
                                .map(OsString::as_os_str)
                        })
                        .ok_or("--name needs a value")?;
                    name = Some(
                        ProfileName::parse(value.as_encoded_bytes())
                            .map_err(|_| "invalid value for --name")?,
                    );
                }
                "--replace" => {
                    if attached.is_some() {
                        return Err("--replace does not take a value");
                    }
                    if replace {
                        return Err("--replace given more than once");
                    }
                    replace = true;
                }
                _ => return Err("unknown option"),
            }
        } else {
            if source.is_some() {
                return Err("expected at most one card source");
            }
            source = Some(if arg == "-" {
                Source::Stdin
            } else {
                Source::File(PathBuf::from(arg))
            });
        }
    }
    Ok(Args {
        source: source.unwrap_or(Source::Paste),
        name,
        replace,
    })
}

pub(crate) fn invoke(args: &[OsString]) -> ExitCode {
    let reason = match args {
        [command, operands @ ..] if command == "import" => {
            return match parse(operands) {
                Ok(args) => import(&args),
                Err(reason) => usage(
                    format_args!("gran profile import: {reason}"),
                    IMPORT_HELP_COMMAND,
                ),
            };
        }
        [] => "expected a subcommand",
        _ => "unknown subcommand",
    };
    usage(
        format_args!("gran profile: {reason}"),
        "gran profile --help",
    )
}

/// Resolve the single selected store after the caller has checked set-ID admission.
pub(crate) fn profile_root() -> Result<ProfileLocation, String> {
    let env_path = |name| std::env::var_os(name).map(PathBuf::from);
    if let Some(path) = env_path("GRANARY_PROFILE_DIR") {
        return if path.is_absolute() {
            Ok(ProfileLocation::Override(path))
        } else {
            Err(INVALID_OVERRIDE.to_owned())
        };
    }
    if let Some(path) = env_path("XDG_CONFIG_HOME").filter(|path| path.is_absolute()) {
        return Ok(ProfileLocation::XdgConfig(path));
    }
    env_path("HOME")
        .filter(|path| path.is_absolute())
        .map(ProfileLocation::Home)
        .ok_or_else(|| INVALID_HOME.to_owned())
}

pub(crate) fn load_for_cat(
    volume: &str,
    name: &ProfileName,
    euid: u32,
) -> Result<DecodedCard, String> {
    let location = profile_root().map_err(|reason| location_message("cat", &reason))?;
    let saved = ProfileStore::new(location, euid)
        .load(name)
        .map_err(|error| store_message("cat", &error, name))?
        .ok_or_else(|| {
            let retry = import_command(false, Some(name));
            format!(
                "gran cat: unknown profile {name}; check the name in {volume}@{name} or run '{retry}' with a trusted card."
            )
        })?;
    if saved.card().volume.as_str() != volume {
        return Err(format!(
            "gran cat: profile {name} has no publisher key for volume {volume}; run 'gran cat --help' for profile selection."
        ));
    }
    Ok(saved)
}

fn import(args: &Args) -> ExitCode {
    let credentials = process_credentials();
    let stdin = io::stdin();
    let stdin_terminal = stdin.is_terminal();
    import_with_credentials(
        args,
        &credentials,
        &mut stdin.lock(),
        stdin_terminal,
        &mut report,
    )
    .map_or_else(|exit| exit, |()| ExitCode::SUCCESS)
}

fn import_with_credentials(
    args: &Args,
    credentials: &ProcessCredentials,
    stdin: &mut dyn Read,
    stdin_terminal: bool,
    report: &mut dyn FnMut(&str),
) -> Result<(), ExitCode> {
    if let Some(reason) = set_id_refusal(credentials) {
        return Err(runtime_refusal(&reason, report));
    }

    let decoded = read_source(&args.source, stdin, stdin_terminal, report)
        .map_err(str::to_owned)
        .and_then(|raw| decode(&raw).map_err(|error| error.to_string()))
        .map_err(|reason| {
            let retry = import_command(false, args.name.as_ref());
            report(&format!("gran profile import: {reason}; get a valid card through a trusted channel and run '{retry}'."));
            ExitCode::FAILURE
        })?;
    let card = decoded.card();
    let name = args.name.as_ref().unwrap_or(&card.suggested_profile);
    let location = profile_root().map_err(|reason| {
        report(&location_message("profile import", &reason));
        ExitCode::FAILURE
    })?;
    let store = ProfileStore::new(location, credentials.euid);
    let loaded = store.load(name).and_then(|previous| {
        store
            .matches(name, &decoded)
            .map(|matches| (previous, matches))
    });
    let (previous, matches) =
        loaded.map_err(|error| store_refusal(&error, name, args.name.as_ref(), report))?;
    let changed = previous
        .as_ref()
        .filter(|saved| !same_settings(saved.card(), card));

    report(&format!("Profile: {name}"));
    if let Some(old) = changed {
        report("Old connection settings:");
        review_settings(old.card(), report);
        report("New connection settings:");
    }
    review_settings(card, report);
    if card.pins.len() == 1 {
        report(
            "This card supplies one TLS pin. If it changes, obtain a fresh card from a trusted source.",
        );
    }
    review_matches(&matches, card, report);

    if let Some(old) = changed {
        if old.card().publisher_key != card.publisher_key {
            report(&format!(
                "Replacing the publisher key changes which signer this profile trusts for volume {}.",
                card.volume.as_str()
            ));
        }
        confirm_replacement(args, name, stdin, stdin_terminal, report)?;
    }

    let status = if previous.is_some() && changed.is_none() {
        format!("Profile {name} already has these connection settings.")
    } else {
        store
            .save(name, &decoded, previous.as_ref())
            .map_err(|error| store_refusal(&error, name, args.name.as_ref(), report))?;
        if previous.is_none() {
            format!("Imported profile {name}.")
        } else {
            format!("Replaced profile {name}.")
        }
    };
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{status}")
        .and_then(|()| write_mount_instructions(&mut stdout, card))
        .and_then(|()| stdout.flush())
        .map_err(|_| runtime_refusal("cannot write import status", report))?;
    if previous.is_none() {
        report("Compare these fingerprints with your trusted card source before the first read.");
    }
    report(&format!(
        "To read a file, run 'gran cat {}@{name} PATH' with its path in place of PATH.",
        card.volume.as_str()
    ));
    Ok(())
}

/// Writes shell commands to prepare the mountpoint and mount the card's volume.
fn write_mount_instructions(out: &mut impl io::Write, card: &ConnectionCard) -> io::Result<()> {
    let volume = shell_quote(card.volume.as_str());
    let mount_dir = shell_quote("./mnt");
    let endpoint = shell_quote(&card.endpoint);
    let pins = shell_quote(
        &card
            .pins
            .iter()
            .map(render_tls_pin)
            .collect::<Vec<_>>()
            .join(","),
    );
    let publisher = shell_quote(&format!("ed25519:{}", hex(&card.publisher_key)));
    let cache_dir = shell_quote("./granary-mount-cache");
    writeln!(
        out,
        "mkdir -p {mount_dir}\ngran mount {volume} {mount_dir} --endpoint {endpoint} --pin {pins} --root-key {publisher} --cache-dir {cache_dir}"
    )
}

fn same_settings(old: &ConnectionCard, new: &ConnectionCard) -> bool {
    old.instance_id == new.instance_id
        && old.endpoint == new.endpoint
        && old.pins == new.pins
        && old.volume == new.volume
        && old.publisher_key == new.publisher_key
}

/// Report the settings of a card that a person compares before trusting it.
pub(super) fn review_settings(card: &ConnectionCard, report: &mut dyn FnMut(&str)) {
    report(&format!("Instance ID: {}", grouped_hex(&card.instance_id)));
    report(&format!("Endpoint: {}", card.endpoint));
    if let Some(organization) = &card.organization {
        report(&format!("Organization: {organization}"));
    }
    report(&format!("Volume: {}", card.volume.as_str()));
    let pins = card
        .pins
        .iter()
        .map(|pin| grouped_hex(pin))
        .collect::<Vec<_>>()
        .join(", ");
    report(&format!("TLS pin fingerprints: {pins}"));
    report(&format!(
        "Publisher key fingerprint: {}",
        grouped_hex(&key_id(&card.publisher_key))
    ));
}

/// Render lowercase hexadecimal in groups of two bytes.
pub(super) fn grouped_hex(bytes: &[u8]) -> String {
    bytes.chunks(2).map(hex).collect::<Vec<_>>().join(" ")
}

fn review_matches(matches: &ProfileMatches, card: &ConnectionCard, report: &mut dyn FnMut(&str)) {
    let mut warnings: Vec<_> = matches
        .pin_matches
        .iter()
        .map(|(name, pin)| (name, format!("TLS pin fingerprint {}", grouped_hex(pin))))
        .collect();
    let publisher = grouped_hex(&key_id(&card.publisher_key));
    warnings.extend(
        matches
            .publisher_matches
            .iter()
            .map(|name| (name, format!("Publisher key fingerprint {publisher}"))),
    );
    warnings.sort_by(|a, b| a.0.cmp(b.0));
    for (name, fingerprint) in warnings {
        report(&format!(
            "Warning: {fingerprint} is already saved in profile {name}."
        ));
    }
    if !matches.skipped.is_empty() {
        report(&format!(
            "Warning: could not compare {} saved profile(s).",
            matches.skipped.len()
        ));
    }
}

fn confirm_replacement(
    args: &Args,
    name: &ProfileName,
    stdin: &mut dyn Read,
    stdin_terminal: bool,
    report: &mut dyn FnMut(&str),
) -> Result<(), ExitCode> {
    let retry = import_command(true, args.name.as_ref());
    if !stdin_terminal && !matches!(args.source, Source::File(_)) {
        report(&format!(
            "gran profile import: confirmation needs separate input; save the trusted card to a file and run '{retry} ./card.txt'."
        ));
        return Err(ExitCode::FAILURE);
    }
    if !args.replace {
        return Err(replacement_refusal(
            "saved connection settings differ",
            &retry,
            report,
        ));
    }
    report(&format!("Replace profile {name}? Type yes to confirm."));
    if confirmed(stdin) {
        Ok(())
    } else {
        Err(replacement_refusal(
            "replacement was not confirmed",
            &retry,
            report,
        ))
    }
}

fn confirmed(stdin: &mut dyn Read) -> bool {
    let mut answer = Vec::new();
    io::BufReader::new(stdin.take(5))
        .read_until(b'\n', &mut answer)
        .is_ok()
        && matches!(answer.as_slice(), b"yes\n" | b"yes\r\n")
}

/// Read one bounded card source, prompting only for a terminal paste.
fn read_source(
    source: &Source,
    stdin: &mut dyn Read,
    stdin_terminal: bool,
    report: &mut dyn FnMut(&str),
) -> Result<Vec<u8>, &'static str> {
    if *source == Source::Paste && stdin_terminal {
        report("Paste one connection card, then press Enter and Ctrl-D.");
    }
    match source {
        Source::File(path) => read_card_file(path).map_err(CardFileError::message),
        Source::Paste | Source::Stdin => read_card_bytes(stdin),
    }
}

/// Why reading a card file failed, without including its path or contents.
pub(super) enum CardFileError {
    Missing,
    Open,
    Read(&'static str),
}

impl CardFileError {
    /// Return the redacted diagnostic for this failure.
    pub(super) fn message(self) -> &'static str {
        match self {
            Self::Missing | Self::Open => "cannot open card source as a regular file",
            Self::Read(reason) => reason,
        }
    }
}

/// Read bounded card bytes from a guarded regular file.
pub(super) fn read_card_file(path: &Path) -> Result<Vec<u8>, CardFileError> {
    let mut file = open_regular_read(path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => CardFileError::Missing,
        _ => CardFileError::Open,
    })?;
    read_card_bytes(&mut file).map_err(CardFileError::Read)
}

/// Read up to one byte more than the decoder allows so it can detect overflow.
fn read_card_bytes(reader: &mut dyn Read) -> Result<Vec<u8>, &'static str> {
    let mut raw = Vec::new();
    reader
        .take(CARD_RAW_MAX as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "cannot read card source")?;
    Ok(raw)
}

pub(crate) fn import_command(replace: bool, name: Option<&ProfileName>) -> String {
    let mut command = String::from("gran profile import");
    if replace {
        command.push_str(" --replace");
    }
    if let Some(name) = name {
        command.push_str(" --name ");
        command.push_str(name.as_str());
    }
    command
}

/// Write one line to stderr, unless an earlier write to it stalled.
pub(super) fn report(line: &str) {
    if !terminal::stderr_stalled() {
        terminal::write_line(format_args!("{}", terminal::one_line(line)));
    }
}

fn runtime_refusal(reason: &str, report: &mut dyn FnMut(&str)) -> ExitCode {
    report(&runtime_message("profile import", reason));
    ExitCode::FAILURE
}

pub(crate) fn runtime_message(verb: &str, reason: &str) -> String {
    format!("gran {verb}: {reason}; run 'gran {verb} --help' for usage.")
}

fn replacement_refusal(reason: &str, retry: &str, report: &mut dyn FnMut(&str)) -> ExitCode {
    report(&format!(
        "gran profile import: {reason}; review the trusted card and run '{retry}' to confirm replacement."
    ));
    ExitCode::FAILURE
}

fn location_message(verb: &str, reason: &str) -> String {
    let remedy = match reason {
        INVALID_OVERRIDE => {
            "unset it to use the default store or set it to an absolute private directory, then run"
        }
        INVALID_HOME => {
            "set XDG_CONFIG_HOME or GRANARY_PROFILE_DIR to an absolute private directory and run"
        }
        _ => {
            "check the selected profile directory or set GRANARY_PROFILE_DIR to an absolute private directory, then run"
        }
    };
    format!("gran {verb}: {reason}; {remedy} 'gran {verb} --help'.")
}

fn store_refusal(
    error: &ProfileStoreError,
    name: &ProfileName,
    explicit_name: Option<&ProfileName>,
    report: &mut dyn FnMut(&str),
) -> ExitCode {
    match error {
        ProfileStoreError::Conflict { .. } => replacement_refusal(
            "profile changed before replacement",
            &import_command(true, explicit_name),
            report,
        ),
        ProfileStoreError::LockBusy => {
            let retry = import_command(false, explicit_name);
            report(&format!(
                "gran profile import: another import of this profile store is in progress; wait for it to finish and run '{retry}'"
            ));
            ExitCode::FAILURE
        }
        ProfileStoreError::PostRenameSync { .. } => {
            let retry = import_command(false, explicit_name);
            report(&format!(
                "gran profile import: the complete new profile may already be installed; run '{retry}' with the same trusted card to check the saved settings."
            ));
            ExitCode::FAILURE
        }
        _ => {
            report(&store_message("profile import", error, name));
            ExitCode::FAILURE
        }
    }
}

fn store_message(verb: &str, error: &ProfileStoreError, name: &ProfileName) -> String {
    match error {
        ProfileStoreError::UnsafeLocation { reason, .. } => location_message(verb, reason),
        ProfileStoreError::PreRenameIo { source, .. } => {
            runtime_message(verb, &format!("profile store I/O failed ({source})"))
        }
        ProfileStoreError::UnsafeTarget { path, reason } => {
            target_message(verb, name, path, &format!("is unsafe ({reason})"))
        }
        ProfileStoreError::InvalidRecord { path, reason } => {
            target_message(verb, name, path, &format!("is invalid ({reason})"))
        }
        ProfileStoreError::MissingPublisherKey { path } => {
            target_message(verb, name, path, "is missing the publisher key")
        }
        _ => runtime_message(verb, &error.to_string()),
    }
}

/// Target refusals come from a checked store directory. Only offer a shell
/// command when both operands can be represented verbatim in the line sink.
fn target_message(verb: &str, name: &ProfileName, path: &Path, reason: &str) -> String {
    let message = format!("profile {name} {reason}");
    let mut destination = path.as_os_str().to_owned();
    destination.push(".unsafe");
    let (true, Some(source), Some(destination)) = (
        path.is_absolute(),
        terminal::shell_word(path.as_os_str()),
        terminal::shell_word(&destination),
    ) else {
        return location_message(verb, &message);
    };
    let retry = import_command(false, Some(name));
    format!(
        "gran {verb}: {message}; move it aside with mv -i {source} {destination}, then run '{retry}' with a trusted card."
    )
}
