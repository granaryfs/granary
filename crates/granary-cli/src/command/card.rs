// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Writing connection cards and checking configured volume cards.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use granary_client::{
    ConfiguredVolume, ConfiguredVolumeError, LoadedVolumeCard, ProfileLocation, ProfileStore,
    VolumeCardError, VolumeCards, escaped_path,
};
use granary_core::{encoding::parse_hex, secure_random::SecureRandom};
use granary_net::{
    config::{SIGNING_KEY_LEN, parse_signing_key},
    connection_card::{
        CardError, ConnectionCard, DecodedCard, ProfileName, check_endpoint, check_instance_id,
        check_publisher_key, decode, encode_with_sorted_pins,
    },
    pin::{PinSetError, SpkiPin},
    secure_random::OsSecureRandom,
};
use granary_store::crypto::key_id;

use super::{XdgHome, profile, split_attached_long_option};
use crate::{
    NoPinsRemedy, ProcessCredentials, pins_from, process_credentials, set_id_refusal,
    terminal::shell_quote, usage,
};

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::new_from_configured_refusal;

const NEW_HELP_COMMAND: &str = "gran card new --help";

/// Help for checking the machine's volume cards and writer settings.
pub(super) const CHECK_HELP: &str = "gran check cards [NAME]\n\
         \x20        Check one configured volume (such as example.com/tools), using the\n\
         \x20        same card and writer settings locations as gran mount. With no NAME,\n\
         \x20        scan only the system cards and writer settings under /etc/granary.\n\
         \x20        Run gran check cards NAME after installing a card or writer settings\n\
         \x20        in your configuration folder. Use the volume name for NAME.\n\
         \x20        Exit status is 1 for a refusal or an empty scan and 2 for wrong use.";
pub(super) const HELP: &str = "\
gran card new <organization>/<volume> --endpoint <url> --pin sha256/... \
--root-key ed25519:<64 hex> [--instance-id <32 hex>] [--name <profile>]\n\
gran card new <organization>/<volume> --from <source> [options]\n\
\x20        Print a connection card for an existing server. Only the card goes to\n\
\x20        standard output. The command opens no network connection.\n\
\x20        --from reads a trusted profile by name, a configured volume by its\n\
\x20        organization/volume, or a file path ending in .card.\n\
\x20        It finds configured volumes in the same locations as gran mount.\n\
\x20        It supplies the endpoint, pins, publisher key and instance ID. Explicit\n\
\x20        options replace those settings. A different endpoint needs explicit\n\
\x20        pins, and the source cannot name a different organization. Changing only\n\
\x20        the publisher key keeps the source instance ID.\n\
\x20        --endpoint is the https:// address that readers use.\n\
\x20        --pin is the TLS pin of the server's key. Repeat it for up to 8 pins and\n\
\x20        include a spare key from the start. Changing the pins later makes readers\n\
\x20        start a new cache.\n\
\x20        --root-key is the publisher's public key. Never give the private key.\n\
\x20        --instance-id lets several cards of one deployment share an ID, 32 lowercase\n\
\x20        hexadecimal digits. Without it, the card gets a random ID when there is\n\
\x20        no source or the endpoint differs from the source's.\n\
\x20        --name is the profile name that 'gran profile import' suggests. The default\n\
\x20        is the volume name.\n\
\x20        Cards are not signed. Hand them out over a channel your readers trust.";

/// The checked values of one `gran card new` call.
#[derive(Debug)]
struct Args {
    name: ConfiguredVolume,
    source: Option<Source>,
    endpoint: Option<String>,
    pins: Vec<SpkiPin>,
    publisher_key: Option<[u8; SIGNING_KEY_LEN]>,
    instance_id: Option<[u8; 16]>,
    suggested_profile: ProfileName,
}

/// A local source selected explicitly with `--from`.
#[derive(Debug)]
enum Source {
    Profile(ProfileName),
    Configured(ConfiguredVolume),
    File(PathBuf),
}

/// Store the value of an option that may be given only once.
fn set_once<T>(slot: &mut Option<T>, value: T, option: &str) -> Result<(), String> {
    if slot.replace(value).is_some() {
        return Err(format!("{option} given more than once"));
    }
    Ok(())
}

/// Parse and check the supplied values before reading a source card.
fn parse(args: &[OsString]) -> Result<Args, String> {
    let mut name = None;
    let mut source = None;
    let mut endpoint = None;
    let mut pins = Vec::new();
    let mut publisher_key = None;
    let mut instance_id = None;
    let mut suggested_profile = None;
    let mut args = args.iter().peekable();
    while let Some(arg) = args.next() {
        if !arg.as_encoded_bytes().starts_with(b"-") {
            if name.is_some() {
                return Err("expected only one <organization>/<volume>".to_owned());
            }
            name = Some(
                ConfiguredVolume::parse(arg.as_encoded_bytes())
                    .map_err(|error| error.to_string())?,
            );
            continue;
        }
        let (option, attached) = split_attached_long_option(arg)
            .map_or((arg.to_str().unwrap_or_default(), None), |(name, value)| {
                (name, Some(value))
            });
        if !matches!(
            option,
            "--from" | "--endpoint" | "--pin" | "--root-key" | "--instance-id" | "--name"
        ) {
            return Err("unknown option".to_owned());
        }
        let value = attached
            .or_else(|| {
                args.next_if(|value| profile::is_name_value(value))
                    .map(OsString::as_os_str)
            })
            .ok_or_else(|| format!("{option} needs a value"))?;
        match option {
            "--from" => set_once(&mut source, parse_source(value)?, option)?,
            "--endpoint" => set_once(&mut endpoint, parse_endpoint(value)?, option)?,
            "--pin" => pins.extend(pins_from(
                option,
                value.to_str().ok_or("--pin: value is not valid UTF-8")?,
                NoPinsRemedy::CardNeedsPins,
            )?),
            "--root-key" => set_once(&mut publisher_key, parse_publisher_key(value)?, option)?,
            "--instance-id" => set_once(&mut instance_id, parse_instance_id(value)?, option)?,
            _ => set_once(
                &mut suggested_profile,
                ProfileName::parse(value.as_encoded_bytes())
                    .map_err(|error| format!("{option}: {error}"))?,
                option,
            )?,
        }
    }
    let name = name.ok_or_else(|| ConfiguredVolumeError::MissingSeparator.to_string())?;
    let suggested_profile = match suggested_profile {
        Some(profile) => profile,
        None => ProfileName::parse(name.volume().as_str().as_bytes())
            .map_err(|error| format!("--name: {error}"))?,
    };
    Ok(Args {
        name,
        source,
        endpoint,
        pins,
        publisher_key,
        instance_id,
        suggested_profile,
    })
}

/// Distinguish explicit file paths from configured volume and profile names.
fn parse_source(value: &OsStr) -> Result<Source, String> {
    let raw = value.as_encoded_bytes();
    if raw.ends_with(b".card") {
        return Ok(Source::File(PathBuf::from(value)));
    }
    if raw.starts_with(b"/") || raw.starts_with(b"./") || raw.starts_with(b"../") {
        return Err("--from: expected a path ending in .card".to_owned());
    }
    if raw.contains(&b'/') {
        return ConfiguredVolume::parse(raw)
            .map(Source::Configured)
            .map_err(|_| "--from: invalid configured volume name".to_owned());
    }
    ProfileName::parse(raw)
        .map(Source::Profile)
        .map_err(|_| "--from: expected a profile name, configured volume or card path".to_owned())
}

/// An absent source can be replaced with a choice from the local stores.
enum SourceError {
    Missing {
        reason: String,
        fallback: Option<String>,
    },
    Refused(String),
}

/// Select the card locations for a named lookup using the admitted effective UID.
pub(crate) fn cards_for_user(
    system: VolumeCards,
    credentials: &ProcessCredentials,
    lookup: impl Fn(&'static str) -> Option<OsString>,
) -> VolumeCards {
    if credentials.euid == 0 || set_id_refusal(credentials).is_some() {
        return system;
    }
    let base = match XdgHome::find("XDG_CONFIG_HOME", lookup) {
        Some(XdgHome::Xdg(path)) => path,
        Some(XdgHome::Home(path)) => path.join(".config"),
        None => return system,
    };
    system.with_user(base, credentials.euid)
}

/// Load the selected card using the same readers as mount, cat and import.
fn load_source(
    source: &Source,
    cards: &VolumeCards,
    credentials: &ProcessCredentials,
    profile_location: &impl Fn() -> Result<ProfileLocation, String>,
) -> Result<DecodedCard, SourceError> {
    if let Some(reason) = set_id_refusal(credentials) {
        return Err(SourceError::Refused(reason));
    }
    match source {
        Source::Profile(name) => ProfileStore::new(
            profile_location().map_err(SourceError::Refused)?,
            credentials.euid,
        )
        .load(name)
        .map_err(|_| SourceError::Refused("cannot read the saved profile safely".to_owned()))?
        .ok_or_else(|| SourceError::Missing {
            reason: "saved profile not found".to_owned(),
            fallback: None,
        }),
        Source::Configured(name) => cards.load(name).map(|loaded| loaded.card).map_err(|error| {
            if matches!(
                error,
                VolumeCardError::SharedKey { .. }
                    | VolumeCardError::Duplicate { .. }
                    | VolumeCardError::InvalidWriterSettings { .. }
            ) {
                return SourceError::Refused(refused_card(cards, name, &error));
            }
            if involves_writer_settings(&error, cards) {
                return SourceError::Refused(format!("{error}. Run gran check cards {name}"));
            }
            let reason = match &error {
                VolumeCardError::Missing { .. } => {
                    return SourceError::Missing {
                        reason: "configured volume card not found".to_owned(),
                        fallback: None,
                    };
                }
                VolumeCardError::UserMissing { card, .. } => {
                    return SourceError::Missing {
                        reason: format!(
                            "configured volume card not found at {}",
                            escaped_card_path(card)
                        ),
                        fallback: Some(refused_card(cards, name, &error)),
                    };
                }
                _ if cards.is_user_config_refusal(&error) => {
                    return SourceError::Refused(refused_card(cards, name, &error));
                }
                VolumeCardError::WrongOrganization { .. } => {
                    "configured volume card names another organization"
                }
                VolumeCardError::MissingOrganization { .. } => {
                    "configured volume card names no organization"
                }
                _ => "cannot load the configured volume card safely",
            };
            SourceError::Refused(reason.to_owned())
        }),
        Source::File(path) => profile::read_card_file(path)
            .map_err(|error| match error {
                profile::CardFileError::Missing => SourceError::Missing {
                    reason: error.message().to_owned(),
                    fallback: None,
                },
                _ => SourceError::Refused(error.message().to_owned()),
            })
            .and_then(|raw| decode(&raw).map_err(|error| SourceError::Refused(error.to_string()))),
    }
}

/// Describe local source choices and give a command that selects one explicitly.
fn source_help(
    name: &ConfiguredVolume,
    cards: &VolumeCards,
    credentials: &ProcessCredentials,
    profile_location: &impl Fn() -> Result<ProfileLocation, String>,
) -> Option<String> {
    const ENTRY_LIMIT: usize = 256;
    const SHOWN_PER_STORE: usize = 2;
    if set_id_refusal(credentials).is_some() {
        return None;
    }
    let (volumes, volumes_capped) = cards
        .list(name.organization(), ENTRY_LIMIT)
        .unwrap_or_default();
    // Saved profiles are offered to the effective user, including root.
    let (profiles, profiles_capped) = profile_location()
        .ok()
        .and_then(|location| {
            ProfileStore::new(location, credentials.euid)
                .list(name.organization(), ENTRY_LIMIT)
                .ok()
        })
        .unwrap_or_default();
    let choices = volumes
        .iter()
        .take(SHOWN_PER_STORE)
        .map(ToString::to_string)
        .chain(
            profiles
                .iter()
                .take(SHOWN_PER_STORE)
                .map(ToString::to_string),
        )
        .collect::<Vec<_>>();
    let source = choices.first()?;
    let rest = volumes
        .len()
        .saturating_add(profiles.len())
        .saturating_sub(choices.len());
    let more = if rest == 0 {
        String::new()
    } else {
        format!(" and {rest} more")
    };
    let capped = if volumes_capped || profiles_capped {
        " The local search reached its entry limit."
    } else {
        ""
    };
    Some(format!(
        "Available --from sources: {}{more}.{capped} To reuse one, run: gran card new {} --from {}",
        choices.join(", "),
        shell_quote(&name.to_string()),
        shell_quote(source),
    ))
}

/// Check and take the card endpoint as text.
fn parse_endpoint(value: &OsStr) -> Result<String, String> {
    check_endpoint(value.as_encoded_bytes())
        .map(str::to_owned)
        .map_err(|error| format!("--endpoint: {error}"))
}

/// Parse the public key supplied as text without exposing rejected bytes.
fn parse_publisher_key(value: &OsStr) -> Result<[u8; SIGNING_KEY_LEN], String> {
    // `KeyParseError` can name a byte of the value, so it is not shown.
    let key = value
        .to_str()
        .and_then(|text| parse_signing_key(text).ok())
        .ok_or("--root-key: expected ed25519: and 64 lowercase hexadecimal digits")?;
    check_publisher_key(&key).map_err(|error| format!("--root-key: {error}"))?;
    Ok(key)
}

/// Parse the nonzero deployment ID supplied as lowercase hexadecimal.
fn parse_instance_id(value: &OsStr) -> Result<[u8; 16], String> {
    let id = value
        .to_str()
        .and_then(|text| parse_hex(text).ok())
        .ok_or("--instance-id: expected 32 lowercase hexadecimal digits")?;
    check_instance_id(&id).map_err(|error| format!("--instance-id: {error}"))?;
    Ok(id)
}

/// Run a `gran card` subcommand.
pub(crate) fn invoke(args: &[OsString]) -> ExitCode {
    let reason = match args {
        [command, operands @ ..] if command == "new" => {
            return match parse(operands) {
                Ok(args) => {
                    let credentials = process_credentials();
                    print_new(
                        args,
                        &cards_for_user(VolumeCards::system(), &credentials, std::env::var_os),
                        &credentials,
                        &profile::profile_root,
                        &mut OsSecureRandom::new(),
                        &mut io::stdout().lock(),
                        &mut profile::report,
                    )
                }
                Err(reason) => usage(format_args!("gran card new: {reason}"), NEW_HELP_COMMAND),
            };
        }
        [] => "expected a subcommand",
        _ => "unknown subcommand",
    };
    usage(format_args!("gran card: {reason}"), "gran card --help")
}

/// Dispatch the offline check before logging can open a file.
pub(crate) fn invoke_check(args: &[OsString]) -> ExitCode {
    match args {
        [command, operands @ ..] if command == "cards" => {
            let credentials = process_credentials();
            let system = VolumeCards::system();
            let cards = if operands.is_empty() {
                system
            } else {
                cards_for_user(system, &credentials, std::env::var_os)
            };
            check_cards(operands, &cards, &credentials, &|message| {
                profile::report(&message.to_string());
            })
        }
        _ => usage(
            format_args!("gran check: expected cards"),
            "gran check --help",
        ),
    }
}

/// Load the requested card and report comparison warnings until stderr stalls.
pub(crate) fn load_configured(
    cards: &VolumeCards,
    name: &ConfiguredVolume,
    command: &str,
    report: &dyn Fn(fmt::Arguments<'_>),
) -> Result<LoadedVolumeCard, VolumeCardError> {
    let loaded = cards.load(name);
    let skipped = match &loaded {
        Ok(loaded) => loaded.skipped.as_slice(),
        Err(VolumeCardError::SharedKey { skipped, .. }) => skipped.as_slice(),
        Err(_) => &[],
    };
    for warning in skipped {
        if crate::terminal::stderr_stalled() {
            break;
        }
        report(format_args!("{command}: warning: {warning}"));
    }
    loaded
}

/// Render a named card refusal with the affected files and the check command.
pub(crate) fn refused_card(
    cards: &VolumeCards,
    name: &ConfiguredVolume,
    error: &VolumeCardError,
) -> String {
    if matches!(error, VolumeCardError::SharedKey { .. }) {
        return format!("{error}. Run gran check cards {name}");
    }
    if matches!(error, VolumeCardError::Duplicate { .. }) {
        return format!("{error}, so keep one file and run gran check cards {name}");
    }
    if matches!(error, VolumeCardError::InvalidWriterSettings { .. }) {
        return invalid_writer_settings_refusal(error, Some(name));
    }
    if involves_writer_settings(error, cards) {
        return format!(
            "{error}. A mount by name checks added publisher keys. Run gran check cards {name}"
        );
    }
    if let VolumeCardError::UserMissing { card, .. } = error {
        return format!(
            "{error}. Install the card at {} and run gran check cards {name}",
            escaped_card_path(card)
        );
    }
    if cards.is_user_config_refusal(error) {
        return format!("{error}. Run gran check cards {name}");
    }
    let path = cards.path_of(name);
    if error.path() == path {
        format!("{error}. Run gran check cards {name}")
    } else {
        format!(
            "{error}. The card is {}. Run gran check cards {name}",
            path.display()
        )
    }
}

/// Check cards and writer settings without opening mountpoints, caches or network connections.
pub(crate) fn check_cards(
    args: &[OsString],
    cards: &VolumeCards,
    credentials: &ProcessCredentials,
    report: &dyn Fn(fmt::Arguments<'_>),
) -> ExitCode {
    const HELP: &str = "gran check cards --help";
    if args
        .iter()
        .any(|arg| arg.as_encoded_bytes().starts_with(b"-"))
    {
        return usage(format_args!("gran check cards: unknown option"), HELP);
    }
    let name = match args {
        [] => None,
        [raw] => match ConfiguredVolume::parse(raw.as_encoded_bytes()) {
            Ok(name) => Some(name),
            Err(error) => return usage(format_args!("gran check cards: {error}"), HELP),
        },
        _ => {
            return usage(
                format_args!("gran check cards: expected at most one volume name"),
                HELP,
            );
        }
    };
    if let Some(reason) = set_id_refusal(credentials) {
        let operand = name
            .as_ref()
            .map_or_else(String::new, |name| format!(" {name}"));
        report(format_args!(
            "gran check cards: {reason}. Use an ordinary installation to run gran check cards{operand}"
        ));
        return ExitCode::FAILURE;
    }
    let Some(name) = name else {
        return check_all_cards(cards, report);
    };
    match load_configured(cards, &name, "gran check cards", report) {
        Ok(loaded) => {
            let path = escaped_card_path(&loaded.path);
            let checked = if loaded.writer_settings.is_some() {
                "card and writer settings checked"
            } else {
                "card checked"
            };
            report(format_args!("gran check cards: {path}: {checked}"));
            ExitCode::SUCCESS
        }
        Err(error) => {
            if matches!(
                error,
                VolumeCardError::SharedKey { .. }
                    | VolumeCardError::Duplicate { .. }
                    | VolumeCardError::UserMissing { .. }
            ) {
                let refusal = refused_card(cards, &name, &error);
                report(format_args!("gran check cards: {refusal}"));
            } else {
                report_check_refusal(&error, cards, Some(&name), report);
            }
            ExitCode::FAILURE
        }
    }
}

/// Render a card path with the same escaping as a card refusal.
pub(super) fn escaped_card_path(path: &Path) -> String {
    let mut out = String::new();
    escaped_path(&mut out, path);
    out
}

/// Whether a refusal names any entry in the writer settings tree.
fn involves_writer_settings(error: &VolumeCardError, cards: &VolumeCards) -> bool {
    cards.is_writer_settings_path(error.path())
        || matches!(error, VolumeCardError::SharedKey { settings, others, .. }
            if settings.is_some() || others.iter().any(|path| cards.is_writer_settings_path(path)))
}

/// Renders a settings decoder refusal and the corresponding card check command.
fn invalid_writer_settings_refusal(
    error: &VolumeCardError,
    name: Option<&ConfiguredVolume>,
) -> String {
    let operand = name.map_or_else(String::new, |name| format!(" {name}"));
    format!("{error}, so correct the named writer settings and run gran check cards{operand}")
}

/// Give the next step for the affected path named in the refusal.
fn report_check_refusal(
    error: &VolumeCardError,
    cards: &VolumeCards,
    name: Option<&ConfiguredVolume>,
    report: &dyn Fn(fmt::Arguments<'_>),
) {
    let writer_settings = involves_writer_settings(error, cards);
    let action = match error {
        VolumeCardError::Missing { .. } | VolumeCardError::UserMissing { .. } => {
            "Restore the missing file or directory"
        }
        VolumeCardError::Unsafe { .. } => {
            "Correct the type, owner or permissions of the named entry"
        }
        VolumeCardError::Unreadable { .. } => "Repair access to the named file or directory",
        VolumeCardError::InvalidName { .. } => "Correct the name of the file or directory",
        VolumeCardError::InvalidWriterSettings { .. } => {
            report(format_args!(
                "gran check cards: {}",
                invalid_writer_settings_refusal(error, name)
            ));
            return;
        }
        VolumeCardError::InvalidSuffix { .. } if !writer_settings => {
            report(format_args!(
                "gran check cards: {error}, so rename the file and run gran check cards"
            ));
            return;
        }
        VolumeCardError::InvalidSuffix { .. } => "rename the file with a lowercase .toml suffix",
        VolumeCardError::InvalidCard { .. }
        | VolumeCardError::WrongVolume { .. }
        | VolumeCardError::MissingOrganization { .. }
        | VolumeCardError::WrongOrganization { .. } => {
            "Replace the named card with a valid card for its organization and volume"
        }
        VolumeCardError::SharedKey { .. } if writer_settings => {
            "Correct the named files so each publisher key belongs to one organization"
        }
        VolumeCardError::SharedKey { .. } => {
            "Replace the conflicting cards so each publisher key belongs to one organization"
        }
        VolumeCardError::Duplicate { .. } => "Keep one file for the selected name",
    };
    if writer_settings {
        let operand = name.map_or_else(String::new, |name| format!(" {name}"));
        let separator = if matches!(error, VolumeCardError::InvalidSuffix { .. }) {
            ", so "
        } else {
            ". "
        };
        report(format_args!(
            "gran check cards: {error}{separator}{action} and run gran check cards{operand}"
        ));
    } else if let Some(name) = name
        && cards.is_user_config_refusal(error)
    {
        report(format_args!(
            "gran check cards: {error}. {action} and run gran check cards {name}"
        ));
    } else {
        report(format_args!("gran check cards: {error}. {action}"));
    }
}

/// Report the full scan and fail if it found any refusal or no usable file.
fn check_all_cards(cards: &VolumeCards, report: &dyn Fn(fmt::Arguments<'_>)) -> ExitCode {
    let checked = match cards.check() {
        Ok(checked) => checked,
        Err(error) => {
            if matches!(error, VolumeCardError::Missing { .. }) {
                report(format_args!("gran check cards: nothing to check"));
            }
            report_check_refusal(&error, cards, None, report);
            return ExitCode::FAILURE;
        }
    };
    for path in &checked.ignored {
        let path = escaped_card_path(path);
        report(format_args!(
            "gran check cards: warning: {path}: ignored entry"
        ));
    }
    for error in &checked.refused {
        report_check_refusal(error, cards, None, report);
    }
    for shared in &checked.shared_keys {
        let fingerprint = profile::grouped_hex(&key_id(&shared.publisher_key));
        let writer_settings = shared
            .paths
            .iter()
            .any(|path| cards.is_writer_settings_path(path));
        let paths = shared
            .paths
            .iter()
            .map(|path| escaped_card_path(path))
            .collect::<Vec<_>>()
            .join(", ");
        let action = if writer_settings {
            "Correct the named files so each publisher key belongs to one organization and run gran check cards"
        } else {
            "Replace the named cards so each publisher key belongs to one organization"
        };
        report(format_args!(
            "gran check cards: {paths}: publisher key fingerprint {fingerprint} is shared by \
             multiple organizations. {action}"
        ));
    }
    if !checked.refused.is_empty() || !checked.shared_keys.is_empty() {
        return ExitCode::FAILURE;
    }
    if checked.card_count == 0 && checked.writer_settings_count == 0 {
        let path = escaped_card_path(&checked.path);
        report(format_args!(
            "gran check cards: nothing to check in {path}, so install a card for a configured volume and run gran check cards"
        ));
        return ExitCode::FAILURE;
    }
    if checked.card_count > 0 {
        report(format_args!(
            "gran check cards: checked {} card(s)",
            checked.card_count
        ));
    }
    if checked.writer_settings_count > 0 {
        report(format_args!(
            "gran check cards: checked {} writer settings file(s)",
            checked.writer_settings_count
        ));
    }
    ExitCode::SUCCESS
}

/// Fill omitted settings, keeping the source instance ID when the endpoint matches.
fn apply_source(args: &mut Args, source: &ConnectionCard) -> Result<(), &'static str> {
    if source
        .organization
        .as_ref()
        .is_some_and(|org| org != args.name.organization())
    {
        return Err("--from: source card names a different organization");
    }
    let endpoint_changed = args
        .endpoint
        .as_ref()
        .is_some_and(|endpoint| endpoint != &source.endpoint);
    if endpoint_changed && args.pins.is_empty() {
        return Err("--endpoint: changing the source endpoint requires explicit --pin values");
    }
    args.endpoint.get_or_insert_with(|| source.endpoint.clone());
    if args.pins.is_empty() {
        args.pins.clone_from(&source.pins);
    }
    args.publisher_key.get_or_insert(source.publisher_key);
    if !endpoint_changed {
        args.instance_id.get_or_insert(source.instance_id);
    }
    Ok(())
}

/// Write and flush the card before reporting its settings and next steps.
fn print_new(
    mut args: Args,
    cards: &VolumeCards,
    credentials: &ProcessCredentials,
    profile_location: &impl Fn() -> Result<ProfileLocation, String>,
    entropy: &mut dyn SecureRandom,
    out: &mut impl Write,
    report: &mut dyn FnMut(&str),
) -> ExitCode {
    if let Some(source) = &args.source {
        let loaded = match load_source(source, cards, credentials, profile_location) {
            Ok(loaded) => loaded,
            Err(SourceError::Missing { reason, fallback }) => {
                if let Some(help) = source_help(&args.name, cards, credentials, profile_location) {
                    report(&format!("gran card new: --from: {reason}. {help}"));
                } else {
                    let reason = fallback.as_deref().unwrap_or(&reason);
                    report(&format!("gran card new: --from: {reason}"));
                }
                return ExitCode::FAILURE;
            }
            Err(SourceError::Refused(reason)) => {
                report(&format!("gran card new: --from: {reason}"));
                return ExitCode::FAILURE;
            }
        };
        if let Err(reason) = apply_source(&mut args, loaded.card()) {
            return usage(format_args!("gran card new: {reason}"), NEW_HELP_COMMAND);
        }
    }
    let (endpoint, publisher_key) = match (args.endpoint, args.publisher_key) {
        (Some(endpoint), Some(publisher_key)) if !args.pins.is_empty() => (endpoint, publisher_key),
        (endpoint, _) => {
            let reason = if endpoint.is_none() {
                "--endpoint is required"
            } else if args.pins.is_empty() {
                "--pin sha256/... is required"
            } else {
                "--root-key is required"
            };
            if let Some(help) = source_help(&args.name, cards, credentials, profile_location) {
                report(&format!("gran card new: {reason}. {help}"));
                return ExitCode::from(2);
            }
            return usage(format_args!("gran card new: {reason}"), NEW_HELP_COMMAND);
        }
    };
    let instance_id = if let Some(id) = args.instance_id {
        id
    } else {
        let mut id = [0; 16];
        if let Err(error) = entropy.fill(&mut id) {
            report(&format!("gran card new: {error}"));
            return ExitCode::FAILURE;
        }
        if check_instance_id(&id).is_err() {
            report("gran card new: generated an all-zero instance ID");
            return ExitCode::FAILURE;
        }
        id
    };
    let card = ConnectionCard {
        suggested_profile: args.suggested_profile,
        instance_id,
        endpoint,
        pins: args.pins,
        volume: args.name.volume().clone(),
        publisher_key,
        organization: Some(args.name.organization().clone()),
    };
    write_card(card, &args.name, out, report)
}

/// Encode and flush a checked card, then report the settings as written.
fn write_card(
    mut card: ConnectionCard,
    name: &ConfiguredVolume,
    out: &mut impl Write,
    report: &mut dyn FnMut(&str),
) -> ExitCode {
    let (text, pins) = match encode_with_sorted_pins(&card) {
        Ok(encoded) => encoded,
        Err(error) => {
            let reason = match error {
                CardError::InvalidPinCount => {
                    format!(
                        "--pin: {}",
                        PinSetError::TooManyPins {
                            got: card.pins.len()
                        }
                    )
                }
                CardError::ZeroPin => format!("--pin: {}", PinSetError::ZeroPin),
                CardError::UnorderedPins => {
                    "--pin: the same pin is given more than once".to_owned()
                }
                _ => format!("{error}; use a shorter --endpoint or fewer --pin values"),
            };
            return usage(format_args!("gran card new: {reason}"), NEW_HELP_COMMAND);
        }
    };
    if writeln!(out, "{text}").and_then(|()| out.flush()).is_err() {
        report("gran card new: cannot write the card");
        return ExitCode::FAILURE;
    }
    card.pins = pins;
    profile::review_settings(&card, report);
    if card.pins.len() == 1 {
        report(
            "This card has one TLS pin. To include a spare server key, give both the current pin and the spare with --pin. Readers must start a new cache when the pins change.",
        );
    }
    report(&format!(
        "To mount by name, install the card on each machine as /etc/granary/volumes/{name}.card, owned by root with mode 0644, and run 'gran mount {name}' there as root."
    ));
    report(&format!(
        "After installing the card, reuse its settings with 'gran card new {name} --from {name}'. Change the first name for another volume in this deployment."
    ));
    report("The card is not signed. Hand it out over a channel your readers trust.");
    ExitCode::SUCCESS
}
