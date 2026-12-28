// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! `gran newest`: names the newest version of a volume and changes nothing.
//!
//! The version is the one that the server offers. Its signature shows that the
//! publisher made it, not that there is no newer one. For a configured volume,
//! the saved minimums of the default mount cache bound how old it can be.

use std::cell::RefCell;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use granary_client::publication_config::PublisherTrust;
use granary_client::{
    AmbientNetwork, AuthorityError, Cache, CacheError, ConfiguredVolume, HttpStore, PublishError,
    SEAM_DEADLINE_BASE, StatusRefusal, StatusResponse, VolumeCardError, VolumeCards, VolumeVersion,
    check_private_cache, read_head_version,
};
use granary_core::hash::GrainId;
use granary_core::root::VolumeName;
use granary_core::rootstore::{RefusalKind, RootStoreError};
use granary_net::config::{ENV_TLS_PINS, SIGNING_KEY_LEN, render_tls_pin};
use granary_net::{endpoint::check_base, pin::SpkiPin};
use granary_store::crypto::TrustedKeys;

use crate::publication_report::{hex, number, object, optional, quote};
use crate::terminal::{command_input_remedy, one_line, shell_word};
use crate::{
    NoPinsRemedy, ProcessCredentials, cache_origin, logging, pins_from, process_credentials,
    set_id_refusal, usage,
};

#[cfg(test)]
mod tests;

pub(super) const HELP: &str = "\
gran newest <organization>/<volume> [--json]\n\
gran newest <volume> --endpoint <url> --pin sha256/... \
--publisher-key ed25519:<64 lowercase hex> [--json]\n\
\x20        Print the newest version of a volume and its root ID. Apart from log files,\n\
\x20        no file or folder is changed.\n\
\x20        The first form takes the server, its TLS pins and the publisher key from the\n\
\x20        card in /etc/granary/volumes, as gran mount does. The second form takes them\n\
\x20        from the options. Repeat --pin and --publisher-key for several values.\n\
\x20        Without --pin, the second form reads GRANARY_TLS_PINS.\n\
\x20        The server names the version. The signature shows that the publisher made it,\n\
\x20        not that there is no newer one. The first form refuses a version older than\n\
\x20        the saved minimum in the default cache folder of gran mount. A mount of\n\
\x20        another user, or with another --cache-dir, is not compared. A damaged record\n\
\x20        gives no minimum.\n\
\x20        The command looks for the answer for 45 seconds at most.\n\
\x20        Exit status is 0 for a version and for an empty volume, 2 for wrong use and\n\
\x20        1 for everything else.";
const HELP_COMMAND: &str = "gran newest --help";

/// The time to find the answer, with all local files: one read's own limit.
const LIMIT: Duration = SEAM_DEADLINE_BASE;

const EXPLICIT: [&str; 3] = ["--endpoint", "--pin", "--publisher-key"];

/// Where to read a volume, and the keys that its versions must be signed with.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Connection {
    volume: VolumeName,
    endpoint: String,
    pins: Vec<SpkiPin>,
    publisher_keys: Vec<[u8; SIGNING_KEY_LEN]>,
}

impl Connection {
    /// The arguments of the second form, or the input that no terminal line
    /// can show.
    fn arguments(&self) -> Result<String, &'static str> {
        use std::fmt::Write as _;

        let endpoint = shell_word(OsStr::new(&self.endpoint)).ok_or("--endpoint")?;
        let mut line = format!("{} --endpoint {endpoint}", self.volume.as_str());
        for pin in &self.pins {
            let _ = write!(line, " --pin {}", render_tls_pin(pin));
        }
        for key in &self.publisher_keys {
            let _ = write!(line, " --publisher-key ed25519:{}", hex(key));
        }
        Ok(line)
    }
}

/// The volume of one call.
#[derive(Debug, PartialEq, Eq)]
enum Target {
    Configured(ConfiguredVolume),
    Explicit(Connection),
}

/// One parsed call.
struct Call {
    target: Target,
    json: bool,
    logging: logging::Flags,
}

impl Call {
    /// The volume as the user wrote it.
    fn name(&self) -> String {
        match &self.target {
            Target::Configured(name) => name.to_string(),
            Target::Explicit(connection) => connection.volume.as_str().to_owned(),
        }
    }

    /// This call as a shell command.
    fn command(&self) -> String {
        match &self.target {
            Target::Configured(name) => self.command_with(Ok(name.to_string())),
            Target::Explicit(connection) => self.command_with(connection.arguments()),
        }
    }

    /// `gran newest` with the global options and `--json` of this call. If a
    /// terminal cannot show an input, a sentence names it instead.
    fn command_with(&self, arguments: Result<String, &'static str>) -> String {
        let line = || -> Result<String, &'static str> {
            let json = if self.json { " --json" } else { "" };
            Ok(format!(
                "{} {}{json}",
                self.logging.command("newest")?,
                arguments?
            ))
        };
        line().unwrap_or_else(|input| command_input_remedy("gran newest", input))
    }

    /// `advice`, and this call to run after it.
    fn then_repeat(&self, advice: &str) -> String {
        format!("{advice}\n  {}", self.command())
    }
}

/// The closed set of reasons in `error.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Settings,
    Unreachable,
    UnknownVolume,
    Untrusted,
    OlderVersion,
    Server,
    Usage,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Settings => "settings",
            Self::Unreachable => "unreachable",
            Self::UnknownVolume => "unknown-volume",
            Self::Untrusted => "untrusted",
            Self::OlderVersion => "older-version",
            Self::Server => "server",
            Self::Usage => "usage",
        }
    }
}

/// Why the newest version is not known, and what to do next.
#[derive(Debug)]
struct Refusal {
    kind: Kind,
    message: String,
    next: String,
    /// The offered version, if any, and the saved minimum above it.
    older: Option<(Option<u64>, u64)>,
}

impl Refusal {
    fn new(kind: Kind, message: impl fmt::Display, next: String) -> Self {
        Self {
            kind,
            message: one_line(&message.to_string()),
            next,
            older: None,
        }
    }
}

/// The newest version, or `None` for an empty volume.
#[derive(Debug, PartialEq, Eq)]
struct Newest {
    version: Option<VolumeVersion>,
    /// Whether a signed version or an authority confirms that the server has a
    /// volume with this name.
    name_confirmed: bool,
}

/// The parts of the machine that a call uses.
struct Machine<'a> {
    files: Arc<Files>,
    credentials: &'a ProcessCredentials,
    limit: Duration,
}

/// Where the local files of a configured volume are.
struct Files {
    cards: VolumeCards,
    /// The trusted base of the default cache folders and the path below it.
    cache: Option<(PathBuf, PathBuf)>,
    euid: u32,
    /// How long a slow disk keeps the read waiting.
    #[cfg(test)]
    slow: Duration,
}

/// Runs the command for this machine and user.
pub(crate) fn invoke(args: &[OsString], logging: logging::Flags) -> ExitCode {
    let credentials = process_credentials();
    let machine = Machine {
        files: Arc::new(Files {
            cards: VolumeCards::system(),
            cache: crate::attach::configured_cache_location(credentials.euid, |name| {
                std::env::var_os(name)
            }),
            euid: credentials.euid,
            #[cfg(test)]
            slow: Duration::ZERO,
        }),
        credentials: &credentials,
        limit: LIMIT,
    };
    run(
        args,
        logging,
        &|name| std::env::var(name).ok(),
        &machine,
        &mut io::stdout().lock(),
        &|message| crate::terminal::write_line(message),
    )
}

/// Prints the answer to `out` and everything else through `report`. With
/// `--json`, a refusal is an answer too.
fn run(
    args: &[OsString],
    logging: logging::Flags,
    env: &dyn Fn(&str) -> Option<String>,
    machine: &Machine<'_>,
    out: &mut dyn Write,
    report: &dyn Fn(fmt::Arguments<'_>),
) -> ExitCode {
    // It is never a value, so it counts wherever it stands.
    let json = args.iter().any(|arg| arg == "--json");
    let target = match parse(args, env) {
        Ok(target) => target,
        Err(error) if json => {
            let refusal = Refusal::new(Kind::Usage, error, String::new());
            return write_answer(&refusal_json(None, &refusal), 2, out, report);
        }
        Err(error) => return usage(format_args!("gran newest: {error}"), HELP_COMMAND),
    };
    let call = Arc::new(Call {
        target,
        json,
        logging,
    });
    let (found, warnings) = find(&call, machine);
    // A stderr that takes no text must not use up the time for the answer.
    for warning in warnings {
        report(format_args!("{warning}"));
    }
    match found {
        Ok(newest) if json => write_answer(&newest_json(&call.name(), &newest), 0, out, report),
        Ok(newest) => write_answer(&newest_text(&call.name(), &newest), 0, out, report),
        Err(refusal) if json => {
            write_answer(&refusal_json(Some(&call.name()), &refusal), 1, out, report)
        }
        Err(refusal) => {
            report(format_args!(
                "gran newest: {}\n{}",
                refusal.message, refusal.next
            ));
            ExitCode::FAILURE
        }
    }
}

/// Writes the whole answer. The exit code counts only if stdout took it.
fn write_answer(
    text: &str,
    code: u8,
    out: &mut dyn Write,
    report: &dyn Fn(fmt::Arguments<'_>),
) -> ExitCode {
    match writeln!(out, "{text}").and_then(|()| out.flush()) {
        Ok(()) => ExitCode::from(code),
        Err(error) => {
            report(format_args!("gran newest: stdout: {error}"));
            ExitCode::FAILURE
        }
    }
}

fn newest_text(name: &str, newest: &Newest) -> String {
    match newest.version {
        Some(version) => format!(
            "{name}: newest version {}\n  root: {}",
            version.seq, version.id
        ),
        None if newest.name_confirmed => format!("{name}: no version yet"),
        None => format!(
            "{name}: no version yet. This server cannot tell a wrong name from an empty volume, \
             so check the name."
        ),
    }
}

fn newest_json(name: &str, newest: &Newest) -> String {
    let version = newest.version.map_or_else(
        || "null".to_owned(),
        |version| {
            object(&[
                ("seq", version.seq.to_string()),
                ("id", quote(&version.id.to_string())),
            ])
        },
    );
    object(&[
        ("schema_version", "1".to_owned()),
        ("volume", quote(name)),
        ("newest", version),
        ("name_confirmed", newest.name_confirmed.to_string()),
    ])
}

/// An error never has a `newest` field, so it cannot pass for an empty volume.
fn refusal_json(name: Option<&str>, refusal: &Refusal) -> String {
    let mut error = vec![
        ("kind", quote(refusal.kind.name())),
        ("message", quote(&refusal.message)),
    ];
    if let Some((offered, minimum)) = refusal.older {
        error.push(("offered_seq", number(offered)));
        error.push(("saved_minimum", minimum.to_string()));
    }
    object(&[
        ("schema_version", "1".to_owned()),
        ("volume", optional(name)),
        ("error", object(&error)),
    ])
}

fn parse(args: &[OsString], env: &dyn Fn(&str) -> Option<String>) -> Result<Target, String> {
    let mut volume = None;
    let mut explicit = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let text = arg.to_str().unwrap_or_default();
        if let Some(option) = EXPLICIT.into_iter().find(|option| *option == text) {
            let value = args
                .next()
                .filter(|value| *value != "--json")
                .ok_or_else(|| format!("{option} needs a value"))?;
            explicit.push((option, value));
        } else if text.starts_with('-') {
            if text != "--json" {
                return Err("unknown option".to_owned());
            }
        } else if volume.replace(arg).is_some() {
            return Err("expected only one volume".to_owned());
        }
    }
    let volume = volume.ok_or("expected a volume")?;
    if volume.as_encoded_bytes().contains(&b'/') {
        if let Some((option, _)) = explicit.first() {
            return Err(format!(
                "a volume with an organization takes its connection from its card: leave out \
                 {option}, or use the plain volume name with --endpoint, --pin and --publisher-key"
            ));
        }
        return ConfiguredVolume::parse(volume.as_encoded_bytes())
            .map(Target::Configured)
            .map_err(|error| error.to_string());
    }
    let volume = volume
        .to_str()
        .ok_or("volume name is not valid UTF-8")
        .and_then(|volume| VolumeName::new(volume.to_owned()).map_err(|_| "invalid volume name"))?;
    let mut endpoint = None;
    let mut pins = None;
    let mut publishers = PublisherTrust::default();
    for (option, value) in explicit {
        let value = value
            .to_str()
            .ok_or_else(|| format!("{option}: value is not valid UTF-8"))?;
        match option {
            "--endpoint" => endpoint = Some(value.to_owned()),
            "--pin" => pins.get_or_insert_with(Vec::new).extend(pins_from(
                option,
                value,
                NoPinsRemedy::NewestHasNoSecondRoute,
            )?),
            _ => publishers.push(value).map_err(|error| error.to_string())?,
        }
    }
    // As in `gran publish`, the variable is a fallback for a missing `--pin`.
    if pins.is_none()
        && let Some(raw) = env(ENV_TLS_PINS)
    {
        pins = Some(pins_from(
            ENV_TLS_PINS,
            &raw,
            NoPinsRemedy::NewestHasNoSecondRoute,
        )?);
    }
    let missing = |option: &str| {
        format!(
            "a volume without an organization needs {option}. A configured volume is named like \
             example.com/tools"
        )
    };
    let endpoint = endpoint.ok_or_else(|| missing("--endpoint"))?;
    check_base(&endpoint).map_err(|error| format!("--endpoint: {error}"))?;
    let pins = pins.ok_or_else(|| missing("--pin"))?;
    if !publishers.is_explicit() {
        return Err(missing("--publisher-key"));
    }
    Ok(Target::Explicit(Connection {
        volume,
        endpoint,
        pins,
        publisher_keys: publishers.explicit_keys().to_vec(),
    }))
}

/// Answers within the machine's time limit. Also returns the warnings about cards,
/// if the local files were read in time.
fn find(call: &Arc<Call>, machine: &Machine<'_>) -> (Result<Newest, Refusal>, Vec<String>) {
    let mut warnings = Vec::new();
    let found = find_with(call, machine, &mut warnings);
    (found, warnings)
}

fn find_with(
    call: &Arc<Call>,
    machine: &Machine<'_>,
    warnings: &mut Vec<String>,
) -> Result<Newest, Refusal> {
    if let Some(reason) = set_id_refusal(machine.credentials) {
        return Err(Refusal::new(
            Kind::Settings,
            reason,
            call.then_repeat("Use an ordinary installation of gran, then run:"),
        ));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            Refusal::new(
                Kind::Settings,
                format_args!("runtime: {error}"),
                call.then_repeat("Run the same command again:"),
            )
        })?;
    let found = runtime.block_on(async {
        tokio::time::timeout(machine.limit, async {
            match &call.target {
                Target::Explicit(connection) => ask(call, connection, None).await,
                Target::Configured(name) => {
                    let files = &machine.files;
                    let (connection, minimum) = read_files(call, name, files, warnings).await?;
                    ask(call, &connection, minimum).await
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            Err(unreachable(
                call,
                format_args!("no answer within {} seconds", machine.limit.as_secs()),
            ))
        })
    });
    // Nothing waits for a DNS lookup that still runs.
    runtime.shutdown_background();
    found
}

/// Reads the local files in another thread, so that a slow disk cannot hold up the
/// time limit. Nothing waits for the thread after that. Fills in the warnings about
/// cards.
async fn read_files(
    call: &Arc<Call>,
    name: &ConfiguredVolume,
    files: &Arc<Files>,
    warnings: &mut Vec<String>,
) -> Result<(Connection, Option<u64>), Refusal> {
    let failed = |error: &dyn fmt::Display| {
        Refusal::new(
            Kind::Settings,
            format_args!("read the card and the saved minimum: {error}"),
            call.then_repeat("Run the same command again:"),
        )
    };
    let (send, receive) = tokio::sync::oneshot::channel();
    let (thread_call, name, files) = (Arc::clone(call), name.clone(), Arc::clone(files));
    std::thread::Builder::new()
        .name("gran-newest-files".to_owned())
        .spawn(move || {
            let warnings = RefCell::new(Vec::new());
            let found = configured(&thread_call, &name, &files, &|warning| {
                warnings.borrow_mut().push(warning.to_string());
            });
            // Nobody listens after the time limit.
            let _ = send.send((warnings.into_inner(), found));
        })
        .map_err(|error| failed(&error))?;
    let (card_warnings, found) = receive.await.map_err(|error| failed(&error))?;
    *warnings = card_warnings;
    found
}

fn unreachable(call: &Call, message: impl fmt::Display) -> Refusal {
    Refusal::new(
        Kind::Unreachable,
        message,
        call.then_repeat(
            "The newest version is not known. Check the connection to the server, then run:",
        ),
    )
}

/// Loads the card of `name` and the saved minimum of its default mount cache.
fn configured(
    call: &Call,
    name: &ConfiguredVolume,
    files: &Files,
    report: &dyn Fn(fmt::Arguments<'_>),
) -> Result<(Connection, Option<u64>), Refusal> {
    #[cfg(test)]
    tests::wait(files.slow);
    let loaded = super::card::load_configured(&files.cards, name, "gran newest", report).map_err(
        |error| {
            let next = if matches!(error, VolumeCardError::Missing { .. }) {
                format!(
                    "Get the connection card of {name} from its publisher and install it as \
                     /etc/granary/volumes/{name}.card. Then run:"
                )
            } else {
                format!("Run `gran check cards {name}` and correct what it names. Then run:")
            };
            Refusal::new(Kind::Settings, error, call.then_repeat(&next))
        },
    )?;
    let card = loaded.card.card();
    let connection = Connection {
        volume: name.volume().clone(),
        endpoint: card.endpoint.clone(),
        pins: card.pins.clone(),
        publisher_keys: vec![card.publisher_key],
    };
    let Some((base, suffix)) = &files.cache else {
        return Err(Refusal::new(
            Kind::Settings,
            "HOME does not name an absolute directory, so the saved minimum cannot be found",
            call.then_repeat("Set HOME to your home folder, then run:"),
        ));
    };
    let suffix = suffix.join(name.to_string());
    let minimum = saved_minimum(base, &suffix, files.euid, &connection)
        .map_err(|error| cache_refusal(call, name, &base.join(&suffix), &loaded.path, &error))?;
    Ok((connection, minimum))
}

/// The lowest version that the default mount cache still accepts, if it exists.
fn saved_minimum(
    base: &Path,
    suffix: &Path,
    euid: u32,
    connection: &Connection,
) -> Result<Option<u64>, CacheError> {
    let exists = check_private_cache(base, suffix, euid).map_err(|source| CacheError::Io {
        context: "check the folder".to_owned(),
        source,
    })?;
    if !exists {
        return Ok(None);
    }
    let origin = cache_origin(
        &connection.endpoint,
        &connection.pins,
        connection.publisher_keys.first(),
    );
    Ok(
        Cache::inspect_saved_minimums(&base.join(suffix), &origin, &connection.volume)?
            .and_then(granary_client::SavedMinimums::lowest_accepted),
    )
}

/// The saved minimum is unknown, so an old version could pass unnoticed.
fn cache_refusal(
    call: &Call,
    name: &ConfiguredVolume,
    cache: &Path,
    card: &Path,
    error: &CacheError,
) -> Refusal {
    if error.is_marker_mismatch() {
        return Refusal::new(
            Kind::Settings,
            format_args!(
                "the saved minimum in {} belongs to another server address, pin set, publisher \
                 key or version of gran",
                cache.display()
            ),
            format!(
                "To go on, {} Keep the old folder, because it holds the saved minimum.",
                crate::attach::mount_with_new_cache(name, card, cache)
            ),
        );
    }
    Refusal::new(
        Kind::Settings,
        format_args!(
            "the saved minimum in {} cannot be read: {error}",
            cache.display()
        ),
        call.then_repeat(
            "Correct what the message names. Keep the folder, because it holds the saved minimum. \
             Then run:",
        ),
    )
}

/// Asks the server and checks its answer against the keys and the minimum.
async fn ask(
    call: &Call,
    connection: &Connection,
    minimum: Option<u64>,
) -> Result<Newest, Refusal> {
    let settings = |message: &dyn fmt::Display| {
        Refusal::new(
            Kind::Settings,
            message,
            call.then_repeat("Correct the setting, then run:"),
        )
    };
    let keys = TrustedKeys::new(connection.publisher_keys.iter().copied())
        .map_err(|error| settings(&error))?;
    let store = HttpStore::new(
        &connection.endpoint,
        connection.pins.clone(),
        &AmbientNetwork,
    )
    .map_err(|error| settings(&error))?;
    let read = async || {
        let version = read_version(call, &store, &connection.volume, &keys).await?;
        let offered = version.map(|version| version.seq);
        match minimum.filter(|&minimum| offered < Some(minimum)) {
            Some(minimum) => Err(older_refusal(call, offered, minimum)),
            None => Ok(version),
        }
    };
    let mut version = read().await?;
    let mut name_confirmed = true;
    if version.is_none() {
        match status(call, &store, &connection.volume).await? {
            Status::NoAuthority => name_confirmed = false,
            Status::Head(None) => {}
            Status::Head(Some((head, id))) => {
                // The first version can land between the two questions.
                version = read().await?;
                match version {
                    Some(version) if version.seq == head && version.id != id => {
                        return Err(server_refusal(
                            call,
                            format_args!(
                                "the server has version {head} with root {id}, but then offers it \
                                 with root {}",
                                version.id
                            ),
                        ));
                    }
                    Some(version) if version.seq >= head => {}
                    older => {
                        let older = older.map(|version| version.seq);
                        return Err(contradiction(call, "has", head, older));
                    }
                }
            }
        }
    }
    Ok(Newest {
        version,
        name_confirmed,
    })
}

/// Reads the listed version. If it is missing, it can be one that lands at this
/// moment, so it is read once more.
async fn read_version(
    call: &Call,
    store: &HttpStore,
    volume: &VolumeName,
    keys: &TrustedKeys,
) -> Result<Option<VolumeVersion>, Refusal> {
    let refused = |error: PublishError| read_refusal(call, &error);
    match read_head_version(store, volume, keys).await {
        Err(PublishError::MissingRoot { seq: listed }) => {
            let again = read_head_version(store, volume, keys).await;
            let seq = match &again {
                Ok(version) => version.map(|version| version.seq),
                Err(PublishError::MissingRoot { seq }) => Some(*seq),
                Err(_) => return again.map_err(refused),
            };
            if seq < Some(listed) {
                return Err(contradiction(call, "listed", listed, seq));
            }
            again.map_err(refused)
        }
        read => read.map_err(refused),
    }
}

/// The server named version `first`, and an older one or none after it.
fn contradiction(call: &Call, verb: &str, first: u64, then: Option<u64>) -> Refusal {
    let then = shown(then);
    server_refusal(
        call,
        format_args!("the server {verb} version {first}, but then offers {then}"),
    )
}

fn read_refusal(call: &Call, error: &PublishError) -> Refusal {
    match error {
        PublishError::Remote(
            RootStoreError::Backend(_)
            | RootStoreError::Elapsed { .. }
            | RootStoreError::Unavailable { .. }
            | RootStoreError::RefusedResponse {
                kind: RefusalKind::Framing | RefusalKind::NoProgress,
                ..
            },
        ) => unreachable(call, error),
        PublishError::UnknownSigner { seq } => Refusal::new(
            Kind::Untrusted,
            format_args!("version {seq} is not signed with a trusted publisher key"),
            call.then_repeat(match call.target {
                Target::Configured(_) => {
                    "The publisher may have a new signing key. Get the current card from the \
                     publisher in a way that you already trust, not from this server, and install \
                     it. Then run:"
                }
                Target::Explicit(_) => {
                    "The publisher may have a new signing key. Get its public key from the \
                     publisher in a way that you already trust, not from this server, and add it \
                     with another --publisher-key to:"
                }
            }),
        ),
        PublishError::BadSignature { .. } => Refusal::new(
            Kind::Untrusted,
            error,
            call.then_repeat(
                "Do not use this version. Tell the publisher and the operator of the server. \
                 After the repair, run:",
            ),
        ),
        _ => server_refusal(call, error),
    }
}

fn server_refusal(call: &Call, message: impl fmt::Display) -> Refusal {
    Refusal::new(
        Kind::Server,
        message,
        call.then_repeat(
            "The answer of the server is wrong. Tell its operator. After the repair, run:",
        ),
    )
}

fn shown(seq: Option<u64>) -> String {
    seq.map_or_else(|| "no version".to_owned(), |seq| format!("version {seq}"))
}

fn older_refusal(call: &Call, offered: Option<u64>, minimum: u64) -> Refusal {
    let offer = shown(offered);
    Refusal {
        older: Some((offered, minimum)),
        ..Refusal::new(
            Kind::OlderVersion,
            format_args!(
                "the server offers {offer}, but this machine has already accepted version {minimum}"
            ),
            call.then_repeat(
                "Ask the operator of the server why it offers an older one. After the repair, run:",
            ),
        )
    }
}

/// What the server knows about a volume that it lists as empty.
enum Status {
    NoAuthority,
    /// The authority serves the volume, and knows this newest version and its root.
    Head(Option<(u64, GrainId)>),
}

/// Asks the authority for the volume. The read of an empty volume does not check
/// its name.
async fn status(call: &Call, store: &HttpStore, volume: &VolumeName) -> Result<Status, Refusal> {
    match store.status_once(volume.as_str()).await {
        Ok(StatusResponse::Observed(status)) => {
            let head = status.observation().head;
            Ok(Status::Head(head.and_then(|head| head.root)))
        }
        Ok(StatusResponse::Refused(StatusRefusal::NoLog)) => Ok(Status::Head(None)),
        // Only a server without an authority gives this answer.
        Ok(StatusResponse::Refused(StatusRefusal::UnknownTarget)) => Ok(Status::NoAuthority),
        Ok(StatusResponse::Refused(StatusRefusal::UnknownVolume)) => Err(Refusal::new(
            Kind::UnknownVolume,
            format_args!(
                "the server does not serve a volume named {}",
                volume.as_str()
            ),
            call.then_repeat("Correct the name of the volume or the server in:"),
        )),
        Ok(StatusResponse::ServiceUnavailable(_)) => {
            Err(unreachable(call, "the authority is not ready"))
        }
        Err(error @ (AuthorityError::Transport(_) | AuthorityError::Elapsed)) => {
            Err(unreachable(call, error))
        }
        Ok(StatusResponse::Refused(_) | StatusResponse::Internal) => Err(server_refusal(
            call,
            "the authority refused the question about the volume",
        )),
        Err(error) => Err(server_refusal(call, error)),
    }
}
