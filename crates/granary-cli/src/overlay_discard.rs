// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use crate::terminal;
use granary_client::{
    BundleHistory, ClientEvent, LogFormat, LogPaths, OverlayRefusal, RecordWriter,
};
use granary_core::{overlay_discard::parse_hex, root::VolumeName};
use granary_net::config::ENV_TLS_PINS;
use std::{ffi::OsString, io::Write as _, path::PathBuf, process::ExitCode};

mod reconcile;

pub(super) use reconcile::HELP as RECONCILE_HELP;

pub(super) const HELP: &str = "\
gran overlay discard --plan --store-dir DIR --scope S --volume V
gran overlay discard --store-dir DIR --scope S --volume V --writer W \\
  --journal-incarnation I --acknowledge-unsynced-loss --acknowledge-may-land";

#[derive(Debug)]
struct Args {
    root: PathBuf,
    scope: [u8; 32],
    volume: VolumeName,
    selection: Option<([u8; 16], [u8; 32])>,
}

/// Why an overlay invocation was refused before it ran. It names options,
/// never a value: overlay output names no store path, scope or volume a
/// caller typed.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Problem {
    /// An option word that is not valid UTF-8.
    NotUtf8,
    /// An option this subcommand does not take; named only when it has the
    /// shape of an option name.
    Unknown(Option<String>),
    /// An option given without its value.
    NeedsValue(String),
    /// An option given more than once.
    Repeated(String),
    /// Required options that were not given.
    Missing(Vec<&'static str>),
    /// An option whose value is empty or malformed.
    Invalid(String),
    /// Options that do not combine with `--plan`.
    NotWithPlan(Vec<String>),
    /// No pins: neither `--pin` nor the pin environment variable.
    NoPins,
    /// `--client-cert` without `--client-key`, or the reverse.
    CredentialPair,
    /// The publication options, together, are inconsistent.
    Configuration,
    /// The endpoint, pins and context do not form a publication route.
    Route,
    /// A publisher key could not be read.
    PublisherKeys,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotUtf8 => f.write_str("an option is not valid UTF-8"),
            Self::Unknown(Some(name)) => write!(f, "unknown option {name}"),
            Self::Unknown(None) => f.write_str("unexpected argument"),
            Self::NeedsValue(name) => write!(f, "{name} needs a value"),
            Self::Repeated(name) => write!(f, "{name} given more than once"),
            Self::Missing(names) => write!(f, "missing {}", names.join(", ")),
            Self::Invalid(name) => write!(f, "invalid value for {name}"),
            Self::NotWithPlan(names) => write!(f, "{} not accepted with --plan", names.join(", ")),
            Self::NoPins => write!(f, "no pins: give --pin or set {ENV_TLS_PINS}"),
            Self::CredentialPair => {
                f.write_str("--client-cert and --client-key must be given together")
            }
            Self::Configuration => f.write_str("inconsistent publication options"),
            Self::Route => {
                f.write_str("the endpoint, pins and credential context do not form a route")
            }
            Self::PublisherKeys => f.write_str("cannot read a publisher key"),
        }
    }
}

/// An option word the caller typed, shown only when it has an option's
/// shape, so a mistyped operand (a path, say) is never echoed.
fn option_name(word: &str) -> Option<String> {
    let name = word.strip_prefix("--")?;
    (!name.is_empty()
        && name.len() <= 40
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    .then(|| word.to_owned())
}

/// The hexadecimal value of `name`, or [`Problem::Invalid`] naming it.
fn hex<const N: usize>(value: Option<&std::ffi::OsStr>, name: &str) -> Result<[u8; N], Problem> {
    value
        .and_then(std::ffi::OsStr::to_str)
        .and_then(|text| parse_hex(text).ok())
        .ok_or_else(|| Problem::Invalid(name.to_owned()))
}

fn parse(args: &[OsString]) -> Result<Args, Problem> {
    let [verb, flags @ ..] = args else {
        return Err(Problem::Missing(vec!["discard"]));
    };
    if verb != "discard" {
        return Err(Problem::Unknown(None));
    }
    parse_selection(flags, false, |flag, _| {
        Err(Problem::Unknown(option_name(flag)))
    })
}

fn parse_selection(
    flags: &[OsString],
    reconcile: bool,
    mut route_option: impl FnMut(&str, &OsString) -> Result<(), Problem>,
) -> Result<Args, Problem> {
    let mut data = std::collections::BTreeMap::new();
    let mut flags = flags.iter();
    let value_of = |flag: &str, value: Option<&OsString>| -> Result<OsString, Problem> {
        let value = value.ok_or_else(|| Problem::NeedsValue(flag.to_owned()))?;
        if value.as_encoded_bytes().starts_with(b"--") {
            return Err(Problem::NeedsValue(flag.to_owned()));
        }
        if value.is_empty() {
            return Err(Problem::Invalid(flag.to_owned()));
        }
        Ok(value.clone())
    };
    while let Some(flag) = flags.next() {
        let flag = flag.to_str().ok_or(Problem::NotUtf8)?;
        let value = match flag {
            "--store-dir" | "--scope" | "--volume" | "--writer" | "--journal-incarnation" => {
                Some(value_of(flag, flags.next())?)
            }
            // Discard's own switches are unknown to reconcile at once, before
            // its required options are checked.
            "--plan" | "--acknowledge-unsynced-loss" | "--acknowledge-may-land" if !reconcile => {
                None
            }
            // An option reconcile does not know is unknown before any value
            // is looked for.
            _ if reconcile && reconcile::is_route_option(flag) => {
                let value = value_of(flag, flags.next())?;
                route_option(flag, &value)?;
                continue;
            }
            _ => return Err(Problem::Unknown(option_name(flag))),
        };
        if data.insert(flag, value).is_some() {
            return Err(Problem::Repeated(flag.to_owned()));
        }
    }
    let plan = !reconcile && data.contains_key("--plan");
    let mut required = vec!["--store-dir", "--scope", "--volume"];
    if !plan {
        required.extend(["--writer", "--journal-incarnation"]);
        if !reconcile {
            required.extend(["--acknowledge-unsynced-loss", "--acknowledge-may-land"]);
        }
    }
    let missing: Vec<_> = required
        .iter()
        .copied()
        .filter(|name| !data.contains_key(name))
        .collect();
    if !missing.is_empty() {
        return Err(Problem::Missing(missing));
    }
    let invalid = |name: &str| Problem::Invalid(name.to_owned());
    let root = PathBuf::from(
        data.remove("--store-dir")
            .flatten()
            .ok_or_else(|| invalid("--store-dir"))?,
    );
    let scope = hex(data.remove("--scope").flatten().as_deref(), "--scope")?;
    let volume = data
        .remove("--volume")
        .flatten()
        .and_then(|value| VolumeName::from_bytes(value.as_encoded_bytes()).ok())
        .ok_or_else(|| invalid("--volume"))?;
    let selection = if plan {
        data.remove("--plan");
        None
    } else {
        if !reconcile {
            data.remove("--acknowledge-unsynced-loss");
            data.remove("--acknowledge-may-land");
        }
        let writer = hex(data.remove("--writer").flatten().as_deref(), "--writer")?;
        let incarnation = hex(
            data.remove("--journal-incarnation").flatten().as_deref(),
            "--journal-incarnation",
        )?;
        Some((writer, incarnation))
    };
    if !data.is_empty() {
        let names = data.keys().map(|name| (*name).to_owned()).collect();
        return Err(if plan {
            Problem::NotWithPlan(names)
        } else {
            Problem::Unknown(data.keys().next().map(|name| (*name).to_owned()))
        });
    }
    Ok(Args {
        root,
        scope,
        volume,
        selection,
    })
}

pub(super) fn invoke(args: &[OsString]) -> ExitCode {
    let (log, _worker) = crate::sink::sink_to(crate::logging::Destination::with_policy(
        std::io::stderr(),
        None,
        LogFormat::Json,
        LogPaths::Redacted,
        BundleHistory::default(),
    ));
    if let [verb, flags @ ..] = args
        && verb == "reconcile"
    {
        return reconcile::invoke(flags, &log);
    }
    let args = match parse(args) {
        Ok(args) => args,
        // One line, like every usage error, naming the problem but no
        // operand: overlay output names no store path, scope or volume a
        // caller typed.
        Err(problem) => {
            return match args.first() {
                None => crate::usage(
                    format_args!("gran overlay: a command is required"),
                    "gran overlay --help",
                ),
                Some(verb) if verb == "discard" => crate::usage(
                    format_args!("gran overlay discard: {problem}"),
                    "gran overlay discard --help",
                ),
                Some(_) => crate::usage(
                    format_args!("gran overlay: unknown command"),
                    "gran overlay --help",
                ),
            };
        }
    };
    invoke_discard(&args, &log)
}

fn invoke_discard(args: &Args, log: &impl RecordWriter) -> ExitCode {
    let reason = if let Some(error) =
        crate::admission::set_id_refusal(&crate::admission::process_credentials())
    {
        terminal::write_line(format_args!("gran overlay discard: {error}"));
        OverlayRefusal::SetId
    } else {
        match granary_client::discard_overlay(&args.root, args.scope, &args.volume, args.selection)
        {
            Ok(row) => {
                let mut out = std::io::stdout().lock();
                if write!(out, "{row}").and_then(|()| out.flush()).is_ok() {
                    return ExitCode::SUCCESS;
                }
                terminal::write_line(format_args!(
                    "gran overlay discard: OverlayDiscardDurability: output failed; retry with the same tuple"
                ));
                OverlayRefusal::Durability
            }
            Err(error) => {
                terminal::write_line(format_args!("gran overlay discard: {error}"));
                error.reason()
            }
        }
    };
    log.write_record(&ClientEvent::overlay_discard_refused(reason).project().0);
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests;
