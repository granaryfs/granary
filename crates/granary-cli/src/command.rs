// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io::{IsTerminal as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::process::ExitCode;

use crate::{
    attach::{MOUNT_HELP, boot},
    overlay_discard, recover,
    terminal::{self, Color},
};

mod addon;
pub(crate) mod card;
mod completion;
mod explore;
pub(crate) mod newest;
pub(crate) mod profile;
mod sibling;
pub(crate) mod status;

use completion::Value::{self, Choices, Path, Switch, TrustWord, Word};

/// The absolute XDG base or the home directory for its default.
enum XdgHome {
    Xdg(PathBuf),
    Home(PathBuf),
}

impl XdgHome {
    /// Prefer the absolute value of the XDG variable, then an absolute HOME.
    fn find(
        variable: &'static str,
        lookup: impl Fn(&'static str) -> Option<OsString>,
    ) -> Option<Self> {
        let absolute = |name| {
            lookup(name)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
        };
        absolute(variable)
            .map(Self::Xdg)
            .or_else(|| absolute("HOME").map(Self::Home))
    }
}

/// Split only an attached long option. Its value can be a native path.
pub(crate) fn split_attached_long_option(arg: &OsStr) -> Option<(&str, &OsStr)> {
    let mut parts = arg.as_bytes().splitn(2, |&byte| byte == b'=');
    let name = std::str::from_utf8(parts.next()?).ok()?;
    if name.len() <= 2 || !name.starts_with("--") {
        return None;
    }
    Some((name, OsStr::from_bytes(parts.next()?)))
}

struct Command {
    name: &'static str,
    help: &'static str,
    help_footer: Option<&'static str>,
    summary: &'static str,
    options: &'static [(&'static str, Value)],
    positionals: &'static [Value],
    children: Option<&'static [Self]>,
}

impl Command {
    const fn new(
        name: &'static str,
        help: &'static str,
        summary: &'static str,
        options: &'static [(&'static str, Value)],
        positionals: &'static [Value],
    ) -> Self {
        Self {
            name,
            help,
            help_footer: None,
            summary,
            options,
            positionals,
            children: None,
        }
    }

    fn render_help(&self) -> String {
        match self.help_footer {
            Some(footer) => format!("{}\n\n{footer}", self.help),
            None => self.help.to_owned(),
        }
    }
}

const DESCRIPTION: &str = "GranaryFS distributes versioned filesystem trees.";
const SYNOPSIS: &str = "gran [options] <command>";

/// Bare `gran`: a short orientation on stderr, plain, exit 2. Its synopsis
/// line starts `Usage:`, never the legacy banner's `usage: gran ` that the
/// version probes accept from older binaries.
pub(super) fn brief_usage() -> ExitCode {
    terminal::write_line(format_args!(
        "{DESCRIPTION}\nUsage: {SYNOPSIS}\nRun 'gran --help' for commands and options."
    ));
    ExitCode::from(2)
}

const PUBLISH_HELP: &str = "gran publish <store-dir> <source-dir> <volume> \
         --endpoint <url> [--key-seed <file>] \
         [--pin sha256/... | --direct-s3 --bucket <name>] \
         [--cache-dir <path>] [--cache-size <size>] [--publish-mode auto|authority|legacy-server]\n\
         \x20        [--client-cert FILE --client-key FILE] [--credential-context NAME]\n\
         \x20        [--publisher-key ed25519:<64 lowercase hex>] [--json]\n\
         \x20        [--new | --recover ID | --abandon ID --acknowledge-may-land]\n\
         \x20        [--expect-root blake3:<64 lowercase hex>|none | --replace]\n\
         \x20        --expect-root names the version your source was made from. --replace replaces the newest one.\n\
         \x20        With no saved publication, a volume that already has a version needs one of those options.\n\
         \x20        An unfinished authority publication continues without reading the source.\n\
         \x20        An ordinary repeat compares a finished publication with the source and reports it again if unchanged.\n\
         \x20        Repeat the command to publish changes when this store's last gran publish is still newest\n\
         \x20        and the folder evidence, signing key, server, TLS pins and credential context match.\n\
         \x20        A saved publication with different TLS pins is refused even with --expect-root or --replace.\n\
         \x20        A starting version or --replace can allow a changed tree when other evidence differs.\n\
         \x20        --expect-root with the saved starting version retries only the unchanged tree.\n\
         \x20        With a newer version, --replace or its --expect-root publishes even an unchanged tree.\n\
         \x20        Use --expect-root after restoring older files and for jobs with fresh checkouts or a shared source folder.\n\
         \x20        Use --new to publish an unchanged tree again or after unsettled abandonment.\n\
         \x20        --recover ID and source '-' only continue or report a saved publication.\n\
         \x20        --key-seed is required except for local abandonment.\n\
         \x20        --cache-size limits indexed objects in --cache-dir (default 10GiB).\n\
         \x20        Give whole bytes, MiB or GiB, for example 20GiB.\n\
         \x20        Repeat --publisher-key to trust multiple public keys.\n\
         \x20        This flag requires authority publication, which trusts only the signing\n\
         \x20        key by default. An explicit set must include the signing key.";
const UMOUNT_HELP: &str = "gran umount <mountpoint>\n\
         \x20        For the mount owner, request shutdown and wait for the result.\n\
         \x20        A writable mount may publish pending changes during shutdown.\n\
         \x20        After a crash, the user who mounted <organization>/<volume> removes that mount\n\
         \x20        with the same command, if gran mount saved its record and nothing uses the\n\
         \x20        mount. The exit code is then 1.\n\
         \x20        Root detaches another user's mount with source gran without requesting or\n\
         \x20        waiting for shutdown, and refuses one of <organization>/<volume>.\n\
         \x20        Linux only.";
const SUPPORT_HELP: &str = "gran support-bundle <mountpoint> --output <file>\n\
         gran support-bundle --output <file> --offline \
         --cache-dir <dir|none> --overlay-dir <dir|none> \
         --store-dir <dir|none> --mountpoint <dir|unknown>";

const CAT_OPTIONS: &[(&str, Value)] = &[
    ("--endpoint", TrustWord),
    ("--pin", TrustWord),
    ("--root-key", TrustWord),
    ("--seq", Word),
    ("--expect-root", Word),
    ("--cache-dir", Path),
    ("--cache-size", Word),
    ("--wire-snapshot", Path),
    ("--wire-run-id", Word),
    ("--wire-role", Word),
];

fn cat_option_kind(name: &str) -> Option<Value> {
    CAT_OPTIONS
        .iter()
        .find_map(|&(option, kind)| (option == name).then_some(kind))
}

/// Whether `gran cat` takes `name` with an attached value (`--seq=7`).
pub(super) fn cat_accepts_attached_value(name: &str) -> bool {
    cat_option_kind(name).is_some_and(|kind| !matches!(kind, Switch))
}

pub(super) fn cat_trust_flag(name: &str) -> bool {
    matches!(cat_option_kind(name), Some(TrustWord))
}

/// Whether the catalog lists `name` as an option of `gran mount`.
pub(super) fn mount_has_option(name: &str) -> bool {
    find_command(COMMANDS, &OsString::from("mount"))
        .is_some_and(|mount| mount.options.iter().any(|&(option, _)| option == name))
}

pub(super) const REFUSES_LOGGING: &[&str] =
    &["addon", "card", "check", "overlay", "profile", "status"];

const COMMANDS: &[Command] = &[
    Command::new(
        "thresh",
        "gran thresh [--] <file>",
        "Print chunk identifiers and sizes for a file",
        &[],
        &[Path],
    ),
    Command::new(
        "harvest",
        "gran harvest [--] <source-dir> <store-dir>",
        "Write a local source tree to an object store",
        &[],
        &[Path, Path],
    ),
    Command::new(
        "publish",
        PUBLISH_HELP,
        "Publish a version of a tree",
        &[
            (
                "--publish-mode",
                Choices(&["auto", "authority", "legacy-server"]),
            ),
            ("--endpoint", Word),
            ("--pin", Word),
            ("--bucket", Word),
            ("--direct-s3", Switch),
            ("--key-seed", Path),
            ("--cache-dir", Path),
            ("--cache-size", Word),
            ("--client-cert", Path),
            ("--client-key", Path),
            ("--credential-context", Word),
            ("--publisher-key", Word),
            ("--new", Switch),
            ("--recover", Word),
            ("--abandon", Word),
            ("--acknowledge-may-land", Switch),
            ("--expect-root", Word),
            ("--replace", Switch),
            ("--json", Switch),
            ("--wire-snapshot", Path),
            ("--wire-run-id", Word),
            ("--wire-role", Word),
        ],
        &[Path, Path, Word],
    ),
    Command {
        help_footer: Some(STORE_HELP),
        ..Command::new(
            "cat",
            CAT_HELP,
            "Read a file from a published version",
            CAT_OPTIONS,
            &[Word, Word],
        )
    },
    Command::new(
        "newest",
        newest::HELP,
        "Show the newest version of a volume",
        &[
            ("--endpoint", Word),
            ("--pin", Word),
            ("--publisher-key", Word),
            ("--saved-minimum", Switch),
            ("--json", Switch),
        ],
        &[Word],
    ),
    Command::new(
        "recover",
        recover::HELP,
        "Recover a writable journal after disk loss",
        &[
            ("--writer", Word),
            ("--key-seed", Path),
            ("--endpoint", Word),
            ("--pin", Word),
            ("--construction-workspace-mib", Word),
            ("--overlay-cap-bytes", Word),
            ("--acknowledge-takeover", Word),
            ("--acknowledge-resend", Word),
            ("--acknowledge-missing-commit", Word),
            ("--client-cert", Path),
            ("--client-key", Path),
            ("--credential-context", Word),
            ("--publisher-key", Word),
        ],
        &[Path, Word],
    ),
    Command {
        children: Some(OVERLAY_COMMANDS),
        ..Command::new(
            "overlay",
            "gran overlay <command>\n\
             \n\
             \x20  discard    Plan or perform an overlay discard\n\
             \x20  reconcile  Reconcile a retained publication\n\
             \n\
             Run 'gran overlay discard --help' or 'gran overlay reconcile --help'.",
            "Inspect, discard, or reconcile local overlays",
            &[],
            &[],
        )
    },
    Command {
        children: Some(ADDON_COMMANDS),
        ..Command::new(
            "addon",
            "gran addon <name> [arguments]\n\n  artifact  Manage artifact distribution releases (optional install)",
            "Run a separately installed GranaryFS add-on",
            &[],
            &[],
        )
    },
    Command::new(
        "server",
        "gran server [arguments]\n\nRun the server installed beside gran. With no arguments, show its help. Use 'gran server serve' to serve.\nGran's own options are not accepted before 'server'.",
        "Run the installed GranaryFS server",
        &[],
        &[],
    ),
    Command {
        children: Some(CARD_COMMANDS),
        ..Command::new(
            "card",
            "gran card <command>\n\
             \n\
             \x20  new    Print a connection card for an existing server\n\
             \n\
             Run 'gran card new --help'.",
            "Write connection cards",
            &[],
            &[],
        )
    },
    Command {
        children: Some(CHECK_COMMANDS),
        ..Command::new(
            "check",
            "gran check <command>\n\
             \n\
             \x20  cards  Check one configured volume or scan all system cards and writer settings\n\
             \n\
             Run 'gran check cards --help'.",
            "Check installed volume cards and writer settings",
            &[],
            &[],
        )
    },
    Command {
        children: Some(PROFILE_COMMANDS),
        ..Command::new(
            "profile",
            "gran profile <command>\n\
             \n\
             \x20  import    Import a public connection card\n\
             \n\
             Run 'gran profile import --help'.",
            "Manage saved connection profiles",
            &[],
            &[],
        )
    },
    Command::new(
        "verify",
        VERIFY_HELP,
        "Check the integrity of a store or cache",
        &[],
        &[Path],
    ),
    Command::new(
        "version",
        "gran version\n\nPrint the client version and the version of the server installed beside it, when that server may be run.",
        "Print the client and installed server versions",
        &[],
        &[],
    ),
    Command::new(
        "mount",
        MOUNT_HELP,
        "Mount a volume on Linux",
        &[
            ("--endpoint", Word),
            ("--pin", Word),
            ("--root-key", Word),
            ("--manifest-root", Word),
            ("--trust-server", Switch),
            ("--cache-dir", Path),
            ("--cache-size", Word),
            ("--foreground", Switch),
            ("--seq", Word),
            ("--uid", Word),
            ("--gid", Word),
            ("--allow-other", Switch),
            ("--support-bundle", Switch),
            ("--reset-floor", Switch),
            ("--force", Switch),
            ("--no-manifest-prefetch", Switch),
            ("--wait-for-server", Switch),
            ("--systemd-instance", Switch),
            ("--metrics-listen", Word),
            ("--metrics-token-file", Path),
            ("--metrics-tls-cert", Path),
            ("--metrics-tls-key", Path),
            ("--writable", Switch),
            ("--commit-on-sync", Switch),
            ("--acknowledge-missing-commit", Word),
            ("--view", Choices(&["strict"])),
            ("--contention-rate", Word),
            ("--construction-workspace-mib", Word),
            ("--overlay-cap-bytes", Word),
            ("--shutdown-bound", Word),
            ("--key-seed", Path),
            ("--store-dir", Path),
            ("--client-cert", Path),
            ("--client-key", Path),
            ("--credential-context", Word),
            ("--wire-snapshot", Path),
            ("--wire-run-id", Word),
            ("--wire-role", Word),
        ],
        &[Word, Path],
    ),
    Command::new(
        "prepare-mount",
        boot::HELP,
        "Make the directories for a mount at boot",
        &[("--systemd-instance", Switch)],
        &[Word],
    ),
    Command::new(
        "status",
        status::HELP,
        "Show what the mounts of this machine are doing",
        &[("--json", Switch)],
        &[Path],
    ),
    Command::new(
        "umount",
        UMOUNT_HELP,
        "Detach a mounted volume",
        &[],
        &[Path],
    ),
    Command::new(
        "support-bundle",
        SUPPORT_HELP,
        "Collect a redacted support archive",
        &[
            ("--output", Path),
            ("--offline", Switch),
            ("--cache-dir", Path),
            ("--overlay-dir", Path),
            ("--store-dir", Path),
            ("--mountpoint", Path),
        ],
        &[Path],
    ),
    Command::new(
        "explore",
        EXPLORE_HELP,
        "Browse commands or revisions, check status, or verify a root",
        &[
            ("--list", Switch),
            ("--status", Word),
            ("--endpoint", Word),
            ("--pin", Word),
            ("--root-key", Word),
            ("--verify", Path),
        ],
        &[Word],
    ),
    Command::new(
        "completion",
        "gran completion bash|zsh|fish",
        "Print a shell completion script",
        &[],
        &[Choices(completion::SHELLS)],
    ),
];

pub(super) const STORE_HELP: &str = "\
Profiles on Linux and macOS are stored in $XDG_CONFIG_HOME/granary/profiles, or $HOME/.config/granary/profiles if XDG_CONFIG_HOME is unset, empty or relative.\n\
Set GRANARY_PROFILE_DIR to an absolute directory to override the store location.";

const ADDON_COMMANDS: &[Command] = &[Command::new(
    "artifact",
    "gran addon artifact <command> [arguments]\n\nInstall granary-artifact-admin beside gran. Run 'gran addon artifact help' for installed commands.",
    "Manage the optional artifact distribution catalog",
    &[],
    &[],
)];

pub(super) fn invoke_addon(operands: &[OsString]) -> ExitCode {
    addon::invoke(operands)
}

const SERVER_EXECUTABLE: &str = "granary-server";

/// Replaces gran with the installed server, defaulting to the server's help.
pub(super) fn invoke_server(operands: &[OsString]) -> ExitCode {
    use sibling::{ExecError, ExecPolicy, exec_sibling};

    let help = [OsString::from("--help")];
    let operands = if operands.is_empty() { &help } else { operands };
    match exec_sibling(
        SERVER_EXECUTABLE,
        operands,
        &crate::admission::process_credentials(),
        ExecPolicy::CheckSelfLink,
    ) {
        ExecError::SetId(error) => {
            terminal::write_line(format_args!("gran server: {error}"));
            ExitCode::FAILURE
        }
        ExecError::Locate(error) => {
            terminal::write_line(format_args!(
                "gran server: cannot locate the gran executable: {error}"
            ));
            ExitCode::from(126)
        }
        ExecError::Missing => {
            terminal::write_line(format_args!(
                "gran server: granary-server is not installed beside gran. Install the granary-server package: https://granaryfs.com/docs/install/server"
            ));
            ExitCode::from(127)
        }
        ExecError::Execute(error) => {
            terminal::write_line(format_args!(
                "gran server: cannot execute {SERVER_EXECUTABLE}: {error}"
            ));
            ExitCode::from(126)
        }
    }
}

const CARD_COMMANDS: &[Command] = &[Command::new(
    "new",
    card::HELP,
    "Print a connection card for an existing server",
    &[
        ("--from", Word),
        ("--endpoint", Word),
        ("--pin", Word),
        ("--root-key", Word),
        ("--instance-id", Word),
        ("--name", Word),
    ],
    &[Word],
)];

const CHECK_COMMANDS: &[Command] = &[Command::new(
    "cards",
    card::CHECK_HELP,
    "Check one configured volume or scan all system cards and writer settings",
    &[],
    &[Word],
)];

const PROFILE_COMMANDS: &[Command] = &[Command {
    help_footer: Some(STORE_HELP),
    ..Command::new(
        "import",
        profile::HELP,
        "Import a public connection card",
        &[("--name", Word), ("--replace", Switch)],
        &[Path],
    )
}];

const OVERLAY_COMMANDS: &[Command] = &[
    Command::new(
        "discard",
        overlay_discard::HELP,
        "Plan or perform an overlay discard",
        &[
            ("--plan", Switch),
            ("--store-dir", Path),
            ("--scope", Word),
            ("--volume", Word),
            ("--writer", Word),
            ("--journal-incarnation", Word),
            ("--acknowledge-unsynced-loss", Switch),
            ("--acknowledge-may-land", Switch),
        ],
        &[],
    ),
    Command::new(
        "reconcile",
        overlay_discard::RECONCILE_HELP,
        "Reconcile a retained publication",
        &[
            ("--store-dir", Path),
            ("--scope", Word),
            ("--volume", Word),
            ("--writer", Word),
            ("--journal-incarnation", Word),
            ("--endpoint", Word),
            ("--pin", Word),
            ("--client-cert", Path),
            ("--client-key", Path),
            ("--credential-context", Word),
            ("--publisher-key", Word),
        ],
        &[],
    ),
];

pub(super) fn invalid_top_level(arg: Option<&OsString>) -> ExitCode {
    let detail = match arg {
        None => "a command is required",
        Some(arg) if arg == "help" => "unknown help topic",
        Some(arg) if is_help(arg) || is_version(arg) => "unexpected arguments",
        Some(arg) if arg.as_encoded_bytes().starts_with(b"-") => "unknown option",
        Some(_) => "unknown command",
    };
    super::usage(format_args!("gran: {detail}"), "gran --help")
}

/// Recognize only complete information requests. Arguments to ordinary
/// invocations still go to their verb, including a help-like option value.
/// What an information request asks for; see [`request`].
pub(super) enum Request<'a> {
    Version { include_server: bool },
    RootHelp,
    CommandHelp(String),
    Completion(&'a [OsString]),
}

/// Recognize an information request (version, help in every spelling,
/// completion) without answering it, so a caller can check what must be
/// checked first. Anything else is `None` and runs as an ordinary command,
/// including a trailing `--help` that is not a help form (an option's value).
pub(super) fn request(args: &[OsString]) -> Option<Request<'_>> {
    Some(match args {
        [version] if is_version(version) => Request::Version {
            include_server: version == "version",
        },
        [help] if help == "help" || is_help(help) => Request::RootHelp,
        [alias, help] if alias == "help" && is_help(help) => Request::RootHelp,
        [alias, path @ ..] if alias == "help" => Request::CommandHelp(help_for(path)?),
        [command, operands @ ..] if command == "completion" => {
            if matches!(operands, [help] if is_help(help)) {
                Request::CommandHelp(find_command(COMMANDS, command)?.render_help())
            } else {
                Request::Completion(operands)
            }
        }
        [path @ .., help] if is_help(help) => Request::CommandHelp(help_for(path)?),
        _ => return None,
    })
}

/// `gran explore`'s operands, after the options before the command: the
/// palette, a server volume's status with `--status`, the verify view of a
/// local root with `--verify`, or the catalog with `--list`. Help is an information request,
/// answered before this.
pub(super) fn explore(operands: &[OsString], color: Color) -> ExitCode {
    match operands {
        [] => explore::invoke(color, explore::Start::Palette),
        operands if explore::status_requested(operands) => match explore::parse_status(operands) {
            Ok(target) => explore::invoke(color, explore::Start::Status(target)),
            Err(error) => {
                super::usage(format_args!("gran explore: {error}"), "gran explore --help")
            }
        },
        [verify, path] if verify == "--verify" && !path.is_empty() => explore::invoke(
            color,
            explore::Start::Verify(std::path::PathBuf::from(path)),
        ),
        [verify, ..] if verify == "--verify" => super::usage(
            format_args!("gran explore: --verify takes one non-empty store or cache path"),
            "gran explore --help",
        ),
        [list] if list == "--list" => write_information(|_| render_catalog(COMMANDS, "")),
        [list, prefix] if list == "--list" => match prefix.to_str() {
            // A command name never starts with '-': an option here (say
            // `--list --help`) is a mistake, not a prefix that matches none.
            Some(prefix) if !prefix.starts_with('-') => {
                write_information(|_| render_catalog(COMMANDS, prefix))
            }
            _ => super::usage(
                format_args!("gran explore: --list takes a command name prefix"),
                "gran explore --help",
            ),
        },
        _ => super::usage(
            format_args!("gran explore: unexpected arguments"),
            "gran explore --help",
        ),
    }
}

/// The catalog's command paths that start with `filter`, one per line with
/// their summaries.
fn render_catalog(commands: &[Command], filter: &str) -> String {
    let mut output = String::new();
    visit_catalog(commands, "", &mut |path, command| {
        if path.starts_with(filter) {
            if !output.is_empty() {
                output.push('\n');
            }
            let _ = write!(output, "{path}  {}", command.summary);
        }
    });
    output
}

/// Every command in `commands` and below, depth first, with its full path.
fn visit_catalog(commands: &[Command], parent: &str, visit: &mut impl FnMut(&str, &Command)) {
    for command in commands {
        let path = if parent.is_empty() {
            command.name.to_owned()
        } else {
            format!("{parent} {}", command.name)
        };
        visit(&path, command);
        if let Some(children) = command.children {
            visit_catalog(children, &path, visit);
        }
    }
}

/// Answer a recognized [`request`].
pub(super) fn answer(request: Request<'_>, color: Color) -> ExitCode {
    let style = |terminal| HelpStyle(color.enabled(terminal));
    match request {
        Request::Version { include_server } => write_version(include_server),
        Request::RootHelp => write_information(|terminal| root_help(style(terminal))),
        Request::CommandHelp(help) => {
            write_information(|terminal| style(terminal).command_help(help))
        }
        Request::Completion(operands) => completion::invoke(operands),
    }
}

fn is_help(arg: &OsString) -> bool {
    arg == "--help" || arg == "-h"
}

fn is_version(arg: &OsString) -> bool {
    arg == "--version" || arg == "-V" || arg == "version"
}

#[derive(Clone, Copy)]
struct HelpStyle(bool);

impl HelpStyle {
    fn heading(self, text: &str) -> String {
        self.paint("1;32", text)
    }

    fn accent(self, text: &str) -> String {
        self.paint("1;36", text)
    }

    fn paint(self, sgr: &str, text: &str) -> String {
        if self.0 {
            format!("\x1b[{sgr}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    fn command_help(self, help: String) -> String {
        if !self.0 {
            return help;
        }
        help.split('\n')
            .map(|line| {
                if line.trim_start().starts_with("gran ") {
                    self.accent(line)
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn root_help(style: HelpStyle) -> String {
    const OPTIONS: &[(&str, &str)] = &[
        ("-h, --help", "Show help"),
        ("-V, --version", "Print the client version"),
        ("-q, --quiet", "Hide routine progress in terminal text logs"),
        (
            "--color <mode>",
            "Style help and terminal logs (auto, always, never)",
        ),
        ("--log-format <format>", "Select text or JSON logs"),
        ("--log-file <path>", "Write logs to a file"),
        ("--log-filter <directives>", "Select logging directives"),
        ("--log-paths <policy>", "Choose redacted or full paths"),
        (
            "--log-config <path>",
            "Read logging configuration from a file",
        ),
    ];
    let mut message = format!(
        "{DESCRIPTION}\n\n{}\n  {} [arguments]\n\n{}\n",
        style.heading("Usage"),
        style.accent(SYNOPSIS),
        style.heading("Commands"),
    );
    for command in COMMANDS {
        let _ = writeln!(
            message,
            "  {} {}",
            style.accent(&format!("{:<16}", command.name)),
            command.summary
        );
    }
    let _ = writeln!(message, "\n{}", style.heading("Options"));
    for (option, description) in OPTIONS {
        let _ = writeln!(
            message,
            "  {} {description}",
            style.accent(&format!("{option:<25}"))
        );
    }
    message.push_str("\nOptions come before the command. Use --color never or --color=never.\nAuto color honors NO_COLOR and TERM=dumb. Logging flags override the\nGRANARY_LOG_* environment and config file.");
    let _ = write!(
        message,
        "\n\n{}\n  {}\n  {}\n\nRun '{}' for command details.",
        style.heading("Examples"),
        style.accent("gran thresh README.md"),
        style.accent("gran help mount"),
        style.accent("gran help <command>"),
    );
    message
}

pub(super) fn help_for(path: &[OsString]) -> Option<String> {
    let mut commands = COMMANDS;
    for (index, name) in path.iter().enumerate() {
        let command = find_command(commands, name)?;
        if index + 1 == path.len() {
            return Some(command.render_help());
        }
        commands = command.children?;
    }
    None
}

fn find_command<'a>(commands: &'a [Command], name: &OsString) -> Option<&'a Command> {
    commands.iter().find(|command| name == command.name)
}

/// Flushes the client version before probing for an optional server version.
fn write_version(include_server: bool) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    let result = writeln!(stdout, concat!("gran ", env!("CARGO_PKG_VERSION"))).and_then(|()| {
        stdout.flush()?;
        if include_server
            && let Ok(version) =
                sibling::read_server_version(&crate::admission::process_credentials())
        {
            let line = version
                .as_deref()
                .unwrap_or("granary-server (version unknown)");
            writeln!(stdout, "{line}")?;
            stdout.flush()?;
        }
        Ok(())
    });
    stdout_exit(result)
}

/// Renders and flushes an information request to stdout.
fn write_information<T: AsRef<str>>(render: impl FnOnce(bool) -> T) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    let rendered = render(stdout.is_terminal());
    let message = rendered.as_ref();
    if message.is_empty() {
        return ExitCode::SUCCESS;
    }
    stdout_exit(writeln!(stdout, "{message}").and_then(|()| stdout.flush()))
}

/// Reports stdout errors other than a reader closing its pipe early.
fn stdout_exit(result: std::io::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        // A reader that stopped early (`gran --help | head -1`) is not a
        // failure: help and version are best effort, as overlay help was.
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(error) => {
            terminal::write_line(format_args!("gran: cannot write stdout: {error}"));
            ExitCode::FAILURE
        }
    }
}

/// A signature identifies the publisher. The store chooses the head
/// sequence, so even a valid signature cannot establish freshness.
pub(super) const CAT_HELP: &str = "gran cat <volume> <path> --endpoint <url> --pin sha256/... \
     [--root-key ed25519:<64 hex>] [--seq N] [--expect-root blake3:<64 lowercase hex>] [--cache-dir <path>] [--cache-size <size>]\n\
     gran cat <volume>@<profile> <path> [--seq N] [--expect-root blake3:<64 lowercase hex>] [--cache-dir <path>] [--cache-size <size>] \
     [--wire-snapshot <path> --wire-run-id <id> --wire-role <role>]\n\
     \x20        A saved profile supplies the endpoint, TLS pins and mandatory publisher key.\n\
     \x20        Profile reads require a live pinned connection and a valid publisher signature;\n\
     \x20        they are never served from the cache when the transport is unreachable.\n\
     \x20        For a bare volume, --root-key adds a root SIGNATURE check to\n\
     \x20        the content and structure checks. Without that key the bytes\n\
     \x20        are what SOME writer published. You cannot tell which writer.\n\
     \x20        --root-key trusts one public key. The last occurrence wins.\n\
     \x20        Neither form proves the head is the newest one. The store\n\
     \x20        supplies the sequence number.\n\
     \x20        --seq N reads exactly seq N instead of the head — the manual \
     way out of\n\
     \x20        a volume whose head one planted root has made unreadable. It \
     never\n\
     \x20        engages by itself: without it, a head that will not resolve \
     stays an\n\
     \x20        error rather than becoming a quiet read of an older tree.\n\
     \x20        Before file bytes, cat tries to report volume, seq, root and manifest-root\n\
     \x20        on stderr. A closed or stalled stderr does not stop the read.\n\
     \x20        --expect-root compares the content ID of the entire root object.\n\
     \x20        A mismatch exits 1 with no file bytes, even at the same seq.\n\
     \x20        --cache-dir <path> caches objects and roots across runs. A\n\
     \x20        directory accepts one trust configuration. It records the\n\
     \x20        endpoint, a digest of the pin set and, when present, a digest\n\
     \x20        of the publisher key. A different configuration is refused.\n\
     \x20        --cache-size limits indexed objects in --cache-dir (default 10GiB).\n\
     \x20        Give whole bytes, MiB or GiB, for example 20GiB.\n\
     \x20        Only bare-volume reads with --root-key can use a cached head\n\
     \x20        when the transport is unreachable. A cached head must resolve.\n\
     \x20        Every object is re-hashed on read. This possibly stale read is\n\
     \x20        announced on stderr.";

/// `gran explore`'s help.
const EXPLORE_HELP: &str = "gran explore [--verify <store-or-cache-root>]\n\
     gran explore --status <volume> --endpoint <url> --pin sha256/... [--root-key <key>]\n\
     gran explore --list [<prefix>]\n\
     \x20        Type to filter the read-only palette. Enter opens the selection,\n\
     \x20        Shift-H shows command help and ? lists shortcuts. The palette\n\
     \x20        requires a foreground terminal on standard input and output\n\
     \x20        with TERM set to a type other than dumb. Otherwise it exits 2.\n\
     \x20        Enter on verify opens a folder picker that identifies stores\n\
     \x20        and caches. Press Enter to choose a folder and open the\n\
     \x20        confirmation, then V to run the read-only integrity check.\n\
     \x20        The palette runs no other command.\n\
     \x20        --verify opens the check directly. Press Enter to start it.\n\
     \x20        The starting directory stays open until you choose another\n\
     \x20        path with E. The check opens an edited path when it starts.\n\
     \x20        --list prints the commands whose names start with <prefix>, or\n\
     \x20        every command, one per line with its summary.\n\
     \x20        --status opens a read-only view of a server volume's status, read\n\
     \x20        from the authority over pinned TLS when the view opens and again\n\
     \x20        only when R is pressed. The head it shows is the authority's\n\
     \x20        observation, not a revision this client verified. --pin is\n\
     \x20        required and GRANARY_TLS_PINS is not read; no client credential\n\
     \x20        or cache is used. Press O to select and confirm a published\n\
     \x20        sequence and browse its folders. Up/Down select an entry and\n\
     \x20        Left/Right change pages. Enter opens a folder. Escape returns\n\
     \x20        to the parent folder, or to Status at the root.\n\
     \x20        On a file, P shows the download plan for a preview of up to\n\
     \x20        64 KiB. With up to 4 MiB of planned compressed bytes, the\n\
     \x20        preview starts automatically. For a larger plan, press\n\
     \x20        Enter to download. Up/Down scroll and Left/Right page.\n\
     \x20        Esc cancels a running preview or closes an idle preview.\n\
     \x20        Once the Esc Status footer has settled, press Escape to\n\
     \x20        return to Status while cancellation is pending.\n\
     \x20        Add --root-key ed25519:<64 lowercase hex digits> to check its\n\
     \x20        root signature.\n\
     \x20        Without the key the revision opens in integrity-only mode.\n\
     \x20        --root-key trusts one public key. The last occurrence wins.";

/// `gran verify`'s help.
/// It states the two root-type/mode splits and, in the operator's own
/// terms, the one thing that most needs saying: this verb REPORTS and
/// REPAIRS NOTHING, in either mode. A cache's corrupt object is
/// refetchable and could in principle be reclaimed, but reclaiming it
/// means naming it by a path rebuilt after the walk, which is exactly
/// the operation this crate cannot yet perform safely — so the help
/// says what verify does, not what a later version will.
const VERIFY_HELP: &str = "gran verify [--] <store-or-cache-root>\n\
     \x20        Root-type detection: a store marker selects STORE mode, a cache \
     marker\n\
     \x20        selects CACHE mode; both present, neither, or either one \
     unreadable\n\
     \x20        is cannot-open (exit 2).\n\
     \x20        VERIFY REPORTS WHAT IS WRONG AND REPAIRS NOTHING. It never \
     deletes,\n\
     \x20        rewrites or reclaims anything under the root, in either mode. A \
     corrupt\n\
     \x20        object is reported and LEFT ON DISK; a cache reclaims one on its \
     own\n\
     \x20        next read of it, or you can remove the cache directory outright.\n\
     \x20        STORE mode re-hashes every object and reports corrupt, foreign \
     and\n\
     \x20        oversized files.\n\
     \x20        CACHE mode does the same and, when the writer lock is free AND \
     the\n\
     \x20        snapshot/journal pair is trustworthy, additionally COMPARES the \
     index:\n\
     \x20        dropped (indexed, file gone), adopted (on disk, unindexed) and \
     size-\n\
     \x20        mismatch. If the lock is held by another process, or the index \
     itself\n\
     \x20        cannot be read, that comparison is skipped — the unreadable index \
     file\n\
     \x20        is reported as a finding of its own, never as a clean run. Verify \
     never\n\
     \x20        blocks waiting for the lock.\n\
     \x20        One finding per line on stdout: \
     <kind>\\t<encoded-path>\\t<expected>\\t<actual>.\n\
     \x20        Diagnostics on stderr. Exit 0 clean / 1 findings / 2 \
     cannot-open,\n\
     \x20        or the findings could not be written to stdout.";

#[cfg(test)]
mod tests;
