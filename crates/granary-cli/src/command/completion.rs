// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::{
    ffi::{OsStr, OsString},
    process::ExitCode,
};

use super::{
    COMMANDS, Command, REFUSES_LOGGING, cat_trust_flag, find_command, profile,
    split_attached_long_option, write_information,
};
use crate::terminal;

#[derive(Clone, Copy)]
pub(super) enum Value {
    Switch,
    Word,
    /// A word that supplies explicit trust and conflicts with a saved profile.
    TrustWord,
    Path,
    Choices(&'static [&'static str]),
}

impl Value {
    fn suggestions(self) -> &'static [&'static str] {
        match self {
            Self::Path => &[":files"],
            Self::Choices(choices) => choices,
            Self::Switch | Self::Word | Self::TrustWord => &[],
        }
    }
}

pub(super) const SHELLS: &[&str] = &["bash", "zsh", "fish"];

/// Commands whose parsers use `--` to end options.
const OPERAND_MARKER_COMMANDS: &[&str] = &["thresh", "harvest", "verify", "import"];
pub(super) const GLOBAL_OPTIONS: &[(&str, Value)] = &[
    ("-q", Value::Switch),
    ("--quiet", Value::Switch),
    ("--color", Value::Choices(terminal::Color::VALUES)),
    ("--log-format", Value::Choices(&["text", "json"])),
    ("--log-file", Value::Path),
    ("--log-config", Value::Path),
    ("--log-filter", Value::Word),
    ("--log-paths", Value::Choices(&["redacted", "full"])),
];

pub(super) fn invoke(args: &[OsString]) -> ExitCode {
    let script = match args {
        [shell] if shell == "bash" => BASH_SCRIPT,
        [shell] if shell == "zsh" => ZSH_SCRIPT,
        [shell] if shell == "fish" => FISH_SCRIPT,
        [query, prefix, previous @ ..] if query == "--candidates" => {
            return write_information(|_| candidates(prefix, previous).join("\n"));
        }
        _ => {
            return crate::usage(
                format_args!("gran completion: expected bash, zsh, or fish"),
                "gran completion --help",
            );
        }
    };
    write_information(|_| script.trim_end())
}

/// Track option values and operand positions so the same suggestions work in
/// every shell. Shells expand local filenames using their own quoting rules.
///
/// A prefix that is a global option with an attached value, such as
/// `--color=ne`, gets whole words (`--color=never`); for a path value it gets
/// the marker `:files:<option>=`, telling the shell to complete file names
/// after that text.
fn candidates(prefix: &OsString, previous: &[OsString]) -> Vec<String> {
    if crate::logging::Flags::rest_after(previous)
        .first()
        .is_some_and(|word| word == "server")
    {
        return vec![":files".into()];
    }
    let prefix = prefix.to_str().unwrap_or_default();
    let Some(walk) = Walk::over(previous) else {
        return Vec::new();
    };
    if walk.mode != ArgumentMode::OperandsOnly
        && walk.value.is_none()
        && let Some(candidates) = attached_value_candidates(&walk.scope, prefix)
    {
        return candidates;
    }
    walk.offered(prefix)
}

#[derive(PartialEq, Eq)]
enum ArgumentMode {
    Options,
    OperandsOnly,
    ProfileCat,
}

/// Where the words before the cursor leave the command line.
struct Walk {
    scope: Scope,
    /// Operands seen in the current command.
    positional: usize,
    /// The kind of value the next word is, after a separate value option.
    value: Option<Value>,
    /// Whether the current command has had any word after its name, or
    /// the root has had a global option.
    started: bool,
    /// Offline commands that refuse logging options are hidden after one.
    logging: bool,
    mode: ArgumentMode,
}

impl Walk {
    /// Read `previous` in order, or `None` when a word leaves nothing to
    /// offer (an unknown command or option, a switch given a value).
    fn over(previous: &[OsString]) -> Option<Self> {
        let mut walk = Self {
            scope: Scope::Root,
            positional: 0,
            value: None,
            started: false,
            logging: false,
            mode: ArgumentMode::Options,
        };
        for word in previous {
            // A global option is never a separate value: `gran` reads it as
            // the option it is (`--log-file --quiet` leaves --log-file
            // without one).
            if walk.value.take().is_some()
                && !(matches!(walk.scope, Scope::Root) && crate::logging::is_global_option(word))
            {
                if matches!(walk.scope, Scope::Command(command) if matches!(command.name, "import" | "new"))
                    && !profile::is_name_value(word)
                {
                    return None;
                }
                continue;
            }
            walk.step(word)?;
        }
        Some(walk)
    }

    fn step(&mut self, word: &OsString) -> Option<()> {
        if self.mode == ArgumentMode::OperandsOnly {
            self.positional += 1;
            return Some(());
        }
        // thresh and harvest read `--` only before their first operand;
        // verify and profile import read it anywhere.
        if word == "--"
            && let Scope::Command(command) = self.scope
            && OPERAND_MARKER_COMMANDS.contains(&command.name)
            && (self.positional == 0 || matches!(command.name, "verify" | "import"))
        {
            self.mode = ArgumentMode::OperandsOnly;
            self.started = true;
            return Some(());
        }
        let attached = self.scope.attached_option(word);
        if let Some((name, kind)) =
            self.scope.options().iter().find(|(name, _)| {
                attached.map_or_else(|| word == name, |(option, _)| option == *name)
            })
        {
            self.logging |= matches!(self.scope, Scope::Root) && name.starts_with("--log-");
            if attached.is_some() && matches!(kind, Value::Switch) {
                return None;
            }
            if attached.is_none() && !matches!(kind, Value::Switch) {
                self.value = Some(*kind);
            }
        } else if matches!(self.scope, Scope::Root) && word == "help" {
            self.scope = Scope::Help(Some(COMMANDS));
            return Some(());
        } else if let Some(commands) = self.scope.children() {
            let command = find_command(commands, word)?;
            if self.logging
                && matches!(self.scope, Scope::Root)
                && REFUSES_LOGGING.contains(&command.name)
            {
                return None;
            }
            self.scope = if matches!(self.scope, Scope::Help(_)) {
                Scope::Help(command.children)
            } else {
                Scope::Command(command)
            };
            self.started = false;
            return Some(());
        } else if word.as_encoded_bytes().starts_with(b"--") {
            return None;
        } else {
            if self.positional == 0
                && matches!(self.scope, Scope::Command(command) if command.name == "cat")
                && crate::cat_profile_selector(word).is_ok()
            {
                self.mode = ArgumentMode::ProfileCat;
            }
            self.positional += 1;
        }
        self.started = true;
        Some(())
    }

    /// The words offered for `prefix` at this point.
    fn offered(&self, prefix: &str) -> Vec<String> {
        let scope = &self.scope;
        let mut results = Vec::new();
        if let Some(kind) = self.value {
            // A separate value spelled like an option is refused by some
            // parsers (`--store-dir --x` needs a value), so no file name is
            // offered for it: `./--x` is the spelling every parser accepts.
            if !(matches!(kind, Value::Path) && prefix.starts_with('-')) {
                results.extend(kind.suggestions());
            }
        } else if self.mode == ArgumentMode::OperandsOnly
            && matches!(scope, Scope::Command(command) if command.name == "import")
        {
            if self.positional == 0 {
                results.push(":files");
            }
        } else {
            if matches!(scope, Scope::Command(command) if command.name == "import") {
                results.extend(["--name=", "--"]);
            }
            results.extend(
                scope
                    .options()
                    .iter()
                    .map(|(name, _)| *name)
                    .filter(|name| self.mode != ArgumentMode::ProfileCat || !cat_trust_flag(name)),
            );
            if matches!(scope, Scope::Root) || (!self.started && matches!(scope, Scope::Command(_)))
            {
                results.extend(["--help", "-h"]);
            }
            if matches!(scope, Scope::Root) {
                results.extend(["--version", "-V", "version", "help"]);
            }
            if let Some(commands) = scope.children() {
                let root = matches!(scope, Scope::Root);
                results.extend(commands.iter().map(|command| command.name).filter(|name| {
                    !(root
                        && ((self.logging && REFUSES_LOGGING.contains(name))
                            || (self.started && *name == "server")))
                }));
            } else if let Scope::Command(command) = scope
                && (self.mode == ArgumentMode::OperandsOnly || !prefix.starts_with('-'))
                && let Some(kind) = command.positionals.get(self.positional)
            {
                results.extend(kind.suggestions());
            }
        }
        results.retain(|candidate| *candidate == ":files" || candidate.starts_with(prefix));
        results.into_iter().map(str::to_owned).collect()
    }
}

/// The candidates for a partly typed `--name=value` in `scope`, or `None`
/// when `prefix` is not one there.
fn attached_value_candidates(scope: &Scope, prefix: &str) -> Option<Vec<String>> {
    let (name, typed) = scope.attached_option(OsStr::new(prefix))?;
    let typed = typed.to_str().unwrap_or_default();
    Some(
        match scope.options().iter().find(|(option, _)| *option == name) {
            Some((_, Value::Path)) => vec![format!(":files:{name}=")],
            Some((_, kind)) => kind
                .suggestions()
                .iter()
                .filter(|choice| choice.starts_with(typed))
                .map(|choice| format!("{name}={choice}"))
                .collect(),
            None => Vec::new(),
        },
    )
}

enum Scope {
    Root,
    Command(&'static Command),
    Help(Option<&'static [Command]>),
}

impl Scope {
    fn options(&self) -> &'static [(&'static str, Value)] {
        match self {
            Self::Root => GLOBAL_OPTIONS,
            Self::Command(command) => command.options,
            Self::Help(_) => &[],
        }
    }

    /// The option name and value of `word` in `--name=value` form, where
    /// this scope accepts that form.
    fn attached_option<'a>(&self, word: &'a OsStr) -> Option<(&'a str, &'a OsStr)> {
        match self {
            Self::Root => split_attached_long_option(word),
            Self::Command(command) if matches!(command.name, "cat" | "new") => {
                split_attached_long_option(word)
            }
            Self::Command(command) if command.name == "import" => {
                split_attached_long_option(word).filter(|(name, _)| *name == "--name")
            }
            Self::Command(command) if command.name == "explore" => split_attached_long_option(word)
                .filter(|(name, _)| super::explore::STATUS_OPTIONS.contains(name)),
            Self::Command(_) | Self::Help(_) => None,
        }
    }

    fn children(&self) -> Option<&'static [Command]> {
        match self {
            Self::Root => Some(COMMANDS),
            Self::Command(command) => command.children,
            Self::Help(children) => *children,
        }
    }
}

const BASH_SCRIPT: &str = r#"# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

# Every statement here succeeds in normal flow (no `(( ))` command that can
# evaluate to 0), so a shell running with `set -e` keeps running while it
# completes.

# The word as gran sees it: shell quotes removed, as the shell will remove
# them when the command runs. Inside double quotes a backslash escapes only
# $, `, ", \ and a newline; before any other character bash keeps it. A
# backslash and newline outside single quotes are a line continuation: bash
# removes both.
_gran_dequote() {
    local in=$1 quote='' index char next
    _gran_word=''
    for (( index=0; index<${#in}; index++ )); do
        char=${in:index:1}
        if [[ $quote == "'" ]]; then
            if [[ $char == "'" ]]; then quote=''; else _gran_word+=$char; fi
        elif [[ $quote == '"' ]]; then
            if [[ $char == '\' ]]; then
                next=${in:index+1:1}
                if [[ $next == $'\n' ]]; then
                    index=$((index + 1))
                elif [[ $next == '$' || $next == '`' || $next == '"' || $next == '\' ]]; then
                    index=$((index + 1))
                    _gran_word+=$next
                else
                    _gran_word+=$char
                fi
            elif [[ $char == '"' ]]; then
                quote=''
            else
                _gran_word+=$char
            fi
        elif [[ $char == '\' ]]; then
            index=$((index + 1))
            if [[ ${in:index:1} != $'\n' ]]; then
                _gran_word+=${in:index:1}
            fi
        elif [[ $char == "'" || $char == '"' ]]; then
            quote=$char
        else
            _gran_word+=$char
        fi
    done
    return 0
}

_gran_complete() {
    local text=$2 line=${COMP_LINE:0:COMP_POINT} pos=0 index word gap
    local current rawcur prefix candidate
    local -a raw=() previous=()
    # Readline splits words at '=' and other break characters (bash 4 and
    # later split COMP_WORDS there too). Words with no space between them in
    # the line are one word to gran, so they are joined again; the word under
    # the cursor ends at the cursor.
    for (( index=0; index<=COMP_CWORD; index++ )); do
        gap=0
        while [[ ${line:pos:1} == [[:space:]] ]]; do
            pos=$((pos + 1))
            gap=1
        done
        if (( index == COMP_CWORD )); then
            word=${line:pos}
        else
            word=${COMP_WORDS[index]}
            if [[ ${line:pos:${#word}} == "$word" ]]; then
                pos=$((pos + ${#word}))
            fi
        fi
        if (( index > 0 && gap == 0 && ${#raw[@]} > 0 )); then
            raw[${#raw[@]}-1]+=$word
        else
            raw+=("$word")
        fi
    done
    # ANSI-C ($'...') and locale ($"...") quoting are not decoded here, so a
    # line using them is left to bash's own completion rather than read wrong.
    for word in ${raw[@]+"${raw[@]}"}; do
        if [[ $word == *"\$'"* || $word == *'$"'* ]]; then
            return 0
        fi
    done
    # A redirection that starts a word (`2>/dev/null`, `> out`, `&>>log`) is
    # the shell's, not an argument: it and a separate target are dropped. An
    # fd number prefixes only a `<` or `>` operator, and so does a {name}
    # from Bash 4.1, where it allocates a descriptor (before that, `{fd}` is
    # an argument). A process substitution (`<(cmd)`, `2>(cmd)`) is an
    # argument. A redirection under the cursor, or its target, is left to
    # bash (the process substitution test runs first: the last `=~` sets
    # BASH_REMATCH). One attached to the end of a word (`thresh>out`) is not
    # separated, and a process substitution containing a space is not
    # rejoined.
    local fd='[0-9]+'
    if [[ ${BASH_VERSINFO[0]} -gt 4 || ( ${BASH_VERSINFO[0]} -eq 4 && ${BASH_VERSINFO[1]} -ge 1 ) ]]; then
        fd='[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\}'
    fi
    local redirect="^(($fd)?(<<<|<<-|<<|<>|<&|<|>>|>&|>\\||>)|&>>|&>)(.*)\$"
    local procsub="^($fd)?[<>]\\("
    local target=0
    for (( index=1; index<${#raw[@]}-1; index++ )); do
        if [[ $target == 1 ]]; then
            target=0
        elif [[ ! ${raw[index]} =~ $procsub && ${raw[index]} =~ $redirect ]]; then
            if [[ -z ${BASH_REMATCH[4]} ]]; then target=1; fi
        else
            _gran_dequote "${raw[index]}"
            previous+=("$_gran_word")
        fi
    done
    rawcur=${raw[${#raw[@]}-1]}
    if [[ $target == 1 ]] || [[ ! $rawcur =~ $procsub && $rawcur =~ $redirect ]]; then
        return 0
    fi
    _gran_dequote "$rawcur"
    current=$_gran_word
    # Readline replaces only the text it handed over ($2: the raw, still
    # escaped text after the last break character and any opening quote),
    # so every reply drops what precedes it in the word (for --color=ne,
    # '--color='). That part is found in the raw word, where $2 matches
    # byte for byte, and then has its quotes removed.
    prefix=''
    if [[ $rawcur == *"$text" ]]; then
        _gran_dequote "${rawcur%"$text"}"
        prefix=$_gran_word
    fi
    COMPREPLY=()
    local -a replies=()
    while IFS= read -r candidate; do
        # A file name slot is left to bash's own file name completion
        # (`complete -o default`), which quotes and escapes what it inserts
        # as the shell will read it back ($, backslashes, newlines, quotes).
        if [[ $candidate == :files || $candidate == :files:* ]]; then
            return 0
        fi
        if [[ $candidate == "$prefix"* ]]; then
            replies+=("${candidate#"$prefix"}")
        fi
    # `${previous[@]+...}`: bash before 4.4 treats an empty array as unset
    # under `set -u`.
    done < <(command gran completion --candidates "$current" ${previous[@]+"${previous[@]}"})
    # Not a file name slot: turn off the file name fallback, so an unmatched
    # value (`--color=bog`) is not completed to a file name. Bash 3.2 has no
    # compopt and keeps the fallback.
    # It fails only outside a completion (a test calling this directly).
    if [[ ${BASH_VERSINFO[0]} -ge 4 ]]; then
        compopt +o default +o bashdefault 2>/dev/null || :
    fi
    COMPREPLY=(${replies[@]+"${replies[@]}"})
    return 0
}

complete -o bashdefault -o default -F _gran_complete gran
"#;

const ZSH_SCRIPT: &str = r#"#compdef gran
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

_gran() {
    # No `emulate -L zsh`: it would reset the completion options compinit
    # sets for `_files` (it then reports "no matches found").
    local candidate ret=1
    local -a previous candidates
    if (( CURRENT > 2 )); then
        previous=( "${(@Q)words[2,CURRENT-1]}" )
    fi
    while IFS= read -r candidate; do
        if [[ $candidate == :files ]]; then
            _files && ret=0
        elif [[ $candidate == :files:* ]]; then
            # Strip exactly the option's own `--name=`: a file name may
            # contain `=` too.
            compset -P "${(b)candidate#:files:}" && _files && ret=0
        else
            candidates+=( "$candidate" )
        fi
    done < <(command gran completion --candidates "$PREFIX" "${previous[@]}")
    if (( ${#candidates} )); then
        compadd -- "${candidates[@]}" && ret=0
    fi
    return "$ret"
}

if [[ $funcstack[1] == _gran ]]; then
    _gran "$@"
else
    compdef _gran gran
fi
"#;

const FISH_SCRIPT: &str = r#"# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

function __gran_candidates
    set -l words (commandline -opc)
    set -l prefix (commandline -ct)
    for candidate in (command gran completion --candidates "$prefix" $words[2..-1])
        if test "$candidate" = :files
            __fish_complete_path "$prefix"
        else if string match -q -- ':files:*' "$candidate"
            set -l option (string replace -- ':files:' '' "$candidate")
            set -l value (string replace -- "$option" '' "$prefix")
            for path in (__fish_complete_path "$value")
                printf '%s%s\n' "$option" "$path"
            end
        else
            printf '%s\n' "$candidate"
        end
    end
end

complete -c gran -f -a '(__gran_candidates)'
"#;
