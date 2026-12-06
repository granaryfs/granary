// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::{
    ffi::{OsStr, OsString},
    process::ExitCode,
};

use super::{COMMANDS, Command, find_command, write_information};
use crate::{logging::split_attached_long_option, terminal};

#[derive(Clone, Copy)]
pub(super) enum Value {
    Switch,
    Word,
    Path,
    Choices(&'static [&'static str]),
}

impl Value {
    fn suggestions(self) -> &'static [&'static str] {
        match self {
            Self::Path => &[":files"],
            Self::Choices(choices) => choices,
            Self::Switch | Self::Word => &[],
        }
    }
}

pub(super) const SHELLS: &[&str] = &["bash", "zsh", "fish"];
pub(super) const GLOBAL_OPTIONS: &[(&str, Value)] = &[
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
/// The option name and value of `word` in `--name=value` form, where
/// `scope` accepts that form: the global options, and `gran explore`'s
/// Status options.
fn attached_option<'a>(scope: &Scope, word: &'a OsStr) -> Option<(&'a str, &'a OsStr)> {
    match scope {
        Scope::Root => split_attached_long_option(word),
        Scope::Command(command) if command.name == "explore" => split_attached_long_option(word)
            .filter(|(name, _)| super::explore::STATUS_OPTIONS.contains(name)),
        _ => None,
    }
}

fn candidates(prefix: &OsString, previous: &[OsString]) -> Vec<String> {
    let prefix = prefix.to_str().unwrap_or_default();
    let mut scope = Scope::Root;
    let mut positional = 0;
    let mut value = None;
    let mut started = false;
    // `overlay` refuses logging options, so it is not offered after one.
    let mut logging = false;
    for word in previous {
        if value.take().is_some() {
            continue;
        }
        let attached = attached_option(&scope, word);
        if let Some((name, kind)) = scope
            .options()
            .iter()
            .find(|(name, _)| attached.map_or_else(|| word == name, |(option, _)| option == *name))
        {
            logging |= matches!(scope, Scope::Root) && name.starts_with("--log-");
            if attached.is_some() {
                if matches!(kind, Value::Switch) {
                    return Vec::new();
                }
                started = true;
                continue;
            }
            if !matches!(kind, Value::Switch) {
                value = Some(*kind);
            }
        } else if matches!(scope, Scope::Root) && word == "help" {
            scope = Scope::Help(Some(COMMANDS));
            continue;
        } else if let Some(commands) = scope.children() {
            let Some(command) = find_command(commands, word) else {
                return Vec::new();
            };
            if logging && matches!(scope, Scope::Root) && command.name == "overlay" {
                return Vec::new();
            }
            scope = if matches!(scope, Scope::Help(_)) {
                Scope::Help(command.children)
            } else {
                Scope::Command(command)
            };
            started = false;
            continue;
        } else if word.as_encoded_bytes().starts_with(b"--") {
            return Vec::new();
        } else {
            positional += 1;
        }
        started = true;
    }

    if value.is_none()
        && matches!(scope, Scope::Root)
        && let Some((name, typed)) = split_attached_long_option(std::ffi::OsStr::new(prefix))
    {
        let typed = typed.to_str().unwrap_or_default();
        return match GLOBAL_OPTIONS.iter().find(|(option, _)| *option == name) {
            Some((_, Value::Path)) => vec![format!(":files:{name}=")],
            Some((_, kind)) => kind
                .suggestions()
                .iter()
                .filter(|choice| choice.starts_with(typed))
                .map(|choice| format!("{name}={choice}"))
                .collect(),
            None => Vec::new(),
        };
    }

    let mut results = Vec::new();
    if let Some(kind) = value {
        results.extend(kind.suggestions());
    } else {
        results.extend(scope.options().iter().map(|(name, _)| *name));
        if matches!(scope, Scope::Root) || (!started && matches!(scope, Scope::Command(_))) {
            results.extend(["--help", "-h"]);
        }
        if matches!(scope, Scope::Root) {
            results.extend(["--version", "-V", "version", "help"]);
        }
        if let Some(commands) = scope.children() {
            let root = matches!(scope, Scope::Root);
            results.extend(
                commands
                    .iter()
                    .map(|command| command.name)
                    .filter(|name| !(root && logging && *name == "overlay")),
            );
        } else if let Scope::Command(command) = scope
            && !prefix.starts_with('-')
            && let Some(kind) = command.positionals.get(positional)
        {
            results.extend(kind.suggestions());
        }
    }
    results.retain(|candidate| *candidate == ":files" || candidate.starts_with(prefix));
    results.into_iter().map(str::to_owned).collect()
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
# $, `, ", \ and a newline; before any other character bash keeps it.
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
                if [[ $next == '$' || $next == '`' || $next == '"' || $next == '\' \
                    || $next == $'\n' ]]; then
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
            _gran_word+=${in:index:1}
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
    for (( index=1; index<${#raw[@]}-1; index++ )); do
        _gran_dequote "${raw[index]}"
        previous+=("$_gran_word")
    done
    rawcur=${raw[${#raw[@]}-1]}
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
