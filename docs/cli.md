<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Using the gran command line

Use `gran --help` to list commands, `gran help mount` or `gran mount --help`
for a command's options, and `gran --version` to identify the binary. The
short form of `--help` is `-h`. To pass a file named `--help` or `-h`
as an operand, use `./--help` or `./-h`; for a path inside a volume, as with
`gran cat`, use `/--help` or `/-h`. `gran thresh`, `gran harvest` and
`gran verify` also accept `--` before their operands (`gran verify -- -dir`).
`gran` with no command prints a short orientation and exits 2.

Pass `--quiet` (or `-q`) before the command to hide routine progress from
text logs on stderr. Use `--color auto|always|never` to style help output and to style
text logs sent to stderr. Auto uses color on a terminal unless `NO_COLOR` is
set to a nonempty value or `TERM` is `dumb`. Use `always` to override those
preferences for one run. JSON logs and log files are never colored.
Global options that take values accept both `--name value` and
`--name=value` before the command, as do `gran cat`'s options. Each global
option is given at most once, and a value option does not take another
global option as its value (`--log-file --quiet` is refused; write
`--log-file=--quiet` or `./--quiet`).

In an interactive terminal, `gran explore` opens a read-only palette of the
commands: type to filter, use the arrow keys to select and Tab to complete,
and press Enter or Shift-H for the selected command's help. Shift-I shows or
hides the command's details beside the list on a roomy terminal, or in full
on a compact one. Press `?` for shortcuts and Esc to go back or quit. The
palette runs no other command and writes no file. On `verify`, Enter opens a
folder picker instead: it says whether the selected folder is a store or a
cache, and V runs the read-only integrity check of `gran verify` on it. It must run in the foreground,
with standard input and standard output on the terminal and `TERM` set to
a type other than `dumb`; otherwise it exits with status 2. Use
`gran explore --list` to print the command catalog, or
`gran explore --list overlay` for the overlay commands.

With `gran` on your `PATH`, load completions for the current shell:

| Shell | Setup |
| --- | --- |
| Bash | `eval "$(gran completion bash)"` |
| Zsh | Initialize completion with `autoload -Uz compinit && compinit`, then run `source <(gran completion zsh)`. |
| Fish | `gran completion fish \| source` |

In Bash, gran completes commands, options and option values, and leaves
file names to Bash's own file name completion, so a file name is
completed and quoted as it is for any other command. Bash 4 and later
offer no file names where gran expects a value such as `--color`; Bash
3.2 cannot turn that fallback off, so an unmatched value there may be
completed to a file name. In every shell, a word that starts with `-` is
completed as an option, and gran offers no file name for it even as the
value of an option that takes a file (Bash 3.2's own fallback still may):
complete a file whose name starts with `-` as `./-name`, or after `--` for
`gran thresh`, `harvest` and `verify`. Bash completion ignores a
redirection such as `2>/dev/null` that starts a word.

For automatic loading, save the Zsh script as `_gran` in an `fpath`
directory before running `compinit`, or save the Fish script as
`~/.config/fish/completions/gran.fish`.
