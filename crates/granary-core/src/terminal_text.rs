// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Format text and POSIX shell words for single-line terminal output.

/// Quote one POSIX shell word if it can be rendered literally on a
/// single terminal line.
#[must_use]
pub fn shell_word(value: &std::ffi::OsStr) -> Option<String> {
    let value = value.to_str()?;
    (one_line(value) == value).then(|| shell_quote(value))
}

/// Quote text already known to fit on a single terminal line, such as
/// the fields of a validated connection card.
#[must_use]
pub fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// `text` with every control character (newline, carriage return, escape,
/// next line U+0085, and the rest) and the Unicode line and paragraph
/// separators (U+2028, U+2029) written as their Rust escapes, so it prints
/// as one line for terminals and for Unicode-aware line splitting alike, and
/// cannot drive the terminal. Printable text, non-ASCII included, is kept.
#[must_use]
pub fn one_line(text: &str) -> String {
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

#[cfg(test)]
mod tests;
