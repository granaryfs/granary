// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! JSON string quoting for the server's wire snapshot and the measurement
//! harnesses.

/// Quote a value as a JSON string, including the delimiters.
#[must_use]
pub fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            value if value < ' ' => {
                let value = u32::from(value);
                out.push_str("\\u");
                for shift in [12, 8, 4, 0] {
                    out.push(char::from_digit((value >> shift) & 0xf, 16).unwrap_or('0'));
                }
            }
            value => out.push(value),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests;
