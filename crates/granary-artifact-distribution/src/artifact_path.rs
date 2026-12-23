// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#[cfg(test)]
mod tests;

/// Test for a relative artifact path made only of plain names.
///
/// Every `/`-separated part must be nonempty, must not be `.` or `..`, and may
/// contain only ASCII letters, digits and `._-+=~`.
#[must_use]
pub fn relative_artifact_path(value: &str) -> bool {
    value.split('/').all(|part| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-+=~".contains(&byte))
    })
}
