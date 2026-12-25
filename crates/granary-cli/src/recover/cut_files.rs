// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! What an operator is told about each file whose last write was cut short:
//! where its last durable content is, and the command that reads it.

use crate::{
    publication_report::hex,
    terminal::{shell_quote, shell_word},
};
use granary_client::{LogPaths, RecoveryConflictInventory, RecoveryConflictStage};
use granary_core::{hash::GrainId, root::VolumeName};
use granary_net::{config::render_tls_pin, pin::SpkiPin};
use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _};

/// The connection of this recovery, which also reads the published version.
pub(super) struct Connection<'a> {
    pub(super) volume: &'a VolumeName,
    pub(super) endpoint: &'a str,
    pub(super) pins: &'a [SpkiPin],
}

/// One line for each cut file, with a consent-free retry when paths are hidden.
pub(super) fn lines(
    inventory: &RecoveryConflictInventory,
    connection: &Connection<'_>,
    paths: LogPaths,
    retry: Option<&str>,
) -> Vec<String> {
    inventory
        .stages()
        .iter()
        .filter_map(|stage| Some((stage, stage.landed_seq()?)))
        .map(|(stage, seq)| line(stage, seq, connection, paths, retry))
        .collect()
}

/// What is known about one cut file, as far as `paths` lets its path be shown.
fn line(
    stage: &RecoveryConflictStage,
    seq: u64,
    connection: &Connection<'_>,
    paths: LogPaths,
    retry: Option<&str>,
) -> String {
    const CUT: &str =
        "The last write or truncate to a file was cut short, so its local bytes are not offered.";
    let Some(path) = stage.path() else {
        return format!("{CUT} No published content exists for it in version {seq}.");
    };
    if paths == LogPaths::Redacted {
        return match retry {
            Some(command) => format!(
                "{CUT} Version {seq} holds its last durable content. Redacted log paths hide its path. To see the path, run: {command}"
            ),
            None => format!(
                "{CUT} Version {seq} holds its last durable content. Redacted log paths hide its path, and this command line cannot be written on one line; repeat it with --log-paths full."
            ),
        };
    }
    let Some((root, publisher)) = stage.landed_root().zip(stage.landed_publisher()) else {
        return format!(
            "{CUT} Version {seq} holds its last durable content. No trusted publisher key that signed this version is available."
        );
    };
    match read_command(path, seq, root, publisher, connection) {
        Ok(command) => format!("{CUT} To read its last durable content, run: {command}"),
        Err(reason) => format!("{CUT} Version {seq} holds its last durable content. {reason}"),
    }
}

/// The complete `gran cat` command, or the reason no single-line command can
/// be printed for `path` and `connection`.
fn read_command(
    path: &[granary_core::manifest::Name],
    seq: u64,
    root: GrainId,
    publisher: [u8; 32],
    connection: &Connection<'_>,
) -> Result<String, String> {
    let mut path = path
        .iter()
        .map(granary_core::manifest::Name::as_bytes)
        .collect::<Vec<_>>()
        .join(&b'/');
    if path.starts_with(b"-") {
        path.insert(0, b'/');
    }
    let publisher = format!("ed25519:{}", hex(&publisher));
    let Some(path_word) = shell_word(OsStr::from_bytes(&path)) else {
        return Err(format!(
            "The path cannot be printed as a shell word. Supply the original path to gran cat; the B5-cut row names it with percent escapes. Use --seq {seq}, --expect-root {root}, and --root-key {publisher}.",
        ));
    };
    let Some(endpoint_word) = shell_word(OsStr::new(connection.endpoint)) else {
        return Err(
            "The endpoint cannot be written on one line for gran cat; the B5-cut row names the file."
                .into(),
        );
    };
    let pins: Vec<_> = connection.pins.iter().map(render_tls_pin).collect();
    Ok(format!(
        "gran cat {} {path_word} --endpoint {endpoint_word} --pin {} --root-key {} --seq {seq} --expect-root {}",
        shell_quote(connection.volume.as_str()),
        shell_quote(&pins.join(",")),
        shell_quote(&publisher),
        shell_quote(&root.to_string()),
    ))
}

#[cfg(test)]
mod tests;
