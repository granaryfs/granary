// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;

use toml_parser::parser::{Event, EventKind, RecursionGuard, ValidateWhitespace, parse_document};
use toml_parser::{ParseError, Source};

use super::SettingsErrorKind;

const MAX_DEPTH: u16 = 16;
const MAX_CONSTRUCTS: usize = 4096;

/// Checks TOML grammar events and bounds settings structure before decoding.
///
/// The depth budget counts header and dotted name parts plus open arrays and
/// inline tables. Each name part can represent an array of tables and its last
/// entry, so the tree has at most 32 levels below the root. Each header,
/// inline table, explicit array and key separator consumes one construct.
pub(super) fn check_structure(text: &str) -> Result<(), (SettingsErrorKind, Option<usize>)> {
    let source = Source::new(text);
    let tokens = source.lex().into_vec();
    let mut parents = Vec::new();
    let mut depth = 0usize;
    let mut parts = 0usize;
    let mut constructs = 0usize;
    let refusal = Cell::new(None);
    let mut receive = |event: Event| {
        if refusal.get().is_some() {
            return;
        }
        let kind = event.kind();
        let span = event.span();
        // Some missing keys, values and separators are emitted without a
        // parser error. A zero-width event stands for an absent token.
        if span.is_empty() || kind == EventKind::Error {
            refusal.set(Some((SettingsErrorKind::Syntax, Some(span.start()))));
            return;
        }
        if matches!(
            kind,
            EventKind::StdTableOpen
                | EventKind::ArrayTableOpen
                | EventKind::InlineTableOpen
                | EventKind::ArrayOpen
                | EventKind::KeySep
        ) {
            constructs = constructs.saturating_add(1);
        }
        match kind {
            EventKind::StdTableOpen | EventKind::ArrayTableOpen => {
                depth = 0;
                parts = 0;
            }
            EventKind::StdTableClose | EventKind::ArrayTableClose => {
                depth = parts;
                parts = 0;
            }
            EventKind::SimpleKey => parts = parts.saturating_add(1),
            EventKind::InlineTableOpen | EventKind::ArrayOpen => {
                parents.push(depth);
                depth = depth.saturating_add(parts).saturating_add(1);
                parts = 0;
            }
            EventKind::InlineTableClose | EventKind::ArrayClose => {
                depth = parents.pop().unwrap_or_default();
                parts = 0;
            }
            EventKind::Scalar | EventKind::ValueSep => parts = 0,
            // Trivia can separate a name and its value inside an inline table.
            _ => {}
        }
        if depth.saturating_add(parts) > usize::from(MAX_DEPTH) || constructs > MAX_CONSTRUCTS {
            refusal.set(Some((SettingsErrorKind::Complexity, Some(span.start()))));
        }
    };
    let mut checked_whitespace = ValidateWhitespace::new(&mut receive, source);
    // Bound recursion in the event parser itself, with room to emit the event
    // that exceeds the settings limit.
    let mut guarded = RecursionGuard::new(&mut checked_whitespace, u32::from(MAX_DEPTH) + 1);
    parse_document(&tokens, &mut guarded, &mut |error: ParseError| {
        if refusal.get().is_none() {
            let offset = error.unexpected().map(|span| span.start());
            refusal.set(Some((SettingsErrorKind::Syntax, offset)));
        }
    });
    refusal.get().map_or(Ok(()), Err)
}
