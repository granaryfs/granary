// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Bounded TOML parsing and typed access to settings already held in memory.

use std::fmt;

use granary_core::terminal_text::one_line;
use toml::de::{DeTable, DeValue};

mod size;
mod structure;
pub use size::{SizeError, parse_size_bytes};

/// A one-based source position. Columns count bytes, including a UTF-8 BOM if
/// present. A new line starts after each LF, including in CRLF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    /// One-based line number.
    pub line: usize,
    /// One-based byte column.
    pub column: usize,
}

/// A setting or array element and its source position. Debug omits the item.
pub struct Located<T> {
    /// The decoded item.
    pub value: T,
    /// The start of the name (for settings) or value (for array elements).
    pub position: Position,
}

impl<T> fmt::Debug for Located<T> {
    /// Shows the source position while keeping the decoded item private.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Located")
            .field("position", &self.position)
            .finish_non_exhaustive()
    }
}

/// The reason a settings document or typed lookup was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsErrorKind {
    /// The document exceeds the caller's byte limit.
    TooLong,
    /// The document is not UTF-8.
    InvalidUtf8,
    /// The document exceeds the structural budget.
    Complexity,
    /// The document is invalid TOML.
    Syntax,
    /// The setting must be a table.
    ExpectedTable,
    /// The setting or array element must be a string.
    ExpectedString,
    /// The setting must be an array of strings.
    ExpectedStrings,
    /// The name is outside the caller's schema.
    UnknownName,
    /// The caller requires the setting.
    Missing,
    /// The decoded value violates a rule given as fixed diagnostic text.
    InvalidValue(&'static str),
    /// The decoded string is not a supported size.
    InvalidSize(SizeError),
}

/// A refusal that owns terminal-safe labels, an optional position and a fixed reason.
#[derive(Debug)]
pub struct SettingsError {
    file: String,
    position: Option<Position>,
    setting: Option<String>,
    kind: SettingsErrorKind,
}

impl SettingsError {
    /// The terminal-safe display name supplied by the caller.
    #[must_use]
    pub fn file(&self) -> &str {
        &self.file
    }

    /// The location of the refusal, if available.
    ///
    /// A syntax error may point at an insertion site after the last significant
    /// token, even when whitespace or a final newline follows it.
    #[must_use]
    pub const fn position(&self) -> Option<Position> {
        self.position
    }

    /// The terminal-safe label supplied by the caller for a typed lookup.
    #[must_use]
    pub fn setting(&self) -> Option<&str> {
        self.setting.as_deref()
    }

    /// The reason for the refusal.
    #[must_use]
    pub const fn kind(&self) -> SettingsErrorKind {
        self.kind
    }
}

impl fmt::Display for SettingsError {
    /// Writes the file, any coordinates and setting label, and the fixed reason.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.file)?;
        if let Some(Position { line, column }) = self.position {
            write!(f, ":{line}:{column}")?;
        }
        f.write_str(": ")?;
        if let Some(name) = &self.setting {
            write!(f, "{name}: ")?;
        }
        f.write_str(match self.kind {
            SettingsErrorKind::TooLong => "settings exceed the byte limit",
            SettingsErrorKind::InvalidUtf8 => "expected UTF-8",
            SettingsErrorKind::Complexity => "settings exceed the structural limit",
            SettingsErrorKind::Syntax => "invalid TOML syntax",
            SettingsErrorKind::ExpectedTable => "expected a table",
            SettingsErrorKind::ExpectedString => "expected a string",
            SettingsErrorKind::ExpectedStrings => "expected an array of strings",
            SettingsErrorKind::UnknownName => "unknown setting",
            SettingsErrorKind::Missing => "missing required setting",
            SettingsErrorKind::InvalidValue(reason) => reason,
            SettingsErrorKind::InvalidSize(error) => return error.fmt(f),
        })
    }
}

impl std::error::Error for SettingsError {}

/// Bounds label rendering before escaping control characters.
fn diagnostic_name(name: &str) -> String {
    const MAX_BYTES: usize = 96;
    let end = name.floor_char_boundary(MAX_BYTES);
    let mut safe = one_line(name.get(..end).unwrap_or_default());
    if end < name.len() {
        safe.push('…');
    }
    safe
}

/// Constructs a parse refusal and locates its offset when one is available.
fn parse_error(
    bytes: &[u8],
    file: &str,
    offset: Option<usize>,
    kind: SettingsErrorKind,
) -> SettingsError {
    let position = offset.map(|offset| {
        let prefix = bytes.get(..offset.min(bytes.len())).unwrap_or_default();
        let mut lines = prefix.rsplit(|&byte| byte == b'\n');
        let column = lines.next().unwrap_or_default().len().saturating_add(1);
        Position {
            line: lines.count().saturating_add(1),
            column,
        }
    });
    SettingsError {
        file: one_line(file),
        position,
        setting: None,
        kind,
    }
}

/// Parsed TOML with source positions. The document borrows the input buffer.
pub struct Settings<'a> {
    table: DeTable<'a>,
    file: String,
    newlines: Vec<usize>,
}

impl fmt::Debug for Settings<'_> {
    /// Identifies the document by its display name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("file", &self.file)
            .finish_non_exhaustive()
    }
}

impl<'a> Settings<'a> {
    /// Parses a TOML document within the caller's byte limit.
    ///
    /// The syntax is what the pinned `toml` parser accepts. It allows a line
    /// break around `=` inside an inline table. It does not check the digits
    /// of a number in full, and no lookup returns a number: looking up a
    /// malformed one refuses it as a value of the wrong type.
    ///
    /// # Errors
    /// Returns a refusal for oversize data, invalid UTF-8, excessive
    /// structure or invalid TOML (including repeated names).
    pub fn parse(bytes: &'a [u8], limit: usize, file: &str) -> Result<Self, SettingsError> {
        if bytes.len() > limit {
            return Err(parse_error(
                bytes,
                file,
                Some(limit),
                SettingsErrorKind::TooLong,
            ));
        }
        let text = std::str::from_utf8(bytes).map_err(|error| {
            parse_error(
                bytes,
                file,
                Some(error.valid_up_to()),
                SettingsErrorKind::InvalidUtf8,
            )
        })?;
        structure::check_structure(text)
            .map_err(|(kind, offset)| parse_error(bytes, file, offset, kind))?;
        let table = DeTable::parse(text).map_err(|error| {
            parse_error(
                bytes,
                file,
                error.span().map(|span| span.start),
                SettingsErrorKind::Syntax,
            )
        })?;
        Ok(Self {
            table: table.into_inner(),
            file: one_line(file),
            newlines: bytes
                .iter()
                .enumerate()
                .filter_map(|(index, &byte)| (byte == b'\n').then_some(index))
                .collect(),
        })
    }

    /// The document's top-level table.
    #[must_use]
    pub const fn root(&self) -> SettingsTable<'_> {
        SettingsTable {
            document: self,
            table: &self.table,
        }
    }

    /// Measures the longest path below the root for the settings fuzz probe.
    #[doc(hidden)]
    #[must_use]
    pub fn depth(&self) -> usize {
        // Counts an array of tables and its entries as separate levels.
        fn value_depth(value: &DeValue<'_>) -> usize {
            let child_depth = match value {
                DeValue::Table(table) => table
                    .values()
                    .map(|child| value_depth(child.get_ref()))
                    .max(),
                DeValue::Array(array) => {
                    array.iter().map(|child| value_depth(child.get_ref())).max()
                }
                _ => None,
            };
            child_depth.unwrap_or_default().saturating_add(1)
        }

        self.table
            .values()
            .map(|child| value_depth(child.get_ref()))
            .max()
            .unwrap_or_default()
    }

    /// Converts a parser byte offset using the index of LF bytes.
    fn position_at(&self, offset: usize) -> Position {
        let preceding = self.newlines.partition_point(|&newline| newline < offset);
        let start = preceding
            .checked_sub(1)
            .and_then(|index| self.newlines.get(index))
            .map_or(0, |newline| newline.saturating_add(1));
        Position {
            line: preceding.saturating_add(1),
            column: offset.saturating_sub(start).saturating_add(1),
        }
    }
}

/// A decoded name. Display escapes controls and abbreviates long names.
#[derive(Clone, Copy)]
pub struct SettingName<'a>(&'a str);

impl<'a> SettingName<'a> {
    /// Borrows the decoded name for lookups and validation.
    #[must_use]
    pub const fn as_str(self) -> &'a str {
        self.0
    }
}

impl fmt::Display for SettingName<'_> {
    /// Writes a bounded, single-line name for diagnostics.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&diagnostic_name(self.0))
    }
}

impl fmt::Debug for SettingName<'_> {
    /// Identifies the name type while keeping the decoded text private.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingName").finish_non_exhaustive()
    }
}

/// A borrowed table with access to its source positions.
#[derive(Clone, Copy)]
pub struct SettingsTable<'a> {
    document: &'a Settings<'a>,
    table: &'a DeTable<'a>,
}

impl fmt::Debug for SettingsTable<'_> {
    /// Writes the table type without visiting its contents.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsTable").finish_non_exhaustive()
    }
}

impl<'a> SettingsTable<'a> {
    /// Returns whether the named entry exists and holds a table.
    #[must_use]
    pub fn is_table(self, name: &str) -> bool {
        self.table
            .get(name)
            .is_some_and(|value| value.get_ref().is_table())
    }

    /// Returns a table by its schema name, or `None` if it is absent.
    ///
    /// # Errors
    /// The name exists with a different type.
    pub fn get_table(self, name: &'static str) -> Result<Option<Located<Self>>, SettingsError> {
        self.get_table_with_label(name, name)
    }

    /// Returns a table by a decoded name, or `None` if it is absent.
    ///
    /// The caller supplies a fixed diagnostic label such as `"volume"`.
    /// A type error prints that label and the key's position.
    ///
    /// ```
    /// use granary_net::settings::Settings;
    ///
    /// let bytes = b"[volumes.'tools.build']\npublisher-keys = ['key']";
    /// let settings = Settings::parse(bytes, 1024, "test.toml")?;
    /// let volumes = settings.root().get_table("volumes")?.unwrap().value;
    /// for name in volumes.keys() {
    ///     let volume = volumes.get_table_with_label(name.value, "volume")?.unwrap();
    ///     assert_eq!(volume.position, name.position);
    /// }
    /// # Ok::<(), granary_net::settings::SettingsError>(())
    /// ```
    ///
    /// # Errors
    /// The name exists with a different type.
    pub fn get_table_with_label(
        self,
        name: &str,
        label: &'static str,
    ) -> Result<Option<Located<Self>>, SettingsError> {
        self.get(name, |value, position| {
            value
                .as_table()
                .map(|table| Self {
                    table,
                    document: self.document,
                })
                .ok_or_else(|| self.type_error(label, position, SettingsErrorKind::ExpectedTable))
        })
    }

    /// Returns a string by its schema name, or `None` if it is absent.
    ///
    /// # Errors
    /// The name exists with a different type.
    pub fn get_string(self, name: &'static str) -> Result<Option<Located<&'a str>>, SettingsError> {
        self.get(name, |value, position| {
            value
                .as_str()
                .ok_or_else(|| self.type_error(name, position, SettingsErrorKind::ExpectedString))
        })
    }

    /// Returns strings by schema name, in file order with element positions.
    ///
    /// # Errors
    /// The name exists with a different type, or an element is not a string.
    pub fn get_strings(
        self,
        name: &'static str,
    ) -> Result<Option<Located<Vec<Located<&'a str>>>>, SettingsError> {
        self.get(name, |value, position| {
            let array = value.as_array().ok_or_else(|| {
                self.type_error(name, position, SettingsErrorKind::ExpectedStrings)
            })?;
            array
                .iter()
                .map(|item| {
                    let position = self.document.position_at(item.span().start);
                    let value = item.get_ref().as_str().ok_or_else(|| {
                        self.type_error(name, position, SettingsErrorKind::ExpectedString)
                    })?;
                    Ok(Located { value, position })
                })
                .collect()
        })
    }

    /// Iterates over decoded keys and their positions in lexicographic order.
    pub fn keys(self) -> impl Iterator<Item = Located<&'a str>> {
        self.table.keys().map(move |key| Located {
            value: key.get_ref().as_ref(),
            position: self.document.position_at(key.span().start),
        })
    }

    /// Iterates over unknown settings in lexicographic order.
    ///
    /// Use this on a table with a fixed schema. Display on a returned name
    /// shows the decoded key with control characters escaped and length capped.
    pub fn unknown_names(self, known: &[&str]) -> impl Iterator<Item = Located<SettingName<'a>>> {
        self.keys()
            .filter(move |key| !known.contains(&key.value))
            .map(|key| Located {
                value: SettingName(key.value),
                position: key.position,
            })
    }

    /// Builds a schema refusal at the setting's position, if it has one.
    ///
    /// Pass a schema label or a decoded setting name as `name`. Use fixed
    /// diagnostic text for value rules and keep supplied values out of it.
    #[must_use]
    pub fn setting_error(
        self,
        name: &str,
        position: Option<Position>,
        kind: SettingsErrorKind,
    ) -> SettingsError {
        SettingsError {
            file: self.document.file.clone(),
            position,
            setting: Some(diagnostic_name(name)),
            kind,
        }
    }

    /// Projects a named value with the location of its key.
    fn get<T>(
        self,
        name: &str,
        project: impl FnOnce(&'a DeValue<'a>, Position) -> Result<T, SettingsError>,
    ) -> Result<Option<Located<T>>, SettingsError> {
        let Some((key, value)) = self.table.get_key_value(name) else {
            return Ok(None);
        };
        let position = self.document.position_at(key.span().start);
        let value = project(value.get_ref(), position)?;
        Ok(Some(Located { value, position }))
    }

    /// Identifies a type mismatch using the caller's label and the source position.
    fn type_error(
        self,
        label: &'static str,
        position: Position,
        kind: SettingsErrorKind,
    ) -> SettingsError {
        self.setting_error(label, Some(position), kind)
    }
}

#[cfg(test)]
mod tests;
