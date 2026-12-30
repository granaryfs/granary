// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Control route fields and storage names checked against independent settings.

use std::{error::Error, fmt, io::Write as _};

use crate::encoding::{Cursor, DecodeError, parse_hex};
use crate::hash::{GRAIN_ID_BINARY_LEN, GrainId};
use crate::lists::read::ListReadError;
use crate::lists::{ListDecodeError, RecordValue};

const VALUE_BYTES: usize = 8 + 1 + GRAIN_ID_BINARY_LEN;
const LOCATOR_BYTES: usize = 1 + 2 * VALUE_BYTES;
const ROUTE_BYTES: usize = LOCATOR_BYTES + 6 * VALUE_BYTES;

/// The storage protocol named by a root locator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RootProtocol {
    S3 = 1,
    PinnedTls = 2,
    ProtectedLocal = 3,
}

/// A protocol and two nonempty Value descriptors shared by birth and namespace records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootLocator {
    protocol: RootProtocol,
    namespace: RecordValue,
    root: RecordValue,
}

/// Independent settings for the actual location in the backend's canonical bytes.
#[derive(Debug, Clone, Copy)]
pub struct RootLocation<'a> {
    pub protocol: RootProtocol,
    /// Exact nonempty bucket or host bytes compared with the locator, separate from storage names.
    pub namespace: &'a [u8],
    pub root: &'a [u8],
}

impl RootLocator {
    /// Constructs a locator with two nonempty Values.
    ///
    /// # Errors
    /// Refuses an empty namespace or root.
    pub fn new(
        protocol: RootProtocol,
        namespace: RecordValue,
        root: RecordValue,
    ) -> Result<Self, ListDecodeError> {
        if namespace.byte_len() == 0 || root.byte_len() == 0 {
            return Err(invalid("empty root locator value").into());
        }
        Ok(Self {
            protocol,
            namespace,
            root,
        })
    }

    /// Appends the locator without an envelope.
    fn write(self, bytes: &mut Vec<u8>) {
        bytes.push(self.protocol as u8);
        self.namespace.write(bytes);
        self.root.write(bytes);
    }

    /// Takes the locator without consuming the fields that follow it.
    ///
    /// # Errors
    /// Refuses malformed locators and unknown protocols.
    pub(crate) fn take(cursor: &mut Cursor<'_>) -> Result<Self, ListDecodeError> {
        let protocol = match cursor.u8()? {
            1 => RootProtocol::S3,
            2 => RootProtocol::PinnedTls,
            3 => RootProtocol::ProtectedLocal,
            _ => return Err(invalid("root locator protocol").into()),
        };
        Self::new(
            protocol,
            RecordValue::take(cursor)?,
            RecordValue::take(cursor)?,
        )
    }

    /// Encodes the complete locator field.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(LOCATOR_BYTES);
        self.write(&mut bytes);
        bytes
    }

    /// Decodes the complete locator field.
    ///
    /// # Errors
    /// Refuses malformed fields, unknown protocols and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        let mut cursor = Cursor::new(bytes);
        let locator = Self::take(&mut cursor)?;
        cursor.finish()?;
        Ok(locator)
    }

    /// Checks the locator against the independently configured location.
    ///
    /// # Errors
    /// Refuses an invalid root, mismatch or invalid Value proof. Configured lengths bound both Values.
    pub fn check<E: Error + Send + Sync + 'static, B: AsRef<[u8]>>(
        self,
        location: RootLocation<'_>,
        fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<(), ControlRouteError<E>> {
        check_values(self, location, [], [], fetch)
    }
}

/// A locator followed by list a, list b, cover, closing, successor and repair Values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlRoute {
    locator: RootLocator,
    members: [RecordValue; 6],
}

/// Independent location, control suffixes and numbered kind components.
///
/// The six suffixes follow wire order. The root and suffixes may have multiple
/// slash-separated components; kinds use one component. Nonempty components use ASCII
/// letters, digits, `.`, `_` and `-`, not ending in `.`.
#[derive(Debug, Clone, Copy)]
pub struct ControlRouteConfig<'a> {
    pub location: RootLocation<'a>,
    pub members: [&'a [u8]; 6],
    pub numbered_kinds: &'a [&'a [u8]],
}

impl ControlRoute {
    /// Constructs a route with six nonempty Values in wire order.
    ///
    /// # Errors
    /// Refuses any empty member.
    pub fn new(locator: RootLocator, members: [RecordValue; 6]) -> Result<Self, ListDecodeError> {
        if members.iter().any(|value| value.byte_len() == 0) {
            return Err(invalid("empty control route value").into());
        }
        Ok(Self { locator, members })
    }

    /// Returns the route's locator.
    #[must_use]
    pub const fn locator(self) -> RootLocator {
        self.locator
    }

    /// Encodes the locator and all six Values without an envelope.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(ROUTE_BYTES);
        self.locator.write(&mut bytes);
        for value in self.members {
            value.write(&mut bytes);
        }
        bytes
    }

    /// Decodes the complete route field without resolving its Values.
    ///
    /// # Errors
    /// Refuses malformed or trailing fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        let mut cursor = Cursor::new(bytes);
        let route = Self::take(&mut cursor)?;
        cursor.finish()?;
        Ok(route)
    }

    /// Takes a route from a containing record.
    ///
    /// # Errors
    /// Refuses malformed locator or member fields.
    pub(crate) fn take(cursor: &mut Cursor<'_>) -> Result<Self, ListDecodeError> {
        let locator = RootLocator::take(cursor)?;
        let mut members = [RecordValue::default(); 6];
        for value in &mut members {
            *value = RecordValue::take(cursor)?;
        }
        Self::new(locator, members)
    }

    /// Checks the ordered Values against the independent settings and checks name disjointness.
    /// Checks the configured layout and all byte lengths before the first fetch.
    ///
    /// # Errors
    /// Refuses mismatches, invalid Value proofs and malformed or overlapping storage prefixes.
    pub fn check<'a, E: Error + Send + Sync + 'static, B: AsRef<[u8]>>(
        self,
        config: &ControlRouteConfig<'a>,
        fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<CheckedControlLayout<'a>, ControlRouteError<E>> {
        let c = *config;
        check_prefixes(c).map_err(ControlRouteError::Layout)?;
        check_values(self.locator, c.location, self.members, c.members, fetch)?;
        Ok(CheckedControlLayout(c))
    }
}

/// Failure to establish the exact locator or checked storage layout.
#[derive(Debug)]
pub enum ControlRouteError<E> {
    Mismatch,
    Value(ListReadError<E>),
    Layout(DecodeError),
}

impl<E: fmt::Display> fmt::Display for ControlRouteError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mismatch => {
                f.write_str("control route differs from configured location or members")
            }
            Self::Value(error) => error.fmt(f),
            Self::Layout(error) => error.fmt(f),
        }
    }
}

impl<E: Error + Send + Sync + 'static> Error for ControlRouteError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Mismatch => None,
            Self::Value(error) => Some(error),
            Self::Layout(error) => Some(error),
        }
    }
}

/// Checks the root path, protocol and configured lengths before comparing resolved Values.
fn check_values<E: Error + Send + Sync + 'static, B: AsRef<[u8]>, const N: usize>(
    locator: RootLocator,
    location: RootLocation<'_>,
    values: [RecordValue; N],
    expected: [&[u8]; N],
    mut fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
) -> Result<(), ControlRouteError<E>> {
    if !valid_path(location.root) {
        return Err(ControlRouteError::Layout(invalid("control storage root")));
    }
    let loc = [locator.namespace, locator.root];
    let exp = [location.namespace, location.root];
    let fields = loc
        .into_iter()
        .chain(values)
        .zip(exp.into_iter().chain(expected));
    if locator.protocol != location.protocol
        || fields
            .clone()
            .any(|(value, bytes)| value.byte_len() != bytes.len() as u64)
    {
        return Err(ControlRouteError::Mismatch);
    }
    for (value, expected) in fields {
        let bytes = value
            .resolve(expected.len() as u64, &mut fetch)
            .map_err(ControlRouteError::Value)?;
        if bytes != expected {
            return Err(ControlRouteError::Mismatch);
        }
    }
    Ok(())
}

const IDENTITY: &[u8] = b"identity";

/// Rejects aliases and component ancestors across all reserved name families.
fn check_prefixes(config: ControlRouteConfig<'_>) -> Result<(), DecodeError> {
    let kinds = config.numbered_kinds;
    if kinds.iter().any(|kind| !valid_component(kind)) {
        return Err(invalid("numbered kind component"));
    }
    let prefixes = config
        .members
        .into_iter()
        .chain([IDENTITY])
        .chain(kinds.iter().copied());
    for (i, left) in prefixes.clone().enumerate() {
        if !valid_path(left) {
            return Err(invalid("control storage suffix"));
        }
        for right in prefixes.clone().skip(i.saturating_add(1)) {
            let (short, long) = if left.len() <= right.len() {
                (left, right)
            } else {
                (right, left)
            };
            if let Some((head, tail)) = long.split_at_checked(short.len())
                && head.eq_ignore_ascii_case(short)
                && matches!(tail, [] | [b'/', ..])
            {
                return Err(invalid("overlapping control storage prefixes"));
            }
        }
    }
    Ok(())
}

/// Checks a nonempty slash-delimited path without changing its bytes.
fn valid_path(bytes: &[u8]) -> bool {
    bytes.split(|&byte| byte == b'/').all(valid_component)
}

/// Checks a single portable storage component.
fn valid_component(bytes: &[u8]) -> bool {
    bytes.last().is_some_and(|&byte| byte != b'.')
        && bytes
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Builds a decode error with a static reason.
const fn invalid(what: &'static str) -> DecodeError {
    DecodeError::Invalid { what }
}

/// Which of the two lists a slot or closing name belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlList {
    A,
    B,
}

/// Which record form a closing lane holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosingForm {
    Closing,
    Last,
}

/// Names checked against the independently configured route.
/// Storage permission and signer authority require separate checks.
///
/// ```compile_fail,E0423
/// use granary_core::root::{CheckedControlLayout, ControlRouteConfig};
///
/// fn use_unchecked_config(config: ControlRouteConfig<'_>) {
///     let layout = CheckedControlLayout(config);
/// }
/// ```
///
/// ```compile_fail
/// #![deny(unused_must_use)]
/// use granary_core::root::CheckedControlLayout;
/// fn discard(result: Result<CheckedControlLayout<'_>, ()>) -> Result<(), ()> {
///     result?;
///     Ok(())
/// }
/// ```
#[must_use]
#[derive(Debug)]
pub struct CheckedControlLayout<'a>(ControlRouteConfig<'a>);

impl CheckedControlLayout<'_> {
    /// Joins the checked root and path components with `/` and a terminal `/`.
    fn prefix(&self, parts: &[&[u8]]) -> Result<Vec<u8>, DecodeError> {
        storage_name(
            [self.0.location.root]
                .into_iter()
                .chain(parts.iter().copied())
                .flat_map(|part| [part, b"/"]),
        )
    }

    /// Returns the fixed namespace identity name.
    ///
    /// # Errors
    /// Reports a name allocation failure.
    pub fn identity_name(&self) -> Result<Vec<u8>, DecodeError> {
        storage_name([self.0.location.root, b"/", IDENTITY])
    }

    /// Returns the exact list prefix, including its terminal slash.
    ///
    /// # Errors
    /// Reports a name allocation failure.
    pub fn list_prefix(&self, list: ControlList) -> Result<Vec<u8>, DecodeError> {
        let [a, b, ..] = self.0.members;
        self.prefix(&[match list {
            ControlList::A => a,
            ControlList::B => b,
        }])
    }

    /// Returns the exact cover prefix, including its terminal slash.
    ///
    /// # Errors
    /// Reports a name allocation failure.
    pub fn cover_prefix(&self) -> Result<Vec<u8>, DecodeError> {
        let [_, _, cover, ..] = self.0.members;
        self.prefix(&[cover])
    }

    /// Names a numbered scope under a configured kind. The caller supplies a canonical
    /// opaque scope using lowercase ASCII letters, digits, `.`, `_` and `-`, not ending in `.`.
    ///
    /// # Errors
    /// Refuses unconfigured kinds, invalid or uppercase scopes and allocation failures.
    pub fn numbered_scope(&self, kind: &[u8], scope: &[u8]) -> Result<NumberedScope, DecodeError> {
        if !self.0.numbered_kinds.contains(&kind)
            || !valid_component(scope)
            || scope.iter().any(u8::is_ascii_uppercase)
        {
            return Err(invalid("numbered storage scope"));
        }
        self.prefix(&[kind, scope]).map(NumberedScope)
    }

    /// Returns the copy lane for one of the two record forms at one closing name.
    ///
    /// # Errors
    /// Reports a name allocation failure.
    pub fn closing_lane(
        &self,
        list: ControlList,
        form: ClosingForm,
    ) -> Result<CopyLane, DecodeError> {
        let [_, _, _, closing, ..] = self.0.members;
        let side = match list {
            ControlList::A => b"a",
            ControlList::B => b"b",
        };
        let form: &[u8] = match form {
            ClosingForm::Closing => b"closing",
            ClosingForm::Last => b"last",
        };
        self.prefix(&[closing, side, form]).map(CopyLane)
    }

    /// Returns the copy lane for the successor link.
    ///
    /// # Errors
    /// Reports a name allocation failure.
    pub fn successor_lane(&self) -> Result<CopyLane, DecodeError> {
        let [_, _, _, _, successor, _] = self.0.members;
        self.prefix(&[successor]).map(CopyLane)
    }

    /// Returns the copy lane for a position under the lowercase hex of the tagged hash.
    ///
    /// # Errors
    /// Refuses positions outside 1–8 and allocation failures.
    pub fn repair_lane(&self, hash: &GrainId, position: u8) -> Result<CopyLane, DecodeError> {
        if !(1..=8).contains(&position) {
            return Err(invalid("repair position"));
        }
        let [.., repair] = self.0.members;
        let mut hash_hex = [0u8; GRAIN_ID_BINARY_LEN * 2];
        let mut out = hash_hex.as_mut_slice();
        for byte in hash.to_bytes() {
            let _ = write!(out, "{byte:02x}");
        }
        self.prefix(&[repair, &hash_hex, &[b'0' + position]])
            .map(CopyLane)
    }
}

/// A numbered scope whose names sort newest first.
#[derive(Debug)]
pub struct NumberedScope(Vec<u8>);

/// A fixed logical name's copy lane whose names sort from copy zero onward.
#[derive(Debug)]
pub struct CopyLane(Vec<u8>);

impl NumberedScope {
    /// Returns the exact scope prefix with its terminal slash.
    #[must_use]
    pub fn prefix(&self) -> &[u8] {
        &self.0
    }

    /// Appends the complemented record number as sixteen lowercase hex digits.
    ///
    /// # Errors
    /// Reports a name allocation failure.
    pub fn name(&self, number: u64) -> Result<Vec<u8>, DecodeError> {
        storage_number_name(self.prefix(), !number)
    }

    /// Returns the number only for a canonical name in this exact scope.
    #[must_use]
    pub fn parse_number(&self, name: &[u8]) -> Option<u64> {
        Some(!storage_number(self.prefix(), name)?)
    }
}

impl CopyLane {
    /// Returns the exact lane prefix with its terminal slash.
    #[must_use]
    pub fn prefix(&self) -> &[u8] {
        &self.0
    }

    /// Appends the copy number as sixteen lowercase hex digits.
    ///
    /// # Errors
    /// Reports a name allocation failure.
    pub fn name(&self, number: u64) -> Result<Vec<u8>, DecodeError> {
        storage_number_name(self.prefix(), number)
    }

    /// Returns the copy number only for a canonical name in this exact lane.
    #[must_use]
    pub fn parse_number(&self, name: &[u8]) -> Option<u64> {
        storage_number(self.prefix(), name)
    }
}

/// Appends sixteen lowercase hex digits for `number` to `prefix`.
fn storage_number_name(prefix: &[u8], number: u64) -> Result<Vec<u8>, DecodeError> {
    let mut digits = [0u8; 16];
    let _ = write!(digits.as_mut_slice(), "{number:016x}");
    storage_name([prefix, &digits])
}

/// Reads exactly sixteen lowercase hex digits below the complete prefix.
fn storage_number(prefix: &[u8], name: &[u8]) -> Option<u64> {
    let digits: &[u8; 16] = name.strip_prefix(prefix)?.try_into().ok()?;
    let digits = std::str::from_utf8(digits).ok()?;
    Some(u64::from_be_bytes(parse_hex(digits).ok()?))
}

/// Joins checked or constructed storage name fragments exactly as supplied.
fn storage_name<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> Result<Vec<u8>, DecodeError> {
    let mut name = Vec::new();
    for part in parts {
        name.try_reserve(part.len())
            .map_err(|_| invalid("control storage name allocation"))?;
        name.extend_from_slice(part);
    }
    Ok(name)
}

#[cfg(test)]
mod tests;
