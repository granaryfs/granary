// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Neutral dependency and package fact records. Reading these bytes confers no permission.
//!
//! Dependency rows (1d) sort by the pair of component paths and name an exact
//! target plus optional package facts (1e). The dependency list may be empty.
//! A package facts record holds a nonempty list of fact rows (af), sorted by
//! UTF-8 key bytes. Fact values are opaque.
//!
//! Block walks check structure, ordering and referenced path blocks.
//! [`validate_dependencies`] checks the declarations against one final tree.
//! Establishing that every required edge was declared needs separate evidence.

use std::{cmp::Ordering, fmt};

use crate::encoding::record::{HEADER_LEN, RecordKind, take_bounded_bytes, write_bytes};
use crate::encoding::{Cursor, DecodeError};
use crate::hash::{GRAIN_ID_BINARY_LEN, GrainId};
use crate::manifest::{Name, SymlinkTarget};
use crate::sheaf::{push_optional_id, take_optional_id};

use super::build::ListBuildError;
use super::fetch::{ListReadError, fetch_part_bytes};
use super::file::FileContent;
use super::folder::{FolderContent, FolderEntryKind, take_symlink_target};
use super::ordered::{NeutralRow, OrderedList, OrderedRow, check_order, sort_rows};
use super::path::TreePath;
use super::read::lookup;
use super::rules::{RuleKind, VolumeRules};
use super::validate::{ListValidationError, ValidatedTree, validate_folder};
use super::{ListDecodeError, ListEncodeError, copy_bytes, decode_record, write_record_header};

const FACT_KEY_MAX: usize = 255;
const FACT_VALUE_MAX: usize = 4_096;
const PACKAGE_FACTS_CAP: usize = 61;
const ALLOCATION_ERROR: ListDecodeError = ListDecodeError::OrderedBlockAllocationFailed;

/// One bounded UTF-8 key and its opaque package data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactRow {
    key: String,
    value: Vec<u8>,
}

impl FactRow {
    /// Checks and takes ownership of a fact key and value.
    ///
    /// # Errors
    /// Refuses empty keys, NUL in a key and fields longer than their byte limits.
    pub fn new(key: String, value: Vec<u8>) -> Result<Self, ListEncodeError> {
        validate_key(&key).map_err(ListEncodeError::InvalidField)?;
        if value.len() > FACT_VALUE_MAX {
            return Err(ListEncodeError::InvalidField(DecodeError::Invalid {
                what: "fact value length",
            }));
        }
        Ok(Self { key, value })
    }

    /// Returns the exact UTF-8 key.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Returns the opaque bytes.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Encodes a complete neutral fact row.
    ///
    /// # Errors
    /// Returns a framing or allocation failure.
    pub fn encode(&self) -> Result<Vec<u8>, ListEncodeError> {
        OrderedRow::encode(self)
    }

    /// Decodes a complete neutral fact row.
    ///
    /// # Errors
    /// Refuses malformed frames, invalid keys and fields over their byte limits.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        decode_record(bytes, RecordKind::FactRow, Self::MAX_BYTES, |cursor| {
            let key = take_bounded_bytes(cursor, FACT_KEY_MAX, "fact key length")?;
            let key = std::str::from_utf8(key).map_err(|_| DecodeError::Invalid {
                what: "fact key UTF-8",
            })?;
            validate_key(key)?;
            let value = take_bounded_bytes(cursor, FACT_VALUE_MAX, "fact value length")?;
            Ok(Self {
                key: copy_key(key)?,
                value: copy_bytes(value).map_err(|_| ALLOCATION_ERROR)?,
            })
        })
    }
}

/// Checks the key's byte length and excludes the NUL byte.
fn validate_key(key: &str) -> Result<(), DecodeError> {
    if key.is_empty() || key.len() > FACT_KEY_MAX || key.as_bytes().contains(&0) {
        return Err(DecodeError::Invalid { what: "fact key" });
    }
    Ok(())
}

/// Copies a checked key into fallibly reserved storage.
fn copy_key(key: &str) -> Result<String, ListDecodeError> {
    let mut owned = String::new();
    let capacity = key.len();
    #[cfg(test)]
    let capacity = super::tests::field_reservation_capacity(capacity);
    owned
        .try_reserve_exact(capacity)
        .map_err(|_| ALLOCATION_ERROR)?;
    owned.push_str(key);
    Ok(owned)
}

impl NeutralRow for FactRow {
    const SELECTOR: u8 = RecordKind::FactRow as u8;
}

impl OrderedRow for FactRow {
    const MIN_BYTES: usize = 36;
    const MAX_BYTES: usize = 4_386;

    fn encoded_len(&self) -> usize {
        HEADER_LEN + 2 * size_of::<u64>() + self.key.len() + self.value.len()
    }

    /// Writes the framed key and opaque value.
    fn write(&self, bytes: &mut Vec<u8>) -> Result<(), ListEncodeError> {
        write_record_header(
            bytes,
            RecordKind::FactRow,
            self.encoded_len(),
            Self::MAX_BYTES,
        )?;
        let mut write = |field: &[u8]| bytes.extend_from_slice(field);
        write_bytes(self.key.as_bytes(), &mut write);
        write_bytes(&self.value, &mut write);
        Ok(())
    }

    /// Reads a bounded leaf row with the fact record kind.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, ListDecodeError> {
        Self::decode(take_bounded_bytes(
            cursor,
            Self::MAX_BYTES,
            "ordered fact row",
        )?)
    }
}

/// Descriptor of a nonempty ordered fact list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageFacts(OrderedList);

impl PackageFacts {
    /// Builds facts in strict key-byte order and emits blocks after their children.
    ///
    /// # Errors
    /// Refuses empty input or duplicate keys and reports allocation, encoding or
    /// sink errors. On failure the sink may have received unreferenced blocks.
    pub fn build<E: std::error::Error + Send + Sync + 'static>(
        rows: impl IntoIterator<Item = FactRow>,
        sink: impl FnMut(GrainId, &[u8]) -> Result<(), E>,
    ) -> Result<Self, ListBuildError<E>> {
        let rows = sort_rows(rows, |row| &row.key, ListEncodeError::DuplicateFactKey)?;
        if rows.is_empty() {
            return Err(ListEncodeError::InvalidField(empty_facts()).into());
        }
        Ok(Self(OrderedList::build(
            rows.into_iter(),
            |row, _| Ok(row),
            sink,
        )?))
    }

    /// Encodes the complete neutral package facts descriptor.
    ///
    /// # Errors
    /// Returns a framing or allocation failure.
    pub fn encode(self) -> Result<Vec<u8>, ListEncodeError> {
        let mut bytes = Vec::new();
        write_record_header(
            &mut bytes,
            RecordKind::PackageFacts,
            HEADER_LEN + self.0.encoded_len(),
            PACKAGE_FACTS_CAP,
        )?;
        self.0.write(&mut bytes);
        Ok(bytes)
    }

    /// Decodes the descriptor. Use [`Self::rows`] to check its referenced blocks.
    ///
    /// # Errors
    /// Refuses malformed frames and an empty list.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        decode_record(
            bytes,
            RecordKind::PackageFacts,
            PACKAGE_FACTS_CAP,
            |cursor| {
                let list = OrderedList::take(cursor)?;
                if list.root.is_none() {
                    return Err(empty_facts().into());
                }
                Ok(Self(list))
            },
        )
    }

    /// Yields facts in strict key-byte order. The source must honor the byte
    /// cap. The walker verifies each block's ID, retains data by height and
    /// stops after the first error, including any error returned by the source.
    pub fn rows<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
        self,
        fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> impl Iterator<Item = Result<FactRow, ListReadError<E>>> {
        let mut previous: Option<String> = None;
        self.0.rows(fetch, move |row: &FactRow, _| {
            if let Some(key) = &previous {
                check_order(
                    key.as_bytes().cmp(row.key.as_bytes()),
                    DecodeError::Invalid {
                        what: "duplicate fact key",
                    }
                    .into(),
                    DecodeError::Invalid {
                        what: "fact key order",
                    }
                    .into(),
                )
                .map_err(ListReadError::Decode)?;
            }
            previous = Some(copy_key(&row.key).map_err(ListReadError::Decode)?);
            Ok(())
        })
    }
}

/// Reports an empty facts descriptor on either construction or decode.
fn empty_facts() -> DecodeError {
    DecodeError::Invalid {
        what: "empty package facts",
    }
}

/// Exact kind and content declared by a dependency row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DependencyTarget {
    File {
        executable: bool,
        content: FileContent,
    },
    Folder(FolderContent),
    Symlink(SymlinkTarget),
}

impl DependencyTarget {
    /// Converts a supported entry kind into its exact target, or returns `None` for an opaque kind.
    pub(crate) fn from_entry_kind(kind: FolderEntryKind) -> Option<Self> {
        match kind {
            FolderEntryKind::Folder(content) => Some(Self::Folder(content)),
            FolderEntryKind::File {
                executable,
                content,
            } => Some(Self::File {
                executable,
                content,
            }),
            FolderEntryKind::Symlink(target) => Some(Self::Symlink(target)),
            FolderEntryKind::Unknown { .. } => None,
        }
    }

    /// Takes the dependency tag and the content fields selected by that tag.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, ListDecodeError> {
        Ok(match cursor.u8()? {
            tag @ (1 | 2) => Self::File {
                executable: tag == 2,
                content: FileContent::take(cursor)?,
            },
            3 => Self::Folder(FolderContent::take(cursor)?),
            4 => Self::Symlink(take_symlink_target(cursor, ALLOCATION_ERROR)?),
            _ => {
                return Err(DecodeError::Invalid {
                    what: "dependency type",
                }
                .into());
            }
        })
    }

    /// Emits the dependency tag and its selected content fields.
    fn write(&self, write: &mut impl FnMut(&[u8])) {
        match self {
            Self::File {
                executable,
                content,
            } => {
                write(&[1 + u8::from(*executable)]);
                content.write(write);
            }
            Self::Folder(content) => {
                write(&[3]);
                content.write(write);
            }
            Self::Symlink(target) => {
                write(&[4]);
                write_bytes(target.as_bytes(), write);
            }
        }
    }

    /// Checks local file and folder content invariants.
    fn validate(&self) -> Result<(), ListEncodeError> {
        match self {
            Self::File { content, .. } => {
                content.validate_totals()?;
            }
            Self::Folder(FolderContent::List(root)) => root.validate()?,
            Self::Folder(FolderContent::Empty) | Self::Symlink(_) => {}
        }
        Ok(())
    }
}

/// One member's dependency on exact content, with an optional package facts ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyRow {
    pub member: TreePath,
    pub dependency: TreePath,
    pub target: DependencyTarget,
    pub facts: Option<GrainId>,
}

impl DependencyRow {
    /// Encodes the complete neutral dependency row.
    ///
    /// # Errors
    /// Refuses invalid content fields and reports framing or allocation failure.
    pub fn encode(&self) -> Result<Vec<u8>, ListEncodeError> {
        OrderedRow::encode(self)
    }

    /// Decodes the declared paths, target and optional facts reference.
    ///
    /// # Errors
    /// Refuses malformed frames and invalid target tags, fields or option bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        decode_record(
            bytes,
            RecordKind::DependencyRow,
            Self::MAX_BYTES,
            |cursor| {
                let member = TreePath::take(cursor)?;
                let dependency = TreePath::take(cursor)?;
                let target = DependencyTarget::take(cursor)?;
                let facts =
                    take_optional_id(cursor, "dependency facts presence", "package facts id")?;
                target.validate().map_err(ListDecodeError::InvalidValue)?;
                Ok(Self {
                    member,
                    dependency,
                    target,
                    facts,
                })
            },
        )
    }
}

impl NeutralRow for DependencyRow {
    const SELECTOR: u8 = RecordKind::DependencyRow as u8;
}

impl OrderedRow for DependencyRow {
    const MIN_BYTES: usize = 40;
    const MAX_BYTES: usize = 4_242;

    /// Measures the same target fields that the encoder emits.
    fn encoded_len(&self) -> usize {
        let mut target_len = 0;
        self.target.write(&mut |field| target_len += field.len());
        HEADER_LEN
            + self.member.to_ordered_list().encoded_len()
            + self.dependency.to_ordered_list().encoded_len()
            + target_len
            + 1
            + usize::from(self.facts.is_some()) * GRAIN_ID_BINARY_LEN
    }

    /// Writes both paths, the typed target and the optional facts reference.
    fn write(&self, bytes: &mut Vec<u8>) -> Result<(), ListEncodeError> {
        self.target.validate()?;
        write_record_header(
            bytes,
            RecordKind::DependencyRow,
            self.encoded_len(),
            Self::MAX_BYTES,
        )?;
        self.member.to_ordered_list().write(bytes);
        self.dependency.to_ordered_list().write(bytes);
        self.target
            .write(&mut |field| bytes.extend_from_slice(field));
        push_optional_id(bytes, self.facts.as_ref());
        Ok(())
    }

    /// Reads a bounded leaf row with the dependency record kind.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, ListDecodeError> {
        Self::decode(take_bounded_bytes(
            cursor,
            Self::MAX_BYTES,
            "ordered dependency row",
        )?)
    }
}

/// Count and optional root of a neutral dependency list.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DependencyList(OrderedList);

impl DependencyList {
    /// Builds dependencies in strict order by (member path, dependency path).
    ///
    /// Buffers the input for sorting and checks all targets before delivering blocks.
    /// Emits each path as its leaf is built.
    ///
    /// # Errors
    /// Refuses duplicate path pairs or invalid target content and reports allocation,
    /// encoding or sink errors. A failed build may leave unreferenced blocks.
    pub fn build<E: std::error::Error + Send + Sync + 'static>(
        rows: impl IntoIterator<Item = ((Vec<Name>, Vec<Name>), DependencyTarget, Option<GrainId>)>,
        sink: impl FnMut(GrainId, &[u8]) -> Result<(), E>,
    ) -> Result<Self, ListBuildError<E>> {
        let rows = sort_rows(rows, |row| &row.0, ListEncodeError::DuplicateDependency)?;
        for (_, target, _) in &rows {
            target.validate()?;
        }
        Ok(Self(OrderedList::build(
            rows.into_iter(),
            |((member, dependency), target, facts), sink| {
                let member = TreePath::build(member, &mut *sink)?;
                let dependency = TreePath::build(dependency, sink)?;
                Ok(DependencyRow {
                    member,
                    dependency,
                    target,
                    facts,
                })
            },
            sink,
        )?))
    }

    /// Encodes the list descriptor without an enclosing record.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        self.0.encode()
    }

    /// Decodes the list descriptor without an enclosing record.
    ///
    /// # Errors
    /// Refuses malformed descriptors and disagreement between count and root presence.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        Ok(Self(OrderedList::decode(bytes)?))
    }

    /// Yields rows in strict path-pair order and checks both paths before yielding.
    /// The source must honor the cap. Each block's ID is verified, working memory
    /// is proportional to the block heights, and the first error ends iteration.
    pub fn rows<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
        self,
        fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> impl Iterator<Item = Result<DependencyRow, ListReadError<E>>> {
        let mut previous: Option<(TreePath, TreePath)> = None;
        self.0.rows(fetch, move |row: &DependencyRow, fetch| {
            if let Some((member, dependency)) = previous {
                let mut order = member.compare(row.member, &mut *fetch)?;
                if order == Ordering::Equal {
                    order = dependency.compare(row.dependency, &mut *fetch)?;
                }
                check_order(
                    order,
                    DecodeError::Invalid {
                        what: "duplicate dependency path pair",
                    }
                    .into(),
                    DecodeError::Invalid {
                        what: "dependency path pair order",
                    }
                    .into(),
                )
                .map_err(ListReadError::Decode)?;
            }
            row.member.validate(&mut *fetch)?;
            row.dependency.validate(fetch)?;
            previous = Some((row.member, row.dependency));
            Ok(())
        })
    }
}

/// A declaration or referenced record that could not be validated against the final tree.
#[derive(Debug)]
#[non_exhaustive]
pub enum DependencyValidationError<E> {
    /// A declaration or a referenced record could not be read or verified.
    Read(ListReadError<E>),
    /// A folder list on a declared path failed validation.
    Folder(ListValidationError<E>),
    /// A safe-removal rule requires a list and the caller supplied none.
    MissingDependencyList,
    /// A declared path names a missing entry or passes through one.
    MissingPath {
        /// The full declared path.
        path: TreePath,
    },
    /// A declared path requires traversal through a regular file or symlink.
    NotFolder {
        /// The full declared path.
        path: TreePath,
    },
    /// A declared path names or passes through an opaque entry.
    OpaquePath {
        /// The full declared path.
        path: TreePath,
    },
    /// The resolved entry kind cannot satisfy the declared rule.
    RuleKindMismatch {
        /// The path named by the rule.
        path: TreePath,
        /// The declared rule kind.
        kind: RuleKind,
    },
    /// The resolved entry kind or content differs from the declared target.
    TargetMismatch {
        /// The dependency path named by the edge.
        path: TreePath,
    },
}

impl<E: fmt::Display> fmt::Display for DependencyValidationError<E> {
    /// Formats the refusal to validate the declarations.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(_) => f.write_str("could not read dependency validation input"),
            Self::Folder(_) => f.write_str("could not validate a folder on a declared path"),
            Self::MissingDependencyList => {
                f.write_str("safe-removal rule requires a dependency list")
            }
            Self::MissingPath { .. } => f.write_str("declared path is missing from the final tree"),
            Self::NotFolder { .. } => f.write_str("declared path traverses a non-folder entry"),
            Self::OpaquePath { .. } => f.write_str("declared path encounters an opaque entry"),
            Self::RuleKindMismatch { .. } => {
                f.write_str("rule does not apply to the final entry kind")
            }
            Self::TargetMismatch { .. } => {
                f.write_str("declared dependency differs from the final entry")
            }
        }
    }
}

impl<E: std::error::Error + Send + Sync + 'static> std::error::Error
    for DependencyValidationError<E>
{
    /// Returns the folder or record validation failure, if present.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read(error) => Some(error),
            Self::Folder(error) => Some(error),
            _ => None,
        }
    }
}

impl<E> From<ListReadError<E>> for DependencyValidationError<E> {
    /// Preserves a record or path read failure.
    fn from(error: ListReadError<E>) -> Self {
        Self::Read(error)
    }
}

/// Validates rule paths and dependency edges against one final tree and checks the package facts they name.
///
/// The caller supplies the volume's rule descriptor and the candidate's
/// committed dependency list. `None` means the list is absent. An explicit
/// empty list satisfies a safe-removal rule. Cyclic edges are checked against
/// the same tree, so they require neither a traversal order nor recursive signatures.
///
/// The source must honor each byte cap and provide a stable view. The checker
/// streams declarations and path components. At each path component it walks
/// the entire containing folder list before looking up the name. The same list
/// can be walked again for other components, rules or edges. Callers must bound
/// aggregate source work, for example by returning a fetch error when a read or
/// byte budget is exhausted.
///
/// Publication history, policy, completeness of the declared edge set, and
/// safe removal of previously committed dependencies require separate evidence.
///
/// ```
/// use std::{collections::BTreeMap, convert::Infallible};
/// use granary_core::encoding::record::RecordOperation;
/// use granary_core::lists::dependency::{
///     DependencyList, DependencyValidationError, validate_dependencies,
/// };
/// use granary_core::lists::folder::{FolderContent, FolderProfile};
/// use granary_core::lists::rules::{RuleKind, VolumeRules};
/// use granary_core::lists::validate::validate_tree;
///
/// let mut parts = BTreeMap::new();
/// let rules = VolumeRules::build([(vec![], RuleKind::SafeRemovalFolder)], false, |id, bytes| {
///     parts.insert(id, bytes.to_vec());
///     Ok::<_, Infallible>(())
/// })?;
/// let fetch = |id, cap| {
///     let bytes = parts.get(&id).map(Vec::as_slice);
///     assert!(bytes.is_none_or(|bytes| bytes.len() <= cap));
///     Ok::<_, Infallible>(bytes)
/// };
/// let tree = validate_tree(FolderContent::Empty, FolderProfile::WORKING,
///     RecordOperation::Decide, fetch, |_| unreachable!())?;
/// assert!(matches!(validate_dependencies(&tree, rules, None, fetch),
///     Err(DependencyValidationError::MissingDependencyList)));
/// validate_dependencies(&tree, rules, Some(DependencyList::default()), fetch)?;
/// # Ok::<_, Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
/// Refuses invalid or unreadable records, missing or opaque paths, traversal
/// through a non-folder, mismatched rules or targets, and a missing list when
/// the rules require one.
pub fn validate_dependencies<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
    tree: &ValidatedTree,
    rules: VolumeRules,
    dependencies: Option<DependencyList>,
    fetch: impl Fn(GrainId, usize) -> Result<Option<B>, E>,
) -> Result<(), DependencyValidationError<E>> {
    let mut requires_dependencies = false;
    for row in rules.rows(&fetch) {
        let row = row?;
        let target = lookup_target(tree, row.path, &fetch)?;
        let applies = match row.kind {
            RuleKind::FixedMember => true,
            RuleKind::MovingLink => matches!(target, DependencyTarget::Symlink(_)),
            RuleKind::GrowingFolder | RuleKind::SafeRemovalFolder => {
                matches!(target, DependencyTarget::Folder(_))
            }
        };
        if !applies {
            return Err(DependencyValidationError::RuleKindMismatch {
                path: row.path,
                kind: row.kind,
            });
        }
        requires_dependencies |= row.kind == RuleKind::SafeRemovalFolder;
    }

    let Some(dependencies) = dependencies else {
        return if requires_dependencies {
            Err(DependencyValidationError::MissingDependencyList)
        } else {
            Ok(())
        };
    };
    for row in dependencies.rows(&fetch) {
        let row = row?;
        lookup_target(tree, row.member, &fetch)?;
        if lookup_target(tree, row.dependency, &fetch)? != row.target {
            return Err(DependencyValidationError::TargetMismatch {
                path: row.dependency,
            });
        }
        if let Some(id) = row.facts {
            let facts = fetch_part_bytes(id, PACKAGE_FACTS_CAP, &mut &fetch, |bytes| {
                PackageFacts::decode(bytes).map_err(ListReadError::Decode)
            })?;
            for fact in facts.rows(&fetch) {
                fact?;
            }
        }
    }
    Ok(())
}

/// Looks up a declared path from the checked root without following symlinks.
fn lookup_target<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
    tree: &ValidatedTree,
    path: TreePath,
    fetch: impl Fn(GrainId, usize) -> Result<Option<B>, E>,
) -> Result<DependencyTarget, DependencyValidationError<E>> {
    let mut target = DependencyTarget::Folder(tree.root());
    for name in path.names(&fetch) {
        let name = name?;
        let DependencyTarget::Folder(content) = target else {
            return Err(DependencyValidationError::NotFolder { path });
        };
        let folder = validate_folder(content, tree.profile(), tree.operation(), &fetch)
            .map_err(DependencyValidationError::Folder)?;
        let at = lookup(&folder, &name, &fetch)?
            .ok_or(DependencyValidationError::MissingPath { path })?;
        target = DependencyTarget::from_entry_kind(at.entry.kind)
            .ok_or(DependencyValidationError::OpaquePath { path })?;
    }
    Ok(target)
}

#[cfg(test)]
mod tests;
