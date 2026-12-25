// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Copy the local work of a stopped store to a private destination.

use super::{
    Action, CHANGED, DURABILITY, Evidence, FOREIGN, Inventory, OverlayRefusal, Refusal, Selection,
    VerifySelection, Walk, disk,
    inventory::{Step, durable, sync},
    run_selected,
};
use crate::{
    ArchiveSources, OverlayError, PrivateArchiveError, PrivateArchiveParent, PrivateArchiveRefusal,
    Store,
    fsguard::at,
    overlay_store::{
        BUFFER,
        export::{Finding, LocalJournal, Staged, Version, history, id_field, payload},
        local_content::LocalContent,
        stage_id,
        verified_range::VerifiedRangeCache,
    },
    prepare_private_archive_parent,
};
use granary_core::{
    hash::{GrainIdHasher, HashAlgorithm},
    overlay_discard::hex,
    overlay_journal::{self as j, WriterRecord},
    root::VolumeName,
};
use nix::fcntl::OFlag;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::File,
    io::{self, Read as _, Write as _},
    path::{Path, PathBuf},
};

const MANIFEST: &str = "manifest.tsv";
const MANIFEST_NEXT: &str = "manifest.next";

/// A complete, durable export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlayExport {
    /// Stages in the manifest, with staging files that the journal does not name.
    pub stage_count: u64,
    /// Rows of the history.
    pub history_count: u64,
    /// Whether anything disagrees with the journal, could not be read, or has a path too long to list.
    pub findings: bool,
}

/// Why an export did not complete. Whatever it wrote proves nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayExportError {
    /// The store or its selection was refused; nothing was written.
    Selection(OverlayRefusal),
    /// The journal is damaged or belongs to another writer; nothing was written.
    Journal,
    /// `unmerged/` holds files, which the export does not account for.
    Unmerged,
    /// The store holds no local work; nothing was written.
    NothingToExport,
    /// The output folder or its parent was refused.
    Destination(PrivateArchiveError),
    /// A file of the store could not be read, or changed during the export.
    Source,
    /// Writing, syncing or checking the output failed.
    Output,
}

impl std::fmt::Display for OverlayExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Selection(OverlayRefusal::JournalTooLarge) => {
                f.write_str("the journal exceeds the 64 MiB export limit")
            }
            Self::Selection(reason) => f.write_str(reason.as_str()),
            Self::Journal => f.write_str("the journal is damaged or belongs to another writer"),
            Self::Unmerged => {
                f.write_str("the store holds unmerged files, which export does not cover")
            }
            Self::NothingToExport => f.write_str("the store holds no local work"),
            Self::Destination(error) => error.fmt(f),
            Self::Source => {
                f.write_str("the store changed or could not be read; the output is incomplete")
            }
            Self::Output => f.write_str("the output could not be completed; do not use it"),
        }
    }
}

impl std::error::Error for OverlayExportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Destination(error) => Some(error),
            _ => None,
        }
    }
}

use OverlayExportError as Error;

/// Export the staged files, the history of names and every disagreement of one
/// stopped overlay to `output`, which must not exist yet. The export locks
/// the store for reading and works offline. Choose a destination outside
/// the store, including any directories exposed through local bind mounts.
///
/// In `manifest.tsv`, a current or published path that exceeds the journal's
/// parent limits appears as `-`, with `path-too-long` in the stage's findings. The
/// stage ID still identifies the copies in `by-id/`, and history lists the moves.
/// Sync and rollback rows also use `-` when the stage's path is too long to list.
/// A `.replayed` copy reconstructs the recorded extents and checkpoint. When the
/// journal ends inside a stage's write or truncate, the export keeps any raw
/// staged payload and available checkpoint and omits the `.replayed` copy.
/// A replay that needs more than 64 GiB of synthesized zeroes is skipped and
/// reported with the stage's size. An existing staged payload is still copied.
///
/// # Errors
/// Refuses a busy, untrusted or damaged store, one without local work, and an
/// output folder that is not private. Refuses journals over 64 MiB before reading their bodies.
/// After a failed write the output is incomplete and has no manifest, or its
/// last sync is uncertain.
pub fn export_overlay(
    root: &Path,
    scope: [u8; 32],
    volume: &VolumeName,
    output: &Path,
) -> Result<OverlayExport, OverlayExportError> {
    export_with(root, scope, volume, output, &mut |_, _| Ok(()))
}

/// Locks and selects a stopped store, then exports it with the supplied fault hook.
fn export_with(
    root: &Path,
    scope: [u8; 32],
    volume: &VolumeName,
    output: &Path,
    step: &mut Step<'_>,
) -> Result<OverlayExport, Error> {
    let mut exported = Err(Error::Source);
    let mut read =
        |store: &Store, selection: &Selection, initial: &Evidence, verify: &VerifySelection<'_>| {
            let selected = Selected {
                store,
                selection,
                initial,
                scope: hex(&scope),
                volume,
            };
            exported = selected.export(output, step, verify);
        };
    run_selected(
        root,
        scope,
        volume,
        Action::Export(&mut read),
        &mut |_, _| Err(DURABILITY),
        |_, _, _| Err(io::Error::other("an export moves nothing")),
    )
    .map_err(Error::Selection)?;
    exported
}

/// Folders by path, and folders by device and inode number.
type Sources = (Vec<PathBuf>, Vec<(u64, u64)>);

struct Selected<'a> {
    store: &'a Store,
    selection: &'a Selection,
    initial: &'a Evidence,
    scope: String,
    volume: &'a VolumeName,
}

impl Selected<'_> {
    fn tree(&self) -> &Inventory {
        &self.initial.0.tree
    }

    /// The journal with its bytes, from which its history is read again.
    fn journal(&self) -> Result<(LocalJournal, Vec<u8>), Error> {
        let read = |leaf, max| {
            let Selection { mount, area, .. } = self.selection;
            Walk::bound_file(*mount, area, leaf, max, self.tree(), true)
                .map_err(|error| match error.refusal() {
                    Refusal::JournalTooLarge => Error::Selection(Refusal::JournalTooLarge),
                    _ => Error::Source,
                })?
                .ok_or(Error::Source)
        };
        let writer = WriterRecord::decode(&read("writer", j::WRITER_RECORD_MAX)?)
            .map_err(|_| Error::Journal)?;
        let bytes = read("journal", j::JOURNAL_MAX)?;
        let journal = LocalJournal::load(&bytes, &writer).map_err(|_| Error::Journal)?;
        Ok((journal, bytes))
    }

    /// Collect the store root and top-level folders by path, together with the
    /// identities of those folders and the selected overlay and publication
    /// trees.
    fn sources(&self) -> Result<Sources, Error> {
        let root = self.store.publication_root();
        let top = crate::fsguard::open_directory(root).map_err(|_| Error::Source)?;
        let mut roots = vec![root.to_owned()];
        let mut identities = vec![disk::identity(&top).map_err(|_| Error::Source)?];
        for name in at::names(&top).map_err(|_| Error::Source)? {
            if at::kind(&top, &name).map_err(|_| Error::Source)? == at::EntryKind::Directory {
                let child = at::search_directory(&top, &name).map_err(|_| Error::Source)?;
                identities.push(disk::identity(&child).map_err(|_| Error::Source)?);
                roots.push(root.join(name));
            }
        }
        identities.extend_from_slice(&self.tree().identities);
        identities.extend_from_slice(&self.initial.1.tree.identities);
        for folder in [Some(&self.selection.scope), Some(&self.selection.area)]
            .into_iter()
            .chain([self.selection.publication_scope.as_ref()])
            .flatten()
        {
            identities.push(disk::identity(folder).map_err(|_| Error::Source)?);
        }
        Ok((roots, identities))
    }

    /// Check output custody against the store's paths and selected directories.
    fn destination(&self, output: &Path) -> Result<PrivateArchiveParent, Error> {
        let (roots, identities) = self.sources()?;
        let roots: Vec<_> = roots.iter().map(PathBuf::as_path).collect();
        let parent = prepare_private_archive_parent(
            output,
            ArchiveSources::new(&roots, None),
            nix::unistd::geteuid().as_raw(),
        )
        .map_err(Error::Destination)?;
        // The store root and its top-level folders are proved by path above,
        // and together with the selected overlay and publication folders are
        // also checked by identity so a bind mount of any of them is refused.
        if parent
            .leads_through(&identities)
            .map_err(Error::Destination)?
        {
            return Err(Error::Destination(PrivateArchiveError::Refused(
                PrivateArchiveRefusal::OutputInsideSourceTree,
            )));
        }
        Ok(parent)
    }

    /// Copies the selected store and checks its inventory again before installing the manifest.
    fn export(
        &self,
        output: &Path,
        step: &mut Step<'_>,
        verify: &VerifySelection<'_>,
    ) -> Result<OverlayExport, Error> {
        let (journal, bytes) = self.journal()?;
        let mut staged = BTreeMap::new();
        let mut present = Vec::new();
        for (name, content) in &self.tree().entries {
            let name = std::str::from_utf8(name).map_err(|_| Error::Source)?;
            let Some((size, digest)) = *content else {
                continue;
            };
            if let Some(leaf) = name.strip_prefix("staging/") {
                let id = stage_id(leaf).ok_or(Error::Source)?;
                staged.insert(id, (size, digest));
            } else if name.starts_with("unmerged/") {
                return Err(Error::Unmerged);
            } else if !matches!(name, "writer" | "journal" | "ownership") {
                present.push(format!("present\t{name}\t{size}"));
            }
        }
        let unusable: Vec<_> = [self.tree(), &self.initial.1.tree]
            .into_iter()
            .flat_map(|tree| &tree.unusable)
            .collect();
        let ids: BTreeSet<_> = journal
            .stages
            .keys()
            .chain(staged.keys())
            .copied()
            .collect();
        if ids.is_empty() && journal.history_count == 0 && !journal.is_torn() && unusable.is_empty()
        {
            return Err(Error::NothingToExport);
        }
        let parent = self.destination(output)?;
        let mut out = Output::create(&parent, output, step)?;

        let header = &journal.scan.header;
        let mut manifest = Manifest {
            file: None,
            text: format!(
                "overlay-export\t1\t{}\t{}\t{}\t{}\t{}\t{}\n",
                self.volume.as_str(),
                self.scope,
                hex(&header.writer),
                header.base_seq,
                header.base_root,
                if journal.is_torn() { "torn" } else { "clean" }
            ),
        };
        // Which files a recorded choice covers is known only with the published tree.
        let choice = journal.scan.state.residual_disposition().is_some();
        let mut findings = journal.is_torn() || !unusable.is_empty() || choice;
        for &id in &ids {
            let row = self.stage(&journal, id, staged.get(&id), &mut out)?;
            findings |= row.1;
            manifest.text.push_str(&row.0);
            manifest.text.push('\n');
            if manifest.text.len() >= BUFFER {
                manifest.flush(&out.root, out.step)?;
            }
        }
        let mut rest: Vec<_> = unusable
            .iter()
            .map(|name| format!("unusable\t{name}"))
            .collect();
        if choice {
            rest.push("finding\tchoice-unchecked".to_owned());
        }
        rest.append(&mut present);
        let export = OverlayExport {
            stage_count: ids.len() as u64,
            history_count: journal.history_count,
            findings,
        };
        rest.push(format!(
            "end\t{}\t{}\t{}\n",
            export.stage_count,
            export.history_count,
            if findings { "findings" } else { "ok" }
        ));
        out.sync_content()?;
        let second = self.selection.read(&self.scope, self.volume, false, None);
        if second.ok().as_ref() != Some(self.initial) {
            return Err(Error::Source);
        }
        out.finish(&parent, manifest, &bytes, &rest.join("\n"), verify)?;
        Ok(export)
    }

    /// Copy one staging file and, when it has a finding, the other versions that
    /// the store holds. Returns the manifest rows and whether there is a finding.
    fn stage(
        &self,
        journal: &LocalJournal,
        id: u64,
        expected: Option<&(u64, [u8; 32])>,
        out: &mut Output<'_, '_>,
    ) -> Result<(String, bool), Error> {
        let name = id_field(Some(id));
        let file = expected
            .map(|(length, digest)| Ok((self.staging_file(&name)?, *length, digest)))
            .transpose()?;
        let staged = file.as_ref().map(|(file, length, _)| (file, *length));
        let mut cache = VerifiedRangeCache::with_max_grain();
        let mut source = LocalContent::with_cache(self.store, &mut cache, None);
        let mut examined = journal
            .examine(id, staged, &mut source)
            .map_err(|_| Error::Source)?;
        let mut written = Vec::new();
        if let Some((file, _, digest)) = &file {
            written.push(copy_staged(file, staged, &name, digest, out)?);
        }
        let copied = written
            .first()
            .map_or_else(|| "-\t-".to_owned(), content_fields);
        let mut extra = Vec::new();
        for version in examined.versions() {
            let content = match content_of(examined.chunks(version, &mut source)) {
                Ok(content) if !written.contains(&content) => content,
                Err(OverlayError::Refused("too large to rebuild")) => {
                    examined.findings.insert(Finding::TooLargeToRebuild);
                    continue;
                }
                // The same bytes are there already, or a write cannot be had.
                Ok(_) | Err(OverlayError::Refused(_)) => continue,
                Err(OverlayError::ContentUnavailable | OverlayError::ContentCorrupt) => {
                    // Header marks do not add NoCheckpoint; an unreadable mark
                    // older than the journal's gets no finding here.
                    if !matches!(version, Version::Mark(..)) {
                        examined.findings.insert(Finding::NoCheckpoint);
                    }
                    continue;
                }
                Err(_) => return Err(Error::Source),
            };
            // Keep findings from the reconstruction check. Startup treats the
            // cut operation as incomplete, so the reconstruction is not a copy.
            if examined.cut_operation && matches!(version, Version::Replayed) {
                continue;
            }
            let (suffix, evidence) = version.labels();
            let chunks = examined.chunks(version, &mut source);
            if out.save(&format!("{name}.{suffix}"), chunks)? != content {
                return Err(Error::Source);
            }
            written.push(content);
            extra.push(format!(
                "\nextra\t{name}\t{suffix}\t{}\t{evidence}",
                content_fields(&content)
            ));
        }
        let findings: Vec<_> = examined
            .findings
            .iter()
            .map(|finding| finding.as_str())
            .collect();
        let shown = if findings.is_empty() {
            "ok".to_owned()
        } else {
            findings.join(",")
        };
        let about = match journal.stages.get(&id) {
            Some(stage) => format!(
                "{}\t{}\t{}\t{}\t{}\t{copied}\t{}",
                examined.path,
                examined.base_path,
                stage.origin,
                stage.exec(),
                stage.size(),
                stage
                    .last_payload
                    .map_or_else(|| "-".to_owned(), |seq| seq.to_string()),
            ),
            None => format!("-\t-\tunnamed\tunknown\t-\t{copied}\t-"),
        };
        Ok((
            format!("stage\t{name}\t{about}\t{shown}{}", extra.concat()),
            !findings.is_empty(),
        ))
    }

    /// Opens a protected staging file for streaming on the selected mount.
    fn staging_file(&self, name: &str) -> Result<File, Error> {
        let Selection { mount, area, .. } = self.selection;
        let open = || -> Result<File, disk::Error> {
            let staging = disk::directory(area, OsStr::new("staging"), *mount)?.ok_or(FOREIGN)?;
            let file = disk::at(&staging, OsStr::new(name), OFlag::empty())
                .map_err(|error| disk::Error::open(&error, CHANGED))?;
            disk::protected(&file, *mount, false)?;
            Ok(file)
        };
        open().map_err(|_| Error::Source)
    }
}

/// The size and BLAKE3 hash of written bytes.
type Content = (u64, [u8; 32]);

fn content_fields((size, hash): &Content) -> String {
    format!("{size}\t{}", hex(hash))
}

/// Counts and hashes the chunks, returning an error on read failure or size overflow.
fn content_of(
    chunks: impl Iterator<Item = Result<Vec<u8>, OverlayError>>,
) -> Result<Content, OverlayError> {
    let mut hasher = GrainIdHasher::new(HashAlgorithm::Blake3);
    let mut size = 0u64;
    for chunk in chunks {
        let bytes = chunk?;
        size = u64::try_from(bytes.len())
            .ok()
            .and_then(|len| size.checked_add(len))
            .ok_or_else(|| io::Error::other("content size overflow"))?;
        hasher.update(&bytes);
    }
    Ok((size, *hasher.finalize().digest()))
}

/// Copy the staged payload while checking the whole file against its inventory hash.
fn copy_staged(
    mut file: &File,
    staged: Option<Staged<'_>>,
    name: &str,
    expected: &[u8; 32],
    out: &mut Output<'_, '_>,
) -> Result<Content, Error> {
    let mut whole = GrainIdHasher::new(HashAlgorithm::Blake3);
    let mut header = Vec::new();
    (&mut file)
        .take(j::STAGING_HEADER_LEN as u64)
        .read_to_end(&mut header)
        .map_err(|_| Error::Source)?;
    whole.update(&header);
    let chunks = payload(staged).inspect(|chunk| {
        if let Ok(bytes) = chunk {
            whole.update(bytes);
        }
    });
    let content = out.save(name, chunks)?;
    if whole.finalize().digest() == expected {
        Ok(content)
    } else {
        Err(Error::Source)
    }
}

/// The new output folder. Every file is read back before it counts as written.
struct Output<'a, 'b> {
    root: File,
    content: File,
    step: &'a mut Step<'b>,
}

fn output(_: Refusal) -> Error {
    Error::Output
}

/// Check the owner, mode and access list of a new entry.
fn private(file: File, directory: bool) -> Result<File, Error> {
    disk::mount(&file)
        .and_then(|mount| disk::protected(&file, mount, directory))
        .map_err(|_| Error::Output)?;
    Ok(file)
}

impl<'a, 'b> Output<'a, 'b> {
    /// Creates the private output and by-id directories beneath the held parent.
    fn create(
        parent: &PrivateArchiveParent,
        output: &Path,
        step: &'a mut Step<'b>,
    ) -> Result<Self, Error> {
        let name = output
            .file_name()
            .ok_or(Error::Destination(PrivateArchiveError::Refused(
                PrivateArchiveRefusal::InvalidOutputPath,
            )))?;
        let held = parent.descriptor().map_err(Error::Destination)?;
        let root = at::create_private_directory(held, name).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                Error::Destination(PrivateArchiveError::Refused(
                    PrivateArchiveRefusal::OutputAlreadyExists,
                ))
            } else {
                Error::Output
            }
        })?;
        let root = private(root, true)?;
        let content =
            at::create_private_directory(&root, OsStr::new("by-id")).map_err(|_| Error::Output)?;
        Ok(Self {
            root,
            content: private(content, true)?,
            step,
        })
    }

    /// Write a file below `by-id/` and return its size and BLAKE3 hash.
    fn save(
        &mut self,
        name: &str,
        chunks: impl Iterator<Item = Result<Vec<u8>, OverlayError>>,
    ) -> Result<Content, Error> {
        let mut file = NewFile::create(&self.content, name)?;
        for chunk in chunks {
            file.write(self.step, &chunk.map_err(|_| Error::Source)?)?;
        }
        file.finish(&self.content, self.step)
            .map(|(_, content)| content)
    }

    /// Sync `by-id/` and its entry in the output folder before installing the manifest.
    fn sync_content(&mut self) -> Result<(), Error> {
        sync(self.step, "by-id", &self.content).map_err(output)?;
        sync(self.step, "output", &self.root).map_err(output)
    }

    /// Append history and remaining rows, then install the checked manifest.
    /// An error after the rename means the export is whole but may not survive a power loss.
    fn finish(
        self,
        parent: &PrivateArchiveParent,
        mut manifest: Manifest,
        journal: &[u8],
        rest: &str,
        verify: &VerifySelection<'_>,
    ) -> Result<(), Error> {
        let mut written = Ok(());
        history(journal, |row| {
            if written.is_err() {
                return;
            }
            manifest.text.push_str("history\t");
            manifest.text.push_str(row);
            manifest.text.push('\n');
            if manifest.text.len() >= BUFFER {
                written = manifest.flush(&self.root, self.step);
            }
        })
        .map_err(|_| Error::Source)?;
        written?;
        manifest.text.push_str(rest);
        manifest.flush(&self.root, self.step)?;
        let (file, _) = manifest
            .file
            .ok_or(Error::Output)?
            .finish(&self.root, self.step)?;
        durable(self.step, "rename", || {
            verify().map_err(|_| CHANGED)?;
            let (next, name) = (OsStr::new(MANIFEST_NEXT), OsStr::new(MANIFEST));
            at::rename_file(&file, &self.root, next, &self.root, name).map_err(|_| DURABILITY)
        })
        .map_err(|reason| {
            if reason == CHANGED {
                Error::Source
            } else {
                Error::Output
            }
        })?;
        sync(self.step, "output", &self.root).map_err(output)?;
        let folder = parent.descriptor().map_err(Error::Destination)?;
        sync(self.step, "parent", folder).map_err(output)?;
        if parent.rebound() {
            Ok(())
        } else {
            Err(Error::Output)
        }
    }
}

/// Buffered rows for the manifest, which can outgrow the journal.
struct Manifest {
    file: Option<NewFile<'static>>,
    text: String,
}

impl Manifest {
    /// Append buffered rows to the temporary manifest, creating it on first use.
    fn flush(&mut self, root: &File, step: &mut Step<'_>) -> Result<(), Error> {
        let file = match &mut self.file {
            Some(file) => file,
            None => self.file.insert(NewFile::create(root, MANIFEST_NEXT)?),
        };
        file.write(step, self.text.as_bytes())?;
        self.text.clear();
        Ok(())
    }
}

/// A new file that counts only after it was synced and read back.
struct NewFile<'a> {
    name: &'a str,
    file: File,
    hasher: GrainIdHasher,
    size: u64,
}

impl<'a> NewFile<'a> {
    /// Create a new private file under the held directory.
    fn create(directory: &File, name: &'a str) -> Result<Self, Error> {
        let file =
            at::create_private_file(directory, OsStr::new(name)).map_err(|_| Error::Output)?;
        Ok(Self {
            name,
            file: private(file, false)?,
            hasher: GrainIdHasher::new(HashAlgorithm::Blake3),
            size: 0,
        })
    }

    /// Write bytes through the durability hook, updating the BLAKE3 hash and byte count.
    fn write(&mut self, step: &mut Step<'_>, bytes: &[u8]) -> Result<(), Error> {
        let size = u64::try_from(bytes.len())
            .ok()
            .and_then(|len| self.size.checked_add(len))
            .ok_or(Error::Output)?;
        durable(step, "write", || {
            self.file.write_all(bytes).map_err(|_| DURABILITY)
        })
        .map_err(output)?;
        self.hasher.update(bytes);
        self.size = size;
        Ok(())
    }

    /// Sync, reopen in the same held directory, and compare the file.
    fn finish(self, directory: &File, step: &mut Step<'_>) -> Result<(File, Content), Error> {
        sync(step, "file", &self.file).map_err(output)?;
        let written = at::regular_read(directory, OsStr::new(self.name), Path::new(self.name))
            .map_err(|_| Error::Output)?;
        let hash = *self.hasher.finalize().digest();
        if hash_reader(written)? != hash {
            return Err(Error::Output);
        }
        Ok((self.file, (self.size, hash)))
    }
}

/// Hash every byte from `reader`, retrying interrupted reads.
fn hash_reader(mut reader: impl io::Read) -> Result<[u8; 32], Error> {
    let mut check = GrainIdHasher::new(HashAlgorithm::Blake3);
    let mut buffer = vec![0; BUFFER];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(*check.finalize().digest()),
            Ok(n) => check.update(buffer.get(..n).ok_or(Error::Output)?),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Error::Output),
        }
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::read_export;
