// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Offline overlay retirement under the existing exclusive store lock.

pub(crate) mod claims;
mod disk;
mod export;
mod inventory;
mod reconcile;

#[cfg(test)]
pub(crate) use export::read_export;
pub use export::{OverlayExport, OverlayExportError, export_overlay};
#[cfg(test)]
pub(crate) use inventory::carrier_is_settled as carrier_is_settled_for_test;
pub use reconcile::{ArchiveReconciliation, ReconcileRow};
#[cfg(test)]
pub(crate) use reconcile::{archive_publication_bindings, probe_archive_rows};

use crate::{
    Store, StoreError,
    fsguard::at::{native_no_replace, sync_parent_all, unlink_file},
    overlay_store::upload_progress,
};
use granary_core::{
    overlay_discard::{DiscardName, Outcome, Row, hex, incarnation},
    root::VolumeName,
};
use inventory::{
    Inventory, OverlayInventory, PublicationInventory, ReportState, Step, Walk, durable, sync,
};
use nix::fcntl::OFlag;
use std::{
    ffi::{CString, OsStr},
    fs::File,
    io,
    os::unix::ffi::OsStrExt as _,
    path::Path,
};

use OverlayRefusal as Refusal;
use OverlayRefusal::{
    AmbiguousCustody as AMBIGUOUS, Collision as COLLISION, Durability as DURABILITY,
    ForeignCustody as FOREIGN, Missing as MISSING, NotEligible as NOT_ELIGIBLE,
    SelectionChanged as CHANGED, Unsupported as UNSUPPORTED,
};

/// Closed operational refusal reasons for the offline overlay verbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayRefusal {
    /// The command's process failed set-ID admission.
    SetId,
    /// The store lock is held.
    Busy,
    /// Required evidence is absent.
    Missing,
    /// Conflicting evidence prevents a unique custody decision.
    AmbiguousCustody,
    /// Evidence failed custody checks.
    ForeignCustody,
    /// The archive destination or live name collides.
    Collision,
    /// The exact selection no longer matches.
    SelectionChanged,
    /// No eligible work was selected.
    NotEligible,
    /// A barrier, move or output failed.
    Durability,
    /// Exclusive rename is unavailable.
    Unsupported,
    /// The discard is pending and reconciliation needs the archive.
    Pending,
    /// The live evidence belongs to refusal reporting in `gran recover`.
    RefusalReportsPending,
    /// Reconciliation could not establish an outcome.
    Unresolved,
    /// Reconciliation found invalid or contradictory authority evidence.
    RemoteIntegrity,
    /// The journal exceeds the offline export input limit.
    JournalTooLarge,
}

impl OverlayRefusal {
    /// Stable event reason and, where applicable, terminal refusal identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SetId => "set_id",
            Self::Busy => "OverlayDiscardBusy",
            Self::Missing => "OverlayDiscardMissing",
            Self::AmbiguousCustody => "OverlayDiscardAmbiguousCustody",
            Self::ForeignCustody => "OverlayDiscardForeignCustody",
            Self::Collision => "OverlayDiscardCollision",
            Self::SelectionChanged => "OverlayDiscardSelectionChanged",
            Self::NotEligible => "OverlayDiscardNotEligible",
            Self::Durability => "OverlayDiscardDurability",
            Self::Unsupported => "OverlayDiscardUnsupported",
            Self::Pending => "OverlayDiscardPending",
            Self::RefusalReportsPending => "OverlayDiscardRefusalReportsPending",
            Self::Unresolved => "OverlayArchiveUnresolved",
            Self::RemoteIntegrity => "OverlayArchiveRemoteIntegrity",
            Self::JournalTooLarge => "OverlayExportJournalTooLarge",
        }
    }

    pub(crate) fn admits(text: &str) -> bool {
        [
            Self::SetId,
            Self::Busy,
            Self::Missing,
            Self::AmbiguousCustody,
            Self::ForeignCustody,
            Self::Collision,
            Self::SelectionChanged,
            Self::NotEligible,
            Self::Durability,
            Self::Unsupported,
            Self::Pending,
            Self::RefusalReportsPending,
            Self::Unresolved,
            Self::RemoteIntegrity,
            Self::JournalTooLarge,
        ]
        .iter()
        .any(|reason| reason.as_str() == text)
    }
}

pub(crate) use inventory::temporary;

/// A fixed operator-facing discard refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscardError(Refusal);

impl DiscardError {
    /// The closed reason, independent of any terminal remedy.
    #[must_use]
    pub const fn reason(self) -> OverlayRefusal {
        self.0
    }
}

impl std::fmt::Display for DiscardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0.as_str())?;
        if self.0 == DURABILITY {
            f.write_str(": retry the same tuple; the move may already be visible")?;
        } else if self.0 == Refusal::RefusalReportsPending {
            f.write_str(": run gran recover with this store")?;
        }
        Ok(())
    }
}

impl std::error::Error for DiscardError {}

/// Plan when no writer and incarnation were supplied, or retire the exact
/// acknowledged selection. Both modes hold the existing store's exclusive lock.
/// A healthy overlay has a clean journal, empty staging and unmerged areas,
/// no publication debt and either no ownership carrier or a settled one.
///
/// # Errors
/// Refuses busy, missing, healthy unclaimed, changed or untrusted evidence and
/// reports uncertain durability or unavailable exclusive rename support.
/// A refusal never removes evidence.
pub fn discard_overlay(
    root: &Path,
    scope: [u8; 32],
    volume: &VolumeName,
    acknowledged: Option<([u8; 16], [u8; 32])>,
) -> Result<Row, DiscardError> {
    run(root, scope, volume, acknowledged, &mut |_, _| Ok(())).map_err(DiscardError)
}

type Evidence = (OverlayInventory, PublicationInventory);

struct Selection {
    overlay: File,
    scope: File,
    area: File,
    publications: Option<File>,
    publication_scope: Option<File>,
    mount: u64,
    for_export: bool,
}

impl Selection {
    /// Reads the held overlay and publication directories, syncing when requested.
    fn read(
        &self,
        scope: &str,
        volume: &VolumeName,
        discard: bool,
        step: Option<&mut Step<'_>>,
    ) -> Result<Evidence, disk::Error> {
        let mut walk = Walk {
            mount: self.mount,
            barriers: step,
            for_export: self.for_export,
        };
        let overlay = walk.overlay(&self.area, scope, volume)?;
        if discard && overlay.reports == ReportState::Pending {
            return Err(Refusal::RefusalReportsPending.into());
        }
        let publications = walk.publications(self.publication_scope.as_ref(), scope, volume)?;
        if let Some(step) = walk.barriers {
            sync(step, "selected", &self.area)?;
            sync(step, "scope", &self.scope)?;
            sync(step, "overlay", &self.overlay)?;
            if let Some(dir) = &self.publication_scope {
                sync(step, "publication scope", dir)?;
            }
            if let Some(dir) = &self.publications {
                sync(step, "publications", dir)?;
            }
        }
        Ok((overlay, publications))
    }

    /// Verifies that the intent name still refers to the held intent.
    fn verify_intent(
        &self,
        intent_leaf: &OsStr,
        intent: &File,
        after_move: bool,
    ) -> Result<(), disk::Error> {
        let named = disk::at(&self.scope, intent_leaf, OFlag::empty()).map_err(|error| {
            match disk::Error::open(&error, CHANGED) {
                disk::Error::Io => binding_io(after_move)(error),
                refused @ disk::Error::Refused(_) => refused,
            }
        })?;
        if disk::identity(&named).map_err(binding_io(after_move))?
            != disk::identity(intent).map_err(binding_io(after_move))?
        {
            return Err(CHANGED.into());
        }
        disk::check_intent(&named, self.mount)
    }

    /// Checks the evidence that settles outstanding refusal reports before discard.
    fn check_discard_reports(
        &self,
        intent_leaf: &OsStr,
        intent: Option<&File>,
        evidence: &Evidence,
    ) -> Result<(), Refusal> {
        let (overlay, published) = evidence;
        if let Some(intent) = intent.filter(|_| overlay.reports == ReportState::Legacy) {
            self.verify_intent(intent_leaf, intent, false)?;
        } else if inventory::refusal_requires_recovery(
            self.mount,
            &self.area,
            &overlay.tree,
            published,
        )? {
            return Err(Refusal::RefusalReportsPending);
        }
        Ok(())
    }

    /// Creates or reuses the discard intent and makes its name durable.
    fn prepare_intent(
        &self,
        root: &RootBinding<'_>,
        intent_leaf: &OsStr,
        existing_intent: Option<File>,
        step: &mut Step<'_>,
    ) -> Result<File, Refusal> {
        let intent = if let Some(existing) = existing_intent {
            root.verify_root(false)?;
            existing
        } else {
            durable(step, "intent create", || {
                root.verify_root(false)?;
                disk::at(
                    &self.scope,
                    intent_leaf,
                    OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL,
                )
                .map_err(|e| move_error(&e))
            })?
        };
        disk::check_intent(&intent, self.mount)?;
        sync(step, "intent file", &intent)?;
        sync(step, "intent scope", &self.scope)?;
        Ok(intent)
    }

    fn rebound(&self, root: &File, scope: &OsStr, leaf: &OsStr) -> Result<(), disk::Error> {
        let bound = |parent: &File, name, expected: &File| {
            let reopened = disk::directory(parent, name, self.mount)?.ok_or(CHANGED)?;
            if disk::identity(&reopened).map_err(|_| disk::Error::Io)?
                != disk::identity(expected).map_err(|_| disk::Error::Io)?
            {
                return Err(disk::Error::Refused(CHANGED));
            }
            Ok(())
        };
        bound(root, OsStr::new("overlay"), &self.overlay)?;
        bound(&self.overlay, scope, &self.scope)?;
        bound(&self.scope, leaf, &self.area)?;
        match (&self.publications, &self.publication_scope) {
            (Some(publications), selected) => {
                bound(root, OsStr::new("publications"), publications)?;
                match selected {
                    Some(selected) => bound(publications, scope, selected)?,
                    None if disk::directory(publications, scope, self.mount)?.is_some() => {
                        return Err(CHANGED.into());
                    }
                    None => {}
                }
            }
            (None, _)
                if disk::directory(root, OsStr::new("publications"), self.mount)?.is_some() =>
            {
                return Err(CHANGED.into());
            }
            _ => {}
        }
        Ok(())
    }
}

fn run(
    path: &Path,
    scope: [u8; 32],
    volume: &VolumeName,
    acknowledged: Option<([u8; 16], [u8; 32])>,
    step: &mut Step<'_>,
) -> Result<Row, Refusal> {
    run_with_rename(path, scope, volume, acknowledged, step, native_no_replace)
}

fn run_with_rename(
    path: &Path,
    scope: [u8; 32],
    volume: &VolumeName,
    acknowledged: Option<([u8; 16], [u8; 32])>,
    step: &mut Step<'_>,
    rename: impl FnOnce(&File, &CString, &CString) -> io::Result<()>,
) -> Result<Row, Refusal> {
    run_selected(
        path,
        scope,
        volume,
        Action::Discard(acknowledged),
        step,
        rename,
    )
}

type Tuple = ([u8; 16], [u8; 32]);
type ReadArchive<'a> = dyn FnMut(&Selection, &Inventory, &Inventory) -> Result<(), Refusal> + 'a;

type VerifySelection<'a> = dyn Fn() -> Result<(), disk::Error> + 'a;
type ReadExport<'a> = dyn FnMut(&Store, &Selection, &Evidence, &VerifySelection<'_>) + 'a;

enum Action<'a> {
    Discard(Option<Tuple>),
    Reconcile(Tuple, &'a mut ReadArchive<'a>),
    Export(&'a mut ReadExport<'a>),
}

/// The locked root and its named location.
struct RootBinding<'a> {
    file: &'a File,
    path: &'a Path,
    mount: u64,
}

impl RootBinding<'_> {
    /// Verifies that the store path still names the protected root.
    fn verify_root(&self, after_move: bool) -> Result<(), disk::Error> {
        // Check the held descriptor even if lost custody now blocks the reopen.
        disk::protected(self.file, self.mount, true)?;
        // Reopen the absolute path to verify the root's visible binding.
        let reopened =
            disk::at(self.file, self.path.as_os_str(), OFlag::O_DIRECTORY).map_err(|error| {
                match error.raw_os_error() {
                    Some(libc::ENOENT | libc::ELOOP | libc::ENOTDIR) => CHANGED.into(),
                    _ => binding_io(after_move)(error),
                }
            })?;
        if disk::identity(&reopened).map_err(binding_io(after_move))?
            != disk::identity(self.file).map_err(binding_io(after_move))?
        {
            return Err(CHANGED.into());
        }
        disk::protected(&reopened, self.mount, true)?;
        Ok(())
    }
}

/// Classifies an I/O error while checking a binding, with the transaction's phase.
fn binding_io(after_move: bool) -> impl Fn(io::Error) -> disk::Error {
    move |_| {
        if after_move {
            disk::Error::Io
        } else {
            CHANGED.into()
        }
    }
}

/// Held directories and the claim used to admit their selection.
struct SelectedArea {
    selection: Selection,
    claim: Option<claims::Claim>,
    source: String,
    existing_intent: Option<File>,
    acknowledged: Option<Tuple>,
}

/// Opens the named selection and checks the claim required by the action.
fn select(
    root: &RootBinding<'_>,
    scope_text: &str,
    volume: &VolumeName,
    action: &Action<'_>,
) -> Result<SelectedArea, Refusal> {
    let mount = root.mount;
    let overlay = disk::directory(root.file, OsStr::new("overlay"), mount)?.ok_or(MISSING)?;
    let mut claims = claims::scan_locked(&overlay, mount)?;
    let scope_leaf = OsStr::new(scope_text);
    let selected_claim = claims.remove(volume);
    let claim = selected_claim.as_ref();
    if claim.is_some_and(|c| c.scope != scope_text) {
        return Err(CHANGED);
    }
    let live = OsStr::new(volume.as_str());
    for other in disk::names(&overlay)? {
        if other != scope_leaf {
            let other = disk::directory(&overlay, &other, mount)?.ok_or(FOREIGN)?;
            if disk::directory(&other, live, mount)?.is_some() {
                return Err(AMBIGUOUS);
            }
        }
    }
    let parent = disk::directory(&overlay, scope_leaf, mount)?.ok_or(MISSING)?;
    let archived = claim.and_then(|c| c.archive.as_ref());
    let source = archived.map_or_else(|| volume.as_str().to_owned(), |name| name.leaf(false));
    if archived.is_some() && disk::directory(&parent, live, mount)?.is_some() {
        return Err(COLLISION);
    }
    let area = disk::directory(&parent, OsStr::new(&source), mount)?.ok_or(if claim.is_some() {
        AMBIGUOUS
    } else {
        MISSING
    })?;
    let acknowledged = match action {
        Action::Discard(tuple) => *tuple,
        Action::Reconcile(tuple, _) => {
            let intent = claim.and_then(|c| c.intent.as_ref()).ok_or(NOT_ELIGIBLE)?;
            if *tuple != (intent.writer, intent.incarnation) {
                return Err(CHANGED);
            }
            if archived.is_none() {
                return Err(Refusal::Pending);
            }
            Some(*tuple)
        }
        Action::Export(_) => {
            if claim.is_some() && archived.is_none() {
                return Err(Refusal::Pending);
            }
            None
        }
    };
    let publications = disk::directory(root.file, OsStr::new("publications"), mount)?;
    let publication_scope = publications
        .as_ref()
        .map(|p| disk::directory(p, scope_leaf, mount))
        .transpose()?
        .flatten();
    let selection = Selection {
        overlay,
        scope: parent,
        area,
        publications,
        publication_scope,
        mount,
        for_export: matches!(action, Action::Export(_)),
    };
    let existing_intent = claim
        .and_then(|c| c.intent.as_ref())
        .map(|intent| -> Result<File, Refusal> {
            let file = disk::at(
                &selection.scope,
                OsStr::new(&intent.leaf(true)),
                OFlag::empty(),
            )
            .map_err(|_| FOREIGN)?;
            disk::check_intent(&file, mount)?;
            Ok(file)
        })
        .transpose()?;
    Ok(SelectedArea {
        selection,
        claim: selected_claim,
        source,
        existing_intent,
        acknowledged,
    })
}

/// Validates the locked selection, then reads its evidence or runs the discard transaction.
fn run_selected(
    path: &Path,
    scope: [u8; 32],
    volume: &VolumeName,
    action: Action<'_>,
    step: &mut Step<'_>,
    rename: impl FnOnce(&File, &CString, &CString) -> io::Result<()>,
) -> Result<Row, Refusal> {
    let (store, root) = Store::open_existing(path).map_err(|e| match e {
        StoreError::Locked => Refusal::Busy,
        StoreError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound => MISSING,
        _ => FOREIGN,
    })?;
    let root = RootBinding {
        file: &root,
        path: store.publication_root(),
        mount: disk::mount(&root)?,
    };
    disk::protected(root.file, root.mount, true)?;
    let scope_text = hex(&scope);
    let scope_leaf = OsStr::new(&scope_text);
    let selected = select(&root, &scope_text, volume, &action)?;
    let selection = &selected.selection;
    let claim = selected.claim.as_ref();
    let archived = claim.and_then(|c| c.archive.as_ref());
    let source = OsStr::new(&selected.source);
    let acknowledged = selected.acknowledged;
    let initial = selection.read(
        &scope_text,
        volume,
        matches!(&action, Action::Discard(_)),
        None,
    )?;
    let (overlay, published) = &initial;
    let tree = &overlay.tree;
    let writer = overlay.writer;
    // A walk that notes unusable files leaves `retained` unset for them, so an
    // export decides for itself what counts as local work.
    if !matches!(&action, Action::Export(_))
        && claim.is_none()
        && !overlay.retained
        && !published.retained
    {
        return Err(NOT_ELIGIBLE);
    }
    let incarnation = incarnation(
        root.path.as_os_str().as_bytes(),
        &scope,
        volume,
        &writer,
        &tree.entries,
        &published.tree.entries,
    )
    .map_err(|_| FOREIGN)?;
    let name = DiscardName {
        volume: volume.clone(),
        writer,
        incarnation,
    };
    if claim
        .and_then(|c| c.intent.as_ref())
        .is_some_and(|intent| intent != &name)
        || acknowledged.is_some_and(|tuple| tuple != (writer, incarnation))
    {
        return Err(CHANGED);
    }
    let row = Row {
        scope,
        name,
        bytes: tree.bytes,
        outcome: match (claim, archived) {
            (_, Some(_)) => Outcome::Archived(tree.files),
            (Some(_), None) => Outcome::Pending(tree.files),
            (None, None) => Outcome::Live(tree.files),
        },
    };
    let verify = || {
        root.verify_root(false)?;
        selection.rebound(root.file, scope_leaf, source)
    };
    verify()?;
    match action {
        Action::Discard(_) => {}
        Action::Reconcile(_, read) => {
            read(selection, tree, &published.tree)?;
            return Ok(row);
        }
        Action::Export(read) => {
            read(&store, selection, &initial, &verify);
            return Ok(row);
        }
    }
    discard_selected(selected, &root, &scope_text, &initial, row, step, rename)
}

/// Durably renames the acknowledged selection and checks the archived binding.
fn discard_selected(
    selected: SelectedArea,
    root: &RootBinding<'_>,
    scope_text: &str,
    initial: &Evidence,
    mut row: Row,
    step: &mut Step<'_>,
    rename: impl FnOnce(&File, &CString, &CString) -> io::Result<()>,
) -> Result<Row, Refusal> {
    let SelectedArea {
        selection,
        claim,
        source,
        existing_intent,
        acknowledged,
    } = selected;
    let mount = root.mount;
    let scope_leaf = OsStr::new(scope_text);
    let source = OsStr::new(&source);
    let volume = &row.name.volume;
    let live = OsStr::new(volume.as_str());
    let archived = claim.is_some_and(|c| c.archive.is_some());
    let intent_name = row.name.leaf(true);
    let intent_leaf = OsStr::new(&intent_name);
    selection.check_discard_reports(intent_leaf, existing_intent.as_ref(), initial)?;
    if acknowledged.is_none() {
        return Ok(row);
    }

    if selection.read(scope_text, volume, true, Some(step))? != *initial {
        return Err(CHANGED);
    }
    sync(step, "store root", root.file)?;
    if selection.read(scope_text, volume, true, None)? != *initial {
        return Err(CHANGED);
    }
    selection.rebound(root.file, scope_leaf, source)?;
    let intent = selection.prepare_intent(root, intent_leaf, existing_intent, step)?;

    let archive_name = row.name.leaf(false);
    let target = OsStr::new(&archive_name);
    if !archived {
        let from = CString::new(live.as_bytes()).map_err(|_| FOREIGN)?;
        let to = CString::new(target.as_bytes()).map_err(|_| FOREIGN)?;
        durable(step, "rename", || {
            root.verify_root(false)?;
            selection.rebound(root.file, scope_leaf, source)?;
            selection.verify_intent(intent_leaf, &intent, false)?;
            rename(&selection.scope, &from, &to).map_err(|error| match error.raw_os_error() {
                Some(libc::EINVAL | libc::ENOSYS | libc::ENOTSUP) => UNSUPPORTED,
                _ => move_error(&error),
            })
        })?;
    }
    let moved = disk::directory(&selection.scope, target, mount)
        .map_err(disk::Error::after_move)?
        .ok_or(DURABILITY)?;
    if disk::identity(&moved).map_err(|_| DURABILITY)?
        != disk::identity(&selection.area).map_err(|_| DURABILITY)?
    {
        return Err(CHANGED);
    }
    selection
        .rebound(root.file, scope_leaf, target)
        .map_err(disk::Error::after_move)?;
    if disk::directory(&selection.scope, live, mount)
        .map_err(disk::Error::after_move)?
        .is_some()
    {
        return Err(COLLISION);
    }
    sync(step, "archive", &moved)?;
    sync(step, "archive scope", &selection.scope)?;
    root.verify_root(true).map_err(disk::Error::after_move)?;
    selection
        .rebound(root.file, scope_leaf, target)
        .map_err(disk::Error::after_move)?;
    selection
        .verify_intent(intent_leaf, &intent, true)
        .map_err(disk::Error::after_move)?;
    if selection
        .read(scope_text, volume, true, None)
        .map_err(disk::Error::after_move)?
        != *initial
    {
        return Err(CHANGED);
    }
    // The archive is durable. The locked root still owns these optional hints.
    let hint = upload_progress::file_name(scope_text, volume);
    let mut removed = false;
    for name in [format!("{hint}.tmp"), hint] {
        removed |= unlink_file(root.file, OsStr::new(&name)).is_ok();
    }
    if removed {
        let _ = sync_parent_all(root.file);
    }
    row.outcome = if archived {
        Outcome::AlreadyArchived
    } else {
        Outcome::Moved
    };
    Ok(row)
}

fn move_error(error: &io::Error) -> Refusal {
    if error.kind() == io::ErrorKind::AlreadyExists {
        COLLISION
    } else {
        DURABILITY
    }
}

#[cfg(test)]
pub(crate) mod tests;
