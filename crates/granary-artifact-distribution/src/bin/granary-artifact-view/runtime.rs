// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use granary_artifact_distribution::{
    MANAGED_VIEWS, ManagedView, identifier, invocation_id, read_bounded,
};
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use serde::{Deserialize, Serialize};

use super::verify::{Mount, mount_at};

pub(super) struct Runtime {
    pub(super) id: String,
    invocation: String,
    root: PathBuf,
    pub(super) private: PathBuf,
    pub(super) source: PathBuf,
    view: PathBuf,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct Ownership {
    source: Option<Mount>,
    publishing: bool,
    view: Option<Mount>,
}

impl Runtime {
    pub(super) fn open(id: &str) -> io::Result<Self> {
        if !identifier(id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid release ID",
            ));
        }
        let parent = Path::new(MANAGED_VIEWS);
        let root = parent.join(id);
        if std::env::var_os("RUNTIME_DIRECTORY").as_deref() != Some(root.as_os_str()) {
            return Err(io::Error::other(
                "expected a managed artifact view runtime directory",
            ));
        }
        let invocation = std::env::var("INVOCATION_ID").map_err(io::Error::other)?;
        if !invocation_id(&invocation) {
            return Err(io::Error::other("invalid systemd invocation ID"));
        }
        check_directory(parent, |mode| mode & 0o022 == 0)?;
        check_directory(&root, |mode| mode & 0o022 == 0)?;
        let private = root.join("private").join(&invocation);
        Ok(Self {
            id: id.to_owned(),
            view: root.join("published").join(&invocation),
            source: private.join("source"),
            private,
            invocation,
            root,
        })
    }

    pub(super) fn prepare(&self) -> io::Result<()> {
        if self.published()?.is_some() {
            return Err(io::Error::other("a managed release is already published"));
        }
        ensure_directory(&self.root.join("published"), 0o750)?;
        let parent = self
            .private
            .parent()
            .ok_or_else(|| io::Error::other("missing runtime parent"))?;
        ensure_directory(parent, 0o700)?;
        fs::DirBuilder::new().mode(0o700).create(&self.private)?;
        ensure_directory(&self.source, 0o700)?;
        ensure_directory(&self.view, 0)?;
        // Allocate an invocation-specific source before allowing the child to
        // mount. A crash before observing its mount ID can only leave a mount
        // in this invocation's private slot.
        self.record(&Ownership::default())
    }

    pub(super) fn record_source(&self, source: &Mount) -> io::Result<()> {
        self.record(&Ownership {
            source: Some(source.clone()),
            ..Ownership::default()
        })
    }

    pub(super) fn publish(&self, source: &Mount) -> io::Result<()> {
        if mounted(&self.source)?.as_ref() != Some(source) || mounted(&self.view)?.is_some() {
            return Err(io::Error::other("mount identity changed before publishing"));
        }
        let mut ownership = Ownership {
            source: Some(source.clone()),
            publishing: true,
            view: None,
        };
        // Persist the intent first. If interrupted before recording the bind's
        // ID, cleanup requires its filesystem device to match this source.
        self.record(&ownership)?;
        mount(
            Some(&self.source),
            &self.view,
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .map_err(io::Error::other)?;
        mount(
            None::<&str>,
            &self.view,
            None::<&str>,
            MsFlags::MS_BIND
                | MsFlags::MS_REMOUNT
                | MsFlags::MS_RDONLY
                | MsFlags::MS_NOSUID
                | MsFlags::MS_NODEV
                | MsFlags::MS_NOEXEC,
            None::<&str>,
        )
        .map_err(io::Error::other)?;
        let view = mounted(&self.view)?;
        if mounted(&self.source)?.as_ref() != Some(source)
            || view
                .as_ref()
                .is_none_or(|mount| mount.device != source.device)
        {
            return Err(io::Error::other(
                "serving bind does not match its verified source",
            ));
        }
        ownership.view = view;
        self.record(&ownership)
    }

    pub(super) fn ready(&self, root: &str) -> io::Result<()> {
        let pending = self.private.join("ready.pending");
        fs::write(
            &pending,
            serde_json::to_vec(&ManagedView {
                invocation: self.invocation.clone(),
                root: root.to_owned(),
            })?,
        )?;
        fs::set_permissions(&pending, fs::Permissions::from_mode(0o640))?;
        fs::rename(pending, self.root.join("ready.json"))
    }

    fn published(&self) -> io::Result<Option<ManagedView>> {
        match read_bounded(&self.root.join("ready.json")) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn unpublish(&self) -> io::Result<()> {
        let Some(ownership) = self.ownership()?.filter(|record| record.publishing) else {
            return Ok(());
        };
        if self
            .published()?
            .is_some_and(|record| record.invocation == self.invocation)
        {
            fs::remove_file(self.root.join("ready.json"))?;
        }
        detach(&self.view, |current| {
            ownership.view.as_ref().map_or_else(
                || {
                    ownership
                        .source
                        .as_ref()
                        .is_some_and(|source| current.device == source.device)
                },
                |expected| expected == current,
            )
        })
    }

    pub(super) fn detach_source(&self) -> io::Result<()> {
        let Some(ownership) = self.ownership()? else {
            return Ok(());
        };
        detach(&self.source, |current| {
            ownership
                .source
                .as_ref()
                .is_none_or(|source| source == current)
        })
    }

    pub(super) fn retire(&self) -> io::Result<()> {
        if self.ownership()?.is_none() {
            return Ok(());
        }
        fs::remove_dir(&self.source)?;
        fs::remove_dir(&self.view)?;
        for name in ["ownership.pending", "ready.pending"] {
            match fs::remove_file(self.private.join(name)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        fs::remove_file(self.private.join("ownership.json"))?;
        fs::remove_dir(&self.private)
    }

    fn ownership(&self) -> io::Result<Option<Ownership>> {
        let parent = self
            .private
            .parent()
            .ok_or_else(|| io::Error::other("missing runtime parent"))?;
        for path in [parent, &self.private] {
            match check_directory(path, |mode| mode == 0o700) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        match read_bounded(&self.private.join("ownership.json")) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn record(&self, ownership: &Ownership) -> io::Result<()> {
        let pending = self.private.join("ownership.pending");
        fs::write(&pending, serde_json::to_vec(ownership)?)?;
        fs::rename(pending, self.private.join("ownership.json"))
    }
}

pub(super) fn mounted(path: &Path) -> io::Result<Option<Mount>> {
    mount_at(
        &String::from_utf8_lossy(&fs::read("/proc/self/mountinfo")?),
        path,
    )
}

fn detach(path: &Path, owns: impl FnOnce(&Mount) -> bool) -> io::Result<()> {
    if let Some(mount) = mounted(path)? {
        if !owns(&mount) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to detach a replaced mount",
            ));
        }
        umount2(path, MntFlags::MNT_DETACH).map_err(io::Error::other)?;
    }
    Ok(())
}

fn ensure_directory(path: &Path, mode: u32) -> io::Result<()> {
    match fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(mode))?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    check_directory(path, |actual| actual == mode)
}

fn check_directory(path: &Path, accepts_mode: impl FnOnce(u32) -> bool) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.uid() != 0 || !accepts_mode(meta.mode() & 0o7777) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe artifact runtime directory",
        ));
    }
    Ok(())
}
