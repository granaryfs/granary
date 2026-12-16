// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Hand the opened reader to its worker for blocking previews and runtime cleanup.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TryRecvError};

use granary_client::{
    BrowseError, ListingPage, Preview, PreviewPlan, PublishedRevision, RevisionInfo,
};
use granary_core::binstore::BinStore;
use granary_core::manifest::Name;
use granary_core::rootstore::RootStore;

pub(super) trait Revision: Send {
    fn info(&self) -> &RevisionInfo;
    fn list(&self, path: &[Name], from: u64, count: usize) -> Result<ListingPage, BrowseError>;
    fn plan_preview(&self, path: &[Name]) -> Result<PreviewPlan, BrowseError>;
    fn preview(&mut self, path: &[Name], cancel: &AtomicBool) -> Result<Preview, BrowseError>;
}

impl<R: RootStore + BinStore> Revision for PublishedRevision<R> {
    fn info(&self) -> &RevisionInfo {
        self.info()
    }

    fn list(&self, path: &[Name], from: u64, count: usize) -> Result<ListingPage, BrowseError> {
        self.list(path, from, count)
    }

    fn plan_preview(&self, path: &[Name]) -> Result<PreviewPlan, BrowseError> {
        self.plan_preview(path)
    }

    fn preview(&mut self, path: &[Name], cancel: &AtomicBool) -> Result<Preview, BrowseError> {
        self.preview(path, cancel)
    }
}

type Reader = Box<dyn Revision>;
type Finished = (Reader, Result<Preview, BrowseError>);

const READER_STOPPED: &str = "The revision reader has stopped.";

pub(super) struct Opened {
    pub(super) info: RevisionInfo,
    reader: Option<Reader>,
    work: Sender<Work>,
}

pub(super) enum Work {
    Preview {
        reader: Reader,
        path: Vec<Name>,
        cancel: Arc<AtomicBool>,
        reply: SyncSender<Finished>,
    },
    Close {
        _reader: Reader,
    },
}

impl Opened {
    pub(super) fn new(reader: Reader) -> (Self, Receiver<Work>) {
        let (work, requests) = mpsc::channel();
        let opened = Self {
            info: reader.info().clone(),
            reader: Some(reader),
            work,
        };
        (opened, requests)
    }

    pub(super) fn reader(&self) -> Result<&dyn Revision, &'static str> {
        self.reader.as_deref().ok_or(READER_STOPPED)
    }

    pub(super) fn start(&mut self, path: Vec<Name>) -> Result<Reading, &'static str> {
        let reader = self.reader.take().ok_or("The revision reader is busy.")?;
        let cancel = Arc::new(AtomicBool::new(false));
        // An unread reply keeps its reader on the worker, including when the
        // terminal closes the preview while a grain is still being read.
        let (reply, result) = mpsc::sync_channel(0);
        if let Err(mpsc::SendError(Work::Preview { reader, .. })) = self.work.send(Work::Preview {
            reader,
            path,
            cancel: Arc::clone(&cancel),
            reply,
        }) {
            self.reader = Some(reader);
            return Err(READER_STOPPED);
        }
        Ok(Reading { cancel, result })
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        if let Some(reader) = self.reader.take() {
            let _ = self.work.send(Work::Close { _reader: reader });
        }
    }
}

impl Work {
    pub(super) fn serve(requests: Receiver<Self>) {
        for request in requests {
            let Self::Preview {
                mut reader,
                path,
                cancel,
                reply,
            } = request
            else {
                break;
            };
            let result = reader.preview(&path, &cancel);
            let _ = reply.send((reader, result));
        }
    }
}

pub(super) struct Reading {
    cancel: Arc<AtomicBool>,
    result: Receiver<Finished>,
}

impl Reading {
    pub(super) fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    pub(super) fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    pub(super) fn take_reply(&self, opened: &mut Opened) -> Option<Result<Preview, BrowseError>> {
        match self.result.try_recv() {
            Ok((reader, result)) => {
                opened.reader = Some(reader);
                Some(result)
            }
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err(BrowseError::Grain(
                "the revision reader ended without a result".to_owned(),
            ))),
        }
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(test)]
mod tests;
