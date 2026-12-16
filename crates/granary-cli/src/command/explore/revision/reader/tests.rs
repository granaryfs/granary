// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use std::thread::{self, ThreadId};
use std::time::Duration;

use granary_core::hash::GrainId;
use granary_core::root::{Timestamp, VolumeName};

use super::*;

const WAIT: Duration = Duration::from_secs(5);

impl Reading {
    pub(in crate::command::explore::revision) fn hold_reply(&mut self) -> impl FnOnce() + use<> {
        let (send, receive) = mpsc::sync_channel(1);
        let result = std::mem::replace(&mut self.result, receive);
        move || {
            let finished = result.recv_timeout(WAIT).unwrap();
            assert!(send.send(finished).is_ok());
        }
    }
}

struct EmptyRevision {
    info: RevisionInfo,
    dropped: Option<Sender<ThreadId>>,
    previewed: Option<Sender<()>>,
}

impl Drop for EmptyRevision {
    fn drop(&mut self) {
        if let Some(dropped) = &self.dropped {
            let _ = dropped.send(thread::current().id());
        }
    }
}

impl Revision for EmptyRevision {
    fn info(&self) -> &RevisionInfo {
        &self.info
    }

    fn list(&self, _: &[Name], _: u64, _: usize) -> Result<ListingPage, BrowseError> {
        Ok(ListingPage {
            entries: Vec::new(),
            next: None,
        })
    }

    fn plan_preview(&self, _: &[Name]) -> Result<PreviewPlan, BrowseError> {
        unreachable!("these tests exercise the reader handoff")
    }

    fn preview(&mut self, _: &[Name], _: &AtomicBool) -> Result<Preview, BrowseError> {
        self.previewed.take().unwrap().send(()).unwrap();
        Ok(Preview {
            bytes: Vec::new(),
            file_size: 0,
        })
    }
}

fn opened(
    dropped: Option<Sender<ThreadId>>,
    previewed: Option<Sender<()>>,
) -> (Opened, Receiver<Work>) {
    Opened::new(Box::new(EmptyRevision {
        info: RevisionInfo {
            volume: VolumeName::new("photos".to_owned()).unwrap(),
            seq: 1,
            root_id: GrainId::of(b"root"),
            manifest_root: GrainId::of(b"manifest"),
            published: Timestamp { secs: 1, nanos: 0 },
            signature_checked: false,
        },
        dropped,
        previewed,
    }))
}

#[test]
fn a_failed_work_send_leaves_the_reader_available_for_listing() {
    let (mut opened, work) = opened(None, None);
    drop(work);
    assert!(matches!(opened.start(Vec::new()), Err(READER_STOPPED)));
    assert!(
        opened
            .reader()
            .unwrap()
            .list(&[], 2, 1)
            .unwrap()
            .entries
            .is_empty()
    );
}

#[test]
fn a_dropped_preview_work_item_reports_a_stopped_reader() {
    let (mut opened, work) = opened(None, None);
    let reading = opened.start(Vec::new()).unwrap();
    assert!(reading.take_reply(&mut opened).is_none());
    drop(work.try_recv().unwrap());
    assert!(matches!(
        reading.take_reply(&mut opened),
        Some(Err(BrowseError::Grain(message)))
            if message == "the revision reader ended without a result"
    ));
    assert!(matches!(opened.reader(), Err(READER_STOPPED)));
}

#[test]
fn a_closed_revision_returns_its_idle_reader_to_the_worker() {
    let (dropped, drop_thread) = mpsc::channel();
    let (opened, work) = opened(Some(dropped), None);
    drop(opened);
    let worker = thread::spawn(move || Work::serve(work));
    assert_reader_dropped_on_worker(worker, &drop_thread);
}

#[test]
fn an_abandoned_preview_drops_its_reader_on_the_worker() {
    let (dropped, drop_thread) = mpsc::channel();
    let (previewed, preview_finished) = mpsc::channel();
    let (mut opened, work) = opened(Some(dropped), Some(previewed));
    let reading = opened.start(Vec::new()).unwrap();
    drop(opened);

    let (served, worker_finished) = mpsc::channel();
    let worker = thread::spawn(move || {
        Work::serve(work);
        let _ = served.send(());
    });
    preview_finished.recv_timeout(WAIT).unwrap();
    // Give a buffered reply the chance to outlive the worker before closing
    // the view. A rendezvous keeps the worker in send until the view closes.
    let _ = worker_finished.recv_timeout(Duration::from_secs(1));
    drop(reading);
    assert_reader_dropped_on_worker(worker, &drop_thread);
}

#[track_caller]
fn assert_reader_dropped_on_worker(
    worker: thread::JoinHandle<()>,
    drop_thread: &Receiver<ThreadId>,
) {
    let worker_id = worker.thread().id();
    worker.join().unwrap();
    assert_eq!(drop_thread.try_recv(), Ok(worker_id));
}
