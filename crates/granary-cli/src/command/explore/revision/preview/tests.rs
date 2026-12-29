// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Drive revision frames and keys with a checked reader and a controllable grain source.

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::io;
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender};
use std::time::Duration;

use granary_client::RootVerifier;
use granary_core::binfmt;
use granary_core::binmap::find_entry;
use granary_core::binstore::BinStore;
use granary_core::hash::{DIGEST_LEN, GrainId};
use granary_core::manifest::{
    self, DirEntry, EntryKind, FileGrains, GrainRef, Name, SymlinkTarget,
};
use granary_core::root::{RootDoc, Timestamp, VolumeName};
use granary_core::rootstore::{HintRead, HintToken, RootStore, RootStoreError};
use granary_core::sheaf::{self, SheafDoc, SheafOp};
use granary_core::testkit::{SingleBinMap, fill};
use granary_core::thresh::CHUNKER_SPEC;
use granary_store::{
    crypto::SigningKey,
    testkit::{pack_grain, sign_root},
};
use tokio::sync::Notify;

use crate::tests::pause;

use super::super::{
    Appearance, Escape, EscapeAction, Event, Folder, Frame, Key, Opened, Opener, PublishedRevision,
    Size, Target, Terminal, View, Work, drive_view, mpsc, thread, tty,
};
use super::State;
use tty::Drawn;

const LIMIT: usize = 4 * 1024 * 1024;
const BYTE_SEED: u64 = 0x9e37_79b9;
const SIZE: Size = Size {
    cols: 100,
    rows: 24,
};
const WAIT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(1);

struct Remote {
    meta: BTreeMap<GrainId, Vec<u8>>,
    root: Vec<u8>,
    bin: Vec<u8>,
    digest: [u8; DIGEST_LEN],
    manifest_offsets: BTreeSet<u64>,
    first: u64,
    requests: Sender<u64>,
    release: Arc<Notify>,
    transfer: usize,
}

fn meta(objects: &mut BTreeMap<GrainId, Vec<u8>>, bytes: Vec<u8>) -> GrainId {
    let id = GrainId::of(&bytes);
    objects.insert(id, bytes);
    id
}

impl Remote {
    fn new(
        folder: Option<&str>,
        name: &str,
        contents: &[&[u8]],
        wrong: Option<&[u8]>,
        with_neighbors: bool,
        requests: Sender<u64>,
        release: Arc<Notify>,
    ) -> Self {
        let refs: Vec<_> = contents
            .iter()
            .map(|bytes| GrainRef {
                id: GrainId::of(bytes),
                unpacked_len: u32::try_from(bytes.len()).unwrap(),
            })
            .collect();
        let first_file_grain = refs[0].id;
        let mut entries = vec![DirEntry {
            name: Name::new(name.as_bytes().to_vec()).unwrap(),
            kind: EntryKind::File {
                exec: false,
                size: refs.iter().map(|grain| u64::from(grain.unpacked_len)).sum(),
                grains: FileGrains::Inline(refs),
            },
        }];
        if with_neighbors {
            entries.push(DirEntry {
                name: Name::new(b"jump".to_vec()).unwrap(),
                kind: EntryKind::Symlink {
                    target: SymlinkTarget::new(b"bad\x1b[31m".to_vec()).unwrap(),
                },
            });
        }
        if with_neighbors && folder.is_some() {
            entries.insert(
                0,
                DirEntry {
                    name: Name::new(b"ahead".to_vec()).unwrap(),
                    kind: EntryKind::File {
                        exec: false,
                        size: 0,
                        grains: FileGrains::Inline(Vec::new()),
                    },
                },
            );
        }
        let mut dir = manifest::build_dir(&entries).unwrap();
        if let Some(folder) = folder {
            let root = manifest::build_dir(&[DirEntry {
                name: Name::new(folder.as_bytes().to_vec()).unwrap(),
                kind: EntryKind::Dir { child: dir.root },
            }])
            .unwrap();
            dir.nodes.extend(root.nodes);
            dir.root = root.root;
        }
        let mut frames: Vec<_> = contents.iter().map(|bytes| pack_grain(bytes)).collect();
        if let Some(wrong) = wrong {
            frames[0].frame = pack_grain(wrong).frame;
        }
        let transfer = frames.iter().map(|grain| grain.frame.len()).sum();
        frames.extend(dir.nodes.iter().map(|(_, bytes)| pack_grain(bytes)));
        let bin = binfmt::encode_bin(&frames).unwrap();
        let map = SingleBinMap::new(&bin);
        let manifest_offsets = dir
            .nodes
            .iter()
            .map(|(id, _)| find_entry(&map.entries, id).unwrap().offset)
            .collect();
        let first = find_entry(&map.entries, &first_file_grain).unwrap().offset;
        let mut objects = BTreeMap::from(map.objects);
        let timestamp = Timestamp { secs: 1, nanos: 0 };
        let sheaf_head = meta(
            &mut objects,
            sheaf::encode_sheaf(&SheafDoc {
                parent: None,
                manifest_root: dir.root,
                timestamp,
                ops: vec![SheafOp::PublishTree],
            })
            .unwrap(),
        );
        let root = signed_root(dir.root, map.index, sheaf_head, timestamp);
        Self {
            meta: objects,
            root,
            bin,
            digest: map.digest,
            manifest_offsets,
            first,
            requests,
            release,
            transfer,
        }
    }
}

fn signed_root(
    manifest_root: GrainId,
    binmap_index: GrainId,
    sheaf_head: GrainId,
    timestamp: Timestamp,
) -> Vec<u8> {
    let doc = RootDoc {
        volume: VolumeName::new("photos".to_owned()).unwrap(),
        seq: 1,
        parent: None,
        writer_uuid: *b"preview-fixture!",
        epoch: 1,
        timestamp,
        chunker_spec: CHUNKER_SPEC.to_string(),
        manifest_root,
        binmap_index,
        sheaf_head,
        sigs: Vec::new(),
    };
    let key = SigningKey::from_seed(&[38; 32]).unwrap();
    sign_root(doc, &key)
}

impl RootStore for Remote {
    async fn put_root(&self, _: &str, _: u64, _: Vec<u8>) -> Result<(), RootStoreError> {
        unreachable!("preview never writes a root")
    }

    async fn get_root(&self, volume: &str, seq: u64) -> Result<Option<Vec<u8>>, RootStoreError> {
        assert_eq!((volume, seq), ("photos", 1));
        Ok(Some(self.root.clone()))
    }

    async fn read_hint(&self, _: &str, _: Option<&HintToken>) -> Result<HintRead, RootStoreError> {
        unreachable!("preview never reads a hint")
    }

    async fn write_hint(&self, _: &str, _: u64) -> Result<(), RootStoreError> {
        unreachable!("preview never writes a hint")
    }

    async fn max_seq(&self, _: &str) -> Result<Option<u64>, RootStoreError> {
        unreachable!("preview never discovers a sequence")
    }

    async fn max_seq_above(&self, _: &str, _: u64) -> Result<Option<u64>, RootStoreError> {
        unreachable!("preview never discovers a sequence")
    }
}

impl BinStore for Remote {
    async fn put_bin(&self, _: &[u8; DIGEST_LEN], _: Vec<u8>) -> Result<bool, RootStoreError> {
        unreachable!("preview never writes a bin")
    }

    async fn put_meta(&self, _: &str, _: &GrainId, _: Vec<u8>) -> Result<bool, RootStoreError> {
        unreachable!("preview never writes metadata")
    }

    async fn get_meta(&self, volume: &str, id: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        assert_eq!(volume, "photos");
        Ok(self.meta[id].clone())
    }

    async fn get_bin_range(
        &self,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, RootStoreError> {
        assert_eq!(*digest, self.digest);
        if !self.manifest_offsets.contains(&offset) {
            let _ = self.requests.send(offset);
        }
        if offset == self.first {
            tokio::time::timeout(WAIT, self.release.notified())
                .await
                .unwrap();
        }
        let start = usize::try_from(offset).unwrap();
        let end = start + usize::try_from(len).unwrap();
        Ok(self.bin[start..end].to_vec())
    }
}

struct Console {
    view: View,
    target: Target,
    opener: Opener,
    requests: Receiver<u64>,
    release: Arc<Notify>,
    transfer: usize,
}

impl Console {
    fn new(name: &str, contents: &[&[u8]], wrong: Option<&[u8]>) -> Self {
        Self::with_folder(None, name, contents, wrong, true)
    }

    #[track_caller]
    fn above_limit(name: &str) -> Self {
        let bytes = fill(BYTE_SEED, LIMIT);
        let console = Self::new(name, &[&bytes], None);
        assert!(console.transfer > LIMIT);
        console
    }

    fn nested(contents: &[&[u8]]) -> Self {
        Self::nested_file("file", contents, true)
    }

    fn nested_file(name: &str, contents: &[&[u8]], with_neighbors: bool) -> Self {
        let mut console = Self::with_folder(Some("nested"), name, contents, None, with_neighbors);
        console.press(Key::Enter);
        assert!(console.frame().contains("Folder  nested/"));
        if with_neighbors {
            console.press(Key::Down);
        }
        console
    }

    fn with_folder(
        folder: Option<&str>,
        name: &str,
        contents: &[&[u8]],
        wrong: Option<&[u8]>,
        with_neighbors: bool,
    ) -> Self {
        let (sender, requests) = mpsc::channel();
        let release = Arc::new(Notify::new());
        let remote = Remote::new(
            folder,
            name,
            contents,
            wrong,
            with_neighbors,
            sender,
            Arc::clone(&release),
        );
        let transfer = remote.transfer;
        let target = Target {
            volume: VolumeName::new("photos".to_owned()).unwrap(),
            endpoint: String::new(),
            pins: Vec::new(),
            verifier: RootVerifier::unverified(),
        };
        let revision =
            PublishedRevision::open(remote, target.volume.clone(), 1, &target.verifier).unwrap();
        let (handle, work) = Opened::new(Box::new(revision));
        let view = View::Folder(Box::new(Folder::new(handle)));
        let opener = Opener {
            worker: Some(thread::spawn(move || Work::serve(work))),
            result: None,
        };
        Self {
            view,
            target,
            opener,
            requests,
            release,
            transfer,
        }
    }

    fn press(&mut self, key: Key) {
        if key == Key::Escape {
            assert!(self.view.parent());
        } else {
            self.view.key(key, SIZE, &self.target, &mut self.opener);
        }
    }

    fn frame(&self) -> String {
        self.view.frame(SIZE, &self.target).rendered()
    }

    fn apply_reply(&mut self) {
        if let Some(reply) = self.view.take_reply(&mut self.opener) {
            self.view.apply_reply(reply);
        }
    }

    #[track_caller]
    fn assert_unshown_plan(&self) {
        assert!(
            matches!(
                self.view.preview().map(|preview| &preview.state),
                Some(State::Planned { shown: false, .. })
            ),
            "Enter must leave the preview planned and awaiting a visible prompt"
        );
    }

    #[track_caller]
    fn plan(&mut self) -> String {
        assert!(self.frame().contains("Root folder"));
        self.show_plan('p')
    }

    #[track_caller]
    fn show_plan(&mut self, key: char) -> String {
        assert_eq!(self.requests.try_recv(), Err(mpsc::TryRecvError::Empty));
        self.press(Key::Character(key));
        let frame = self.frame();
        assert!(
            frame.contains(&format!("Download: {} B", self.transfer)),
            "the preview plan must be shown after P, got {frame:?}"
        );
        assert!(frame.contains("History: not checked"));
        assert!(frame.contains("Integrity only. Signature not checked."));
        assert!(!self.view.waiting(), "P started a download before paint");
        assert_eq!(self.requests.try_recv(), Err(mpsc::TryRecvError::Empty));
        if self.view.preview_frame_drawn(&Drawn::Ready) {
            self.paint_download();
        }
        frame
    }

    #[track_caller]
    fn paint_download(&mut self) {
        assert!(self.frame().contains("Downloading preview"));
        assert!(!self.view.preview_frame_drawn(&Drawn::Ready));
    }

    #[track_caller]
    fn expect_request(&self) {
        expect_request(&self.requests);
    }

    #[track_caller]
    fn wait_for(&mut self, text: &str) -> String {
        for _ in 0..WAIT.as_millis() / POLL_INTERVAL.as_millis() {
            self.apply_reply();
            let frame = self.frame();
            if frame.contains(text) {
                return frame;
            }
            pause(POLL_INTERVAL);
        }
        self.apply_reply();
        let frame = self.frame();
        assert!(frame.contains(text), "missing {text:?} in {frame:?}");
        frame
    }

    fn close(&mut self) {
        self.view = View::Choose(super::super::Sequence::new(None));
        self.release.notify_one();
        if let Some(worker) = self.opener.worker.take() {
            let _ = worker.join();
        }
    }

    #[track_caller]
    fn assert_no_more_requests(&mut self) {
        self.close();
        assert_eq!(
            self.requests.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        );
    }
}

#[track_caller]
fn expect_request(requests: &Receiver<u64>) {
    requests.recv_timeout(WAIT).unwrap();
}

impl Drop for Console {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Clone, Copy)]
enum Paint {
    Fit,
    Unchanged,
    Interrupted,
    InterruptedAfterText,
    InterruptedWithPendingEnd(&'static str),
    Oversized,
}

enum Step {
    Draw(&'static str, Paint),
    Event(Event, bool),
    CheckEscape(Escape),
    Resize(Size),
    WaitForGrain,
    ReleaseGrain,
}

struct Script<'a> {
    steps: VecDeque<Step>,
    size: Size,
    output: tty::TestOutput,
    requests: &'a Receiver<u64>,
    release: &'a Notify,
    idle_polls: u128,
}

impl Terminal for Script<'_> {
    fn size(&self) -> io::Result<Size> {
        Ok(self.size)
    }

    fn escape_action(&self) -> Escape {
        self.output.escape_action()
    }

    fn draw(&mut self, frame: Frame, appearance: Appearance) -> io::Result<Drawn> {
        let rendered = frame.rendered();
        let Some(Step::Draw(expected, paint)) = self.steps.pop_front() else {
            panic!("unexpected redraw before the next input: {rendered:?}");
        };
        assert!(
            rendered.contains(expected),
            "wanted {expected:?} in {rendered:?}"
        );
        let size = match paint {
            Paint::Oversized => Size {
                rows: self.size.rows - 1,
                ..self.size
            },
            _ => self.size,
        };
        self.output.bytes.clear();
        let interrupt_after = match paint {
            Paint::Interrupted => Some("\x1b"),
            Paint::InterruptedAfterText => Some(expected),
            Paint::InterruptedWithPendingEnd(cut) => {
                self.output.stall_frame_end();
                Some(cut)
            }
            _ => None,
        };
        let painted = self.output.draw(frame, size, appearance, interrupt_after)?;
        assert_eq!(painted, matches!(paint, Paint::Fit | Paint::Unchanged));
        if matches!(paint, Paint::Unchanged) {
            assert!(
                self.output.bytes.is_empty(),
                "an unchanged frame sent bytes"
            );
        } else if painted {
            let output = String::from_utf8_lossy(&self.output.bytes);
            assert!(
                output.contains(expected),
                "terminal did not receive {expected:?}: {output:?}"
            );
            assert!(output.ends_with("\x1b[?2026l"), "{output:?}");
        }
        Ok(if painted {
            Drawn::Ready
        } else {
            Drawn::Incomplete
        })
    }

    fn event(&mut self, waiting: bool) -> io::Result<Event> {
        if let Some(Step::CheckEscape(expected)) = self.steps.front() {
            assert_eq!(self.escape_action(), *expected);
            self.steps.pop_front();
        }
        if matches!(self.steps.front(), Some(Step::WaitForGrain)) {
            assert!(waiting, "the preview did not start a read");
            self.steps.pop_front();
            self.requests.recv_timeout(WAIT).unwrap();
        }
        if matches!(self.steps.front(), Some(Step::ReleaseGrain)) {
            self.steps.pop_front();
            self.release.notify_one();
        }
        if matches!(self.steps.front(), Some(Step::Draw(..))) {
            assert!(waiting, "the loop stopped polling for the next frame");
            self.idle_polls += 1;
            assert!(self.idle_polls < WAIT.as_millis() / POLL_INTERVAL.as_millis());
            pause(POLL_INTERVAL);
            return Ok(Event::Idle);
        }
        match self.steps.pop_front() {
            Some(Step::Event(event, expected_waiting)) => {
                assert_eq!(waiting, expected_waiting, "preview read state at input");
                Ok(event)
            }
            Some(Step::Resize(size)) => {
                self.size = size;
                Ok(Event::Resize)
            }
            _ => panic!("the loop requested unexpected input"),
        }
    }

    fn suspend(&mut self) -> io::Result<()> {
        panic!("unexpected suspend")
    }

    fn pending_event(&mut self) -> io::Result<Event> {
        Ok(Event::Idle)
    }
}

fn drive_console(
    terminal: &mut impl Terminal,
    target: &Target,
    opener: &mut Opener,
    view: &mut View,
) -> Option<ExitCode> {
    drive_view(terminal, Appearance::Plain, target, opener, view).unwrap()
}

impl Console {
    fn drive_terminal(&mut self, terminal: &mut impl Terminal) -> Option<ExitCode> {
        drive_console(terminal, &self.target, &mut self.opener, &mut self.view)
    }

    #[track_caller]
    fn drive_to_download(&mut self, session: &mut tty::Session<'_>, start: DownloadStart) {
        let mut terminal = GatedTerminal {
            session,
            gate: PtyGate::Download {
                requests: &self.requests,
                start,
            },
            events: 0,
        };
        assert_eq!(
            drive_console(
                &mut terminal,
                &self.target,
                &mut self.opener,
                &mut self.view
            ),
            Some(ExitCode::SUCCESS)
        );
        assert!(matches!(terminal.gate, PtyGate::DownloadAnnounced));
    }

    #[track_caller]
    fn drive(&mut self, steps: impl Into<VecDeque<Step>>) {
        self.drive_script(steps, Some(ExitCode::SUCCESS));
    }

    #[track_caller]
    fn drive_script(&mut self, steps: impl Into<VecDeque<Step>>, expected_exit: Option<ExitCode>) {
        let mut terminal = Script {
            steps: steps.into(),
            size: SIZE,
            output: tty::TestOutput::default(),
            requests: &self.requests,
            release: &self.release,
            idle_polls: 0,
        };
        let exit = drive_console(
            &mut terminal,
            &self.target,
            &mut self.opener,
            &mut self.view,
        );
        assert!(
            terminal.steps.is_empty(),
            "the loop exited before the last frame"
        );
        assert_eq!(exit, expected_exit);
    }
}

fn check_plan_delivery(rejected: Paint) {
    let mut console = Console::new("file", &[b"Small text"], None);
    console.drive([
        Step::Draw("Root folder", Paint::Fit),
        Step::Event(Event::Key(Key::Character('p')), false),
        Step::Draw("Preview: 10 of 10 B", rejected),
        Step::Event(Event::Key(Key::Tab), false),
        Step::Draw("Preview: 10 of 10 B", Paint::Fit),
        Step::Draw("Downloading preview", Paint::Fit),
        Step::WaitForGrain,
        Step::ReleaseGrain,
        Step::Draw("Small text", Paint::Fit),
        Step::Event(Event::Eof, false),
    ]);
}

#[test]
fn interrupted_plan_defers_reading_until_a_complete_frame() {
    check_plan_delivery(Paint::Interrupted);
}

#[test]
fn oversized_plan_defers_reading_until_a_fitting_frame() {
    // The draw-time terminal sample can be shorter than the view's size.
    check_plan_delivery(Paint::Oversized);
}

#[test]
fn escape_backs_out_before_the_automatic_download_frame_commits() {
    let mut console = Console::new("file", &[b"Small text"], None);
    console.press(Key::Character('p'));
    console.drive([
        Step::Draw("Preview: 10 of 10 B", Paint::Fit),
        Step::Draw("Downloading preview", Paint::Interrupted),
        Step::Event(Event::Key(Key::Escape), false),
        Step::Draw("Root folder", Paint::Fit),
        Step::Event(Event::Eof, false),
    ]);
    assert!(console.view.preview().is_none());
    let folder = console.frame();
    assert!(
        folder.contains("Structure checked. File contents unread."),
        "dismissing a plan before dispatch must preserve the unread disclosure"
    );
    assert!(
        !folder.contains("Preview cancelled"),
        "Esc Back must restore the folder without a cancellation notice: {folder:?}"
    );
    assert_eq!(console.requests.try_recv(), Err(mpsc::TryRecvError::Empty));
}

#[test]
fn escape_dismisses_the_first_partial_plan_in_a_nested_folder() {
    let mut console = Console::nested(&[b"Small text"]);
    console.drive([
        Step::Draw("Esc Parent", Paint::Fit),
        Step::Event(Event::Key(Key::Character('p')), false),
        Step::Draw(
            "Esc Back",
            Paint::InterruptedWithPendingEnd("Esc Back\x1b[K"),
        ),
        Step::CheckEscape(Escape::Conflicting {
            committed: Some(EscapeAction::Parent),
            delivered: Some(EscapeAction::Back),
        }),
        Step::Event(Event::Key(Key::Escape), false),
        Step::Draw("Esc Parent", Paint::Fit),
        Step::Event(Event::Eof, false),
    ]);
    assert!(console.view.preview().is_none());
    assert!(console.frame().contains("Folder  nested/"));
    console.assert_no_more_requests();
}

#[test]
fn escape_dismisses_a_pending_preview_with_back_and_cancel_footers() {
    let mut console = Console::new("file", &[b"Small text"], None);
    console.press(Key::Character('p'));
    console.drive([
        Step::Draw("Esc Back", Paint::Fit),
        Step::Draw("Esc Cancel", Paint::InterruptedWithPendingEnd("Esc Cancel")),
        Step::Event(Event::Key(Key::Escape), false),
        Step::Draw("Root folder", Paint::Fit),
        Step::Event(Event::Eof, false),
    ]);
    assert!(console.view.preview().is_none());
    console.assert_no_more_requests();
}

#[test]
fn session_draw_rejects_an_interrupted_plan() {
    run_plan_pty(
        "interrupted_plan_child",
        &[("\x1b[?2004h", PtyAction::Key("\t"))],
    );
}

#[test]
#[ignore = "run in a foreground terminal by the interrupted plan test"]
fn interrupted_plan_child() {
    check_session_plan_delivery(SIZE, true);
}

#[test]
fn session_draw_rejects_an_oversized_plan() {
    run_plan_pty("oversized_plan_child", &[]);
}

#[test]
#[ignore = "run in a foreground terminal by the oversized plan test"]
fn oversized_plan_child() {
    // The view can hold an older size than the terminal's draw-time sample.
    check_session_plan_delivery(
        Size {
            rows: SIZE.rows + 1,
            ..SIZE
        },
        false,
    );
}

fn check_session_plan_delivery(size: Size, interrupted: bool) {
    let mut console = Console::new("file", &[b"Small text"], None);
    console.press(Key::Character('p'));
    assert!(console.view.fits(size));
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    if interrupted {
        session.wait_for_read_and_write();
    }
    assert_eq!(
        session
            .draw(console.view.frame(size, &console.target), Appearance::Plain)
            .unwrap(),
        if interrupted {
            Drawn::Unstarted
        } else {
            Drawn::Incomplete
        },
        "Session::draw accepted an interrupted or oversized plan"
    );
    if interrupted {
        assert!(matches!(
            session.event(false).unwrap(),
            Event::Key(Key::Tab)
        ));
    }
    assert_eq!(
        session
            .draw(console.view.frame(SIZE, &console.target), Appearance::Plain)
            .unwrap(),
        Drawn::Ready
    );
}

#[test]
fn two_escapes_back_out_of_a_partial_plan_and_its_folder() {
    let mut console = Console::nested(&[b"Small text"]);
    console.press(Key::Character('p'));
    console.drive([
        Step::Draw("1 grain", Paint::InterruptedAfterText),
        Step::Event(Event::Key(Key::Escape), false),
        Step::Draw("Folder  nested/", Paint::Interrupted),
        Step::Event(Event::Key(Key::Escape), false),
        Step::Draw("Root folder", Paint::Fit),
        Step::Event(Event::Eof, false),
    ]);
}

#[test]
fn escape_can_navigate_after_repeatedly_interrupted_folder_redraws() {
    let mut console = Console::nested(&[b"Small text"]);
    console.press(Key::Character('p'));
    console.drive([
        Step::Draw("1 grain", Paint::InterruptedAfterText),
        Step::Event(Event::Key(Key::Escape), false),
        Step::Draw("Folder  nested/", Paint::Interrupted),
        Step::Event(Event::Key(Key::Tab), false),
        Step::Draw("Folder  nested/", Paint::Interrupted),
        Step::Event(Event::Key(Key::Escape), false),
        Step::Draw("Root folder", Paint::Fit),
        Step::Event(Event::Eof, false),
    ]);
}

#[test]
fn escape_to_parent_clears_the_childs_cancellation_notice() {
    let mut console = Console::nested(&[b"Content in flight"]);
    console.show_plan('p');
    console.expect_request();
    console.press(Key::Escape);
    console.release.notify_one();
    assert!(
        console
            .wait_for("Preview cancelled")
            .contains("Folder  nested/")
    );
    console.press(Key::Escape);
    let frame = console.frame();
    assert!(frame.contains("Root folder"));
    assert!(frame.contains("Enter Open"));
    assert!(!frame.contains("Preview cancelled"));
}

#[test]
fn escape_under_stale_cancel_stays_in_the_nested_folder() {
    let mut console = Console::nested(&[b"Content in flight"]);
    console.show_plan('p');
    console.expect_request();
    let mut output = tty::TestOutput::default();
    let frame = console.view.frame(SIZE, &console.target);
    assert!(output.draw(frame, SIZE, Appearance::Plain, None).unwrap());
    assert_eq!(
        output.escape_action(),
        Escape::Labelled(EscapeAction::Cancel)
    );
    assert!(console.view.escape(output.escape_action()));

    console.release.notify_one();
    assert!(
        console
            .wait_for("Preview cancelled")
            .contains("Folder  nested/")
    );
    let frame = console.view.frame(SIZE, &console.target);
    assert!(
        !output
            .draw(frame, SIZE, Appearance::Plain, Some("\x1b"))
            .unwrap()
    );
    assert_eq!(
        output.escape_action(),
        Escape::Labelled(EscapeAction::Cancel)
    );
    assert!(console.view.escape(output.escape_action()));
    assert!(
        console.frame().contains("Folder  nested/"),
        "Escape went to the parent folder"
    );

    let frame = console.view.frame(SIZE, &console.target);
    assert!(output.draw(frame, SIZE, Appearance::Plain, None).unwrap());
    assert_eq!(
        output.escape_action(),
        Escape::Labelled(EscapeAction::Parent)
    );
    assert!(console.view.escape(output.escape_action()));
    assert!(console.frame().contains("Root folder"));
}

#[test]
fn uppercase_p_previews_the_selected_nested_file() {
    let mut console = Console::nested(&[b"Only in the nested folder"]);
    assert!(console.frame().contains("> file"));
    console.show_plan('P');
    console.expect_request();
    console.release.notify_one();
    assert!(
        console
            .wait_for("Text preview")
            .contains("Only in the nested folder")
    );
}

#[test]
fn four_mib_starts_immediately_and_shows_only_the_prefix() {
    // The threshold measures the mapped frame, including its framing overhead.
    let mut bytes = fill(BYTE_SEED, LIMIT);
    let overhead = pack_grain(&bytes).frame.len() - bytes.len();
    bytes.truncate(LIMIT - overhead);
    let mut console = Console::new("file", &[&bytes], None);
    assert_eq!(console.transfer, LIMIT);
    assert!(!console.plan().contains("Enter Download"));
    console.expect_request();
    console.release.notify_one();
    assert!(console.wait_for("Binary preview").contains("65536 of "));
    // Scroll through the full preview to the last bytes of the checked prefix.
    for _ in 0..150 {
        console.press(Key::Right);
    }
    let frame = console.frame();
    assert!(
        frame.contains(concat!(
            "66 7f 7a f6 c2 e8 23 9d 18 92 d5 86 aa 84 38 63 \x1b[K",
            "\x1b[24;1HArrows Scroll/Page",
        )),
        "the final prefix byte must end the row above the footer: {frame:?}"
    );
}

#[test]
fn above_four_mib_requires_enter_after_the_plan() {
    let mut console = Console::above_limit("file");
    console.press(Key::Character('p'));
    console.press(Key::Enter);
    assert!(
        !console.view.waiting(),
        "Enter before paint started a download"
    );
    console.assert_unshown_plan();
    console.press(Key::Escape);
    assert!(console.plan().contains("Enter Download"));
    for key in [
        Key::Up,
        Key::Down,
        Key::Left,
        Key::Right,
        Key::Tab,
        Key::Backspace,
        Key::Clear,
        Key::Character('p'),
        Key::Character('P'),
        Key::Character(' '),
        Key::Paste {
            search: String::from("p"),
            path: Some(String::from("p")),
        },
    ] {
        console.press(key);
        assert!(
            !console.view.waiting(),
            "a non-Enter key started a download"
        );
        assert!(console.frame().contains("Enter Download"));
    }
    console.press(Key::Escape);
    assert!(console.frame().contains("Root folder"));
    assert_eq!(console.requests.try_recv(), Err(mpsc::TryRecvError::Empty));
    assert!(console.plan().contains("Enter Download"));
    console.press(Key::Enter);
    console.paint_download();
    console.expect_request();
    console.release.notify_one();
    console.wait_for("Binary preview");
}

enum PtyAction<'a> {
    Key(&'a str),
    Resize(u16),
    ResizeColumns(u16),
    Escape { footer: &'a str, count: usize },
    ExitAfterConflictingFooters,
}

const PTY_DRIVER: &str = concat!(
    include_str!("../../../../../tests/fixtures/explore_screen.py"),
    include_str!("../../../../../tests/fixtures/explore_preview_pty.py"),
);

#[test]
fn preview_pty_deadline_covers_reading_and_child_exit() {
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            include_str!("../../../../../tests/fixtures/explore_preview_pty_checks.py"),
            PTY_DRIVER,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_plan_pty(child: &str, actions: &[(&str, PtyAction<'_>)]) -> String {
    run_plan_pty_at_rows(child, SIZE.rows, actions)
}

fn run_plan_pty_at_rows(child: &str, rows: usize, actions: &[(&str, PtyAction<'_>)]) -> String {
    let output = plan_pty_command(child, rows, actions).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn run_download_pty(child: &str, rows: usize, mut actions: Vec<(&str, PtyAction<'_>)>) -> String {
    actions.push((GRAIN_REQUESTED, PtyAction::Key("\x04")));
    let output = run_plan_pty_at_rows(child, rows, &actions);
    let (before_request, _) = output.split_once(GRAIN_REQUESTED).unwrap();
    assert!(before_request.contains("Downloading preview"), "{output:?}");
    assert!(
        before_request.contains("Esc Cancel\x1b[K\x1b[?2026l"),
        "{output:?}"
    );
    output
}

fn plan_pty_command(child: &str, rows: usize, actions: &[(&str, PtyAction<'_>)]) -> Command {
    let (_, module) = module_path!().split_once("::").unwrap();
    let mut command = Command::new("python3");
    command
        .args(["-I", "-c", PTY_DRIVER])
        .arg(std::env::current_exe().unwrap())
        .arg(format!("{module}::{child}"))
        .arg(rows.to_string());
    for (ready, action) in actions {
        command.arg(ready);
        match action {
            PtyAction::Key(key) => command.args(["key", *key]),
            PtyAction::Resize(rows) => command.arg("resize").arg(rows.to_string()),
            PtyAction::ResizeColumns(cols) => command.arg("resize-columns").arg(cols.to_string()),
            PtyAction::Escape { footer, count } => {
                command.arg("escape").arg(format!("{footer}:{count}"))
            }
            PtyAction::ExitAfterConflictingFooters => {
                command.args(["exit-after-conflicting-footers", ""])
            }
        };
    }
    command
}

#[test]
fn enter_ready_with_the_last_plan_chunk_cannot_start_a_large_preview() {
    // Send Enter once the plan body has been delivered.
    let output = run_plan_pty(
        "early_enter_child",
        &[("\x1b[?2026l", PtyAction::Key("\r"))],
    );
    assert!(output.contains("Download: "), "{output:?}");
    assert!(!output.contains("Enter Download"), "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the early Enter test"]
fn early_enter_child() {
    let mut console = Console::above_limit("file");
    console.press(Key::Character('p'));
    assert!(console.frame().contains("Enter Download"));

    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    let frame = console.view.frame(SIZE, &console.target);
    session.draw_without_rows(
        console.view.frame(SIZE, &console.target),
        &frame,
        Appearance::Plain,
        &[SIZE.rows],
    );
    session.wait_for_read_and_write();
    let painted = draw_plan(&mut session, &mut console, frame);
    assert!(matches!(
        session.event(false).unwrap(),
        Event::Key(Key::Enter)
    ));
    console.press(Key::Enter);
    assert!(
        !console.view.waiting(),
        "early Enter authorized the download"
    );
    console.assert_unshown_plan();
    assert!(!painted);
    assert_eq!(console.requests.try_recv(), Err(mpsc::TryRecvError::Empty));
}

fn draw_plan(session: &mut tty::Session<'_>, console: &mut Console, frame: Frame) -> bool {
    let painted = session.draw(frame, Appearance::Plain).unwrap() == Drawn::Ready;
    if painted {
        console.view.preview_frame_drawn(&Drawn::Ready);
    }
    painted
}

const FINAL_PLAN_WRITE_READY: &str = "final plan write ready";

fn draw_plan_with_last_write_interrupt(
    session: &mut tty::Session<'_>,
    console: &mut Console,
    interrupt: tty::WriteInterrupt,
) -> bool {
    let frame = prepare_final_plan_write(session, console, interrupt);
    draw_plan(session, console, frame)
}

fn prepare_final_plan_write(
    session: &mut tty::Session<'_>,
    console: &mut Console,
    interrupt: tty::WriteInterrupt,
) -> Frame {
    console.press(Key::Character('p'));
    let frame = console.view.frame(SIZE, &console.target);
    // The final update contains the download line and the footer in one write.
    session.draw_without_rows(
        console.view.frame(SIZE, &console.target),
        &frame,
        Appearance::Plain,
        &[8, SIZE.rows],
    );
    session.interrupt_write(interrupt, |chunk| {
        let chunk = std::str::from_utf8(chunk).unwrap();
        assert!(chunk.contains("Download: "), "last chunk: {chunk:?}");
        assert!(chunk.contains("Esc Back"), "last chunk: {chunk:?}");
        eprintln!("{FINAL_PLAN_WRITE_READY}");
    });
    frame
}

#[test]
fn resize_during_the_last_plan_write_defers_a_small_preview() {
    run_plan_pty(
        "last_write_resize_child",
        &[(FINAL_PLAN_WRITE_READY, PtyAction::Resize(7))],
    );
}

#[test]
#[ignore = "run in a foreground terminal by the last-write resize test"]
fn last_write_resize_child() {
    let mut console = Console::new(&"f".repeat(75), &[b"Small text"], None);
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    let painted = draw_plan_with_last_write_interrupt(
        &mut session,
        &mut console,
        tty::WriteInterrupt::ResizeAtEnd,
    );
    if console.view.waiting() {
        console.expect_request();
        panic!("the stale fitting result started a grain request before the resize event");
    }
    assert_eq!(console.requests.try_recv(), Err(mpsc::TryRecvError::Empty));
    assert!(!painted);
    assert!(matches!(session.event(false).unwrap(), Event::Resize));
    let resized = session.size().unwrap();
    assert_eq!(resized.rows, 7);
    assert!(!console.view.fits(resized));
}

#[test]
fn enter_during_the_last_plan_write_cannot_start_a_large_preview() {
    let output = run_download_pty(
        "last_write_enter_child",
        SIZE.rows,
        vec![
            (FINAL_PLAN_WRITE_READY, PtyAction::Key("\r")),
            (CONFIRMATION_READY, PtyAction::Key("\r")),
        ],
    );
    let (before_confirmation, _) = output.split_once(CONFIRMATION_READY).unwrap();
    assert!(
        before_confirmation.contains(EARLY_ENTER_DRAINED),
        "{output:?}"
    );
}

#[test]
#[ignore = "run in a foreground terminal by the last-write Enter test"]
fn last_write_enter_child() {
    let mut console = Console::above_limit(&"f".repeat(75));
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    prepare_final_plan_write(&mut session, &mut console, tty::WriteInterrupt::KeyAtEnd);
    console.drive_to_download(&mut session, DownloadStart::Confirmation(Some(false)));
}

#[test]
fn f1_during_the_last_plan_write_allows_automatic_preview() {
    run_download_pty(
        "last_write_f1_small_child",
        SIZE.rows,
        vec![(FINAL_PLAN_WRITE_READY, PtyAction::Key("\x1bOP"))],
    );
}

#[test]
#[ignore = "run in a foreground terminal by the automatic F1 test"]
fn last_write_f1_small_child() {
    let mut console = Console::new(&"f".repeat(75), &[b"Small text"], None);
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    prepare_final_plan_write(&mut session, &mut console, tty::WriteInterrupt::KeyAtEnd);
    console.drive_to_download(&mut session, DownloadStart::Automatic);
}

const FINAL_DOWNLOAD_WRITE_READY: &str = "final download write ready";

#[test]
fn escape_during_the_last_download_write_does_not_dispatch_a_read() {
    check_input_at_download_commit("\x1b\x04", "Escape drained");
}

#[test]
fn ctrl_c_during_the_last_download_write_does_not_dispatch_a_read() {
    check_input_at_download_commit("\x03", "Ctrl-C drained");
}

#[track_caller]
fn check_input_at_download_commit(key: &str, drained: &str) {
    let output = run_plan_pty(
        "last_write_abort_download_child",
        &[(FINAL_DOWNLOAD_WRITE_READY, PtyAction::Key(key))],
    );
    assert!(output.contains(drained), "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the final download write tests"]
fn last_write_abort_download_child() {
    let mut console = Console::new("file", &[b"Small text"], None);
    console.press(Key::Character('p'));
    assert!(console.view.preview_frame_drawn(&Drawn::Ready));
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    let frame = console.view.frame(SIZE, &console.target);
    session.draw_without_rows(
        console.view.frame(SIZE, &console.target),
        &frame,
        Appearance::Plain,
        &[9, SIZE.rows],
    );
    session.interrupt_write(tty::WriteInterrupt::KeyAtEnd, |chunk| {
        assert!(chunk.ends_with(b"Esc Cancel\x1b[K\x1b[?2026l"));
        eprint!("{FINAL_DOWNLOAD_WRITE_READY}");
    });
    let mut terminal = GatedTerminal {
        session: &mut session,
        gate: PtyGate::DownloadCommit,
        events: 0,
    };
    let exit = console.drive_terminal(&mut terminal);
    assert!(
        !console.view.waiting(),
        "queued input must precede dispatch"
    );
    match exit {
        Some(ExitCode::SUCCESS) => {
            assert!(
                console.view.preview().is_none(),
                "Escape did not dismiss the plan"
            );
            eprintln!("Escape drained");
        }
        Some(code) if code == ExitCode::from(130) => eprintln!("Ctrl-C drained"),
        _ => panic!("expected Escape or Ctrl-C at download commit"),
    }
    assert_eq!(console.requests.try_recv(), Err(mpsc::TryRecvError::Empty));
}

const CONFIRMATION_READY: &str = "ready for a fresh confirmation";
const GRAIN_REQUESTED: &str = "preview grain requested";
const EARLY_ENTER_DRAINED: &str = "first Enter drained as pending input";
const PLAN_PAINTED: &str = "initial plan painted";
const RESIZE_SAMPLED: &str = "new terminal size sampled";
const DOWNLOAD_PAINTED: &str = "initial download painted";
const PENDING_PARENT_WRITE: &str = "last write of the parent footer";
const PARENT_PAINTED: &str = "folder frame completed with input pending";
const PARTIAL_PARENT_WRITE: &str = "first chunk ends after the parent footer";
const PARENT_FOOTER: &str = "Preview cancelled  Esc Parent\x1b[K";
const FRAME_END_READY: &str = "\x1b]2;ready to finish the pending frame\x07";
const STATUS_SETTLED: &str = "\x1b]2;Esc Status has settled\x07";
const CONFLICTING_FOOTERS: &str = "\x1b]2;conflicting Escape footers\x07";
const SPLIT_F1_START: &str = "send P and the first byte of F1";
const SPLIT_F1_CONTINUATION: &str = "first byte of F1 buffered after P";
const BATCH_READY: &str = "ready for a single input batch";

enum PtyGate<'a> {
    Download {
        requests: &'a Receiver<u64>,
        start: DownloadStart,
    },
    DownloadAnnounced,
    DownloadCommit,
    BatchedEscapes {
        after_first: &'static str,
    },
    Resize(usize),
    Suspend {
        resumed: bool,
    },
    Escape(&'a Notify),
    ReplyAfterIdle(Option<Box<dyn FnOnce() + 'a>>),
    Cancel {
        release: &'a Notify,
        paint: CancelPaint,
        handled: bool,
    },
}

enum DownloadStart {
    Automatic,
    SplitFunctionKey,
    Confirmation(Option<bool>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CancelPaint {
    Unstarted,
    Resize,
    FooterOnly { stall_end: bool },
    InputAndFrameEnd { during_retry: bool },
    Complete,
}

struct GatedTerminal<'a, 'b> {
    session: &'a mut tty::Session<'b>,
    gate: PtyGate<'a>,
    events: usize,
}

impl CancelPaint {
    fn prepare_draw(self, session: &tty::Session<'_>) {
        match self {
            Self::Complete => {
                session.interrupt_write(tty::WriteInterrupt::KeyAtEnd, |_| {
                    eprint!("{PENDING_PARENT_WRITE}");
                });
            }
            Self::FooterOnly { stall_end } => {
                tty::set_frame_end_delay(stall_end);
                session.interrupt_write(tty::WriteInterrupt::KeyAtFullChunk, |chunk| {
                    assert!(
                        chunk.ends_with(PARENT_FOOTER.as_bytes()),
                        "last bytes: {chunk:?}"
                    );
                    eprint!("{PARTIAL_PARENT_WRITE}");
                });
            }
            Self::InputAndFrameEnd { .. } => {
                tty::cut_frame_at(PARENT_FOOTER, true, true);
            }
            Self::Resize => {
                eprint!("{CANCELLATION_RETURNED}");
                tty::wait_for_resize();
            }
            Self::Unstarted => {
                eprint!("{CANCELLATION_RETURNED}");
                session.wait_for_read_and_write();
            }
        }
    }
}

impl GatedTerminal<'_, '_> {
    fn interrupt_frame_end_retry(&mut self) -> bool {
        let PtyGate::Cancel {
            paint,
            handled: true,
            ..
        } = &mut self.gate
        else {
            return false;
        };
        let CancelPaint::InputAndFrameEnd { during_retry } = *paint else {
            return false;
        };
        let ready = || eprint!("{FRAME_END_READY}");
        self.session.assert_frame_end_pending();
        if during_retry {
            tty::interrupt_next_frame_end_poll(ready);
        } else {
            ready();
            self.session.wait_for_read_and_write();
        }
        *paint = CancelPaint::FooterOnly { stall_end: true };
        true
    }
}

impl Terminal for GatedTerminal<'_, '_> {
    fn size(&self) -> io::Result<Size> {
        let size = self.session.size()?;
        if matches!(self.gate, PtyGate::Resize(rows) if rows == size.rows)
            || matches!(self.gate, PtyGate::Cancel { paint: CancelPaint::Resize, .. } if size.cols == SIZE.cols + 1)
        {
            // Queue the test key before the view can redraw at this size.
            eprint!("{RESIZE_SAMPLED}");
            self.session.wait_for_read_and_write();
        }
        Ok(size)
    }

    fn escape_action(&self) -> Escape {
        self.session.escape_action()
    }

    fn draw(&mut self, frame: Frame, appearance: Appearance) -> io::Result<Drawn> {
        if let PtyGate::BatchedEscapes { after_first } = self.gate {
            match self.events {
                1 => assert!(
                    frame.contains(after_first),
                    "the first key did not produce {after_first:?}"
                ),
                2 => assert!(
                    frame.contains("Root folder"),
                    "the first Escape kept the plan"
                ),
                _ => {}
            }
        }
        if matches!(
            self.gate,
            PtyGate::Cancel {
                paint: CancelPaint::Unstarted
                    | CancelPaint::Resize
                    | CancelPaint::FooterOnly { stall_end: true }
                    | CancelPaint::InputAndFrameEnd { .. },
                ..
            }
        ) {
            assert!(
                !frame.contains("Root folder"),
                "Escape went to the parent folder"
            );
        }
        if let PtyGate::Cancel { paint, handled, .. } = &mut self.gate
            && !*handled
            && self.events != 0
        {
            assert!(frame.contains("Preview cancelled"));
            *handled = true;
            paint.prepare_draw(self.session);
            let drawn = self.session.draw(frame, appearance)?;
            if *paint == CancelPaint::Complete {
                assert_eq!(drawn, Drawn::InputPending);
            }
            return Ok(drawn);
        }
        if matches!(self.gate, PtyGate::ReplyAfterIdle(_)) {
            assert!(
                !frame.contains("Text preview"),
                "a completed reply reached draw ahead of queued Escape"
            );
        }
        if matches!(
            self.gate,
            PtyGate::Download {
                start: DownloadStart::SplitFunctionKey,
                ..
            }
        ) && self.events == 1
        {
            assert!(
                !frame.contains("Root folder"),
                "the original preview was dismissed"
            );
            // Complete the split sequence inside the decoder's Escape window.
            let drawn = tty::at_terminal_time(Duration::from_millis(1), || {
                self.session.draw(frame, appearance)
            })?;
            assert_eq!(drawn, Drawn::Ready, "F1 interrupted the original preview");
            return Ok(drawn);
        }
        let drawn = self.session.draw(frame, appearance)?;
        if self.events == 0 {
            match self.gate {
                PtyGate::DownloadCommit => {
                    assert_eq!(drawn, Drawn::InputPending);
                    assert_eq!(
                        self.session.escape_action(),
                        Escape::Labelled(EscapeAction::Cancel)
                    );
                }
                PtyGate::Download {
                    start: DownloadStart::Automatic | DownloadStart::Confirmation(_),
                    ..
                } => {}
                _ => assert_eq!(drawn, Drawn::Ready, "the initial preview did not paint"),
            }
        }
        Ok(drawn)
    }

    fn event(&mut self, waiting: bool) -> io::Result<Event> {
        let events = self.events;
        self.events += 1;
        match (&mut self.gate, events) {
            (
                PtyGate::Download {
                    requests,
                    start: DownloadStart::Confirmation(pending_enter),
                },
                0,
            ) => {
                assert_ne!(
                    *pending_enter,
                    Some(false),
                    "the first Enter bypassed pending_event"
                );
                assert!(!waiting, "a download started before fresh Enter");
                assert_eq!(requests.try_recv(), Err(mpsc::TryRecvError::Empty));
                eprint!("{CONFIRMATION_READY}");
            }
            (
                PtyGate::Download {
                    start: DownloadStart::SplitFunctionKey,
                    ..
                },
                0,
            ) => {
                eprint!("{SPLIT_F1_START}");
                let event = tty::at_terminal_time(Duration::ZERO, || self.session.event(waiting))?;
                assert!(matches!(event, Event::Key(Key::Character('P'))));
                self.session.assert_lone_escape();
                eprint!("{SPLIT_F1_CONTINUATION}");
                self.session.wait_for_read_and_write();
                return Ok(event);
            }
            (PtyGate::BatchedEscapes { .. }, 0) => eprint!("{BATCH_READY}"),
            // The PTY marker must leave the footer on its painted row.
            (PtyGate::Resize(_) | PtyGate::Suspend { .. }, 0) => eprint!("{PLAN_PAINTED}"),
            (PtyGate::Escape(release), 0) => {
                assert!(waiting);
                eprint!("{DOWNLOAD_PAINTED}");
                self.session.wait_for_read_and_write();
                release.notify_one();
                let event = self.session.event(waiting)?;
                assert!(
                    matches!(event, Event::Key(Key::Escape)),
                    "the download loop could poll its result before decoding Escape"
                );
                return Ok(event);
            }
            (PtyGate::ReplyAfterIdle(reply), 0) => {
                assert!(waiting);
                let event = self.session.event(waiting)?;
                assert!(matches!(event, Event::Idle));
                eprint!("{DOWNLOAD_IDLE}");
                self.session.wait_for_read_and_write();
                reply.take().unwrap()();
                return Ok(event);
            }
            (PtyGate::Cancel { release, .. }, 0) => release.notify_one(),
            _ => {}
        }
        if waiting && let PtyGate::Download { requests, .. } = self.gate {
            // EOF can suppress dispatch while the final frame is being written.
            expect_request(requests);
            self.gate = PtyGate::DownloadAnnounced;
            eprint!("{GRAIN_REQUESTED}");
        }
        let input_and_frame_end = self.interrupt_frame_end_retry();
        let event = self.session.event(waiting)?;
        if input_and_frame_end {
            assert!(
                matches!(event, Event::Key(Key::Escape)),
                "the pending frame won the poll ahead of Escape"
            );
        }
        if matches!(event, Event::Key(Key::Escape))
            && matches!(
                self.gate,
                PtyGate::Cancel {
                    paint: CancelPaint::FooterOnly { stall_end: true },
                    ..
                }
            )
        {
            self.session.assert_frame_end_pending();
            eprint!("{CONFLICTING_FOOTERS}");
        }
        Ok(event)
    }

    fn suspend(&mut self) -> io::Result<()> {
        if let PtyGate::Suspend { resumed } = &mut self.gate {
            assert!(!*resumed, "one Ctrl-Z triggered a second suspend");
            *resumed = true;
        }
        self.session.suspend()?;
        if matches!(self.gate, PtyGate::Suspend { .. }) {
            eprint!("{PREVIEW_RESUMED}");
            self.session.wait_for_read_and_write();
        }
        Ok(())
    }

    fn pending_event(&mut self) -> io::Result<Event> {
        let event = self.session.pending_event()?;
        if matches!(event, Event::Key(Key::Enter))
            && let PtyGate::Download {
                start: DownloadStart::Confirmation(Some(observed)),
                ..
            } = &mut self.gate
        {
            *observed = true;
            eprint!("{EARLY_ENTER_DRAINED}");
        }
        if matches!(event, Event::Key(Key::Tab))
            && matches!(
                self.gate,
                PtyGate::Cancel {
                    paint: CancelPaint::Complete,
                    handled: true,
                    ..
                }
            )
        {
            // Tab made the completed draw pending. Queue Escape before the
            // controller has a chance to drain input and redraw the folder.
            eprint!("{PARENT_PAINTED}");
            self.session.wait_for_read_and_write();
        }
        Ok(event)
    }
}

#[test]
fn f1_during_the_last_plan_write_preserves_the_next_confirmation() {
    run_download_pty(
        "last_write_f1_large_child",
        SIZE.rows,
        vec![
            (FINAL_PLAN_WRITE_READY, PtyAction::Key("\x1bOP")),
            (CONFIRMATION_READY, PtyAction::Key("\r")),
        ],
    );
}

#[test]
#[ignore = "run in a foreground terminal by the confirmation F1 test"]
fn last_write_f1_large_child() {
    let mut console = Console::above_limit(&"f".repeat(75));
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    prepare_final_plan_write(&mut session, &mut console, tty::WriteInterrupt::KeyAtEnd);
    console.drive_to_download(&mut session, DownloadStart::Confirmation(None));
}

#[test]
fn batched_p_and_escape_dismiss_the_plan_before_automatic_preview() {
    let output = run_plan_pty(
        "batched_p_escape_child",
        &[
            ("\x1b[?2004h", PtyAction::Key("P\x1b")),
            (
                "P Preview  Esc Back\x1b[K\x1b[J\x1b[?2026l",
                PtyAction::Key("\x04"),
            ),
        ],
    );
    assert!(!output.contains("Download: "), "{output:?}");
    assert!(!output.contains("Downloading preview"), "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the batched Escape test"]
fn batched_p_escape_child() {
    let mut console = Console::new("file", &[b"Small text"], None);
    console.release.notify_one();
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    session.wait_for_read_and_write();
    let Event::Key(Key::Character('P')) = session.event(false).unwrap() else {
        panic!("P did not arrive before Escape");
    };
    console.press(Key::Character('P'));
    assert_eq!(
        console.drive_terminal(&mut session),
        Some(ExitCode::SUCCESS)
    );
    assert!(console.view.preview().is_none());
    assert_eq!(
        console.requests.try_recv(),
        Err(mpsc::TryRecvError::Empty),
        "P and Escape arrived together but a grain was requested"
    );
}

#[test]
fn split_f1_after_p_does_not_stall_the_preview_plan() {
    let output = run_download_pty(
        "split_f1_after_p_child",
        SIZE.rows,
        vec![
            (SPLIT_F1_START, PtyAction::Key("P\x1b")),
            (SPLIT_F1_CONTINUATION, PtyAction::Key("OP")),
        ],
    );
    assert!(output.contains("Download: "), "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the split F1 test"]
fn split_f1_after_p_child() {
    let mut console = Console::new("file", &[b"Small text"], None);
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    console.drive_to_download(&mut session, DownloadStart::SplitFunctionKey);
}

#[test]
fn batched_p_and_two_escapes_leave_the_revision() {
    let output = run_plan_pty(
        "batched_p_two_escapes_child",
        &[(BATCH_READY, PtyAction::Key("P\x1b\x1b"))],
    );
    assert!(!output.contains("Download: "), "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the two-Escape test"]
fn batched_p_two_escapes_child() {
    let mut console = Console::new("file", &[b"Small text"], None);
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    let mut terminal = GatedTerminal {
        session: &mut session,
        gate: PtyGate::BatchedEscapes {
            after_first: "Preview: 10 of 10 B",
        },
        events: 0,
    };
    assert_eq!(console.drive_terminal(&mut terminal), None);
    assert_eq!(
        terminal.events, 3,
        "the second Escape did not leave the revision"
    );
    assert_eq!(console.requests.try_recv(), Err(mpsc::TryRecvError::Empty));
}

#[test]
fn batched_enter_and_escape_back_out_before_the_confirmed_download() {
    let output = run_plan_pty(
        "batched_enter_escape_child",
        &[
            (BATCH_READY, PtyAction::Key("\r\x1b")),
            ("Root folder", PtyAction::Key("\x04")),
        ],
    );
    assert!(output.contains("Enter Download  Esc Back"), "{output:?}");
    assert!(!output.contains("Esc Cancel"), "{output:?}");
    assert!(!output.contains("Cancelling preview"), "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the batched confirmation test"]
fn batched_enter_escape_child() {
    let mut console = Console::above_limit("file");
    let (exit, _) = drive_large_plan(
        &mut console,
        PtyGate::BatchedEscapes {
            after_first: "Downloading preview",
        },
    );
    assert_eq!(exit, Some(ExitCode::SUCCESS));
    assert!(console.view.preview().is_none());
    assert_eq!(console.requests.try_recv(), Err(mpsc::TryRecvError::Empty));
}

#[test]
fn resize_screen_only_offers_escape_for_a_large_plan() {
    let mut console = Console::above_limit("file");
    assert!(console.plan().contains("Enter Download"));

    for rows in [9, 10] {
        let size = Size { cols: 42, rows };
        let frame = console.view.frame(size, &console.target);
        assert!(frame.contains("Resize terminal"));
        assert!(frame.contains("Esc Back"));
        assert!(!frame.contains("Enter Download"), "{rows} rows: {frame:?}");
    }
}

fn drive_large_plan(console: &mut Console, gate: PtyGate<'_>) -> (Option<ExitCode>, Size) {
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    drive_large_plan_in_session(console, &mut session, gate)
}

fn drive_large_plan_in_session(
    console: &mut Console,
    session: &mut tty::Session<'_>,
    gate: PtyGate<'_>,
) -> (Option<ExitCode>, Size) {
    console.press(Key::Character('p'));
    let mut terminal = GatedTerminal {
        session,
        gate,
        events: 0,
    };
    let exit = console.drive_terminal(&mut terminal);
    (exit, terminal.session.size().unwrap())
}

#[test]
fn enter_queued_on_restore_requires_a_fresh_confirmation() {
    let output = run_fresh_confirmation_pty(
        "enter_on_restore_child",
        SIZE.rows,
        vec![
            (PLAN_PAINTED, PtyAction::Resize(7)),
            ("Resize terminal", PtyAction::Resize(25)),
            (RESIZE_SAMPLED, PtyAction::Key("\r\x04")),
        ],
    );
    assert!(output.contains("Enter Download"), "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the restore confirmation test"]
fn enter_on_restore_child() {
    check_enter_before_new_prompt(PtyGate::Resize(25), 25);
}

#[test]
fn enter_queued_after_a_fitting_shrink_requires_a_fresh_confirmation() {
    let output = run_fresh_confirmation_pty(
        "enter_after_fitting_shrink_child",
        26,
        vec![
            (PLAN_PAINTED, PtyAction::Resize(25)),
            (RESIZE_SAMPLED, PtyAction::Key("\r\x04")),
        ],
    );
    assert!(output.contains("\x1b[26;1HEnter Download"), "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the fitting shrink test"]
fn enter_after_fitting_shrink_child() {
    check_enter_before_new_prompt(PtyGate::Resize(25), 25);
}

const PREVIEW_RESUMED: &str = "preview terminal resumed";

#[test]
fn enter_queued_on_resume_requires_a_fresh_confirmation() {
    let output = run_fresh_confirmation_pty(
        "enter_on_resume_child",
        SIZE.rows,
        vec![
            (PLAN_PAINTED, PtyAction::Key("\x1a")),
            (PREVIEW_RESUMED, PtyAction::Key("\r\x04")),
        ],
    );
    assert_eq!(output.matches("\x1b[?1049h").count(), 2, "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the resume confirmation test"]
fn enter_on_resume_child() {
    check_enter_before_new_prompt(PtyGate::Suspend { resumed: false }, SIZE.rows);
}

fn run_fresh_confirmation_pty(
    child: &str,
    rows: usize,
    mut actions: Vec<(&str, PtyAction<'_>)>,
) -> String {
    actions.push((CONFIRMATION_READY, PtyAction::Key("\r")));
    run_download_pty(child, rows, actions)
}

fn check_enter_before_new_prompt(gate: PtyGate<'_>, rows: usize) {
    let mut console = Console::above_limit("file");
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    let (exit, size) = drive_large_plan_in_session(&mut console, &mut session, gate);
    assert_eq!(size.rows, rows);
    assert_eq!(exit, Some(ExitCode::SUCCESS));
    assert!(
        !console.view.waiting(),
        "Enter started a download before the prompt was repainted"
    );
    assert_eq!(console.requests.try_recv(), Err(mpsc::TryRecvError::Empty));
    console.assert_unshown_plan();
    console.drive_to_download(&mut session, DownloadStart::Confirmation(None));
}

#[test]
fn two_escapes_at_zero_rows_leave_the_revision() {
    let output = run_plan_pty(
        "escape_at_zero_rows_child",
        &[
            (PLAN_PAINTED, PtyAction::Resize(0)),
            (RESIZE_SAMPLED, PtyAction::Key("\x1b\x1b\x04")),
        ],
    );
    assert!(output.contains("Enter Download"), "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the zero-row Escape test"]
fn escape_at_zero_rows_child() {
    let mut console = Console::above_limit("file");
    let (exit, size) = drive_large_plan(&mut console, PtyGate::Resize(0));
    assert_eq!(size.rows, 0);
    assert!(
        console.view.preview().is_none(),
        "the first Escape did not dismiss the preview"
    );
    assert_eq!(
        exit, None,
        "the second Escape did not return to Status before EOF"
    );
}

const CANCELLATION_RETURNED: &str = "preview cancellation returned";
const DOWNLOAD_IDLE: &str = "preview download idle";

#[test]
fn escape_after_idle_cancels_a_completed_preview() {
    check_completed_reply_with_input("\x1b");
}

#[test]
fn buffered_tab_then_escape_cancels_a_completed_preview() {
    check_completed_reply_with_input("\t\x1b");
}

#[track_caller]
fn check_completed_reply_with_input(keys: &str) {
    let output = run_plan_pty(
        "completed_reply_after_idle_child",
        &[
            (DOWNLOAD_IDLE, PtyAction::Key(keys)),
            ("Esc Back", PtyAction::Key("\x04")),
        ],
    );
    assert!(output.contains("Esc Cancel"), "{output:?}");
    assert!(!output.contains("Never display this"), "{output:?}");
    assert!(output.contains("Preview cancelled"), "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the completed preview tests"]
fn completed_reply_after_idle_child() {
    let mut console = Console::new("file", &[b"Never display this"], None);
    console.plan();
    console.expect_request();
    let View::Folder(folder) = &mut console.view else {
        panic!("expected an opened folder");
    };
    let super::State::Reading(reading) = &mut folder.preview.as_mut().unwrap().state else {
        panic!("expected an in-flight preview");
    };
    let reply = reading.hold_reply();
    console.release.notify_one();
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    let mut terminal = GatedTerminal {
        session: &mut session,
        gate: PtyGate::ReplyAfterIdle(Some(Box::new(reply))),
        events: 0,
    };
    assert_eq!(
        console.drive_terminal(&mut terminal),
        Some(ExitCode::SUCCESS)
    );
}

#[test]
fn lone_escape_cancels_before_the_download_result_is_polled() {
    let output = run_plan_pty(
        "lone_escape_during_download_child",
        &[
            (DOWNLOAD_PAINTED, PtyAction::Key("\x1b")),
            ("Preview cancelled", PtyAction::Key("\x04")),
        ],
    );
    assert!(output.contains("Esc Cancel"), "{output:?}");
    assert!(!output.contains("Never display this"), "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the lone Escape test"]
fn lone_escape_during_download_child() {
    let mut console = Console::new("file", &[b"Never display this"], None);
    console.plan();
    console.expect_request();
    let release = Arc::clone(&console.release);
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    let mut terminal = GatedTerminal {
        session: &mut session,
        gate: PtyGate::Escape(&release),
        events: 0,
    };
    assert_eq!(
        console.drive_terminal(&mut terminal),
        Some(ExitCode::SUCCESS)
    );
}

#[test]
fn escape_follows_visible_status_footer_after_cancellation_finishes() {
    let output = run_plan_pty(
        "escape_with_status_footer_child",
        &[(CANCELLATION_RETURNED, PtyAction::Key("\x1b"))],
    );
    assert!(output.contains("Esc Status"), "{output:?}");
    assert!(!output.contains("Preview cancelled"), "{output:?}");
    assert!(!output.contains("Content in flight"), "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the visible Status footer test"]
fn escape_with_status_footer_child() {
    assert_eq!(drive_cancelled_nested_preview(CancelPaint::Unstarted), None);
}

#[test]
fn escape_follows_visible_status_footer_after_widening() {
    let output = run_plan_pty(
        "escape_after_widening_child",
        &[
            (CANCELLATION_RETURNED, PtyAction::ResizeColumns(101)),
            (RESIZE_SAMPLED, PtyAction::Key("\x1b")),
        ],
    );
    assert!(output.contains("Esc Status"), "{output:?}");
    assert!(!output.contains("Preview cancelled"), "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the wider Status footer test"]
fn escape_after_widening_child() {
    assert_eq!(drive_cancelled_nested_preview(CancelPaint::Resize), None);
}

#[test]
fn escape_follows_parent_footer_delivered_by_an_interrupted_frame() {
    let output = run_plan_pty(
        "escape_with_interrupted_parent_frame_child",
        &[
            (PARTIAL_PARENT_WRITE, PtyAction::Key("\x1b")),
            ("Root folder", PtyAction::Key("\x04")),
        ],
    );
    assert!(output.contains("Esc Status"), "{output:?}");
    assert!(
        output.contains("Preview cancelled  Esc Parent\x1b[K\x1b[0m\x1b[?2026l"),
        "{output:?}"
    );
}

#[test]
#[ignore = "run in a foreground terminal by the interrupted Parent footer test"]
fn escape_with_interrupted_parent_frame_child() {
    assert_eq!(
        drive_cancelled_nested_preview(CancelPaint::FooterOnly { stall_end: false }),
        Some(ExitCode::SUCCESS),
        "Escape left the revision despite the delivered Esc Parent footer"
    );
}

#[test]
fn escape_waits_for_conflicting_footers_to_settle() {
    let output = run_plan_pty(
        "escape_with_stalled_frame_end_child",
        &[
            // Tab resolves the lone Escape before the event loop polls output.
            (PARTIAL_PARENT_WRITE, PtyAction::Key("\x1b\t")),
            (CONFLICTING_FOOTERS, PtyAction::ExitAfterConflictingFooters),
        ],
    );
    assert!(output.contains("Esc Status"), "{output:?}");
    assert!(output.contains(PARENT_FOOTER), "{output:?}");
}

#[test]
#[ignore = "run in a foreground terminal by the stalled frame end test"]
fn escape_with_stalled_frame_end_child() {
    assert_eq!(
        drive_cancelled_nested_preview(CancelPaint::FooterOnly { stall_end: true }),
        Some(ExitCode::SUCCESS),
        "Escape navigated while the terminal could show either footer"
    );
}

#[test]
fn escape_precedes_a_simultaneously_writable_frame_end() {
    check_escape_precedes_frame_end("escape_with_input_and_frame_end_ready_child");
}

#[test]
fn escape_precedes_the_initial_end_write_for_a_new_status_footer() {
    run_plan_pty(
        "escape_during_initial_status_frame_end_child",
        &[(FRAME_END_READY, PtyAction::Key("\x1b"))],
    );
}

#[test]
#[ignore = "run in a foreground terminal by the initial Status frame end test"]
fn escape_during_initial_status_frame_end_child() {
    let mut console = Console::nested(&[b"Content in flight"]);
    console.show_plan('p');
    console.expect_request();
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    let frame = console.view.frame(SIZE, &console.target);
    assert_eq!(
        session.draw(frame, Appearance::Plain).unwrap(),
        Drawn::Ready
    );
    assert_eq!(
        session.escape_action(),
        Escape::Labelled(EscapeAction::Cancel)
    );

    console.press(Key::Escape);
    tty::cut_frame_at("Esc Status", true, false);
    tty::interrupt_next_frame_end_poll(|| eprint!("{FRAME_END_READY}"));
    let frame = console.view.frame(SIZE, &console.target);
    assert_eq!(
        session.draw(frame, Appearance::Plain).unwrap(),
        Drawn::Incomplete
    );
    assert!(matches!(
        session.event(true).unwrap(),
        Event::Key(Key::Escape)
    ));
    let displayed = session.escape_action();
    assert!(
        console.view.escape(displayed),
        "Escape left the revision before Esc Status settled"
    );
    assert_eq!(
        displayed,
        Escape::Conflicting {
            committed: Some(EscapeAction::Cancel),
            delivered: Some(EscapeAction::Status),
        }
    );
}

#[test]
fn escape_as_the_status_footer_commits_stays_in_the_revision() {
    check_escape_at_status_commit("escape_at_status_commit_child");
}

#[test]
#[ignore = "run in a foreground terminal by the Status commit test"]
fn escape_at_status_commit_child() {
    check_status_commit(StatusCommit::FirstDraw);
}

#[test]
fn escape_as_the_next_frame_commits_a_pending_status_footer_stays_in_the_revision() {
    check_escape_at_status_commit("escape_at_status_commit_by_next_frame_child");
}

#[test]
#[ignore = "run in a foreground terminal by the next frame's Status commit test"]
fn escape_at_status_commit_by_next_frame_child() {
    check_status_commit(StatusCommit::NextDraw);
}

#[test]
fn escape_as_a_retry_commits_a_pending_status_footer_stays_in_the_revision() {
    check_escape_at_status_commit("escape_at_status_commit_by_retry_child");
}

#[test]
#[ignore = "run in a foreground terminal by the retried Status commit test"]
fn escape_at_status_commit_by_retry_child() {
    check_status_commit(StatusCommit::EventRetry);
}

#[test]
fn ctrl_c_while_the_next_frame_settles_the_footer_stops_the_draw() {
    run_plan_pty(
        "ctrl_c_at_status_commit_by_next_frame_child",
        &[(FRAME_END_READY, PtyAction::Key("\x03"))],
    );
}

#[test]
#[ignore = "run in a foreground terminal by the Ctrl-C status footer test"]
fn ctrl_c_at_status_commit_by_next_frame_child() {
    check_status_commit(StatusCommit::NextDrawExits);
}

/// Send Escape between the last input check and the write that commits
/// Esc Status, then again once that footer has settled.
#[track_caller]
fn check_escape_at_status_commit(child: &str) {
    run_plan_pty(
        child,
        &[
            (FRAME_END_READY, PtyAction::Key("\x1b")),
            (STATUS_SETTLED, PtyAction::Key("\x1b")),
        ],
    );
}

/// The write that commits the Status footer of a cancelled preview.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusCommit {
    /// The frame that draws the footer completes.
    FirstDraw,
    /// The preview has closed, and the folder's frame first ends the stalled one.
    NextDraw,
    /// As `NextDraw`, but the key read then is Ctrl-C.
    NextDrawExits,
    /// The preview has closed, and the event loop ends the stalled frame.
    EventRetry,
}

/// Lets a key arrive at the write that completes the `Esc Status` footer. An
/// Escape is dropped then, and the next one follows the footer; Ctrl-C stops
/// the draw.
#[track_caller]
fn check_status_commit(commit: StatusCommit) {
    let mut console = Console::nested(&[b"Content in flight"]);
    console.show_plan('p');
    console.expect_request();
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    let draw = |session: &mut tty::Session<'_>, console: &Console| {
        session
            .draw(console.view.frame(SIZE, &console.target), Appearance::Plain)
            .unwrap()
    };
    assert_eq!(draw(&mut session, &console), Drawn::Ready);
    console.press(Key::Escape);
    if commit != StatusCommit::FirstDraw {
        tty::cut_frame_at("Esc Status", true, true);
        assert_eq!(draw(&mut session, &console), Drawn::Incomplete);
        session.assert_frame_end_pending();
        console.release.notify_one();
        console.wait_for("Preview cancelled");
    }
    session.interrupt_write(tty::WriteInterrupt::KeyAtEnd, |_| {
        eprint!("{FRAME_END_READY}");
    });
    if commit == StatusCommit::EventRetry {
        assert!(matches!(session.event(false).unwrap(), Event::Resize));
    } else if commit == StatusCommit::NextDrawExits {
        assert_eq!(draw(&mut session, &console), Drawn::Unstarted);
        assert_eq!(
            session.escape_action(),
            Escape::Labelled(EscapeAction::Status)
        );
        assert!(matches!(session.pending_event().unwrap(), Event::Exit(130)));
        return;
    } else {
        assert_eq!(
            draw(&mut session, &console),
            Drawn::Ready,
            "an ignored Escape counted as waiting input"
        );
    }
    let settled = if commit == StatusCommit::NextDraw {
        EscapeAction::Parent
    } else {
        EscapeAction::Status
    };
    assert_eq!(session.escape_action(), Escape::Labelled(settled));
    assert!(
        matches!(session.pending_event().unwrap(), Event::Idle),
        "an Escape from before Esc Status settled reached the view"
    );

    eprint!("{STATUS_SETTLED}");
    assert!(matches!(
        session.event(false).unwrap(),
        Event::Key(Key::Escape)
    ));
    assert_eq!(
        console.view.escape(session.escape_action()),
        commit == StatusCommit::NextDraw,
        "Escape must follow the footer once it has settled"
    );
}

#[test]
fn escape_arriving_between_frame_end_polls_keeps_the_footer_pending() {
    check_escape_precedes_frame_end("escape_during_frame_end_retry_child");
}

fn check_escape_precedes_frame_end(child: &str) {
    for keys in ["\x1b", "\x1b\t"] {
        let output = run_plan_pty(
            child,
            &[
                (FRAME_END_READY, PtyAction::Key(keys)),
                (CONFLICTING_FOOTERS, PtyAction::ExitAfterConflictingFooters),
            ],
        );
        assert!(output.contains("Esc Status"), "{output:?}");
        assert!(output.contains(PARENT_FOOTER), "{output:?}");
    }
}

#[test]
#[ignore = "run in a foreground terminal by the simultaneous readiness test"]
fn escape_with_input_and_frame_end_ready_child() {
    check_frame_end_retry(false);
}

#[test]
#[ignore = "run in a foreground terminal by the frame end retry test"]
fn escape_during_frame_end_retry_child() {
    check_frame_end_retry(true);
}

fn check_frame_end_retry(during_retry: bool) {
    assert_eq!(
        drive_cancelled_nested_preview(CancelPaint::InputAndFrameEnd { during_retry }),
        Some(ExitCode::SUCCESS),
        "Escape navigated before the pending frame finished"
    );
}

#[test]
fn escape_follows_completed_parent_footer_with_input_pending() {
    let output = run_plan_pty(
        "escape_with_parent_footer_child",
        &[
            (PENDING_PARENT_WRITE, PtyAction::Key("\t")),
            (PARENT_PAINTED, PtyAction::Key("\x1b")),
            ("Root folder", PtyAction::Key("\x04")),
        ],
    );
    assert!(output.contains("Esc Status"), "{output:?}");
    assert!(
        output
            .replace(PENDING_PARENT_WRITE, "")
            .contains("Preview cancelled  Esc Parent"),
        "{output:?}"
    );
}

#[test]
#[ignore = "run in a foreground terminal by the completed Parent footer test"]
fn escape_with_parent_footer_child() {
    assert_eq!(
        drive_cancelled_nested_preview(CancelPaint::Complete),
        Some(ExitCode::SUCCESS),
        "Escape left the revision despite the completed Esc Parent footer"
    );
}

fn drive_cancelled_nested_preview(paint: CancelPaint) -> Option<ExitCode> {
    let mut console = if matches!(paint, CancelPaint::FooterOnly { .. }) {
        Console::nested_file(&"f".repeat(35), &[b"x"], false)
    } else {
        Console::nested(&[b"Content in flight"])
    };
    console.show_plan('p');
    console.expect_request();
    console.press(Key::Escape);
    let release = Arc::clone(&console.release);
    let mut stdout = io::stdout().lock();
    let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
    let mut terminal = GatedTerminal {
        session: &mut session,
        gate: PtyGate::Cancel {
            release: &release,
            paint,
            handled: false,
        },
        events: 0,
    };
    let exit = console.drive_terminal(&mut terminal);
    assert!(
        console.view.preview().is_none(),
        "cancellation did not finish"
    );
    exit
}

#[test]
fn cancellation_discards_content_and_stops_before_the_next_grain() {
    let mut console = Console::new("file", &[b"Never display this", b"Do not fetch this"], None);
    assert!(console.plan().contains("2 grains"));
    console.expect_request();
    console.press(Key::Escape);
    assert!(console.frame().contains("Cancelling preview"));
    console.release.notify_one();
    let folder = console.wait_for("Preview cancelled");
    assert!(folder.contains("Root folder"));
    assert!(!folder.contains("Never display this"));
    assert_eq!(console.requests.try_recv(), Err(mpsc::TryRecvError::Empty));
    console.press(Key::Down);
    assert!(console.frame().contains("> jump"));
}

#[test]
fn escape_cancels_a_read_after_an_interrupted_resize_clears_the_footer() {
    let mut console = Console::nested(&[b"Never display this", b"Do not fetch this"]);
    console.show_plan('p');
    console.drive([
        Step::Draw("Esc Cancel", Paint::Fit),
        Step::WaitForGrain,
        Step::Resize(Size {
            cols: SIZE.cols + 1,
            ..SIZE
        }),
        Step::Draw("Esc Cancel", Paint::InterruptedWithPendingEnd("\x1b[2J")),
        Step::CheckEscape(Escape::Conflicting {
            committed: Some(EscapeAction::Cancel),
            delivered: None,
        }),
        Step::Event(Event::Key(Key::Escape), true),
        Step::Draw("Cancelling preview", Paint::Fit),
        Step::ReleaseGrain,
        Step::Draw("Preview cancelled", Paint::Fit),
        Step::Event(Event::Eof, false),
    ]);
    assert!(console.frame().contains("Folder  nested/"));
    console.assert_no_more_requests();
}

#[test]
fn escape_cancels_a_read_while_the_restored_cancel_footer_is_pending() {
    let mut console = Console::nested(&[b"Never display this", b"Do not fetch this"]);
    console.show_plan('p');
    console.drive([
        Step::Draw("Esc Cancel", Paint::Fit),
        Step::WaitForGrain,
        Step::Resize(Size { rows: 1, ..SIZE }),
        Step::Draw("Resize terminal", Paint::Fit),
        Step::Resize(SIZE),
        Step::Draw("Esc Cancel", Paint::InterruptedWithPendingEnd("Esc Cancel")),
        Step::CheckEscape(Escape::Conflicting {
            committed: None,
            delivered: Some(EscapeAction::Cancel),
        }),
        Step::Event(Event::Key(Key::Escape), true),
        Step::Draw("Cancelling preview", Paint::Fit),
        Step::ReleaseGrain,
        Step::Draw("Preview cancelled", Paint::Fit),
        Step::Event(Event::Eof, false),
    ]);
    assert!(console.frame().contains("Folder  nested/"));
    console.assert_no_more_requests();
}

#[test]
fn escape_closes_a_finished_preview_while_its_frame_is_pending() {
    // Each cut ends at the first byte that changes the old footer, "Esc Cancel".
    for (wrong, result, first_change) in [
        (None, "Text preview", "\x1b[24;1HA"),
        (
            Some(b"Untrusted data".as_slice()),
            "Preview failed",
            "\x1b[24;1HEsc B",
        ),
    ] {
        for (cut, delivered) in [
            (first_change, None),
            ("Esc Back\x1b[K", Some(EscapeAction::Back)),
        ] {
            let mut console = Console::new("file", &[b"Small text"], wrong);
            console.plan();
            console.drive([
                Step::Draw("Esc Cancel", Paint::Fit),
                Step::WaitForGrain,
                Step::ReleaseGrain,
                Step::Draw(result, Paint::InterruptedWithPendingEnd(cut)),
                Step::CheckEscape(Escape::Conflicting {
                    committed: Some(EscapeAction::Cancel),
                    delivered,
                }),
                Step::Event(Event::Key(Key::Escape), false),
                Step::Draw("Root folder", Paint::Fit),
                Step::Event(Event::Eof, false),
            ]);
            assert!(console.view.preview().is_none(), "{result} at {cut:?}");
        }
    }
}

#[test]
fn repeated_escape_waits_for_the_status_footer() {
    let mut console = Console::nested(&[b"Content in flight"]);
    console.show_plan('p');
    console.drive_script(
        [
            Step::Draw("Esc Cancel", Paint::Fit),
            Step::WaitForGrain,
            Step::Event(Event::Key(Key::Escape), true),
            Step::Draw("Cancelling preview", Paint::Interrupted),
            Step::Event(Event::Key(Key::Escape), true),
            Step::Draw("Cancelling preview", Paint::Interrupted),
            Step::Resize(Size { rows: 1, ..SIZE }),
            Step::Draw("Resize terminal", Paint::Fit),
            Step::Event(Event::Key(Key::Escape), true),
            Step::Draw("Resize terminal", Paint::Unchanged),
            Step::Resize(SIZE),
            Step::Draw("Esc Status", Paint::Fit),
            Step::Event(Event::Key(Key::Escape), true),
        ],
        None,
    );
    assert!(console.view.waiting(), "the grain must still be held");
    for size in [SIZE, Size { cols: 42, rows: 9 }] {
        assert!(
            console
                .view
                .frame(size, &console.target)
                .contains("Esc Status")
        );
    }
}

#[test]
fn wrong_grain_reports_error_without_showing_bytes() {
    let mut console = Console::new("file", &[b"Expected bytes"], Some(b"Untrusted data"));
    console.plan();
    console.expect_request();
    console.release.notify_one();
    let frame = console.wait_for("Preview failed");
    assert!(frame.contains("file content could not be read"));
    assert!(!frame.contains("Untrusted data"));
    assert!(!frame.contains("Expected bytes"));
}

#[test]
fn names_targets_and_text_are_escaped() {
    let mut console = Console::new("esc\x1bname.bin", &["Aé\x1b[31m\\\t\nB".as_bytes()], None);
    let folder = console.frame();
    assert!(folder.contains(r"jump -> bad\x1B[31m"));
    assert!(!folder.contains("jump -> bad\x1b[31m"));
    let plan = console.plan();
    assert!(plan.contains(r"esc\x1Bname.bin"));
    assert!(!plan.contains("esc\x1bname"));
    console.expect_request();
    console.release.notify_one();
    let frame = console.wait_for("preview:");
    assert!(frame.contains("Text preview"));
    assert!(frame.contains(r"A\xC3\xA9\x1B[31m\\\x09\x0A"));
    assert!(!frame.contains("\x1b[31m"));
}

#[test]
fn either_invalid_utf8_or_nul_makes_a_text_file_binary() {
    for (bytes, hex) in [
        (b"\xffBIN".as_slice(), "ff 42 49 4e"),
        (b"\0BIN".as_slice(), "00 42 49 4e"),
        (b"\xc3".as_slice(), "c3"),
    ] {
        let mut console = Console::new("file.txt", &[bytes], None);
        console.plan();
        console.expect_request();
        console.release.notify_one();
        let frame = console.wait_for("preview:");
        assert!(frame.contains("Binary preview"), "{bytes:?}: {frame:?}");
        assert!(frame.contains(hex));
        assert!(!frame.contains('\0'));
    }
}

#[test]
fn a_preview_cut_inside_a_utf8_character_still_shows_text() {
    let mut text = b"First line\n".to_vec();
    text.resize(65_535, b'x');
    text.extend_from_slice("é\n".as_bytes());
    let mut console = Console::new("file.txt", &[&text], None);
    console.plan();
    console.expect_request();
    console.release.notify_one();
    let frame = console.wait_for("preview:");
    assert!(
        frame.contains("Text preview: 65536 of 65538 B"),
        "{frame:?}"
    );
    assert!(frame.contains("First line"));

    let page_cells = (SIZE.cols - 1) * (SIZE.rows - super::FIRST_CONTENT_ROW);
    for _ in 0..text.len().div_ceil(page_cells) {
        console.press(Key::Right);
    }
    let last_page = console.frame();
    assert!(
        last_page.contains(concat!(r"x\xC3", "\x1b[K")),
        "{last_page:?}"
    );
    assert!(!last_page.contains(r"\xA9"), "{last_page:?}");
}

#[test]
fn an_arrow_at_the_resized_boundary_preserves_preview_scroll() {
    let mut text = String::new();
    for row in 0..29 {
        writeln!(text, "Line {row:02}").unwrap();
    }
    let mut console = Console::new("file", &[text.as_bytes()], None);
    console.plan();
    console.expect_request();
    console.release.notify_one();
    console.wait_for("Text preview");

    for (key, first) in [
        (Key::Down, "01"),
        (Key::Up, "00"),
        (Key::Right, "14"),
        (Key::Left, "00"),
    ] {
        console.press(key);
        let frame = console.frame();
        assert!(
            frame.contains(&format!("\x1b[10;1HLine {first}")),
            "{frame:?}"
        );
    }
    console.press(Key::Right);
    console.press(Key::Right);
    let bottom = console.frame();
    assert!(bottom.contains("Line 28"));
    assert!(!bottom.contains("Line 00"));

    let taller = Size { rows: 40, ..SIZE };
    assert!(
        console
            .view
            .frame(taller, &console.target)
            .rendered()
            .contains("Line 00")
    );
    console
        .view
        .key(Key::Down, taller, &console.target, &mut console.opener);
    assert_eq!(console.frame(), bottom);
}

#[test]
fn a_narrower_binary_preview_keeps_the_scrolled_source_byte() {
    let bytes: Vec<u8> = (0..1024)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    let mut console = Console::new("file", &[&bytes], None);
    console.plan();
    console.expect_request();
    console.release.notify_one();
    console.wait_for("Binary preview");
    console.press(Key::Right);
    assert!(console.frame().contains("\x1b[10;1Hd3 d4 d5"));

    // The saved byte is 462. At 15 bytes per row it lies in the row at 450.
    let narrow = Size { cols: 47, ..SIZE };
    let frame = console.view.frame(narrow, &console.target).rendered();
    assert!(
        frame.contains("\x1b[10;1Hc7 c8 c9 ca cb cc cd ce cf d0 d1 d2 d3 d4 d5"),
        "{frame:?}"
    );
}

mod escape {
    //! Compare Escape navigation with the footer reconstructed from PTY output.

    use super::{
        Appearance, Console, Drawn, Escape, EscapeAction, Event, ExitCode, Frame, Key, PtyAction,
        SIZE, Size, Terminal,
    };
    use super::{io, plan_pty_command, tty};

    const RESIZE: &str = "\x1b]2;resize preview test\x07";
    const RESTORE: &str = "\x1b]2;restore preview test\x07";
    const KEYS: &str = "\x1b]2;escape preview test\x07";

    #[test]
    fn interrupted_result_retires_cancel_before_showing_preview_bytes() {
        let output = super::run_plan_pty(
            "escape::interrupted_result_child",
            &[(
                KEYS,
                PtyAction::Escape {
                    footer: "Back",
                    count: 1,
                },
            )],
        );
        assert!(output.contains("Never display this\x1b[0m\x1b[?2026l"));
    }

    #[test]
    #[ignore = "run in a foreground terminal by the interrupted result test"]
    fn interrupted_result_child() {
        let mut console = Console::new("file", &[b"Never display this"], None);
        console.plan();
        console.expect_request();
        let mut stdout = io::stdout().lock();
        let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
        let draw = |session: &mut tty::Session<'_>, console: &Console| {
            session
                .draw(console.view.frame(SIZE, &console.target), Appearance::Plain)
                .unwrap()
        };
        assert_eq!(draw(&mut session, &console), Drawn::Ready);
        assert_eq!(
            session.escape_action(),
            Escape::Labelled(EscapeAction::Cancel)
        );
        console.release.notify_one();
        console.wait_for("Text preview");
        tty::cut_frame_at("Never display this", true, false);
        assert_eq!(draw(&mut session, &console), Drawn::Incomplete);
        eprint!("{KEYS}");
        assert!(matches!(
            session.event(false).unwrap(),
            Event::Key(Key::Escape)
        ));
        assert_eq!(
            session.escape_action(),
            Escape::Labelled(EscapeAction::Back)
        );
        assert!(console.view.escape(session.escape_action()));
        assert!(console.view.preview().is_none());
    }

    #[derive(Clone, Copy, Debug)]
    enum Repaint {
        Cut {
            marker: &'static str,
            after: bool,
            widen: bool,
            delayed: bool,
        },
        Resize(u16),
    }

    #[derive(Clone, Copy, Debug)]
    struct Case {
        repaint: Repaint,
        footer: &'static str,
        keys: usize,
    }

    const CASES: &[Case] = &[
        cut("\x1b[2J", false, true, false, "Status", 1),
        cut("\x1b[2J", true, true, false, "", 1),
        cut("Esc Paren", true, false, false, "", 1),
        cut("Esc Parent", true, false, false, "Parent", 1),
        cut("Esc Parent\x1b[K", true, false, true, "Parent", 1),
        cut("Esc Parent\x1b[K", true, false, false, "Parent", 2),
        cut("\x1b[?2026l", false, false, false, "Parent", 2),
        cut("\x1b[?2026l", true, false, false, "Parent", 1),
        Case {
            repaint: Repaint::Resize(0),
            footer: "",
            keys: 2,
        },
        Case {
            repaint: Repaint::Resize(1),
            footer: "",
            keys: 2,
        },
    ];

    const fn cut(
        marker: &'static str,
        after: bool,
        widen: bool,
        delayed: bool,
        footer: &'static str,
        keys: usize,
    ) -> Case {
        Case {
            repaint: Repaint::Cut {
                marker,
                after,
                widen,
                delayed,
            },
            footer,
            keys,
        }
    }

    #[test]
    fn escape_follows_pty_footer_at_repaint_boundaries() {
        let mut failures = Vec::new();
        for (index, case) in CASES.iter().enumerate() {
            let selector = char::from(b'a' + u8::try_from(index).unwrap()).to_string();
            let mut actions = vec![("\x1b[?2004h", PtyAction::Key(&selector))];
            match case.repaint {
                Repaint::Cut { widen: true, .. } => {
                    actions.push((RESIZE, PtyAction::ResizeColumns(101)));
                }
                Repaint::Resize(rows) => {
                    actions.push((RESIZE, PtyAction::Resize(rows)));
                    actions.push((
                        RESTORE,
                        PtyAction::Resize(u16::try_from(SIZE.rows).unwrap()),
                    ));
                }
                Repaint::Cut { .. } => {}
            }
            actions.push((
                KEYS,
                PtyAction::Escape {
                    footer: case.footer,
                    count: case.keys,
                },
            ));
            let output = plan_pty_command("escape::footer_boundaries_child", SIZE.rows, &actions)
                .output()
                .unwrap();
            if !output.status.success() {
                failures.push(format!(
                    "{case:?}: {}",
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "{}/{} PTY cases failed:\n{}",
            failures.len(),
            CASES.len(),
            failures.join("\n")
        );
    }

    #[test]
    #[ignore = "run in a foreground terminal by the footer boundary test"]
    fn footer_boundaries_child() {
        let mut stdout = io::stdout().lock();
        let mut session = tty::Session::open(&io::stdin(), &mut stdout).unwrap();
        let Event::Key(Key::Character(selector @ 'a'..='z')) = session.event(false).unwrap() else {
            panic!("missing scenario selector");
        };
        let case = CASES[selector as usize - 'a' as usize];
        let mut console = match case.repaint {
            Repaint::Cut { .. } => {
                let mut console = Console::nested(&[b"x"]);
                console.show_plan('p');
                console.expect_request();
                console.press(Key::Escape);
                console
            }
            Repaint::Resize(_) => {
                let mut console = Console::above_limit("file");
                console.plan();
                console
            }
        };
        let release = console.release.clone();
        let mut terminal = Scenario {
            session: &mut session,
            release: &release,
            case,
            stage: Stage::Initial,
            escapes: 0,
            observed_root: false,
        };
        let exit = console.drive_terminal(&mut terminal);
        assert!(console.view.preview().is_none());
        let leaves_revision = case.footer == "Status" || case.keys == 2;
        assert_eq!(terminal.escapes, case.keys);
        assert_eq!(exit, (!leaves_revision).then_some(ExitCode::SUCCESS));
        assert_eq!(terminal.observed_root, case.footer != "Status");
    }

    #[derive(PartialEq, Eq)]
    enum Stage {
        Initial,
        Repaint,
        FinishLater,
        Restore,
        Escape,
    }

    struct Scenario<'a, 'b> {
        session: &'a mut tty::Session<'b>,
        release: &'a super::Notify,
        case: Case,
        stage: Stage,
        escapes: usize,
        observed_root: bool,
    }

    impl Terminal for Scenario<'_, '_> {
        fn size(&self) -> io::Result<Size> {
            self.session.size()
        }

        fn escape_action(&self) -> Escape {
            self.session.escape_action()
        }

        fn draw(&mut self, frame: Frame, appearance: Appearance) -> io::Result<Drawn> {
            if matches!(self.stage, Stage::Escape | Stage::FinishLater) {
                if self.escapes == 1 {
                    assert!(
                        frame.contains("Root folder"),
                        "first Escape did not reach the root"
                    );
                    self.observed_root = true;
                }
                return Ok(Drawn::Unstarted);
            }
            if self.stage == Stage::Repaint
                && let Repaint::Cut {
                    marker,
                    after,
                    widen,
                    delayed,
                } = self.case.repaint
                && frame.contains("Preview cancelled")
            {
                if widen && self.session.size()?.cols == SIZE.cols {
                    eprint!("{RESIZE}");
                    tty::wait_for_resize();
                    return Ok(Drawn::Unstarted);
                }
                tty::cut_frame_at(marker, after, delayed);
                self.stage = if delayed {
                    Stage::FinishLater
                } else {
                    Stage::Escape
                };
            }
            self.session.draw(frame, appearance)
        }

        fn event(&mut self, waiting: bool) -> io::Result<Event> {
            match self.stage {
                Stage::Initial => {
                    self.stage = Stage::Repaint;
                    match self.case.repaint {
                        Repaint::Cut { .. } => self.release.notify_one(),
                        Repaint::Resize(_) => {
                            eprint!("{RESIZE}");
                            tty::wait_for_resize();
                        }
                    }
                }
                Stage::Repaint
                    if matches!(self.case.repaint, Repaint::Resize(rows)
                if self.session.size()?.rows == usize::from(rows)) =>
                {
                    eprint!("{RESTORE}");
                    tty::wait_for_resize();
                    self.stage = Stage::Restore;
                }
                Stage::Restore => unreachable!("restore is handled as a resize event"),
                Stage::FinishLater => {
                    self.session.assert_frame_end_pending();
                    let event = self.session.event(waiting)?;
                    assert!(
                        matches!(event, Event::Resize),
                        "poll did not finish synchronization"
                    );
                    self.stage = Stage::Escape;
                    return Ok(event);
                }
                _ => {}
            }
            if self.stage == Stage::Escape && self.escapes == 0 {
                assert_eq!(
                    match self.session.escape_action() {
                        Escape::Labelled(action) => action.label().strip_prefix("Esc ").unwrap(),
                        Escape::Unlabelled => "",
                        Escape::Conflicting { .. } =>
                            panic!("the frame end must settle the footer"),
                    },
                    self.case.footer,
                    "the terminal action must agree with the PTY's visible footer"
                );
                eprint!("{KEYS}");
                self.session.wait_for_read_and_write();
            }
            let event = self.session.event(waiting)?;
            if self.stage == Stage::Restore {
                assert!(matches!(event, Event::Resize));
                self.stage = Stage::Escape;
            }
            if matches!(event, Event::Key(Key::Escape)) {
                self.escapes += 1;
            }
            Ok(event)
        }

        fn pending_event(&mut self) -> io::Result<Event> {
            self.session.pending_event()
        }

        fn suspend(&mut self) -> io::Result<()> {
            self.session.suspend()
        }
    }
}
