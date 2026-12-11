// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Read-only authority Status for one explicitly selected endpoint and volume.
//!
//! An observation is the authority's own diagnostic answer at one client
//! time. It carries no root signature or tree check, so this view never
//! presents it as a verified revision. Reads happen when the view opens and
//! when the operator presses R; nothing polls.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};

use granary_client::{
    AmbientNetwork, AuthorityError, HttpStore, RootVerifier, StatusRefusal, StatusResponse,
    StatusServiceReason,
};
use granary_core::authority_answer::VolumeStatus;
use granary_core::clock::Clock;
use granary_core::root::VolumeName;
use granary_core::sheaf::Timestamp;
use granary_net::pin::SpkiPin;

use crate::{logging::split_attached_long_option, publication_report::hex};

use super::{Appearance, Event, Frame, Key, Size, line, revision, terminal_char, tty};

const VALUE_COLUMN: usize = 12;
pub(in crate::command) const OPTIONS: [&str; 4] = ["--status", "--endpoint", "--pin", "--root-key"];

/// The explicitly selected server and volume.
pub(in crate::command) struct Target {
    pub(super) volume: VolumeName,
    pub(super) endpoint: String,
    pub(super) pins: Vec<SpkiPin>,
    pub(super) verifier: RootVerifier,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("volume", &self.volume.as_str())
            .field("endpoint", &self.endpoint)
            .field("pins", &self.pins.len())
            .field("verifier", &self.verifier.is_verifying())
            .finish()
    }
}

/// Any Status option selects Status parsing, so a missing `--status` is
/// reported by name rather than as an unknown explore invocation.
pub(in crate::command) fn requested(operands: &[OsString]) -> bool {
    operands.iter().any(|operand| {
        let name = split_attached_long_option(operand)
            .map_or_else(|| operand.to_str().unwrap_or_default(), |(name, _)| name);
        OPTIONS.contains(&name)
    })
}

/// Parse the Status endpoint, TLS pins and optional revision signing key.
///
/// Like `gran cat`, `--pin` is required and `GRANARY_TLS_PINS` is not read:
/// the endpoint and its trust are both named on this command line. Also like
/// `gran cat`, a repeated `--endpoint` takes the last value and repeated
/// `--pin` values add up; only `--status` must appear once.
pub(in crate::command) fn parse(operands: &[OsString]) -> Result<Target, String> {
    let mut volume = None;
    let mut endpoint = None;
    let mut pins = Vec::new();
    let mut root_key = None;
    let mut it = operands.iter();
    while let Some(operand) = it.next() {
        let (name, attached) = if let Some((name, value)) = split_attached_long_option(operand) {
            (name, Some(value))
        } else {
            let text = operand
                .to_str()
                .ok_or_else(|| "arguments must be valid UTF-8".to_owned())?;
            // `--=value` names no option, so the helper does not split it:
            // it is refused as `--`, without its value, as before.
            (if text.starts_with("--=") { "--" } else { text }, None)
        };
        if !OPTIONS.contains(&name) {
            return Err(if name.starts_with('-') {
                format!("unknown option {name} with --status")
            } else {
                format!("unexpected operand {name:?}; name the volume with --status")
            });
        }
        let value = match attached {
            Some(value) => value
                .to_str()
                .ok_or_else(|| format!("{name}: value is not valid UTF-8"))?,
            None => it
                .next()
                .map(|value| {
                    value
                        .to_str()
                        .ok_or_else(|| format!("{name}: value is not valid UTF-8"))
                })
                .transpose()?
                .ok_or_else(|| format!("{name} needs a value"))?,
        };
        match name {
            "--status" => {
                let parsed = VolumeName::new(value.to_owned())
                    .map_err(|error| format!("--status: {error}"))?;
                if volume.replace(parsed).is_some() {
                    return Err("--status names one volume".to_owned());
                }
            }
            // As in `gran cat`, the last value counts, so only it must be
            // non-empty.
            "--endpoint" => endpoint = Some(value.to_owned()),
            "--root-key" => {
                root_key = Some(
                    granary_net::config::parse_signing_key(value)
                        .map_err(|error| format!("--root-key: {error}"))?,
                );
            }
            _ => pins.extend(crate::pins_from(
                "--pin",
                value,
                crate::NoPinsRemedy::ExploreHasNoSecondRoute,
            )?),
        }
    }
    let volume = volume.ok_or_else(|| "--status needs a volume name".to_owned())?;
    let endpoint = endpoint.ok_or_else(|| "--status needs --endpoint <url>".to_owned())?;
    if endpoint.is_empty() {
        return Err("--endpoint needs a non-empty URL".to_owned());
    }
    if pins.is_empty() {
        return Err(format!(
            "--status needs --pin sha256/...: Status reads over pinned TLS only. \
             {} is not read here",
            granary_net::config::ENV_TLS_PINS
        ));
    }
    Ok(Target {
        volume,
        endpoint,
        pins,
        verifier: root_key.map_or_else(
            || Ok(RootVerifier::unverified()),
            |key| RootVerifier::trusting(key).map_err(|error| format!("--root-key: {error}")),
        )?,
    })
}

/// Build the transport before the terminal opens, so a malformed endpoint
/// or pin set is an ordinary usage error on stderr.
pub(super) fn connect(target: &Target) -> Result<Arc<HttpStore>, String> {
    HttpStore::new(&target.endpoint, target.pins.clone(), &AmbientNetwork)
        .map(Arc::new)
        .map_err(|error| error.to_string())
}

pub(super) fn drive(
    session: &mut tty::Session<'_>,
    appearance: Appearance,
    target: &Target,
    store: &Arc<HttpStore>,
) -> io::Result<ExitCode> {
    let reader = Reader {
        store: Arc::clone(store),
        volume: target.volume.as_str().to_owned(),
        runtime: Some(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .thread_name("gran-status")
                .enable_all()
                .build()?,
        ),
    };
    let mut view = StatusView::new(target);
    let mut opener = revision::Opener::default();
    view.refresh(|| reader.start());
    let mut size = session.size()?;
    let mut redraw = true;
    loop {
        if redraw && !size.is_zero() {
            session.draw(view.frame(size, appearance), appearance)?;
        }
        if view.poll() {
            if view.queued {
                view.queued = false;
                view.refresh(|| reader.start());
            }
            redraw = true;
            continue;
        }
        // A frame gives way to an arriving key or signal, so every event but
        // Idle (nothing arrived) draws again.
        redraw = true;
        match session.event(view.pending.is_some())? {
            Event::Resize => size = session.size()?,
            Event::Suspend => {
                session.suspend()?;
                size = session.size()?;
            }
            Event::Eof | Event::Key(Key::Escape) => return Ok(ExitCode::SUCCESS),
            Event::Exit(code) => return Ok(ExitCode::from(code)),
            // R reads again at any size; other keys need room to act on.
            Event::Key(key @ Key::Character('r' | 'R')) => {
                view.handle(&key, size, || reader.start());
            }
            Event::Key(_) if size.is_small() => {}
            Event::Key(Key::Character('o' | 'O')) => {
                if let Some(code) = revision::drive(
                    session,
                    appearance,
                    target,
                    &mut opener,
                    view.suggested_sequence(),
                )? {
                    return Ok(code);
                }
                size = session.size()?;
            }
            Event::Key(key) => view.handle(&key, size, || reader.start()),
            Event::Idle => redraw = false,
        }
    }
}

/// Starts reads on one runtime that lives as long as the view, so every read
/// shares the store's connection pool with the runtime that drives it.
struct Reader {
    store: Arc<HttpStore>,
    volume: String,
    runtime: Option<tokio::runtime::Runtime>,
}

impl Reader {
    fn start(&self) -> io::Result<Receiver<Reading>> {
        let runtime = self
            .runtime
            .as_ref()
            .ok_or_else(|| io::Error::other("the read runtime has stopped"))?;
        let (sender, receiver) = mpsc::channel();
        let store = Arc::clone(&self.store);
        let volume = self.volume.clone();
        drop(runtime.spawn(async move {
            let result = store.status_once(&volume).await.map_err(Failure::from);
            let _ = sender.send(Reading::new(result, crate::WallClock.now()));
        }));
        Ok(receiver)
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        // Leaving the view must not wait for a read still in flight, nor for
        // a blocking task such as a stalled name lookup.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// One completed read: what it found and the client time it was decoded.
#[derive(Debug, Clone)]
pub(super) struct Reading {
    outcome: Outcome,
    at: Timestamp,
}

#[derive(Debug, Clone)]
enum Outcome {
    Observed(VolumeStatus),
    Refused(StatusRefusal),
    Unavailable(StatusServiceReason),
    Internal,
    Failed(Failure),
}

#[derive(Debug, Clone)]
enum Failure {
    Local(String),
    Transport(String),
    Elapsed,
    Protocol(String),
}

impl From<AuthorityError> for Failure {
    fn from(error: AuthorityError) -> Self {
        match error {
            AuthorityError::Request(error) => Self::Local(error.to_string()),
            AuthorityError::Transport(error) => Self::Transport(error.to_string()),
            AuthorityError::Elapsed => Self::Elapsed,
            AuthorityError::Backend(error) => Self::Protocol(error.to_string()),
        }
    }
}

impl Reading {
    fn new(result: Result<StatusResponse, Failure>, at: Timestamp) -> Self {
        let outcome = match result {
            Ok(StatusResponse::Observed(checked)) => Outcome::Observed(checked.observation()),
            Ok(StatusResponse::Refused(refusal)) => Outcome::Refused(refusal),
            Ok(StatusResponse::ServiceUnavailable(reason)) => Outcome::Unavailable(reason),
            Ok(StatusResponse::Internal) => Outcome::Internal,
            Err(failure) => Outcome::Failed(failure),
        };
        Self { outcome, at }
    }

    fn label(&self) -> &'static str {
        match &self.outcome {
            Outcome::Observed(_) => "Observed",
            Outcome::Refused(_) => "Refused",
            Outcome::Unavailable(_) => "Unavailable",
            Outcome::Internal => "Server error",
            // Each failure names its kind, so even the compact view tells
            // them apart.
            Outcome::Failed(Failure::Local(_)) => "Read failed: not sent",
            Outcome::Failed(Failure::Transport(_)) => "Read failed: exchange",
            Outcome::Failed(Failure::Elapsed) => "Read failed: deadline",
            Outcome::Failed(Failure::Protocol(_)) => "Read failed: protocol",
        }
    }

    fn explanation(&self) -> String {
        // The code and token come from the transport's own identification,
        // so the view names exactly what the transport checked.
        let (answer, text) = match &self.outcome {
            Outcome::Observed(_) => return String::new(),
            Outcome::Refused(refusal) => (
                StatusResponse::Refused(*refusal),
                match refusal {
                    StatusRefusal::UnknownVolume => "The server has no volume with this name.",
                    StatusRefusal::NoLog => {
                        "This volume has no publication authority log on this server."
                    }
                    StatusRefusal::UnknownTarget => "This server does not offer authority status.",
                    StatusRefusal::BadRequest => "The server refused the request.",
                    StatusRefusal::MethodNotAllowed => {
                        "The server does not allow this status read."
                    }
                    StatusRefusal::TooLarge => "The server refused the request as too large.",
                },
            ),
            Outcome::Unavailable(reason) => (
                StatusResponse::ServiceUnavailable(*reason),
                match reason {
                    StatusServiceReason::Unavailable => "The authority is temporarily unavailable.",
                    StatusServiceReason::Fenced => {
                        "The authority is fenced and not serving status."
                    }
                    StatusServiceReason::Stopped => "The authority is stopping.",
                },
            ),
            Outcome::Internal => (
                StatusResponse::Internal,
                "The server reported an internal error.",
            ),
            Outcome::Failed(failure) => {
                return match failure {
                    Failure::Local(error) => format!("Could not send the read: {error}"),
                    Failure::Transport(error) => {
                        format!("The exchange with the server failed: {error}")
                    }
                    Failure::Elapsed => {
                        "The server did not answer before the read deadline.".to_owned()
                    }
                    Failure::Protocol(error) => {
                        format!("The answer failed a protocol check: {error}")
                    }
                };
            }
        };
        let (status, token) = answer.identification();
        format!("{text} ({status} {})", token.unwrap_or("no token"))
    }
}

pub(super) struct StatusView {
    endpoint: String,
    volume: String,
    current: Option<Reading>,
    last_observed: Option<Reading>,
    pending: Option<Receiver<Reading>>,
    /// R was pressed while a read was pending: read once more after it.
    queued: bool,
    start_error: Option<String>,
    /// The top body row as (source line, wrapped row within it), so a
    /// resize that rewraps the body keeps the same field at the top.
    anchor: (usize, usize),
}

impl StatusView {
    pub(super) fn new(target: &Target) -> Self {
        Self {
            endpoint: target.endpoint.clone(),
            volume: target.volume.as_str().to_owned(),
            current: None,
            last_observed: None,
            pending: None,
            queued: false,
            start_error: None,
            anchor: (0, 0),
        }
    }

    fn suggested_sequence(&self) -> Option<u64> {
        let Outcome::Observed(status) = &self.current.as_ref()?.outcome else {
            return None;
        };
        status.head.as_ref()?.root.map(|(seq, _)| seq)
    }

    fn refresh(&mut self, start: impl FnOnce() -> io::Result<Receiver<Reading>>) {
        if self.pending.is_some() {
            self.queued = true;
            return;
        }
        match start() {
            Ok(receiver) => {
                self.pending = Some(receiver);
                self.start_error = None;
            }
            Err(error) => self.fail(format!("Could not start the read: {error}")),
        }
    }

    pub(super) fn poll(&mut self) -> bool {
        let Some(receiver) = &self.pending else {
            return false;
        };
        let reading = match receiver.try_recv() {
            Ok(reading) => reading,
            Err(TryRecvError::Empty) => return false,
            Err(TryRecvError::Disconnected) => {
                self.pending = None;
                self.fail("The read ended without a result.".to_owned());
                return true;
            }
        };
        self.pending = None;
        self.accept(reading);
        true
    }

    /// A read that produced no answer. The previous result is no longer
    /// current; an observation stays visible as the earlier one.
    fn fail(&mut self, error: String) {
        if let Some(previous) = self.current.take()
            && matches!(previous.outcome, Outcome::Observed(_))
        {
            self.last_observed = Some(previous);
        }
        self.start_error = Some(error);
        self.anchor = (0, 0);
    }

    fn accept(&mut self, reading: Reading) {
        self.start_error = None;
        if matches!(reading.outcome, Outcome::Observed(_)) {
            self.last_observed = None;
        } else if let Some(previous) = self.current.take()
            && matches!(previous.outcome, Outcome::Observed(_))
        {
            self.last_observed = Some(previous);
        }
        self.current = Some(reading);
        self.anchor = (0, 0);
    }

    /// The index of the anchored row in `rows`, at most `last`.
    fn first(&self, rows: &[(usize, String)], last: usize) -> usize {
        let (line, within) = self.anchor;
        let start = rows.partition_point(|(source, _)| *source < line);
        let count = rows.get(start..).map_or(0, |rest| {
            rest.iter()
                .take_while(|(source, _)| *source == line)
                .count()
        });
        (start + within.min(count.saturating_sub(1))).min(last)
    }

    fn handle(
        &mut self,
        key: &Key,
        size: Size,
        start: impl FnOnce() -> io::Result<Receiver<Reading>>,
    ) {
        match key {
            Key::Character('r' | 'R') => self.refresh(start),
            Key::Up | Key::Down => {
                let width = size.cols.saturating_sub(1);
                let rows = wrap_rows(&self.body(width), width);
                let last = rows.len().saturating_sub(body_height(size));
                let first = self.first(&rows, last);
                let next = if matches!(key, Key::Up) {
                    first.saturating_sub(1)
                } else {
                    (first + 1).min(last)
                };
                self.anchor = anchor_of(&rows, next);
            }
            _ => {}
        }
    }

    fn state(&self) -> String {
        match (&self.pending, &self.current, &self.start_error) {
            (Some(_), None, _) => "Reading...".to_owned(),
            // The last result stays named while the next read runs, so a
            // compact view that shows only this line never skips it.
            // The result first, so a clipped compact line still shows it.
            (Some(_), Some(reading), _) => format!("{} (refreshing...)", reading.label()),
            (None, _, Some(_)) => "Read failed: no result".to_owned(),
            (None, Some(reading), None) => reading.label().to_owned(),
            (None, None, None) => "Not read".to_owned(),
        }
    }

    pub(super) fn body(&self, width: usize) -> String {
        let mut fields = Fields::default();
        fields.add("Endpoint", &self.endpoint);
        fields.add("Volume", &self.volume);
        fields.add("Source", "Authority status read over pinned TLS");
        if let Some(error) = &self.start_error {
            fields.add("Read", error);
        }
        if let Some(reading) = &self.current {
            let label = match reading.outcome {
                Outcome::Observed(_) => "Observed",
                _ => "Read at",
            };
            fields.add(label, &format!("{} (client clock)", utc(reading.at)));
            match &reading.outcome {
                Outcome::Observed(status) => observation(&mut fields, status),
                _ => fields.add("Result", &reading.explanation()),
            }
        }
        if let Some(previous) = &self.last_observed
            && let Outcome::Observed(status) = &previous.outcome
        {
            fields.break_section();
            fields.add(
                "Earlier",
                &format!("Observed {} (client clock)", utc(previous.at)),
            );
            observation(&mut fields, status);
        }
        fields.break_section();
        fields.add(
            "Revision",
            "None selected. Nothing on this screen is a verified revision.",
        );
        fields.add(
            "Note",
            "The authority reports its head. This client checked no root signature or tree for it.",
        );
        fields.render(width < 48)
    }

    pub(super) fn frame(&mut self, size: Size, appearance: Appearance) -> Frame {
        let mut frame = Frame::default();
        let width = size.cols.saturating_sub(1);
        let color = matches!(appearance, Appearance::Color(_));
        let state = self.state();
        if size.is_small() {
            line(&mut frame, 1, width, &state, color);
            if size.rows >= 2 {
                line(&mut frame, 2, width, "Resize terminal", false);
            }
            if size.rows >= 3 {
                line(&mut frame, 3, width, "Esc exit", false);
            }
            return frame;
        }
        line(
            &mut frame,
            1,
            width,
            &format!("Status  {}", self.volume),
            false,
        );
        line(&mut frame, 2, width, &state, color);
        let rows = wrap_rows(&self.body(width), width);
        let height = body_height(size);
        let first = self.first(&rows, rows.len().saturating_sub(height));
        for (index, (_, text)) in rows.iter().skip(first).take(height).enumerate() {
            line(&mut frame, 3 + index, width, text, false);
        }
        let scroll = rows.len() > height;
        let footer = match (scroll, width) {
            (true, 52..) => "R Refresh  Up/Down Scroll  Esc Exit  O Open revision",
            (false, 36..) => "R Refresh  Esc Exit  O Open revision",
            (true, 35..) => "R Refresh  Up/Down Scroll  Esc Exit",
            (false, 24..) => "R Refresh  Esc Exit",
            (true, _) => "R  Up/Down  Esc",
            (false, _) => "R  Esc",
        };
        line(&mut frame, size.rows, width, footer, false);
        frame
    }
}

fn observation(fields: &mut Fields, status: &VolumeStatus) {
    fields.add("Epoch", &hex(&status.epoch.to_bytes()));
    fields.add("Head", &head_summary(status));
    if let Some(head) = &status.head {
        if let Some((_, id)) = head.root {
            fields.add("Root id", &id.to_string());
        }
        fields.add(
            "Next",
            &head.next_seq.map_or_else(
                || "No sequence remains".to_owned(),
                |seq| format!("Sequence {seq}"),
            ),
        );
    }
    fields.add(
        "Open",
        &status.open.map_or_else(
            || "No open decision".to_owned(),
            |open| {
                format!(
                    "Decision {} for candidate {}",
                    open.entry_seq, open.candidate_id
                )
            },
        ),
    );
}

/// Labelled rows. A wide layout aligns values in one column; a narrow one
/// writes `Label: value` so the value can start on the same row.
#[derive(Default)]
struct Fields(Vec<Option<(&'static str, String)>>);

impl Fields {
    fn add(&mut self, label: &'static str, value: &str) {
        self.0.push(Some((label, value.to_owned())));
    }

    fn break_section(&mut self) {
        self.0.push(None);
    }

    fn render(&self, narrow: bool) -> String {
        let mut body = String::new();
        for field in &self.0 {
            match field {
                None => body.push('\n'),
                Some((label, value)) if narrow => {
                    let _ = writeln!(body, "{label}: {value}");
                }
                Some((label, value)) => {
                    let _ = writeln!(body, "{label:<VALUE_COLUMN$}{value}");
                }
            }
        }
        body.truncate(body.trim_end().len());
        body
    }
}

fn head_summary(status: &VolumeStatus) -> String {
    match &status.head {
        None => "Unknown: no completed head check (the last one failed or none has run)".to_owned(),
        Some(head) => match head.root {
            None => "Empty chain, as last checked by the authority".to_owned(),
            Some((seq, _)) => format!("Sequence {seq}, as last checked by the authority"),
        },
    }
}

/// The (source line, wrapped row within that line) of `rows[index]`.
fn anchor_of(rows: &[(usize, String)], index: usize) -> (usize, usize) {
    let Some((line, _)) = rows.get(index) else {
        return (0, 0);
    };
    let start = rows.partition_point(|(source, _)| source < line);
    (*line, index.saturating_sub(start))
}

/// Wrap at spaces, tagging each row with the index of its source line. A
/// wide field's value continues under its value column, and a token longer
/// than the line, such as a grain id, is split.
pub(super) fn wrap_rows(body: &str, width: usize) -> Vec<(usize, String)> {
    let width = width.max(1);
    let mut rows = Vec::new();
    for (line, source) in body.lines().enumerate() {
        let cells: String = source.chars().map(terminal_char).collect();
        let indent = if width >= 48
            && cells.get(VALUE_COLUMN - 2..VALUE_COLUMN) == Some("  ")
            && !cells.starts_with(' ')
        {
            VALUE_COLUMN
        } else {
            0
        };
        let (prefix, rest) = cells.split_at_checked(indent).unwrap_or(("", &cells));
        let pad = " ".repeat(indent);
        let mut row = prefix.to_owned();
        let mut fresh = true;
        let before = rows.len();
        for word in rest.split(' ').filter(|word| !word.is_empty()) {
            let mut word = word;
            while !word.is_empty() {
                let space = usize::from(!fresh);
                if row.len() + space + word.len() <= width {
                    if !fresh {
                        row.push(' ');
                    }
                    row.push_str(word);
                    fresh = false;
                    break;
                }
                if fresh || word.len() > width - indent {
                    // Split here only if a space and one cell still fit.
                    if !fresh && row.len() + 2 > width {
                        rows.push((line, std::mem::replace(&mut row, pad.clone())));
                        fresh = true;
                        continue;
                    }
                    if !fresh {
                        row.push(' ');
                    }
                    let room = width.saturating_sub(row.len()).min(word.len());
                    let (head, tail) = word.split_at_checked(room).unwrap_or((word, ""));
                    row.push_str(head);
                    word = tail;
                }
                rows.push((line, std::mem::replace(&mut row, pad.clone())));
                fresh = true;
            }
        }
        if !row.trim().is_empty() || rows.len() == before {
            rows.push((line, row));
        }
    }
    rows
}

fn body_height(size: Size) -> usize {
    size.rows.saturating_sub(3)
}

/// Format a Unix timestamp as `YYYY-MM-DD HH:MM:SS UTC`.
pub(super) fn utc(at: Timestamp) -> String {
    let days = at.secs.div_euclid(86_400);
    let seconds = at.secs.rem_euclid(86_400);
    // Civil-from-days, proleptic Gregorian calendar (H. Hinnant).
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        seconds / 3600,
        seconds % 3600 / 60,
        seconds % 60
    )
}

#[cfg(test)]
mod tests;
