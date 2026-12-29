// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Canonical local mount control.

use crate::encoding::DecodeError;

mod codec;
pub use codec::{decode, encode, frame_length};

/// Common body magic.
pub const MAGIC: [u8; 8] = *b"GRNUMCTL";
/// Only supported wire version.
pub const VERSION: u16 = 1;
/// Maximum body allocation, excluding the four-byte length prefix.
pub const MAX_BODY: usize = 8192;
/// Maximum raw store path in Hello.
pub const MAX_STORE_PATH: usize = 4096;
/// Maximum name of a volume in a [`Status`]: an organization, a slash and a volume.
pub const MAX_STATUS_VOLUME: usize = 317;
/// Maximum server address in a [`Status`].
pub const MAX_STATUS_SERVER: usize = 2048;
/// Maximum cache path in a [`Status`].
pub const MAX_STATUS_CACHE: usize = 4096;
/// Maximum number of TLS pins in a [`Status`].
pub const MAX_STATUS_PINS: usize = 16;

/// One public daemon incarnation, drawn before mounting.
pub type Instance = [u8; 16];

/// Kernel identity independently observed by both processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountKey {
    pub namespace_dev: u64,
    pub namespace_ino: u64,
    pub mount_id: u32,
    pub fuse_major: u32,
    pub fuse_minor: u32,
}

/// The serving mode and its reporting parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    ReadOnly,
    Writable { bound_seconds: u32, store: Vec<u8> },
}
impl Mode {
    /// Check the bound and store path of a writable Hello. Borrows the path,
    /// so the decoder can check it before copying it.
    fn valid_writable_fields(bound_seconds: u32, store: &[u8]) -> bool {
        (1..=3600).contains(&bound_seconds)
            && (1..=MAX_STORE_PATH).contains(&store.len())
            && !store.contains(&0)
    }

    /// Validate reporting parameters before endpoint setup or allocation.
    ///
    /// # Errors
    /// Refuses writable bounds outside 1–3600 and empty, overlong or NUL paths.
    pub fn validate(&self) -> Result<(), Error> {
        if let Self::Writable {
            bound_seconds,
            store,
        } = self
            && !Self::valid_writable_fields(*bound_seconds, store)
        {
            return Err(invalid("mount control mode/bound/store"));
        }
        Ok(())
    }
}

/// A checked daemon advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub instance: Instance,
    pub key: MountKey,
    pub mode: Mode,
}

/// The daemon's complete decision, independent of its data report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultKind {
    Clean,
    RuntimeFailure,
    CacheCloseFailed,
    Stopped,
    Fenced,
}

/// Closed failure-class domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    Io,
    Refused,
    Conflict,
    Unavailable,
    Corrupt,
    Internal,
}

/// The shutdown's data outcome, including the recorded cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportKind {
    Committed(u64),
    Clean,
    Bound,
    Signal,
    UnknownCut,
    Failed(FailureClass),
    Internal,
    Fenced,
}

/// Counts read after shutdown, absent when unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Residue {
    pub files: u64,
    pub bytes: u64,
    pub operations: u64,
}

/// Status accompanying a complete daemon decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub kind: ReportKind,
    pub elapsed_ms: u64,
    pub residue: Option<Residue>,
}

/// Exchange refusal; credential failures send no frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    Starting,
    IdentityMismatch,
    MalformedRequest,
    Busy,
    Closing,
    CoordinatorLost,
}

/// What kind of failure ended a read. A code and never a text, because the text
/// of an error can hold a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadFailureCode {
    /// The server gave no usable answer.
    Unreachable,
    /// The certificate of the server matches none of the pins.
    WrongPin,
    /// The server refused access.
    Denied,
    /// The server does not have the content.
    Missing,
    /// The content does not match the signed version.
    Damaged,
    /// The server answered with something else.
    Server,
    /// The server was too busy to answer.
    Busy,
}
impl ReadFailureCode {
    /// The number of this code in a message, never zero.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Unreachable => 1,
            Self::WrongPin => 2,
            Self::Denied => 3,
            Self::Missing => 4,
            Self::Damaged => 5,
            Self::Server => 6,
            Self::Busy => 7,
        }
    }

    /// The code with this [`number`](Self::number).
    #[must_use]
    pub const fn from_number(number: u8) -> Option<Self> {
        Some(match number {
            1 => Self::Unreachable,
            2 => Self::WrongPin,
            3 => Self::Denied,
            4 => Self::Missing,
            5 => Self::Damaged,
            6 => Self::Server,
            7 => Self::Busy,
            _ => return None,
        })
    }

    /// Whether the cause can go away by itself. All others last until somebody
    /// changes something, so a later failure of this kind does not end them.
    #[must_use]
    pub const fn is_transient(self) -> bool {
        matches!(self, Self::Unreachable | Self::Busy)
    }
}

/// The last failed read, until a read from the server succeeds. A transient
/// failure does not take the place of a lasting one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadFailure {
    pub code: ReadFailureCode,
    /// Seconds since 1970.
    pub at: i64,
}

/// Why the writable mount's live commit loop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CommitStopReason {
    /// The authority refused writer ownership.
    OwnershipRefused = 1,
    /// The local writable store cannot continue.
    StoreFailed = 2,
    /// The served view is closed.
    ViewClosed = 3,
}

/// A failed commit step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitFailure {
    /// The Linux error number the mount's sync mapping gives this failure.
    pub code: u16,
    /// Seconds since 1970.
    pub at: i64,
}

/// Work and commit health relative to the version in this answer.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PublicationStatus {
    /// Seconds since 1970 when the slow commit retry schedule began.
    pub stalled_since: Option<i64>,
    /// The reason a live commit loop ended prematurely.
    pub stopped: Option<CommitStopReason>,
    /// The last failed step since a landing.
    pub last_failure: Option<CommitFailure>,
    /// Whether a retained publication might have landed without confirmation.
    pub unsettled: bool,
    /// The number of named files with pending content or length edits.
    pub unpublished_files: u64,
    /// The sum of their current logical sizes.
    pub unpublished_bytes: u64,
    /// Whether the journal retains edits relative to the served version.
    pub unpublished_changes: bool,
    /// Whether the amount of unpublished work is unknown. All three work fields are then zero or false.
    pub unpublished_unknown: bool,
}

/// The cache folder of a mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheStatus {
    pub path: Vec<u8>,
    pub limit_bytes: u64,
    /// Absent when this process does not count it.
    pub used_bytes: Option<u64>,
}

/// What a serving process says about its mount. Every time is in seconds since
/// 1970.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub instance: Instance,
    pub started: i64,
    /// `example.com/tools` for a mount by name, otherwise the plain volume name.
    pub volume: String,
    /// Absent when it is longer than [`MAX_STATUS_SERVER`], or when it was left
    /// out because it could show a secret.
    pub server: Option<String>,
    /// Empty when there are more than [`MAX_STATUS_PINS`].
    pub pins: Vec<[u8; 32]>,
    pub publisher_key: Option<[u8; 32]>,
    /// The version that the mount serves now.
    pub version: Option<u64>,
    pub cache: Option<CacheStatus>,
    /// Only for a writable mount, which looks for newer versions.
    pub unreachable_since: Option<i64>,
    pub read_failure: Option<ReadFailure>,
    /// Present when the process reports writable publication facts.
    pub publication: Option<PublicationStatus>,
}
impl Status {
    /// Check the status fields and the limits that keep the status in one body.
    ///
    /// # Errors
    /// Refuses an empty or overlong text or path, a control character in a
    /// text, NUL in a path, too many pins, version 0, and publication facts
    /// without a served version, inconsistent work counts, or a zero commit
    /// failure code.
    pub fn validate(&self) -> Result<(), Error> {
        let text = |text: &str, limit| {
            (1..=limit).contains(&text.len()) && !text.contains(|c: char| c.is_control())
        };
        let valid = text(&self.volume, MAX_STATUS_VOLUME)
            && self
                .server
                .as_ref()
                .is_none_or(|server| text(server, MAX_STATUS_SERVER))
            && self.pins.len() <= MAX_STATUS_PINS
            && self.cache.as_ref().is_none_or(|cache| {
                (1..=MAX_STATUS_CACHE).contains(&cache.path.len()) && !cache.path.contains(&0)
            });
        if !valid {
            return Err(invalid("mount control status text or list"));
        }
        if self.version == Some(0) {
            return Err(invalid("mount control status version"));
        }
        if let Some(publication) = self.publication {
            if self.version.is_none() {
                return Err(invalid(
                    "mount control publication without a served version",
                ));
            }
            if (publication.unpublished_files == 0 && publication.unpublished_bytes != 0)
                || (publication.unpublished_files != 0 && !publication.unpublished_changes)
                || (publication.unpublished_unknown && publication.unpublished_changes)
            {
                return Err(invalid("mount control unpublished work"));
            }
            if publication
                .last_failure
                .is_some_and(|failure| failure.code == 0)
            {
                return Err(invalid("mount control commit failure"));
            }
        }
        Ok(())
    }
}

/// One body. Stream ordering is checked by the exchange state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hello(Hello),
    Stop {
        instance: Instance,
        key: MountKey,
    },
    Accepted(Instance),
    Final {
        instance: Instance,
        result: ResultKind,
        report: Option<Report>,
    },
    Reject(Reject),
    /// Asks for a [`Status`]. It is never a request to stop.
    AskStatus {
        instance: Instance,
        key: MountKey,
        /// The random `max_read` of the mount. The numbers in `key` are used
        /// again at once after a mount is gone.
        mark: u32,
    },
    Status(Box<Status>),
}

/// A strict encoding/decoding failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    BadMagic,
    UnknownVersion(u16),
    Fields(DecodeError),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadMagic => f.write_str("bad mount control magic"),
            Self::UnknownVersion(v) => write!(f, "unknown mount control version {v}"),
            Self::Fields(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for Error {}
impl From<DecodeError> for Error {
    fn from(error: DecodeError) -> Self {
        Self::Fields(error)
    }
}
fn invalid(what: &'static str) -> Error {
    DecodeError::Invalid { what }.into()
}

fn report_result(result: ResultKind, report: ReportKind) -> bool {
    match report {
        ReportKind::Committed(_) | ReportKind::Clean => matches!(
            result,
            ResultKind::Clean | ResultKind::RuntimeFailure | ResultKind::CacheCloseFailed
        ),
        ReportKind::Bound | ReportKind::Signal | ReportKind::UnknownCut => {
            result == ResultKind::Stopped
        }
        ReportKind::Failed(_) | ReportKind::Internal => result == ResultKind::RuntimeFailure,
        ReportKind::Fenced => result == ResultKind::Fenced,
    }
}

impl Hello {
    /// Check the Final's identity, mode and report/result consistency.
    ///
    /// # Errors
    /// Refuses any non-Final, wrong instance or inconsistent combination.
    pub fn validate_final(&self, message: &Message) -> Result<(), Error> {
        let Message::Final {
            instance,
            result,
            report,
        } = message
        else {
            return Err(invalid("mount control message order"));
        };
        if *instance != self.instance {
            return Err(invalid("mount control instance"));
        }
        let valid = match (&self.mode, report) {
            (Mode::ReadOnly, None) => matches!(
                result,
                ResultKind::Clean | ResultKind::RuntimeFailure | ResultKind::CacheCloseFailed
            ),
            (Mode::ReadOnly, Some(_)) => false,
            (Mode::Writable { .. }, None) => *result == ResultKind::RuntimeFailure,
            (Mode::Writable { .. }, Some(report)) => report_result(*result, report.kind),
        };
        if !valid {
            return Err(invalid("mount control final result/report/mode"));
        }
        Ok(())
    }
}
