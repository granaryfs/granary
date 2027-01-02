// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Record {
    number: u64,
    bytes: &'static [u8],
}

const SEED: Record = Record {
    number: 0,
    bytes: b"seed",
};
const FIRST: Record = Record {
    number: 1,
    bytes: b"first advance",
};
const SECOND: Record = Record {
    number: 2,
    bytes: b"second advance",
};
const RIVAL_SEED: Record = Record {
    bytes: b"rival seed",
    ..SEED
};
const RIVAL_FIRST: Record = Record {
    bytes: b"changed retry",
    ..FIRST
};
const GRANT_DEADLINE: u64 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    Acknowledged,
    Uncertain,
}

#[derive(Clone, Copy, Debug)]
enum Event {
    Admit(Record),
    Restart,
    List(Option<u64>),
    Read(Record),
    ConfirmList(Option<u64>),
    /// The attempted record, send tick and observed reply.
    Send(Record, u64, Reply),
    Establish,
    SaveFloor(Record),
    Use,
}
use Event::{Admit, ConfirmList, Establish, List, Read, Restart, SaveFloor, Send, Use};

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    AdmissionDiffers,
    Unestablished,
    IncompleteRead,
    ReadAboveTip,
    TipChanged,
    EffectUnproved,
    EstablishedSeedLost,
    ExpiredGrant,
    FloorDiffers(u64),
    RetryDiffers,
    UncheckedAbsence,
    MissingPostReadList,
}

const EMPTY: &[Event] = &[List(None), ConfirmList(None)];
const ESTABLISH: &[Event] = &[
    Admit(SEED),
    Restart,
    List(None),
    ConfirmList(None),
    Send(SEED, 1, Reply::Acknowledged),
    List(Some(0)),
    Read(SEED),
    ConfirmList(Some(0)),
    Establish,
    SaveFloor(SEED),
];
const FIRST_ATTEMPT: &[Event] = &[List(Some(0)), Read(SEED), Send(FIRST, 2, Reply::Uncertain)];
const ABSENCE: &[Event] = &[List(Some(0)), Read(SEED), ConfirmList(Some(0))];
const RETRY: &[Event] = &[Send(FIRST, 3, Reply::Acknowledged)];
const ADVANCE: &[Event] = &[
    List(Some(1)),
    Read(FIRST),
    Read(SEED),
    ConfirmList(Some(1)),
    SaveFloor(FIRST),
    Send(SECOND, 4, Reply::Acknowledged),
    List(Some(2)),
    Read(SECOND),
    Read(FIRST),
    Read(SEED),
    ConfirmList(Some(2)),
    Use,
    Restart,
];

const LAST_READ: &[Event] = &[List(Some(2)), Read(SECOND), Read(FIRST)];

/// The LIST and exact records observed during one tip check.
#[derive(Default)]
struct SelectorObservation {
    tip: Option<u64>,
    reads: BTreeMap<u64, &'static [u8]>,
    confirmed: bool,
}

/// Admission and establishment survive independently of each other and of the store observations.
#[derive(Default)]
struct SelectorHistory {
    admitted: Option<Record>,
    established: bool,
    floors: BTreeMap<u64, &'static [u8]>,
    pending: Option<(Record, Reply)>,
    observation: Option<SelectorObservation>,
}

impl SelectorObservation {
    /// Requires an exact read of the listed tip and its predecessor, when present.
    fn check_tip_reads(&self) -> Result<(), Refusal> {
        if let Some(tip) = self.tip
            && (!self.reads.contains_key(&tip)
                || tip
                    .checked_sub(1)
                    .is_some_and(|prev| !self.reads.contains_key(&prev)))
        {
            return Err(Refusal::IncompleteRead);
        }
        Ok(())
    }
}

impl SelectorHistory {
    /// Requires matching evidence for every retained floor, even below the latest pair.
    fn check_floors(&self, observation: &SelectorObservation) -> Result<(), Refusal> {
        for (number, bytes) in &self.floors {
            if observation.reads.get(number) != Some(bytes) {
                return Err(Refusal::FloorDiffers(*number));
            }
        }
        Ok(())
    }

    /// Requires a live grant and a valid advance or retry in this scope.
    fn check_send(&self, record: Record, at: u64) -> Result<(), Refusal> {
        if at >= GRANT_DEADLINE {
            return Err(Refusal::ExpiredGrant);
        }
        if record.number == 0 {
            if self.established {
                return Err(Refusal::EstablishedSeedLost);
            }
            if self.admitted != Some(record) {
                return Err(Refusal::AdmissionDiffers);
            }
        } else if !self.established {
            return Err(Refusal::Unestablished);
        }
        let observation = self.observation.as_ref().ok_or(Refusal::IncompleteRead)?;
        if let Some((prior, reply)) = self.pending {
            if record != prior {
                return Err(Refusal::RetryDiffers);
            }
            if reply != Reply::Uncertain || !observation.confirmed {
                return Err(Refusal::UncheckedAbsence);
            }
        }
        if record.number.checked_sub(1) != observation.tip
            || (record.number == 0 && !observation.confirmed)
        {
            return Err(Refusal::UncheckedAbsence);
        }
        observation.check_tip_reads()?;
        self.check_floors(observation)
    }

    /// Confirms the tip after the reads and clears a pending effect only on exact read-back.
    fn confirm_list(&mut self, tip: Option<u64>) -> Result<(), Refusal> {
        let observation = self.observation.as_mut().ok_or(Refusal::IncompleteRead)?;
        if observation.tip != tip {
            return Err(Refusal::TipChanged);
        }
        observation.check_tip_reads()?;
        observation.confirmed = true;
        if let Some((record, _)) = self.pending
            && tip.is_some_and(|tip| tip >= record.number)
        {
            if observation.reads.get(&record.number) != Some(&record.bytes) {
                return Err(Refusal::EffectUnproved);
            }
            self.pending = None;
        }
        Ok(())
    }
}

/// Checks a single-scope history and rejects reads that contradict its LIST.
fn check_selector_trace(events: &[Event]) -> Result<(), Refusal> {
    let mut history = SelectorHistory::default();
    for &event in events {
        match event {
            Admit(seed) if seed.number == 0 && history.admitted.is_none() => {
                history.admitted = Some(seed);
            }
            Admit(_) => return Err(Refusal::AdmissionDiffers),
            Restart => history.observation = None,
            List(tip) => {
                history.observation = Some(SelectorObservation {
                    tip,
                    ..Default::default()
                });
            }
            Read(record) => {
                let observation = history
                    .observation
                    .as_mut()
                    .ok_or(Refusal::IncompleteRead)?;
                if Some(record.number) > observation.tip {
                    return Err(Refusal::ReadAboveTip);
                }
                observation.confirmed = false;
                observation.reads.insert(record.number, record.bytes);
            }
            ConfirmList(tip) => history.confirm_list(tip)?,
            Send(record, at, reply) => {
                history.check_send(record, at)?;
                history.pending = Some((record, reply));
                history.observation = None;
            }
            Establish | SaveFloor(_) | Use => {
                let observation = history
                    .observation
                    .as_ref()
                    .filter(|check| check.confirmed)
                    .ok_or(Refusal::MissingPostReadList)?;
                history.check_floors(observation)?;
                if let Establish = event {
                    let seed = history.admitted.ok_or(Refusal::AdmissionDiffers)?;
                    if observation.tip != Some(0) || observation.reads.get(&0) != Some(&seed.bytes)
                    {
                        return Err(Refusal::AdmissionDiffers);
                    }
                    history.established = true;
                } else if !history.established || observation.tip.is_none() {
                    return Err(Refusal::Unestablished);
                } else if let SaveFloor(record) = event {
                    if observation.reads.get(&record.number) != Some(&record.bytes) {
                        return Err(Refusal::FloorDiffers(record.number));
                    }
                    history.floors.insert(record.number, record.bytes);
                }
            }
        }
    }
    Ok(())
}

/// Each planted history reaches its own refusal.
#[test]
fn selector_refuses_incorrect_traces() {
    let pending = [ESTABLISH, FIRST_ATTEMPT].concat();
    let checked_absence = [pending.as_slice(), ABSENCE].concat();
    let before_last_read = [checked_absence.as_slice(), RETRY, ADVANCE].concat();
    let contradictory = &[List(Some(0)), Read(SEED), Read(FIRST), ConfirmList(Some(0))];
    let cases: [(&[&[Event]], Refusal); 9] = [
        (
            &[
                ESTABLISH,
                &[Restart],
                EMPTY,
                &[Send(SEED, 2, Reply::Acknowledged)],
            ],
            Refusal::EstablishedSeedLost,
        ),
        (
            &[
                &checked_absence,
                &[Send(FIRST, GRANT_DEADLINE, Reply::Acknowledged)],
            ],
            Refusal::ExpiredGrant,
        ),
        (
            &[
                &before_last_read,
                LAST_READ,
                &[Read(RIVAL_SEED), ConfirmList(Some(2)), Use],
            ],
            Refusal::FloorDiffers(0),
        ),
        (
            &[
                &checked_absence,
                &[Send(RIVAL_FIRST, 3, Reply::Acknowledged)],
            ],
            Refusal::RetryDiffers,
        ),
        (
            &[&pending, &[List(Some(0)), Read(SEED)], RETRY],
            Refusal::UncheckedAbsence,
        ),
        (&[&pending, contradictory, RETRY], Refusal::ReadAboveTip),
        (
            &[&before_last_read, contradictory, &[Use]],
            Refusal::ReadAboveTip,
        ),
        (&[ESTABLISH, &[Restart, Use]], Refusal::MissingPostReadList),
        (
            &[&before_last_read, LAST_READ, &[Read(SEED), Use]],
            Refusal::MissingPostReadList,
        ),
    ];
    for (parts, refusal) in cases {
        assert_eq!(
            check_selector_trace(&parts.concat()),
            Err(refusal),
            "{parts:?}"
        );
    }
}

const SEED_KEY: &str = "ffffffffffffffff";
const ACCEPTED_REQUESTS: &[(&str, &str)] = &[
    ("", "list"),
    ("", "list"),
    (SEED_KEY, "create"),
    ("", "list"),
    (SEED_KEY, "read"),
    ("", "list"),
    ("", "list"),
    (SEED_KEY, "read"),
    (NUMBERED_SEED, "create"),
    ("", "list"),
    (SEED_KEY, "read"),
    ("", "list"),
    (NUMBERED_SEED, "create"),
    ("", "list"),
    (NUMBERED_SEED, "read"),
    (SEED_KEY, "read"),
    ("", "list"),
    (NUMBERED_RACE, "create"),
    ("", "list"),
    (NUMBERED_RACE, "read"),
    (NUMBERED_SEED, "read"),
    (SEED_KEY, "read"),
    ("", "list"),
    ("", "list"),
    (NUMBERED_RACE, "read"),
    (NUMBERED_SEED, "read"),
    (SEED_KEY, "read"),
    ("", "list"),
];

/// Checks request order, reply classes and read-back bytes for the scripted history.
#[tokio::test]
async fn selector_accepts_checked_trace() {
    let history = [
        ESTABLISH,
        FIRST_ATTEMPT,
        ABSENCE,
        RETRY,
        ADVANCE,
        LAST_READ,
        &[Read(SEED), ConfirmList(Some(2)), Use],
    ]
    .concat();

    let stores = ScopedStores::numbered(
        "tests",
        Fault::SerialNumbered,
        Fault::SentTransportError(HttpErrorKind::Timeout),
    );
    let prefix = stores.prefix.clone().join(NUMBERED_RUN);
    let keys = [SEED_KEY, NUMBERED_SEED, NUMBERED_RACE];
    let path = |number| prefix.clone().join(keys[usize::try_from(number).unwrap()]);
    let listing = TracedList {
        script: ScriptedListStore::new(
            history
                .iter()
                .filter_map(|event| match event {
                    List(tip) | ConfirmList(tip) => Some(Ok(match tip {
                        Some(number) => page(
                            &[path(*number).as_ref()],
                            &[],
                            (*number > 0).then_some("older"),
                        ),
                        None => page(&[], &[], None),
                    })),
                    _ => None,
                })
                .collect(),
        ),
        trace: stores.first.requests.clone(),
        timing: ListTiming::Ready,
    };
    for &event in &history {
        match event {
            Send(record, _, reply) => {
                let store = match reply {
                    Reply::Acknowledged => &stores.first,
                    Reply::Uncertain => &stores.second,
                };
                let key = path(record.number);
                let result = tokio::time::timeout(
                    NUMBERED_LIMITS.request_timeout,
                    store.create(&key, PutPayload::from_static(record.bytes)),
                )
                .await
                .unwrap();
                assert!(
                    matches!(
                        (reply, &result),
                        (Reply::Acknowledged, CreateOutcome::Created(_))
                            | (Reply::Uncertain, CreateOutcome::Unknown(_))
                    ),
                    "{key}: expected {reply:?}, got {result:?}"
                );
            }
            Read(record) => {
                let (bytes, _) = read_bounded(&stores.first, &path(record.number), 64)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(bytes.as_slice(), record.bytes);
            }
            List(tip) | ConfirmList(tip) => {
                let response = list_numbered_page(&listing, &prefix, 1, None)
                    .await
                    .unwrap();
                let observed = response.objects().first().map(|meta| &meta.location);
                assert_eq!(observed, tip.map(path).as_ref());
            }
            _ => {}
        }
    }
    stores.assert_numbered_requests(ACCEPTED_REQUESTS);
    assert_eq!(check_selector_trace(&history), Ok(()));
}
