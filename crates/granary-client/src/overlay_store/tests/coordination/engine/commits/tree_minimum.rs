// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The least cap a commit of the present names needs, the mount warning below
//! it, and what a refusal for the cap tells the operator.

use super::*;
use crate::local_report::{CapRetry, reports_of};
use crate::overlay_store::tests::{
    CapacityWarning, capacity_warning,
    incremental::{Base, dir},
};
use granary_core::manifest::SymlinkTarget;

/// The terms of the cap check, as the store reports them between operations.
struct Held {
    charged: u64,
    reserved: u64,
    captured: u64,
}

impl Held {
    fn of(f: &Fixture) -> Self {
        let summary = f
            .store
            .lock()
            .unwrap()
            .overlay_transaction(|t| Ok(t.observation()?.summary))
            .unwrap();
        Self {
            charged: summary.charged_bytes,
            reserved: summary.reserved_bytes,
            captured: summary.captured_bytes,
        }
    }

    fn total(&self) -> u64 {
        self.charged + self.reserved + self.captured
    }
}

/// A clean tree over `base` whose cap leaves room for everything.
async fn roomy(base: &mut Base) -> Fixture {
    Fixture::over_capped(super::super::incremental::basis_of(base).await, 1 << 30)
        .await
        .unwrap()
}

/// Whether a commit's capture and seal fit under `cap`. The fixture is left
/// with an open lane and nothing held.
fn commit_fits(f: &Fixture, cap: u64) -> bool {
    let mut local = f.store.lock().unwrap();
    local.cap_for_test(cap);
    let serial = local.close_sync_admission().unwrap();
    let captured = local.capture_commit(serial, SyncOptions::default().workspace_bytes, true);
    let (seal, charge) = match &captured {
        Ok((_, charge, seal)) => (seal.as_ref(), *charge),
        Err(CoordinationError::Overlay(OverlayError::Refused("OverlayCapacityExhausted"))) => {
            (None, 0)
        }
        Err(error) => panic!("cap={cap}: {error}"),
    };
    local.cap_for_test(1 << 30);
    local.cancel_unsent_commit(serial, seal, charge).unwrap();
    captured.is_ok()
}

/// What a seal's graph charges for the journal records of a clean tree: 256
/// bytes and its encoding for each.
fn journal_graph(f: &Fixture) -> u64 {
    let scan = budget::journal(f);
    let header = codec::encode_journal(&scan.header, &[]).unwrap().len();
    256 * (scan.state.next_seq() - 1) + (scan.valid_len - header) as u64
}

/// The smallest cap that a commit fits under.
fn smallest_cap(f: &Fixture) -> u64 {
    let (mut refused, mut fits) = (0, 1 << 30);
    assert!(commit_fits(f, fits));
    while fits - refused > 1 {
        let cap = refused + (fits - refused) / 2;
        if commit_fits(f, cap) {
            fits = cap;
        } else {
            refused = cap;
        }
    }
    fits
}

fn symlink(path: &str, target: &str) -> OverlayEntry {
    OverlayEntry {
        kind: OverlayKind::Symlink {
            target: SymlinkTarget::new(target.as_bytes().to_vec()).unwrap(),
        },
        size: target.len() as u64,
        ..dir(path)
    }
}

/// One tree per shape that the name charges treat differently.
fn shapes() -> [(&'static str, Base); 4] {
    let mut flat = Base::new();
    for index in 0..40 {
        flat.file(&format!("file-{index:02}"), b"flat");
    }
    let mut nested = Base::new();
    let mut path = String::new();
    for level in 0..12 {
        path = format!("{path}{level:02}{}", "n".repeat(200));
        nested.dir(&path);
        path.push('/');
    }
    nested.file(&format!("{path}leaf"), b"nested");
    let mut links = Base::new();
    for index in 0..8 {
        let target = "t/".repeat(1_500 + index);
        links
            .entries
            .push(symlink(&format!("link-{index}"), &target));
    }
    let mut wide = Base::new();
    wide.dir("übergröße")
        .file("übergröße/数据.txt", "数据".as_bytes());
    wide.entries.push(symlink("ссылка", "übergröße/数据.txt"));
    [
        ("flat", flat),
        ("nested", nested),
        ("links", links),
        ("multi-byte", wide),
    ]
}

/// The minimum misses the smallest working cap by exactly what it leaves out:
/// the area's files, their journal records and the other reserves. Below it
/// the mount warns once.
#[tokio::test]
async fn the_minimum_leaves_out_only_the_files_and_the_other_reserves() {
    let mut cases = 0;
    for (shape, mut base) in shapes() {
        let expected = base.entries.len() as u64;
        let f = roomy(&mut base).await;
        let held = Held::of(&f);
        let (names, minimum) = f.store.lock().unwrap().commit_minimum_for_test().unwrap();
        assert_eq!(names, expected, "shape={shape}");
        let fits = smallest_cap(&f);
        assert_eq!(
            fits - minimum,
            held.total() - granary_core::overlay_ownership::REPLACEMENT_RESERVE + journal_graph(&f),
            "shape={shape}"
        );
        assert!(!commit_fits(&f, minimum - 1), "shape={shape}");
        let warned = [minimum - 1, minimum, fits].map(|cap| {
            reports_of(|| {
                let mut local = f.store.lock().unwrap();
                local.cap_for_test(cap);
                local.warn_if_tree_above_cap();
            })
            .1
        });
        let cap = minimum - 1;
        assert_eq!(
            warned,
            [
                vec![capacity_warning(
                    CapacityWarning::Tree,
                    Some(names),
                    cap,
                    Some(minimum),
                    CapRetry::Mount
                )],
                vec![],
                vec![]
            ],
            "shape={shape}"
        );
        cases += 1;
    }
    assert_eq!(cases, 4);
}

#[tokio::test]
async fn the_mount_warns_when_the_commit_floor_overflows() {
    let mut base = Base::new();
    let f = roomy(&mut base).await;
    let mut local = f.store.lock().unwrap();
    local.cap_for_test(u64::MAX);
    local.set_ownership_reserve_for_test(u64::MAX);
    let ((), reports) = reports_of(|| local.warn_if_tree_above_cap());
    assert_eq!(
        reports,
        [capacity_warning(
            CapacityWarning::Tree,
            Some(0),
            u64::MAX,
            None,
            CapRetry::Mount
        )]
    );
}

/// The lane's own reservation and the seal after it each name what the failed
/// step would have held.
#[tokio::test]
async fn a_refused_commit_names_the_step_that_did_not_fit() {
    let mut base = Base::new();
    base.dir("d").file("d/f", b"published");
    let f = roomy(&mut base).await;
    let held = Held::of(&f).total();
    let graph = {
        let mut local = f.store.lock().unwrap();
        let serial = local.close_sync_admission().unwrap();
        let (_, charge, seal) = local
            .capture_commit(serial, SyncOptions::default().workspace_bytes, true)
            .unwrap();
        local
            .cancel_unsent_commit(serial, seal.as_ref(), charge)
            .unwrap();
        charge
    };
    let first = held + graph - 1;
    let seal = smallest_cap(&f) - 1;
    assert!(first < seal);
    for cap in [first, seal] {
        // This store has a live mount's clock, and new figures wait a minute.
        budget::advance_outage(Duration::from_mins(1)).await;
        assert_eq!(
            reports_of(|| assert!(!commit_fits(&f, cap))).1,
            [capacity_warning(
                CapacityWarning::Overlay,
                Some(2),
                cap,
                Some(cap + 1),
                CapRetry::Mount
            )]
        );
        // The same refusal again is not told again.
        assert_eq!(
            reports_of(|| assert!(!commit_fits(&f, cap))).1,
            Vec::<String>::new()
        );
    }
}

/// The minimum counts a seal. Every commit a mount makes takes one, so below
/// the smallest cap of a sealed capture a whole commit is refused too, also
/// when only a name changed.
#[tokio::test]
async fn a_mounts_own_commit_needs_the_seal_that_the_minimum_counts() {
    let mut fits = 0;
    for change in ["none", "folder", "file"] {
        let mut base = Base::new();
        base.dir("d").file("d/f", b"published");
        let f = roomy(&mut base).await;
        match change {
            "folder" => {
                let create = granary_core::overlay_journal::Record::Create {
                    at: crate::overlay_store::tests::incremental::loc("new"),
                    kind: granary_core::overlay_journal::CreateKind::Dir,
                };
                let mut local = f.store.lock().unwrap();
                local
                    .overlay_transaction(|t| t.namespace_record(create).map(drop))
                    .unwrap();
            }
            "file" => {
                f.create("new", b"bytes");
            }
            _ => {}
        }
        let smallest = smallest_cap(&f);
        let refused = |result: Result<(), CoordinationError>| {
            matches!(
                result,
                Err(CoordinationError::Overlay(OverlayError::Refused(
                    "OverlayCapacityExhausted"
                )))
            )
        };
        f.store.lock().unwrap().cap_for_test(smallest - 1);
        let below = f
            .engine
            .construct_commit(SyncOptions::default(), &mut Entropy(3))
            .await
            .map(drop);
        assert!(refused(below), "change={change}");
        f.store.lock().unwrap().cap_for_test(1 << 30);
        f.engine
            .construct_commit(SyncOptions::default(), &mut Entropy(4))
            .await
            .unwrap_or_else(|error| panic!("change={change}: {error}"));
        fits += 1;
    }
    assert_eq!(fits, 3);
}

/// A landed commit starts both limits anew, so a later refusal is told again
/// within the minute.
#[tokio::test]
async fn a_landed_commit_lets_the_next_refusal_be_told() {
    let mut base = Base::new();
    base.file("f", b"published");
    let f = roomy(&mut base).await;
    let told = || {
        reports_of(|| {
            assert!(!commit_fits(&f, 1));
            let mut local = f.store.lock().unwrap();
            local.cap_for_test(1);
            assert!(local.set_carrier_root_for_test(Vec::new()).is_err());
            local.cap_for_test(1 << 30);
        })
        .1
        .iter()
        .map(|line| {
            line.split_once('(')
                .unwrap()
                .1
                .split_once(')')
                .unwrap()
                .0
                .to_owned()
        })
        .collect::<Vec<_>>()
    };
    let both = ["OverlayCapacityExhausted", "IntentCapExhausted"];
    assert_eq!(told(), both);
    assert_eq!(told(), Vec::<String>::new());
    f.create("new", b"bytes");
    takeover::tree_commit(&f, 3).await.unwrap();
    assert_eq!(told(), both);
}
