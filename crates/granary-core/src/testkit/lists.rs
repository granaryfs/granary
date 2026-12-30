// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::LazyLock;

use crate::encoding::record::RecordOperation;
use crate::lists::RecordValue;
use crate::lists::dependency::{DependencyRow, FactRow, PackageFacts};
use crate::lists::file::FilePart;
use crate::lists::folder::{FolderPart, FolderProfile};
use crate::lists::ordered::{NeutralRow, OrderedBlock, ValueChunk, scoped_block_decode_probe};
use crate::lists::path::{PathRow, TreePath};
use crate::lists::rules::{RuleRow, VolumeRules};
use crate::manifest::Name;
use crate::root::{
    ControlRoute, ControlRouteConfig, CopyLane, NumberedScope, ReceiptSetup, RootLocation,
    RootLocator, RootProtocol,
};

mod walk;
pub use walk::list_walk_probe;

/// Outcomes reported by [`ordered_blocks_decode_probe`] for one input.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool records acceptance by an independent decoder"
)]
pub struct OrderedBlocksProbeOutcome {
    /// Whether the input decoded and canonically re-encoded as a record value block.
    pub value_block: bool,
    /// Whether the input decoded and canonically re-encoded as a record value descriptor.
    pub value_descriptor: bool,
    /// Whether the input decoded and canonically re-encoded as a scoped ordered block under one of
    /// the fixed probe scopes.
    pub scoped_block: bool,
    /// Whether the input decoded and canonically re-encoded as a bound path row.
    pub path_row: bool,
    /// Whether the input decoded and canonically re-encoded as a [`RootLocator`].
    pub locator: bool,
    /// Whether the input decoded and canonically re-encoded as a [`ControlRoute`].
    pub route: bool,
    /// Whether the input decoded and canonically re-encoded as a [`ReceiptSetup`].
    pub receipt_setup: bool,
    /// Record number parsed by the fixed [`NumberedScope`] fixture, if any.
    pub numbered: Option<u64>,
    /// Copy number parsed by the fixed [`CopyLane`] fixture, if any.
    pub copy: Option<u64>,
}

/// Exercises file and folder part decoding and checks exact re-encoding of accepted input.
///
/// # Panics
/// Panics if an accepted part cannot reproduce its input bytes.
pub fn list_parts_decode_probe(data: &[u8]) {
    if let Ok(part) = FilePart::decode(data) {
        assert_eq!(part.encode().as_deref(), Ok(data));
    }
    for profile in [FolderProfile::WORKING, FolderProfile::COMPATIBILITY] {
        for operation in [
            RecordOperation::Read,
            RecordOperation::Decide,
            RecordOperation::Delete,
        ] {
            if let Ok(part) = FolderPart::decode(data, profile, operation) {
                assert_eq!(part.encode(profile).as_deref(), Ok(data));
            }
        }
    }
}

/// Shared lab control-route configuration used by unit tests and fuzz name probes.
pub(crate) const LAB_CONTROL_ROUTE: ControlRouteConfig<'static> = ControlRouteConfig {
    location: RootLocation {
        protocol: RootProtocol::ProtectedLocal,
        namespace: b"labfs",
        root: b"lab",
    },
    members: [
        b"list/a",
        b"list/b",
        b"cover",
        b"close",
        b"successor",
        b"repair",
    ],
    numbered_kinds: &[b"serving", b"export"],
};

/// Fixed scope and copy lane used to fuzz control storage-name parsers.
static CONTROL_NAMES: LazyLock<(NumberedScope, CopyLane)> = LazyLock::new(|| {
    let config = LAB_CONTROL_ROUTE;
    let mut parts = BTreeMap::new();
    let mut value = |raw| {
        RecordValue::build(raw, |id, bytes| {
            parts.insert(id, bytes.to_vec());
            Ok::<_, Infallible>(())
        })
        .unwrap_or_else(|error| panic!("fixed control route value: {error}"))
    };
    let locator = RootLocator::new(
        config.location.protocol,
        value(config.location.namespace),
        value(config.location.root),
    )
    .unwrap_or_else(|error| panic!("fixed control route locator: {error}"));
    let route = ControlRoute::new(locator, config.members.map(value))
        .unwrap_or_else(|error| panic!("fixed control route: {error}"));
    let layout = route
        .check(&config, |id, _| {
            Ok::<_, Infallible>(parts.get(&id).map(Vec::as_slice))
        })
        .unwrap_or_else(|error| panic!("fixed control layout: {error}"));
    let scope = layout
        .numbered_scope(b"serving", b"opaque")
        .unwrap_or_else(|error| panic!("fixed numbered scope: {error}"));
    let lane = layout
        .successor_lane()
        .unwrap_or_else(|error| panic!("fixed copy lane: {error}"));
    (scope, lane)
});

/// Returns the fixed scope and copy lane checked by [`ordered_blocks_decode_probe`].
///
/// # Panics
/// Panics if initializing the fixed control-route fixture fails or if a prior initialization
/// panicked and poisoned the `LazyLock`.
#[must_use]
pub fn control_names_fixture() -> &'static (NumberedScope, CopyLane) {
    &CONTROL_NAMES
}

/// Exercises scoped and neutral ordered blocks, path and record value descriptors,
/// bound path rows, control locators and routes, receipt setups, and storage names.
///
/// Returns acceptance for value blocks, value descriptors, scoped blocks, path rows, locators,
/// routes and setups, plus any numbers parsed by the fixed numbered scope and copy lane.
///
/// # Panics
/// Panics if the fixed control-route fixture fails to initialize or is poisoned, an accepted input
/// fails to reproduce its bytes, or an accepted block fails to reproduce its row count.
#[must_use]
pub fn ordered_blocks_decode_probe(data: &[u8]) -> OrderedBlocksProbeOutcome {
    let scoped_block = scoped_block_decode_probe(data);
    let path_row = if let Ok(row) = PathRow::decode(data) {
        assert_eq!(row.encode().as_deref(), Ok(data));
        true
    } else {
        false
    };
    let _ = probe_ordered_block::<Name>(data);
    let _ = probe_ordered_block::<RuleRow>(data);
    let _ = probe_ordered_block::<DependencyRow>(data);
    let _ = probe_ordered_block::<FactRow>(data);
    let value_block = probe_ordered_block::<ValueChunk<'_>>(data);
    if let Ok(path) = TreePath::decode(data) {
        assert_eq!(path.encode(), data);
    }
    let value_descriptor = if let Ok(value) = RecordValue::decode(data) {
        assert_eq!(value.encode(), data);
        true
    } else {
        false
    };
    let locator = if let Ok(locator) = RootLocator::decode(data) {
        assert_eq!(locator.encode(), data);
        true
    } else {
        false
    };
    let route = if let Ok(route) = ControlRoute::decode(data) {
        assert_eq!(route.encode(), data);
        true
    } else {
        false
    };
    let receipt_setup = if let Ok(setup) = ReceiptSetup::decode(data) {
        assert_eq!(setup.encode(), data);
        true
    } else {
        false
    };
    let (scope, lane) = control_names_fixture();
    let numbered = scope.parse_number(data);
    if let Some(number) = numbered {
        assert_eq!(scope.name(number).as_deref(), Ok(data));
    }
    let copy = lane.parse_number(data);
    if let Some(number) = copy {
        assert_eq!(lane.name(number).as_deref(), Ok(data));
    }
    OrderedBlocksProbeOutcome {
        value_block,
        value_descriptor,
        scoped_block,
        path_row,
        locator,
        route,
        receipt_setup,
        numbered,
        copy,
    }
}

/// Checks that an accepted block reproduces its exact bytes and row count.
///
/// Returns `true` when `data` decoded as an `OrderedBlock<T>` and `false` when decoding rejected it.
fn probe_ordered_block<T: NeutralRow>(data: &[u8]) -> bool {
    if let Ok((block, _, total)) = OrderedBlock::<T>::decode(data) {
        assert_eq!(block.encode(), Ok((data.to_vec(), total)));
        return true;
    }
    false
}

/// Exercises neutral rule, dependency and package fact records.
///
/// # Panics
/// Panics if an accepted record fails to reproduce its input bytes.
pub fn list_rows_decode_probe(data: &[u8]) {
    if let Ok(row) = RuleRow::decode(data) {
        assert_eq!(row.encode().as_deref(), Ok(data));
    }
    if let Ok(rules) = VolumeRules::decode(data) {
        assert_eq!(rules.encode().as_deref(), Ok(data));
    }
    if let Ok(row) = DependencyRow::decode(data) {
        assert_eq!(row.encode().as_deref(), Ok(data));
    }
    if let Ok(facts) = PackageFacts::decode(data) {
        assert_eq!(facts.encode().as_deref(), Ok(data));
    }
    if let Ok(row) = FactRow::decode(data) {
        assert_eq!(row.encode().as_deref(), Ok(data));
    }
}
