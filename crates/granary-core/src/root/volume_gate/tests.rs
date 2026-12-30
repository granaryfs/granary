// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{
    VolumeKind::{Legacy, Permanent, Test},
    VolumePolicy,
    VolumeRoute::{Configured, Empty, Missing, Unknown, Unreadable},
    VolumeRouteError::{EmptyRoute, MissingRoute, PolicyMismatch, UnknownRoute, UnreadableRoute},
    check_volume_route,
};

#[test]
fn shipping_expects_v1_for_an_explicit_legacy_route() {
    assert_eq!(
        check_volume_route(VolumePolicy::Shipping, Configured(Legacy))
            .map(|checked| (checked.kind(), checked.expected_version())),
        Ok((Legacy, 1))
    );
}

#[test]
fn shipping_accepts_permanent_route() {
    assert_eq!(
        check_volume_route(VolumePolicy::Shipping, Configured(Permanent))
            .map(|checked| (checked.kind(), checked.expected_version())),
        Ok((Permanent, 2))
    );
}

#[test]
fn test_policy_accepts_explicit_test_route() {
    assert_eq!(
        check_volume_route(VolumePolicy::Test, Configured(Test))
            .map(|checked| (checked.kind(), checked.expected_version())),
        Ok((Test, 3))
    );
}

#[test]
fn test_policy_refuses_legacy_route() {
    assert_eq!(
        check_volume_route(VolumePolicy::Test, Configured(Legacy)),
        Err(PolicyMismatch {
            policy: VolumePolicy::Test,
            kind: Legacy,
        })
    );
}

#[test]
fn shipping_refuses_test_route() {
    assert_eq!(
        check_volume_route(VolumePolicy::Shipping, Configured(Test)),
        Err(PolicyMismatch {
            policy: VolumePolicy::Shipping,
            kind: Test,
        })
    );
}

#[test]
fn test_policy_refuses_permanent_route() {
    assert_eq!(
        check_volume_route(VolumePolicy::Test, Configured(Permanent)),
        Err(PolicyMismatch {
            policy: VolumePolicy::Test,
            kind: Permanent,
        })
    );
}

#[test]
fn missing_route_has_no_legacy_default() {
    for policy in [VolumePolicy::Shipping, VolumePolicy::Test] {
        assert_eq!(check_volume_route(policy, Missing), Err(MissingRoute));
    }
}

#[test]
fn empty_route_has_no_legacy_default() {
    for policy in [VolumePolicy::Shipping, VolumePolicy::Test] {
        assert_eq!(check_volume_route(policy, Empty), Err(EmptyRoute));
    }
}

#[test]
fn unreadable_route_has_no_legacy_default() {
    for policy in [VolumePolicy::Shipping, VolumePolicy::Test] {
        assert_eq!(check_volume_route(policy, Unreadable), Err(UnreadableRoute));
    }
}

#[test]
fn unknown_route_has_no_legacy_default() {
    for policy in [VolumePolicy::Shipping, VolumePolicy::Test] {
        assert_eq!(check_volume_route(policy, Unknown), Err(UnknownRoute));
    }
}

#[test]
fn refusal_messages_describe_each_route_refusal() {
    for (error, message) in [
        (MissingRoute, "no volume route is configured"),
        (EmptyRoute, "the configured volume route is empty"),
        (
            UnreadableRoute,
            "the configured volume route could not be read",
        ),
        (
            UnknownRoute,
            "the configured volume route has an unknown form or format",
        ),
        (
            PolicyMismatch {
                policy: VolumePolicy::Shipping,
                kind: Test,
            },
            "the shipping executable policy refuses a test volume",
        ),
        (
            PolicyMismatch {
                policy: VolumePolicy::Test,
                kind: Legacy,
            },
            "the test executable policy refuses a legacy volume",
        ),
        (
            PolicyMismatch {
                policy: VolumePolicy::Test,
                kind: Permanent,
            },
            "the test executable policy refuses a permanent volume",
        ),
    ] {
        assert_eq!(error.to_string(), message);
    }
}
