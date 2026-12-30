// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Compatibility between an executable's fixed policy and a configured route.

use crate::encoding::{PERMANENT_VERSION, TEST_VERSION, VERSION_V1};

/// Kind of volume selected by local route configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeKind {
    /// A volume using the existing version-one root grammar.
    Legacy,
    /// A volume using the reserved permanent root format.
    Permanent,
    /// A volume using the separate test root format.
    Test,
}

/// Policy fixed by the executable that opens a volume route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumePolicy {
    /// Admits explicitly configured legacy and permanent routes.
    Shipping,
    /// Admits only explicitly configured test routes.
    Test,
}

/// The local configuration's selection of a volume route.
///
/// Callers must classify routes using only local configuration. Classify a
/// blank or zero-length route selection as [`Self::Empty`]. The policy check
/// relies on the classification supplied by the caller.
///
/// ```compile_fail,E0308
/// use granary_core::root::VolumeRoute;
///
/// let decoded_version: u8 = 3;
/// let route = VolumeRoute::Configured(decoded_version);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeRoute {
    /// The route explicitly selects this kind of volume.
    Configured(VolumeKind),
    /// The route selection is absent.
    Missing,
    /// The route selection is empty or blank.
    Empty,
    /// The route selection could not be read.
    Unreadable,
    /// The route form or its format discriminator is unrecognized.
    Unknown,
}

/// The volume kind admitted by [`check_volume_route`].
///
/// ```compile_fail,E0451
/// use granary_core::root::{CheckedVolumeRoute, VolumeKind};
///
/// let checked = CheckedVolumeRoute { kind: VolumeKind::Legacy };
/// ```
///
/// ```compile_fail
/// #![deny(unused_must_use)]
/// use granary_core::root::{VolumePolicy, VolumeRoute, VolumeRouteError, check_volume_route};
///
/// fn open(route: VolumeRoute) -> Result<(), VolumeRouteError> {
///     check_volume_route(VolumePolicy::Shipping, route)?;
///     Ok(())
/// }
/// ```
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckedVolumeRoute {
    kind: VolumeKind,
}

impl CheckedVolumeRoute {
    /// Returns the admitted volume kind.
    #[must_use]
    pub const fn kind(self) -> VolumeKind {
        self.kind
    }

    /// Returns the expected root envelope version byte.
    #[must_use]
    pub const fn expected_version(self) -> u8 {
        match self.kind() {
            VolumeKind::Legacy => VERSION_V1,
            VolumeKind::Permanent => PERMANENT_VERSION,
            VolumeKind::Test => TEST_VERSION,
        }
    }
}

/// Why the configured route cannot be used under the executable's policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeRouteError {
    /// The volume route selection is absent.
    MissingRoute,
    /// The configured volume route is empty or blank.
    EmptyRoute,
    /// The volume route could not be read.
    UnreadableRoute,
    /// The volume route uses an unrecognized form or format.
    UnknownRoute,
    /// The route selected a kind of volume excluded by the executable.
    PolicyMismatch {
        /// The executable's fixed policy.
        policy: VolumePolicy,
        /// The kind of volume selected by the route.
        kind: VolumeKind,
    },
}

impl std::fmt::Display for VolumeRouteError {
    /// Describes the refusal using only the error's fixed classifications.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingRoute => f.write_str("no volume route is configured"),
            Self::EmptyRoute => f.write_str("the configured volume route is empty"),
            Self::UnreadableRoute => f.write_str("the configured volume route could not be read"),
            Self::UnknownRoute => {
                f.write_str("the configured volume route has an unknown form or format")
            }
            Self::PolicyMismatch { policy, kind } => {
                let policy = match policy {
                    VolumePolicy::Shipping => "shipping",
                    VolumePolicy::Test => "test",
                };
                let kind = match kind {
                    VolumeKind::Legacy => "legacy",
                    VolumeKind::Permanent => "permanent",
                    VolumeKind::Test => "test",
                };
                write!(f, "the {policy} executable policy refuses a {kind} volume")
            }
        }
    }
}

impl std::error::Error for VolumeRouteError {}

/// Checks whether a configured volume route fits the executable's fixed policy.
///
/// The caller must classify the route using only local configuration. The
/// executable must supply its policy independently of the route. Before
/// accepting a destination root, the caller must compare its version with
/// [`CheckedVolumeRoute::expected_version`] and require a match. Before managed
/// access, the caller must check the destination's custody and verify
/// new-format identity against independent protected configuration.
///
/// An admitted legacy route selects the legacy grammar. The caller must
/// establish permission to create separately and refuse a destination with
/// evidence of another format before treating it as empty.
///
/// # Errors
/// Returns a [`VolumeRouteError`] if the route is missing, empty, unreadable,
/// unrecognized, or incompatible with the executable's policy.
pub fn check_volume_route(
    policy: VolumePolicy,
    route: VolumeRoute,
) -> Result<CheckedVolumeRoute, VolumeRouteError> {
    let kind = match route {
        VolumeRoute::Configured(kind) => kind,
        VolumeRoute::Missing => return Err(VolumeRouteError::MissingRoute),
        VolumeRoute::Empty => return Err(VolumeRouteError::EmptyRoute),
        VolumeRoute::Unreadable => return Err(VolumeRouteError::UnreadableRoute),
        VolumeRoute::Unknown => return Err(VolumeRouteError::UnknownRoute),
    };
    match (policy, kind) {
        (VolumePolicy::Shipping, VolumeKind::Legacy | VolumeKind::Permanent)
        | (VolumePolicy::Test, VolumeKind::Test) => Ok(CheckedVolumeRoute { kind }),
        _ => Err(VolumeRouteError::PolicyMismatch { policy, kind }),
    }
}

#[cfg(test)]
mod tests;
