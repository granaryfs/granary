// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

mod access_token;
mod artifact_path;
mod catalog;
mod managed_view;
mod mount;
#[cfg(feature = "nix-release")]
pub mod nix_release;
mod receipt;
#[cfg(test)]
mod scratch;
// Declared here because the binary tests also include `scratch.rs`.
#[cfg(test)]
#[path = "scratch/tests.rs"]
mod scratch_tests;
#[cfg(target_os = "linux")]
mod service_manager;

pub use access_token::token_digest;
pub use artifact_path::relative_artifact_path;
pub use catalog::{Catalog, DATA_LIMIT, Selector, read_bounded, read_one_past, read_optional_json};
pub use mount::{Mount, check_report, mount_at, mounted_below};
#[cfg(target_os = "linux")]
pub use mount::{detach_mount, mounted, stop_mount};
pub use receipt::{Receipt, digest_hex, identifier, unix_time};

#[cfg(target_os = "linux")]
pub use service_manager::notify_ready;

pub use managed_view::{MANAGED_VIEWS, ManagedView, invocation_id, managed_path};
