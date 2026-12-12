// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

mod catalog;
mod managed_view;
mod receipt;
#[cfg(target_os = "linux")]
mod service_manager;

pub use catalog::{Catalog, DATA_LIMIT, Selector, read_bounded};
pub use receipt::{Receipt, digest_hex, identifier, unix_time};

#[cfg(target_os = "linux")]
pub use service_manager::notify_ready;

pub use managed_view::{MANAGED_VIEWS, ManagedView, invocation_id, managed_path};
