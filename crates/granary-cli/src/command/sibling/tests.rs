// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::super::SERVER_EXECUTABLE;
use super::{ExecError, ExecPolicy, exec_sibling};
use crate::tests::tainted_only;

/// The server goes through the same process admission as an add-on.
#[test]
fn server_sibling_refuses_set_id_credentials() {
    let error = exec_sibling(
        SERVER_EXECUTABLE,
        &[],
        &tainted_only(),
        ExecPolicy::CheckSelfLink,
    );
    assert!(
        matches!(&error, ExecError::SetId(message) if message.contains("set_id_tainted=true")),
        "{error:?}"
    );
}
