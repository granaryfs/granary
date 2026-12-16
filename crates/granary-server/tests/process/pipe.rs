// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::io::{ErrorKind, Write};

/// Fill through a nonblocking writer until even a one-byte write refuses.
#[track_caller]
pub(super) fn fill_nonblocking_pipe(writer: &mut impl Write) -> usize {
    const BLOCK: &[u8] = &[0; 4096];
    let mut bytes = 0;
    for chunk in [BLOCK, &[0]] {
        loop {
            match writer.write(chunk) {
                Ok(0) => panic!("pipe fill made no progress"),
                Ok(size) => bytes += size,
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => panic!("pipe fill failed before backpressure: {error}"),
            }
        }
    }
    assert!(bytes >= 4096, "nonempty kernel pipe capacity premise");
    bytes
}
