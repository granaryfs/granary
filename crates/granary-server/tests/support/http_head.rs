// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! HTTP/1 head framing for raw socket fixtures.
//!
//! This module finds where a head ends and nothing more. Each caller keeps its
//! own byte cap, its end-of-stream and error policy and any decoding of the
//! bytes, because those differ between request and response fixtures.

use tokio::io::{AsyncRead, AsyncReadExt as _};

/// The blank line that ends an HTTP/1 head.
const TERMINATOR: &[u8] = b"\r\n\r\n";

/// Why [`read_http_head`] stopped reading.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HeadEnd {
    /// The bytes read end with the terminating blank line.
    Terminated,
    /// The stream ended before the terminating blank line.
    Eof,
    /// The bytes read reached the caller's limit before the terminating blank
    /// line.
    Limit,
}

/// Reads an HTTP/1 head from `reader` into `head`, through its terminating
/// blank line.
///
/// It reads one byte at a time and never reads past the terminator, so bytes
/// that follow the head, such as a body, stay available from `reader`. With
/// `Some(limit)` it stops once `head` holds `limit` bytes; with `None` it has
/// no byte cap. It returns why it stopped. On a read error, `head` keeps the
/// bytes read before the error.
///
/// # Errors
///
/// Returns the error of the read that failed.
pub(super) async fn read_http_head(
    reader: &mut (impl AsyncRead + Unpin),
    head: &mut Vec<u8>,
    limit: Option<usize>,
) -> std::io::Result<HeadEnd> {
    let mut byte = [0_u8; 1];
    loop {
        if head.ends_with(TERMINATOR) {
            return Ok(HeadEnd::Terminated);
        }
        if limit.is_some_and(|limit| head.len() >= limit) {
            return Ok(HeadEnd::Limit);
        }
        if reader.read(&mut byte).await? == 0 {
            return Ok(HeadEnd::Eof);
        }
        head.extend_from_slice(&byte);
    }
}
