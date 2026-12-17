// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! HTTP/1.1 requests the shipped-binary tests send to the fixture listener.

use super::tls::HOST;

/// §4.2's `max-seq`: a grammatical request with no content, whose
/// handler's FIRST act is a store listing. Every refusal the gate could
/// produce is answered in microseconds, so a slow answer here is a slow
/// STORE and nothing else. It asks the server to close the connection
/// after the response.
pub(super) fn max_seq_request() -> Vec<u8> {
    format!("GET /volume/v1/max-seq HTTP/1.1\r\nhost: {HOST}\r\nconnection: close\r\n\r\n")
        .into_bytes()
}
