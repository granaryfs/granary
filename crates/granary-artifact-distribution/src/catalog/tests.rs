// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn a_read_stops_one_byte_past_its_limit() {
    for (len, read) in [(0, 0), (3, 3), (4, 4), (5, 5), (6, 5)] {
        let mut source = io::repeat(7).take(len);
        assert_eq!(
            read_one_past(&mut source, 4).unwrap(),
            vec![7; read],
            "{len} bytes"
        );
        assert_eq!(source.limit(), len - read as u64, "{len} bytes");
    }
}
