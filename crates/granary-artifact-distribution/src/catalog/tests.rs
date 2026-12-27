// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::scratch::Scratch;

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

#[test]
fn an_optional_file_is_none_only_when_it_is_absent() {
    let dir = Scratch::new();
    let path = dir.0.join("optional.json");
    let read = || read_optional_json::<u8>(&path).map_err(|error| error.kind());
    assert_eq!(read(), Ok(None));

    std::fs::write(&path, "7").unwrap();
    assert_eq!(read(), Ok(Some(7)));
    std::fs::write(&path, "").unwrap();
    assert_eq!(read(), Err(io::ErrorKind::UnexpectedEof));
    std::fs::write(&path, vec![b' '; usize::try_from(DATA_LIMIT).unwrap() + 1]).unwrap();
    assert_eq!(read(), Err(io::ErrorKind::InvalidData));
}
