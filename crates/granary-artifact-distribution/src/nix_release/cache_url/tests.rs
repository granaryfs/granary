// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use super::file_cache_url;

#[test]
fn file_cache_url_escapes_path_bytes() {
    assert_eq!(
        file_cache_url(Path::new("/nix/cache-._~/release #?%+é")),
        "file:///nix/cache-._~/release%20%23%3F%25%2B%C3%A9?compression=none"
    );
}

#[test]
fn file_cache_url_preserves_non_utf8_path_bytes() {
    let path = Path::new(OsStr::from_bytes(b"/nix/cache/release\xff"));
    assert_eq!(
        file_cache_url(path),
        "file:///nix/cache/release%FF?compression=none"
    );
}
