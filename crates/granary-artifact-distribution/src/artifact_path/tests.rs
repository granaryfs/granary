// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::relative_artifact_path;

#[test]
fn relative_artifact_path_accepts_only_plain_names() {
    for (value, accepted) in [
        ("InRelease", true),
        ("dists/stable/InRelease", true),
        ("Az09", true),
        ("a.b", true),
        ("a_b", true),
        ("a-b", true),
        ("a+b", true),
        ("a=b", true),
        ("a~b", true),
        // Only the exact parts `.` and `..` are reserved.
        (".hidden", true),
        ("...", true),
        ("", false),
        (".", false),
        ("..", false),
        ("./file", false),
        ("dir/./file", false),
        ("dir/../file", false),
        ("dir/..", false),
        ("dir//file", false),
        ("/file", false),
        ("dir/", false),
        ("/", false),
        ("a%2fb", false),
        ("dir/caf\u{e9}", false),
    ] {
        assert_eq!(relative_artifact_path(value), accepted, "{value:?}");
    }
}
