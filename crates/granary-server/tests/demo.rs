// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::net::TcpListener;
use std::process::Command;

#[test]
fn demo_explains_occupied_port_without_printing_a_card() {
    let _occupied = TcpListener::bind("127.0.0.1:8443").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_granary-server"))
        .arg("demo")
        .env_clear()
        .output()
        .unwrap();
    let diagnostic = String::from_utf8(output.stderr).unwrap();

    assert_eq!(output.status.code(), Some(2), "{diagnostic}");
    assert!(output.stdout.is_empty());
    assert!(diagnostic.contains("127.0.0.1:8443"), "{diagnostic}");
    assert!(diagnostic.contains("stop the earlier demo"), "{diagnostic}");
    assert!(
        diagnostic.contains("rerun 'granary-server demo'"),
        "{diagnostic}"
    );
}
