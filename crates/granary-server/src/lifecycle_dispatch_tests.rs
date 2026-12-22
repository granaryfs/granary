// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

#[test]
fn lifecycle_commands_dispatch_before_configuration() {
    // Only initialise and its aliases accept --volume.
    for args in [
        vec!["initialise", "--volume", "vol-a"],
        vec!["init", "--volume", "vol-a"],
        vec!["initialize", "--volume", "vol-a"],
        vec!["unfence"],
    ] {
        let verb = args[0];
        let args: Vec<_> = args.iter().map(std::ffi::OsString::from).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = super::command_line_code(&args, &mut out, &mut err);
        let err = String::from_utf8(err).unwrap();
        assert_eq!(result, (64, None), "{verb}: {err}");
        assert!(
            err.starts_with("this verb needs --state-dir\nusage: granary-server initialise"),
            "{verb}: {err}"
        );
    }
}
