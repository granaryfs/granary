// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::fmt::Write as _;

use super::*;

/// Only an existing table is classified as a table.
#[test]
fn is_table_distinguishes_tables_from_values_and_missing_names() {
    let data = b"size = '4GiB'\n[server]";
    let settings = Settings::parse(data, data.len(), "test.toml").unwrap();
    let table = settings.root();
    assert!(table.is_table("server"));
    assert!(!table.is_table("size"));
    assert!(!table.is_table("missing"));
}

#[test]
fn accepts_exactly_the_byte_limit() {
    let value = b"size = '4GiB'";
    let settings = Settings::parse(value, value.len(), "test.toml").unwrap();
    assert_eq!(
        settings.root().get_string("size").unwrap().unwrap().value,
        "4GiB"
    );
}

#[test]
fn refuses_the_first_byte_beyond_the_limit() {
    let error = Settings::parse(b"#\r\n\n", 3, "test.toml").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::TooLong);
    assert_eq!(error.position(), Some(Position { line: 2, column: 1 }));
}

#[test]
fn locates_the_first_invalid_utf8_byte() {
    let error = Settings::parse(b"#\r\nx='\xff'", 64, "test.toml").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::InvalidUtf8);
    assert_eq!(error.position(), Some(Position { line: 2, column: 4 }));
}

#[test]
fn refuses_repeated_names_at_the_second_key() {
    let error = Settings::parse(b"x='first'\r\nx='second'", 64, "test.toml").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::Syntax);
    assert_eq!(error.position(), Some(Position { line: 2, column: 1 }));
    assert_eq!(error.setting(), None);
}

#[test]
fn reports_syntax_for_shallow_keys_with_no_values() {
    for (data, column) in [("a.b =\n".repeat(17), 6), ("a.b\n".repeat(17), 4)] {
        let error = Settings::parse(data.as_bytes(), data.len(), "test.toml").unwrap_err();
        assert_eq!(error.kind(), SettingsErrorKind::Syntax);
        assert_eq!(error.position(), Some(Position { line: 1, column }));
    }
}

#[test]
fn reports_syntax_instead_of_counting_recovered_structure() {
    for (data, line, column) in [
        ("[a.b.c.d.e.f.g.h.i.j.k.l.m.n.o]\nx=]", 2, 3),
        ("[a.b.c.d.e.f.g.h.i.j.k.l.m.n.o]\nx=}", 2, 3),
        ("[a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p]\n=0", 2, 1),
        ("[a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.]\nx=0", 1, 32),
        ("x={ x= }", 1, 8),
    ] {
        let error = Settings::parse(data.as_bytes(), data.len(), "test.toml").unwrap_err();
        assert_eq!(error.kind(), SettingsErrorKind::Syntax, "{data}");
        assert_eq!(error.position(), Some(Position { line, column }), "{data}");
    }
}

#[test]
fn reports_earlier_syntax_before_a_written_limit_crossing() {
    for (prefix, column) in [("a.b\n", 4), ("x= # missing value\n", 4)] {
        let data = format!("{prefix}[a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q]");
        let error = Settings::parse(data.as_bytes(), data.len(), "test.toml").unwrap_err();
        assert_eq!(error.kind(), SettingsErrorKind::Syntax);
        assert_eq!(error.position(), Some(Position { line: 1, column }));
    }
}

/// Checks that a malformed key consumes depth and is rejected after a passed check.
#[test]
fn reports_an_invalid_key_at_the_depth_limit() {
    let data = b"[a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p]\n\"\\q\"=0";
    let error = Settings::parse(data, data.len(), "test.toml").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::Complexity);
    assert_eq!(error.position(), Some(Position { line: 2, column: 1 }));

    let data = b"[a.b.c.d.e.f.g.h.i.j.k.l.m.n.o]\n\"\\q\"=0";
    let error = Settings::parse(data, data.len(), "test.toml").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::Syntax);
    assert_eq!(error.position(), Some(Position { line: 2, column: 3 }));
}

#[test]
fn reports_a_written_limit_crossing_before_later_syntax() {
    let data = b"[a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q]\nx=]";
    let error = Settings::parse(data, data.len(), "test.toml").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::Complexity);
    assert_eq!(
        error.position(),
        Some(Position {
            line: 1,
            column: 34
        })
    );
}

#[test]
fn wrong_type_and_syntax_diagnostics_exclude_values() {
    const MARKER: &str = "marker-value-239";
    let text = format!("[server]\r\nkeys = ['{MARKER}', 1]");
    let settings = Settings::parse(text.as_bytes(), 128, "test.toml").unwrap();
    let table = settings.root().get_table("server").unwrap().unwrap().value;
    let error = table.get_strings("keys").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::ExpectedString);
    assert_eq!(error.setting(), Some("keys"));
    assert_eq!(
        error.position(),
        Some(Position {
            line: 2,
            column: 29
        })
    );
    assert_eq!(error.to_string(), "test.toml:2:29: keys: expected a string");

    let not_a_table = table.get_table("keys").unwrap_err();
    assert_eq!(not_a_table.kind(), SettingsErrorKind::ExpectedTable);
    let not_strings = settings.root().get_strings("server").unwrap_err();
    assert_eq!(not_strings.kind(), SettingsErrorKind::ExpectedStrings);

    let syntax = format!("keys = '{MARKER}' trailing");
    let syntax_error = Settings::parse(syntax.as_bytes(), 128, "test.toml").unwrap_err();
    for error in [
        error,
        syntax_error,
        not_a_table,
        not_strings,
        table.get_string("keys").unwrap_err(),
    ] {
        assert!(!error.to_string().contains(MARKER));
        assert!(!format!("{error:?}").contains(MARKER));
    }
}

/// Schema refusals carry the caller's kind and position, and escape decoded names.
#[test]
fn setting_error_reports_schema_refusals() {
    let settings = Settings::parse(b"", 0, "test.toml").unwrap();
    let table = settings.root();
    let position = Some(Position { line: 2, column: 3 });
    for (kind, position, expected) in [
        (
            SettingsErrorKind::UnknownName,
            position,
            r"test.toml:2:3: a\u{1b}: unknown setting",
        ),
        (
            SettingsErrorKind::Missing,
            None,
            r"test.toml: a\u{1b}: missing required setting",
        ),
        (
            SettingsErrorKind::InvalidValue("expected an absolute path"),
            position,
            r"test.toml:2:3: a\u{1b}: expected an absolute path",
        ),
        (
            SettingsErrorKind::InvalidSize(SizeError::Overflow),
            position,
            r"test.toml:2:3: a\u{1b}: size exceeds the maximum byte count",
        ),
    ] {
        let error = table.setting_error("a\x1b", position, kind);
        assert_eq!(error.kind(), kind);
        assert_eq!(error.position(), position);
        assert_eq!(error.setting(), Some(r"a\u{1b}"));
        assert_eq!(error.to_string(), expected);
    }
}

/// Reader and schema refusals retain the entire escaped file label.
#[test]
fn diagnostics_keep_the_full_escaped_file_label() {
    let prefix = "x".repeat(100);
    let file = format!("{prefix}\nsettings.toml");
    let safe_file = format!(r"{prefix}\nsettings.toml");
    let syntax = Settings::parse(b"]", 1, &file).unwrap_err();
    let settings = Settings::parse(b"", 0, &file).unwrap();
    let schema = settings
        .root()
        .setting_error("required", None, SettingsErrorKind::Missing);
    assert_eq!(syntax.file(), safe_file);
    assert_eq!(schema.file(), safe_file);
    assert_eq!(
        syntax.to_string(),
        format!("{safe_file}:1:1: invalid TOML syntax")
    );
    assert_eq!(
        schema.to_string(),
        format!("{safe_file}: required: missing required setting")
    );
}

#[test]
fn returns_tables_strings_and_unrequested_names_with_byte_columns() {
    let data = "[server.volumes.tools]\r\n'clé'.other = 'x'\r\nkeys = ['é', 'a']\r\n";
    let settings = Settings::parse(data.as_bytes(), 128, "test.toml").unwrap();
    let server = settings.root().get_table("server").unwrap().unwrap();
    assert_eq!(server.position, Position { line: 1, column: 2 });
    let volumes = server.value.get_table("volumes").unwrap().unwrap().value;
    let tools = volumes.get_table("tools").unwrap().unwrap().value;
    let keys = tools.get_strings("keys").unwrap().unwrap();
    assert_eq!(keys.position, Position { line: 3, column: 1 });
    assert_eq!(keys.value[0].value, "é");
    assert_eq!(keys.value[1].value, "a");
    assert_eq!(
        keys.value[1].position,
        Position {
            line: 3,
            column: 15
        }
    );
    assert!(tools.get_string("missing").unwrap().is_none());
    let mut names = tools.unknown_names(&["keys"]);
    let name = names.next().unwrap();
    assert_eq!(name.value.as_str(), "clé");
    assert!(names.next().is_none());
    let inner = tools
        .get_table_with_label(name.value.as_str(), "section")
        .unwrap()
        .unwrap()
        .value;
    let other = inner.get_string("other").unwrap().unwrap();
    assert_eq!(other.position, Position { line: 2, column: 8 });
}

#[test]
fn refuses_a_malformed_number_as_a_value_of_the_wrong_type() {
    let data = b"cache-size = 1_024KiB";
    let settings = Settings::parse(data, data.len(), "test.toml").unwrap();
    let error = settings.root().get_string("cache-size").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::ExpectedString);
}

#[test]
fn omits_a_known_name_that_sorts_first() {
    let data = b"known=1\nunknown=2\nzone=3";
    let settings = Settings::parse(data, data.len(), "test.toml").unwrap();
    let mut names = settings.root().unknown_names(&["known"]);
    assert_eq!(names.next().unwrap().value.as_str(), "unknown");
    assert_eq!(names.next().unwrap().value.as_str(), "zone");
    assert!(names.next().is_none());
}

#[test]
fn escapes_and_bounds_untrusted_diagnostic_names() {
    let text = format!("\"odd\\u001B\\u2028{}\" = 1", "x".repeat(500));
    let settings = Settings::parse(text.as_bytes(), 1024, "test\n.toml").unwrap();
    let name = settings
        .root()
        .unknown_names(&["mount", "server"])
        .next()
        .unwrap()
        .value;
    let error = settings
        .root()
        .get_table_with_label(name.as_str(), "section")
        .unwrap_err();
    assert!(name.to_string().contains(r"\u{1b}\u{2028}"));
    assert!(name.to_string().ends_with('…'));
    assert!(name.to_string().len() < 200);
    assert!(error.to_string().starts_with(r"test\n.toml:1:1:"));
    assert_eq!(error.to_string().lines().count(), 1);
    assert!(error.to_string().len() < 200);
}

#[test]
fn accepts_toml_1_1_multiline_inline_tables() {
    let data = b"mount = {\n size = '1GiB',\n}\n";
    let settings = Settings::parse(data, data.len(), "test.toml").unwrap();
    assert!(settings.root().get_table("mount").unwrap().is_some());
}

#[test]
fn counts_pending_dotted_names_across_inline_table_newlines() {
    let data = b"x={a.b.c.d.e.f.g.h.i.j.k=\n{a.b.c.d.e.f.g.h.i.j.k=\n{a.b.c.d.e.f.g.h.i.j.k=0}}}\n";
    let error = Settings::parse(data, data.len(), "test.toml").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::Complexity);
    assert_eq!(error.position(), Some(Position { line: 2, column: 6 }));
}

#[test]
fn refuses_deep_arrays_inline_tables_and_dotted_keys() {
    let dotted = format!("{}x=0", "x.".repeat(17));
    for (data, column) in [
        (format!("x={}0{}", "[".repeat(17), "]".repeat(17)), 18),
        (format!("x={}0{}", "{x=".repeat(17), "}".repeat(17)), 25),
        (dotted, 33),
    ] {
        let data = format!("# settings\n{data}");
        let error = Settings::parse(data.as_bytes(), 256 * 1024, "test.toml").unwrap_err();
        assert_eq!(error.kind(), SettingsErrorKind::Complexity);
        assert_eq!(error.position(), Some(Position { line: 2, column }));
    }
}

#[test]
fn refuses_combined_depth_under_each_individual_limit() {
    let inline = format!("{}x=", "x.".repeat(7));
    let data = format!("{inline}{{{inline}[{{x.y=0}}]}}");
    let error = Settings::parse(data.as_bytes(), 256 * 1024, "test.toml").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::Complexity);

    let level = format!("{}x={{", "x.".repeat(60));
    let combined = format!("{}x=0{}", level.repeat(60), "}".repeat(60));
    let error = Settings::parse(combined.as_bytes(), 256 * 1024, "test.toml").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::Complexity);
}

/// Checks the written budget and the built array level through a quoted header alias.
#[test]
fn counts_arrays_of_tables_through_quoted_header_aliases() {
    let suffix = ".x".repeat(14);
    let data = format!("[[a]]\n[\"\\u0061\"{suffix}]\nx={{}}");
    let error = Settings::parse(data.as_bytes(), 256 * 1024, "test.toml").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::Complexity);

    let data = format!("[[a]]\n[\"\\u0061\"{}]\nx={{}}", ".x".repeat(13));
    let settings = Settings::parse(data.as_bytes(), data.len(), "test.toml").unwrap();
    assert_eq!(settings.depth(), 16);
}

#[test]
fn counts_each_header_from_the_root() {
    let data = b"[a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p]\n[x.y]\nz='ok'";
    let settings = Settings::parse(data, data.len(), "test.toml").unwrap();
    let x = settings.root().get_table("x").unwrap().unwrap().value;
    let y = x.get_table("y").unwrap().unwrap().value;
    assert_eq!(y.get_string("z").unwrap().unwrap().value, "ok");
}

#[test]
fn refuses_an_assignment_with_more_than_sixteen_path_parts() {
    let data = format!("[[a.b]]\n[a]\nb.{}x=0", "c.".repeat(14));
    let error = Settings::parse(data.as_bytes(), data.len(), "test.toml").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::Complexity);
}

#[test]
fn bounds_shallow_table_creation_independently_of_depth() {
    let accepted = format!("x=[{}{{}}]", "{},".repeat(4094));
    assert!(Settings::parse(accepted.as_bytes(), 256 * 1024, "test.toml").is_ok());
    let refused = format!("x=[{}{{}}]", "{},".repeat(4095));
    let error = Settings::parse(refused.as_bytes(), 256 * 1024, "test.toml").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::Complexity);
}

#[test]
fn counts_only_name_separators_in_shallow_assignments() {
    let mut data = String::new();
    for key in 0..4096 {
        writeln!(data, "k{key}.x=0").unwrap();
    }
    assert!(Settings::parse(data.as_bytes(), data.len(), "test.toml").is_ok());
    data.push_str("last.x=0");
    let error = Settings::parse(data.as_bytes(), data.len(), "test.toml").unwrap_err();
    assert_eq!(error.kind(), SettingsErrorKind::Complexity);
}

#[test]
fn counts_headers_toward_the_construct_limit() {
    for (open, close) in [("[", "]"), ("[[", "]]")] {
        let mut data = String::new();
        for key in 0..4096 {
            writeln!(data, "{open}k{key}{close}").unwrap();
        }
        assert!(Settings::parse(data.as_bytes(), data.len(), "test.toml").is_ok());
        writeln!(data, "{open}last{close}").unwrap();
        let error = Settings::parse(data.as_bytes(), data.len(), "test.toml").unwrap_err();
        assert_eq!(error.kind(), SettingsErrorKind::Complexity);
        assert_eq!(
            error.position(),
            Some(Position {
                line: 4097,
                column: 1
            })
        );
    }
}

#[test]
fn ignores_dense_punctuation_in_strings_and_comments() {
    let punctuation = "[].{},".repeat(4097);
    let data = format!("# {punctuation}\nx='{punctuation}'");
    let settings = Settings::parse(data.as_bytes(), data.len(), "test.toml").unwrap();
    assert_eq!(
        settings.root().get_string("x").unwrap().unwrap().value,
        punctuation
    );
}

#[test]
fn accepts_a_64_kib_writers_file_with_short_lines() {
    const LIMIT: usize = 64 * 1024;
    let mut data = String::from("key-seed = 'tools.seed'\npublisher-keys = ['key']\n");
    for _ in 0..10_000 {
        data.push_str("# x\n");
    }
    data.push('#');
    data.extend(std::iter::repeat_n('x', LIMIT - data.len()));
    let settings = Settings::parse(data.as_bytes(), LIMIT, "test.toml").unwrap();
    assert_eq!(
        settings
            .root()
            .get_string("key-seed")
            .unwrap()
            .unwrap()
            .value,
        "tools.seed"
    );
}

#[test]
fn accepts_64_volumes_with_16_dotted_settings_each() {
    let mut data = String::new();
    for volume in 0..64 {
        writeln!(data, "[server.volumes.v{volume}]").unwrap();
        for setting in 0..16 {
            writeln!(data, "k{setting}.v='test'").unwrap();
        }
    }
    let settings = Settings::parse(data.as_bytes(), data.len(), "test.toml").unwrap();
    let server = settings.root().get_table("server").unwrap().unwrap().value;
    let volumes = server.get_table("volumes").unwrap().unwrap().value;
    let last = volumes.get_table("v63").unwrap().unwrap().value;
    let setting = last.get_table("k15").unwrap().unwrap().value;
    assert_eq!(setting.get_string("v").unwrap().unwrap().value, "test");
}

#[test]
fn accepts_a_machine_file_with_16_publisher_keys_per_volume() {
    let mut data = String::new();
    for volume in 0..64 {
        writeln!(data, "[server.volumes.'v.{volume}']\npublisher-keys = [").unwrap();
        for key in 0..16 {
            writeln!(data, "  'ed25519:{key:064x}',").unwrap();
        }
        data.push_str("]\n");
    }
    let settings = Settings::parse(data.as_bytes(), 256 * 1024, "test.toml").unwrap();
    let server = settings.root().get_table("server").unwrap().unwrap().value;
    let volumes = server.get_table("volumes").unwrap().unwrap().value;
    assert_eq!(volumes.keys().count(), 64);
    for name in volumes.keys() {
        let volume = volumes
            .get_table_with_label(name.value, "volume")
            .unwrap()
            .unwrap()
            .value;
        assert_eq!(
            volume
                .get_strings("publisher-keys")
                .unwrap()
                .unwrap()
                .value
                .len(),
            16
        );
    }
}

#[test]
fn accepts_dense_arrays_within_the_byte_limit() {
    let data = format!("x=[{}'z']", "'',".repeat(87_379));
    let settings = Settings::parse(data.as_bytes(), 256 * 1024, "test.toml").unwrap();
    let strings = settings.root().get_strings("x").unwrap().unwrap();
    assert_eq!(strings.value.len(), 87_380);
    assert_eq!(strings.value.last().unwrap().value, "z");
}

#[test]
fn errors_do_not_disclose_repeated_names_or_values() {
    const MARKER: &str = "marker-value-239";
    for text in [
        format!("size = {{ {MARKER} = 1, {MARKER} = 2 }}"),
        format!("'{MARKER}' = 'size'\n'{MARKER}' = 'other'"),
        format!("size = {MARKER}"),
        MARKER.to_owned(),
    ] {
        let error = Settings::parse(text.as_bytes(), 128, "test.toml").unwrap_err();
        assert_eq!(error.kind(), SettingsErrorKind::Syntax);
        assert!(!error.to_string().contains(MARKER));
        assert!(!format!("{error:?}").contains(MARKER));
    }
}

#[test]
fn debug_omits_settings_values() {
    const MARKER: &str = "marker-value-239";
    let data = format!("x='{MARKER}'\nl=['{MARKER}']\nt={{{MARKER}='x'}}");
    let settings = Settings::parse(data.as_bytes(), 256, "test.toml").unwrap();
    let root = settings.root();
    let inline = root.get_table("t").unwrap().unwrap().value;
    let unknown = inline.unknown_names(&["expected"]).next().unwrap();
    for rendered in [
        format!("{settings:?}"),
        format!("{:?}", unknown.value),
        format!("{root:?}"),
        format!("{:?}", root.get_string("x").unwrap()),
        format!("{:?}", root.get_strings("l").unwrap()),
        format!("{:?}", root.get_table("t").unwrap()),
    ] {
        assert!(!rendered.contains(MARKER));
    }
}

#[test]
fn positions_for_empty_bom_crlf_lone_cr_and_incomplete_values() {
    let empty = Settings::parse(b"", 0, "test.toml").unwrap();
    assert!(empty.root().get_table("x").unwrap().is_none());
    let bom = Settings::parse(b"\xef\xbb\xbfx='a'\r\ny='b'", 64, "test.toml").unwrap();
    assert_eq!(
        bom.root().get_string("x").unwrap().unwrap().position,
        Position { line: 1, column: 4 }
    );
    assert_eq!(
        bom.root().get_string("y").unwrap().unwrap().position,
        Position { line: 2, column: 1 }
    );
    for (text, column) in [("x=1\ry=2", 5), ("x=[", 4), ("x=[\n", 4)] {
        let error = Settings::parse(text.as_bytes(), 64, "test.toml").unwrap_err();
        assert_eq!(error.kind(), SettingsErrorKind::Syntax);
        assert_eq!(error.position(), Some(Position { line: 1, column }));
    }
}

#[test]
fn parses_whole_sizes_in_each_unit() {
    for (value, bytes) in [
        ("0KiB", 0),
        ("1KiB", 1024),
        ("2MiB", 2_097_152),
        ("3GiB", 3_221_225_472),
        ("4TiB", 4_398_046_511_104),
        ("18014398509481983KiB", u64::MAX - 1023),
    ] {
        assert_eq!(parse_size_bytes(value), Ok(bytes));
    }
}

#[test]
fn refuses_bad_size_syntax_and_overflow() {
    for value in [
        "",
        "KiB",
        "00KiB",
        "01KiB",
        "+1GiB",
        "-1GiB",
        "1.5MiB",
        " 1TiB",
        "1 KiB",
        "1KiB ",
        "1kb",
        "1KB",
        "1",
        "١KiB",
        "éaB",
        "marker-value-239",
    ] {
        let error = parse_size_bytes(value).unwrap_err();
        assert_eq!(error, SizeError::Syntax);
        assert!(!error.to_string().contains("marker-value-239"));
        assert!(!format!("{error:?}").contains("marker-value-239"));
    }
    for value in ["18014398509481984KiB", "18446744073709551616KiB"] {
        assert_eq!(parse_size_bytes(value), Err(SizeError::Overflow));
    }
}

#[test]
fn size_diagnostic_explains_the_leading_zero_rule() {
    let error = parse_size_bytes("01KiB").unwrap_err();
    assert_eq!(
        error.to_string(),
        "expected a whole number without leading zeros followed by KiB, MiB, GiB or TiB"
    );
}

#[test]
fn free_table_names_have_positions_and_use_the_callers_label() {
    const MARKER: &str = "marker-value-239";
    let data = format!("[server.volumes]\n'{MARKER}' = 'wrong type'\n");
    let settings = Settings::parse(data.as_bytes(), 128, "test.toml").unwrap();
    let server = settings.root().get_table("server").unwrap().unwrap().value;
    let volumes = server.get_table("volumes").unwrap().unwrap().value;
    let key = volumes.keys().next().unwrap();
    assert_eq!(key.value, MARKER);
    assert_eq!(key.position, Position { line: 2, column: 1 });
    assert!(!format!("{key:?}").contains(MARKER));
    let error = volumes
        .get_table_with_label(key.value, "volume")
        .unwrap_err();
    assert_eq!(error.setting(), Some("volume"));
    assert_eq!(error.position(), Some(key.position));
    assert!(!error.to_string().contains(MARKER));
    assert!(!format!("{error:?}").contains(MARKER));
}

#[test]
fn machine_limit_parse_lookup_and_drop_fit_on_a_one_mib_stack() {
    const LIMIT: usize = 256 * 1024;
    std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(|| {
            for deep in [
                format!("x={}0{}", "[".repeat(120_000), "]".repeat(120_000)),
                format!("x={}0{}", "{x=".repeat(60_000), "}".repeat(60_000)),
                format!("{}x=0", "x.".repeat(120_000)),
            ] {
                let error = Settings::parse(deep.as_bytes(), LIMIT, "test.toml").unwrap_err();
                assert_eq!(error.kind(), SettingsErrorKind::Complexity);
            }

            // Two bytes per element keep lexer, event and value counts high.
            let dense = format!("x=[{}0]\n", "0,".repeat((LIMIT - 5) / 2));
            assert!(Settings::parse(dense.as_bytes(), LIMIT, "test.toml").is_ok());

            // A populated table for almost every construct, under a branch at
            // exactly the depth limit. Pad with LF to exercise the line index.
            let mut tables = format!("x={}{{t=[", "{x=".repeat(5));
            tables.push_str(&"{a=0},".repeat(4089));
            tables.push(']');
            tables.push_str(&"}".repeat(6));
            tables.extend(std::iter::repeat_n('\n', LIMIT - tables.len()));
            let settings = Settings::parse(tables.as_bytes(), LIMIT, "test.toml").unwrap();
            let mut table = settings.root();
            for _ in 0..6 {
                table = table.get_table("x").unwrap().unwrap().value;
            }
            assert_eq!(
                table.get_strings("t").unwrap_err().kind(),
                SettingsErrorKind::ExpectedString
            );
            drop(settings);

            let mut strings = format!("x=[{}'z']", "'',".repeat((LIMIT - 7) / 3));
            strings.extend(std::iter::repeat_n('\n', LIMIT - strings.len()));
            let settings = Settings::parse(strings.as_bytes(), LIMIT, "test.toml").unwrap();
            assert_eq!(
                settings
                    .root()
                    .get_strings("x")
                    .unwrap()
                    .unwrap()
                    .value
                    .last()
                    .unwrap()
                    .value,
                "z"
            );
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn reads_and_drops_a_32_level_tree_on_a_one_mib_stack() {
    std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(|| {
            let mut data = String::new();
            for parents in 0..16 {
                writeln!(data, "[[{}x]]", "x.".repeat(parents)).unwrap();
            }
            let settings = Settings::parse(data.as_bytes(), data.len(), "test.toml").unwrap();
            assert_eq!(settings.depth(), 32);
            let mut table = &settings.table;
            for _ in 0..16 {
                let array = table.get("x").unwrap().get_ref().as_array().unwrap();
                table = array.last().unwrap().get_ref().as_table().unwrap();
            }
            assert!(table.is_empty());
            drop(settings);
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn spanless_error_omits_coordinates() {
    let error = parse_error(b"", "test.toml", None, SettingsErrorKind::Syntax);
    assert_eq!(error.position(), None);
    assert_eq!(error.to_string(), "test.toml: invalid TOML syntax");
}

proptest::proptest! {
    #[test]
    fn generated_valid_documents_respect_the_depth_budget(
        headers in proptest::collection::vec(proptest::bool::ANY, 0..=16),
        layers in proptest::collection::vec((1..=12usize, proptest::bool::ANY), 0..=5),
        name_offset in 0..3usize,
    ) {
        const NAMES: &[&str] = &["'one.part'", r#""\u0078""#, "bare"];
        let mut data = String::from("root.'dotted.name' = [\n{ sample = 'text' }, # entry\n]\n");
        let mut header = String::new();
        for (level, array) in headers.iter().enumerate() {
            if level > 0 {
                header.push_str(" . ");
            }
            header.push_str(NAMES[(level + name_offset) % NAMES.len()]);
            if *array {
                writeln!(data, "[[{header}]] # entry").unwrap();
            } else {
                writeln!(data, "[{header}] # table").unwrap();
            }
        }

        let mut written_parts = headers.len();
        if !layers.is_empty() {
            data.push_str("item = ");
            written_parts += 1;
            let mut suffix = String::new();
            for (parts, array) in layers {
                data.push_str("{\n  ");
                for part in 0..parts {
                    if part > 0 {
                        data.push_str(" . ");
                    }
                    data.push_str(NAMES[(part + name_offset) % NAMES.len()]);
                }
                data.push_str(" # before assignment\n  = # before value\n");
                written_parts += parts + 1;
                suffix.push('}');
                if array {
                    data.push_str("[ # array\n");
                    written_parts += 1;
                    suffix.push(']');
                }
            }
            data.push('0');
            data.extend(suffix.chars().rev());
        }

        proptest::prop_assert!(DeTable::parse(&data).is_ok(), "invalid generated TOML:\n{}", data);
        match Settings::parse(data.as_bytes(), data.len(), "test.toml") {
            Ok(settings) => {
                proptest::prop_assert!(written_parts <= 16, "{} written parts:\n{}", written_parts, data);
                proptest::prop_assert!(settings.depth() <= 32, "depth {}:\n{}", settings.depth(), data);
            }
            Err(error) => {
                proptest::prop_assert_eq!(error.kind(), SettingsErrorKind::Complexity, "{}", data);
                proptest::prop_assert!(written_parts > 16, "{} written parts: {}", written_parts, error);
            }
        }
    }

    #[test]
    fn parses_formatted_kibibyte_sizes(count in 0..=u64::MAX / 1024) {
        proptest::prop_assert_eq!(parse_size_bytes(&format!("{count}KiB")), Ok(count * 1024));
    }

    #[test]
    fn arbitrary_settings_bytes_are_safe(data in proptest::collection::vec(proptest::num::u8::ANY, 0..512)) {
        const LIMIT: usize = 256;
        match Settings::parse(&data, LIMIT, "test.toml") {
            Ok(settings) => {
                proptest::prop_assert!(data.len() <= LIMIT);
                proptest::prop_assert!(std::str::from_utf8(&data).is_ok());
                for key in settings.root().keys() {
                    proptest::prop_assert!(key.position.line > 0 && key.position.column > 0);
                }
            }
            Err(error) if data.len() > LIMIT => {
                proptest::prop_assert_eq!(error.kind(), SettingsErrorKind::TooLong);
            }
            Err(_) => {}
        }
    }
}
