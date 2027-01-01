// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Fuzz/replay instrumentation for cache parsing, authority validation and public cards.
//! Each libFuzzer target and stable corpus replay calls the same probe body.
//! No stability promise or product policy attaches to these entry points.
//! Cache round-trip properties live with the parser's private grammar constants.

use crate::cache::{HeadAnchor, parse_anchor_bytes, render_anchor_bytes};

/// The anchor reader's cap: a longer file is refused before the parser sees
/// it, so the fuzz lane's `-max_len` for this target is exactly this value,
/// and a test holds the two equal.
pub const ANCHOR_FILE_MAX_BYTES: u64 = crate::cache::ANCHOR_FILE_MAX_BYTES;

/// Fuzz probe: `anchors/<volume>` decode totality + canonical form. A
/// reachable panic on arbitrary bytes is the bug this exists to catch —
/// `parse_anchor_bytes` is a byte-level parser of attacker-writable disk
/// content and must degrade untrusted input to `None`, never panic.
///
/// Canonical form: every `HeadAnchor` this parser successfully decodes
/// re-renders to the EXACT input bytes. This holds by construction —
/// `parse_anchor_hint_line`'s own field parsers (`parse_anchor_seq`,
/// `parse_anchor_token` = `valid_anchor_token`, `parse_anchor_stamp`)
/// already enforce every bound `persistable_anchor_hint` (the renderer's
/// own gate) checks, so a successfully-decoded hint can never fail that
/// gate — but the property is ASSERTED here, not merely reasoned about,
/// the same discipline `granary_core::testkit`'s decoder probes use.
///
/// # Panics
/// If the canonical-form property is violated — the intended failure
/// mode for both the fuzz target and the corpus-replay test that call
/// this.
pub fn anchor_decode_probe(data: &[u8]) {
    if let Some(HeadAnchor { seq, hint }) = parse_anchor_bytes(data) {
        let re = render_anchor_bytes(seq, hint.as_ref());
        assert_eq!(re, data, "canonical-form violation (anchor)");
    }
}

/// Maximum packed validator input: status, header selector, and bounded answer.
pub const AUTHORITY_VALIDATE_MAX_BYTES: usize = 3 + granary_core::authority_answer::MAX_BYTES + 1;

/// Exercise candidate construction and request-relative wire validation on
/// arbitrary bytes. The fixed request gives the validator a nonempty domain
/// independently of whether the fuzz input contains a valid root.
pub fn authority_validate_probe(data: &[u8]) {
    use crate::authority_transport::{OwnedCandidate, PublishRequest};
    use granary_core::authlog::Epoch;
    use granary_core::hash::GrainId;
    use granary_core::root::{self, RootDoc, RootSig, Timestamp, VolumeName};
    use std::sync::Arc;
    metrics_labels_probe(data);
    if let Ok(value) = std::str::from_utf8(data) {
        let _ = crate::publication_config::PublisherTrust::default().push(value);
        let _ = crate::publication_config::CredentialContext::new(value);
        if let Ok(context) = crate::publication_config::CredentialContext::new("fuzz") {
            let _ = crate::publication_config::publication_scope(value, &[[1; 32]], &context);
        }
    }
    let _ = OwnedCandidate::new("vol", Arc::from(data));
    let Ok(volume) = VolumeName::new("vol".to_owned()) else {
        return;
    };
    let doc = RootDoc {
        volume,
        seq: 5,
        parent: Some(GrainId::of(b"parent")),
        writer_uuid: [1; 16],
        epoch: 1,
        timestamp: Timestamp { secs: 1, nanos: 0 },
        chunker_spec: "opaque spec".to_owned(),
        manifest_root: GrainId::of(b"manifest"),
        binmap_index: GrainId::of(b"binmap"),
        sheaf_head: GrainId::of(b"sheaf"),
        sigs: vec![RootSig {
            key_id: [1; 32],
            sig: [2; 64],
        }],
    };
    let Ok(bytes) = root::encode_root(&doc) else {
        return;
    };
    let Ok(candidate) = OwnedCandidate::new("vol", bytes.into()) else {
        return;
    };
    let Ok(request) = PublishRequest::new(
        "vol",
        Epoch::from_bytes([1; 16]),
        b"operation",
        candidate.clone(),
        vec![candidate],
    ) else {
        return;
    };
    crate::authority_transport::fuzz_validate(&request, data);
}

/// Exercise every closed metrics label parser with the bytes supplied by the
/// authority/configuration fuzz target. Non-UTF-8 is refused before parsing.
pub fn metrics_labels_probe(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = crate::CommitResult::parse(text);
    let _ = crate::RegistrationResult::parse(text);
    let _ = crate::MetricsGroup::parse(text);
    let _ = crate::CachePhase::parse(text);
    let _ = crate::CacheResult::parse(text);
    let _ = crate::UploadObject::parse(text);
    let _ = crate::ByteDirection::parse(text);
    let _ = crate::HeadRoute::parse(text);
    let _ = granary_fuse::Callback::parse(text);
    let _ = crate::observe::Outcome::parse(text);
}

/// One byte beyond the decoder's raw input cap, to exercise overflow refusal.
pub const CONNECTION_CARD_DECODE_MAX_BYTES: usize = granary_net::connection_card::CARD_RAW_MAX + 1;

/// Exercise configured volume names and the shared connection card decoder.
///
/// # Panics
/// Panics if the shared probe finds a canonical-form or round-trip violation.
pub fn connection_card_decode_probe(data: &[u8]) {
    let _ = crate::ConfiguredVolume::parse(data);
    granary_net::connection_card::connection_card_decode_probe(data);
}

/// One byte beyond the longest instance name.
pub const SYSTEMD_INSTANCE_DECODE_MAX_BYTES: usize = crate::volume_cards::SYSTEMD_INSTANCE_MAX + 1;

/// Decode the name of a systemd instance, which systemd takes from the name of
/// a unit file or link.
///
/// # Panics
/// Panics if an accepted name is not the only spelling of its volume.
pub fn systemd_instance_decode_probe(data: &[u8]) {
    if let Ok(volume) = crate::ConfiguredVolume::from_systemd_instance(data) {
        assert_eq!(volume.to_systemd_instance().as_bytes(), data);
        let name = volume.to_string();
        assert_eq!(crate::ConfiguredVolume::parse(name.as_bytes()), Ok(volume));
    }
}

/// The most bytes that Linux allows for one extended attribute.
pub const ACCESS_LIST_DECODE_MAX_BYTES: usize = 64 * 1024;
#[cfg(target_os = "linux")]
const _: () =
    assert!(ACCESS_LIST_DECODE_MAX_BYTES == crate::fsguard::boot_folders::access::MAX_BYTES);

/// Decode the POSIX access list of a directory for a mount at boot, which any
/// filesystem can hold. Only Linux has the decoder.
///
/// # Panics
/// Panics if an accepted list is too short for its three base entries, or if
/// other users can write without having access.
pub fn access_list_decode_probe(data: &[u8]) {
    #[cfg(target_os = "linux")]
    if let Some(access) = crate::fsguard::boot_folders::access::Access::parse(data, 0) {
        assert!(data.len() >= 4 + 3 * 8);
        assert!(access.others_have_access() || !access.others_can_write());
    }
    #[cfg(not(target_os = "linux"))]
    let _ = data;
}

/// The weekly fuzz input bound. A separate test measures the maximum disk record.
pub const UPLOAD_PROGRESS_FUZZ_MAX_BYTES: usize = 8192;

/// Exercises the upload record decoder with raw and checksummed inputs.
///
/// # Panics
/// Panics if a decoded record does not re-encode to its input bytes.
pub fn upload_progress_decode_probe(data: &[u8]) {
    crate::overlay_store::upload_progress::fuzz_decode(data);
}

/// The settings probe's byte limit plus one for the oversize path.
pub const SETTINGS_DECODE_MAX_BYTES: usize = 16 * 1024 + 1;

/// Checks bounded settings parsing, typed access and diagnostic redaction.
/// Exercises suite list parsing.
///
/// # Panics
/// If parsing accepts oversize or overdeep data, or a diagnostic contains the probe value.
pub fn settings_decode_probe(data: &[u8]) {
    use granary_net::settings::{Settings, parse_size_bytes};

    const LIMIT: usize = SETTINGS_DECODE_MAX_BYTES - 1;
    const MARKER: &str = "granary-fuzz-value-608";
    match Settings::parse(data, LIMIT, "fuzz.toml") {
        Ok(settings) => {
            assert!(data.len() <= LIMIT);
            assert!(settings.depth() <= 32);
            assert!(!format!("{settings:?}").contains(MARKER));
            walk_settings(settings.root(), MARKER);
        }
        Err(error) => assert_settings_redacted(&error, MARKER),
    }
    if data.len() > LIMIT {
        return;
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_size_bytes(text);
        if let Err(error) = parse_size_bytes(&format!("{MARKER}{text}")) {
            assert!(!error.to_string().contains(MARKER));
            assert!(!format!("{error:?}").contains(MARKER));
        }
    }

    // Surround the input with a list that contains the probe value.
    let mut marked_list = format!("publisher-keys = ['{MARKER}', ").into_bytes();
    marked_list.extend_from_slice(data);
    marked_list.extend_from_slice(b"]\n");
    match Settings::parse(&marked_list, LIMIT, "fuzz.toml") {
        Ok(settings) => {
            assert!(marked_list.len() <= LIMIT);
            assert!(settings.depth() <= 32);
            walk_settings(settings.root(), MARKER);
        }
        Err(error) => assert_settings_redacted(&error, MARKER),
    }
}

/// Walks named tables and exercises typed lookups for known settings.
fn walk_settings(table: granary_net::settings::SettingsTable<'_>, marker: &str) {
    const READ_SUITES: &str = "allowed_read_signature_suites";
    const CREATE_SUITES: &str = "allowed_create_signature_suites";
    const KNOWN: &[&str] = &[
        "cache-size",
        "key-seed",
        "publisher-keys",
        "volumes",
        READ_SUITES,
        CREATE_SUITES,
    ];
    assert!(!format!("{table:?}").contains(marker));
    for name in table.unknown_names(KNOWN) {
        assert!(!format!("{:?}", name.value).contains(marker));
        assert_eq!(
            name.value.to_string().lines().count(),
            usize::from(!name.value.as_str().is_empty())
        );
    }
    for key in table.keys() {
        assert!(key.position.line > 0 && key.position.column > 0);
        assert!(!format!("{key:?}").contains(marker));
        match table.get_table_with_label(key.value, "table") {
            Ok(Some(child)) => walk_settings(child.value, marker),
            Ok(None) => panic!("a listed key must be present"),
            Err(error) => assert_settings_redacted(&error, marker),
        }
    }
    for name in ["cache-size", "key-seed"] {
        let result = table.get_string(name);
        assert!(!format!("{result:?}").contains(marker));
        if let Err(error) = result {
            assert_settings_redacted(&error, marker);
        }
    }
    for name in ["publisher-keys", READ_SUITES, CREATE_SUITES] {
        let result = table.get_strings(name);
        assert!(!format!("{result:?}").contains(marker));
        match result {
            Ok(Some(strings)) => {
                for item in &strings.value {
                    assert!(item.position.line > 0 && item.position.column > 0);
                    assert!(!format!("{item:?}").contains(marker));
                }
                if matches!(name, READ_SUITES | CREATE_SUITES) {
                    let names: Vec<_> = strings.value.into_iter().map(|item| item.value).collect();
                    granary_net::config::signature_suites_decode_probe(&names);
                }
            }
            Ok(None) => {}
            Err(error) => assert_settings_redacted(&error, marker),
        }
    }
}

/// Checks both standard diagnostic renderings and their structured label.
fn assert_settings_redacted(error: &granary_net::settings::SettingsError, marker: &str) {
    assert!(!error.setting().is_some_and(|label| label.contains(marker)));
    assert!(!error.to_string().contains(marker));
    assert!(!format!("{error:?}").contains(marker));
}

/// Parse arbitrary writer TOML bytes through the same parser as the card loader.
/// The same input also exercises the versioned signing key and fingerprint parsers.
pub fn writer_settings_decode_probe(data: &[u8]) {
    let _ = crate::writer_settings::WriterSettings::parse(data, "writer.toml");
    let _ = granary_store::crypto::signing_key_file::decode_probe(data);
}
