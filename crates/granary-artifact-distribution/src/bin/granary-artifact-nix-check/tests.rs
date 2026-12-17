// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The checker against a two-object cache built like the publisher's: the
//! root references a dependency, and both narinfos are signed with the test
//! key.

use std::fs;

use super::*;
use granary_artifact_distribution::nix_release::release::DESCRIPTOR_FILE;

#[path = "../../nix_release/tests/cache_fixture.rs"]
#[expect(dead_code, reason = "the checker never runs nix copy")]
mod cache_fixture;
#[path = "../../nix_release/cache_url.rs"]
#[expect(dead_code, reason = "only the shared cache fixture names it")]
mod cache_url;
#[path = "../../nix_release/tests/scratch.rs"]
mod scratch;

use cache_fixture::{
    CACHE_INFO, KEY, NAME, NAR_BYTES, NAR_HASH, NAR_PATH, NAR_SRI, NARINFO, signed_narinfo,
    trusted_public_key,
};
use cache_url::file_cache_url;
use scratch::Scratch;

const DEP: &str = "00000000000000000000000000000000-dep-1.0";
const DEP_NARINFO: &str = "00000000000000000000000000000000.narinfo";
const OTHER_KEY: &str = "other-1:ERERERERERERERERERERERERERERERERERERERERERE=";
const NIX_KEY: &str = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

fn record(references: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "version": 2,
        "storeDir": "/nix/store",
        "narHash": NAR_SRI,
        "narSize": NAR_BYTES.len(),
        "references": references,
    })
}

fn answer(names: &[&str]) -> Vec<u8> {
    let mut info = serde_json::Map::new();
    for &name in names {
        let references = if name == NAME {
            vec![DEP, NAME]
        } else {
            vec![]
        };
        info.insert(name.to_owned(), record(&references));
    }
    serde_json::json!({"version": 2, "storeDir": "/nix/store", "info": info})
        .to_string()
        .into_bytes()
}

fn root(name: &str) -> StoreBasename {
    StoreBasename::from_store_path(&format!("/nix/store/{name}")).unwrap()
}

/// A cache and path-info answer for `NAME` and its dependency, as the
/// publisher leaves them before publication.
struct Fixture {
    _dir: Scratch,
    args: Args,
}

impl Fixture {
    fn new() -> Self {
        let dir = Scratch::new();
        let cache = dir.0.join("release");
        let size = NAR_BYTES.len() as u64;
        fs::create_dir_all(cache.join("nar")).unwrap();
        fs::write(cache.join("nix-cache-info"), CACHE_INFO).unwrap();
        fs::write(cache.join(NAR_PATH), NAR_BYTES).unwrap();
        fs::write(
            cache.join(NARINFO),
            signed_narinfo(NAME, NAR_HASH, size, &[DEP, NAME]),
        )
        .unwrap();
        fs::write(
            cache.join(DEP_NARINFO),
            signed_narinfo(DEP, NAR_HASH, size, &[]),
        )
        .unwrap();
        let roots = vec![root(NAME)];
        let plan = preflight::plan_path_info(&roots, &answer(&[NAME, DEP])).unwrap();
        fs::write(cache.join(DESCRIPTOR_FILE), plan.descriptor_bytes()).unwrap();
        let path_info = dir.0.join("path-info.json");
        fs::write(&path_info, answer(&[NAME, DEP])).unwrap();
        Self {
            args: Args {
                cache,
                path_info,
                roots,
                trusted_public_keys: vec![trusted_public_key()],
                write_descriptor: false,
            },
            _dir: dir,
        }
    }

    fn refused(&self) -> String {
        check(&self.args).expect_err("the checker accepted a refused closure")
    }
}

#[test]
fn a_complete_signed_closure_is_accepted() {
    let fixture = Fixture::new();
    let plan = preflight::plan_path_info(&fixture.args.roots, &answer(&[NAME, DEP])).unwrap();
    let Json::Obj(summary) = check(&fixture.args).unwrap() else {
        panic!("summary is not an object");
    };
    assert_eq!(
        summary,
        [
            (
                "descriptor_id".to_owned(),
                Json::s(plan.descriptor_id().to_string())
            ),
            ("object_count".to_owned(), Json::UInt(2)),
            ("nar_file_count".to_owned(), Json::UInt(1)),
            ("total_nar_bytes".to_owned(), Json::UInt(6)),
        ]
    );
}

#[test]
fn the_descriptor_is_written_as_the_publisher_writes_it() {
    let mut fixture = Fixture::new();
    let descriptor = fixture.args.cache.join(DESCRIPTOR_FILE);
    let expected = fs::read(&descriptor).unwrap();
    fs::remove_file(&descriptor).unwrap();
    fixture.args.write_descriptor = true;
    let written = check(&fixture.args).unwrap();
    assert_eq!(fs::read(&descriptor).unwrap(), expected);
    fixture.args.write_descriptor = false;
    assert_eq!(check(&fixture.args).unwrap(), written);
    fixture.args.write_descriptor = true;
    let exists = io::Error::from_raw_os_error(nix::libc::EEXIST);
    assert_eq!(fixture.refused(), format!("write descriptor: {exists}"));
    assert_eq!(fs::read(&descriptor).unwrap(), expected);
}

#[test]
fn a_dependency_missing_from_the_cache_is_refused() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.args.cache.join(DEP_NARINFO)).unwrap();
    assert_eq!(
        fixture.refused(),
        format!("release refused: 1 problem(s); \"{DEP_NARINFO}\": missing file")
    );
}

#[test]
fn a_dependency_missing_from_the_answer_is_refused() {
    let fixture = Fixture::new();
    fs::write(&fixture.args.path_info, answer(&[NAME])).unwrap();
    assert_eq!(
        fixture.refused(),
        format!("closure refused: 1 problem(s); {NAME}: references {DEP}, which has no record")
    );
}

#[test]
fn a_tampered_signature_is_refused() {
    let fixture = Fixture::new();
    let path = fixture.args.cache.join(DEP_NARINFO);
    let narinfo = fs::read_to_string(&path).unwrap();
    let sig = narinfo.find(&format!("Sig: {KEY}:")).unwrap() + format!("Sig: {KEY}:").len();
    let mut bytes = narinfo.into_bytes();
    bytes[sig] = if bytes[sig] == b'A' { b'B' } else { b'A' };
    fs::write(&path, bytes).unwrap();
    assert_eq!(
        fixture.refused(),
        format!("release refused: 1 problem(s); \"{DEP_NARINFO}\": no valid trusted signature")
    );
}

#[test]
fn a_signature_by_an_untrusted_key_is_refused() {
    let mut fixture = Fixture::new();
    fixture.args.trusted_public_keys = vec![OTHER_KEY.parse().unwrap()];
    assert_eq!(
        fixture.refused(),
        format!(
            "release refused: 2 problem(s); \"{DEP_NARINFO}\": no valid trusted signature; \
             \"{NARINFO}\": no valid trusted signature"
        )
    );
}

#[test]
fn an_answer_for_another_root_is_refused() {
    let mut fixture = Fixture::new();
    fixture.args.roots = vec![root(DEP)];
    assert_eq!(
        fixture.refused(),
        format!("closure refused: 1 problem(s); {NAME}: not reachable from any root")
    );
}

#[test]
fn a_cache_bound_to_another_closure_is_refused() {
    let fixture = Fixture::new();
    let other = preflight::plan_path_info(&[root(DEP)], &answer(&[DEP])).unwrap();
    fs::write(
        fixture.args.cache.join(DESCRIPTOR_FILE),
        other.descriptor_bytes(),
    )
    .unwrap();
    assert_eq!(
        fixture.refused(),
        format!("release refused: 1 problem(s); \"{DESCRIPTOR_FILE}\": descriptor bytes differ")
    );
}

#[test]
fn cli_requires_every_flag_and_accepts_repeated_roots_and_keys() {
    let flags = |extra: &[&str]| -> Vec<OsString> {
        [
            "--cache",
            "/cache",
            "--path-info",
            "/answer.json",
            "--root",
            &format!("/nix/store/{NAME}"),
            "--trusted-public-key",
            NIX_KEY,
        ]
        .iter()
        .chain(extra)
        .map(OsString::from)
        .collect()
    };
    let parsed = Args::parse(flags(&[
        "--root",
        &format!("/nix/store/{DEP}"),
        "--trusted-public-key",
        OTHER_KEY,
    ]))
    .unwrap();
    assert_eq!(parsed.cache, PathBuf::from("/cache"));
    assert_eq!(parsed.path_info, PathBuf::from("/answer.json"));
    assert_eq!(parsed.roots, [root(NAME), root(DEP)]);
    assert_eq!(
        parsed.trusted_public_keys,
        [NIX_KEY.parse().unwrap(), OTHER_KEY.parse().unwrap()]
    );
    assert!(!parsed.write_descriptor);
    assert!(
        Args::parse(flags(&["--write-descriptor"]))
            .unwrap()
            .write_descriptor
    );
    for (extra, reason) in [
        (vec!["--cache", "/other"], "duplicate --cache"),
        (
            vec!["--write-descriptor", "--write-descriptor"],
            "duplicate --write-descriptor",
        ),
        (vec!["--root"], "--root needs a value"),
        (vec!["--cache", "--root"], "--cache needs a value"),
        (
            vec!["--output-dir", "/out"],
            "unknown check option. See --help",
        ),
        (vec!["--root", "/tmp/x"], "--root: "),
    ] {
        let error = Args::parse(flags(&extra)).unwrap_err();
        assert!(error.starts_with(reason), "{extra:?}: {error}");
    }
    let missing = Args::parse(
        [
            "--root",
            &format!("/nix/store/{NAME}"),
            "--trusted-public-key",
            OTHER_KEY,
        ]
        .map(OsString::from)
        .to_vec(),
    )
    .unwrap_err();
    assert_eq!(missing, "--cache is required");
}
