// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The checker against a two-object cache built like the publisher's: the
//! root references a dependency, and both narinfos are signed with the test
//! key.

use std::fs;
use std::os::unix::fs::symlink;

use super::*;
use granary_artifact_distribution::nix_release::release::DESCRIPTOR_FILE;
use granary_bench::nix_closure::preflight::{CommandOutput, Program, argv};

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
const DERIVATION: &str = "11111111111111111111111111111111-dep-1.0.drv";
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
    dir: Scratch,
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
                preflight: None,
                write_descriptor: false,
            },
            dir,
        }
    }

    fn refused(&self) -> String {
        offline(&self.args).expect_err("the checker accepted a refused closure")
    }

    /// Run the publisher's dry run on a host whose path-info prints `answer`.
    fn with_publisher(&mut self, answer: Vec<u8>) -> Result<Json, String> {
        let roots_dir = self.dir.0.join("roots");
        fs::create_dir_all(&roots_dir).unwrap();
        self.args.preflight = Some(Preflight {
            nix_bin: PathBuf::from("/nix/store/qualified-nix/bin"),
            roots_dir: roots_dir.clone(),
        });
        let roots = self.args.roots.clone();
        let result = check(&self.args, |nix_bin| {
            assert_eq!(nix_bin, Path::new("/nix/store/qualified-nix/bin"));
            Ok(ScriptedNix {
                roots,
                answer,
                held: Vec::new(),
            })
        });
        assert_eq!(
            fs::read_dir(&roots_dir).unwrap().count(),
            0,
            "the dry run left a root"
        );
        result
    }
}

/// Check without the publisher's dry run.
fn offline(args: &Args) -> Result<Json, String> {
    check(args, |_| -> Result<ScriptedNix, String> {
        panic!("the dry run ran without --nix-bin")
    })
}

/// The qualified client as the publisher's dry run drives it, with a
/// path-info answer chosen by the test.
struct ScriptedNix {
    roots: Vec<StoreBasename>,
    answer: Vec<u8>,
    held: Vec<PathBuf>,
}

impl NixHost for ScriptedNix {
    fn run(&mut self, program: Program, args: &[OsString]) -> io::Result<CommandOutput> {
        let stdout = match (program, args.first().and_then(|arg| arg.to_str())) {
            (_, Some("--version")) => format!("{}\n", program.qualified_version()).into_bytes(),
            (Program::NixStore, Some("--add-root")) => {
                let link = PathBuf::from(args.get(1).unwrap());
                let root = self
                    .roots
                    .iter()
                    .find(|root| link.ends_with(root.as_str()))
                    .unwrap();
                assert_eq!(args, argv::add_root(&link, root));
                symlink(root.store_path(), &link)?;
                self.held.push(link.clone());
                format!("{}\n", link.display()).into_bytes()
            }
            (Program::NixStore, Some("--query")) => self
                .held
                .iter()
                .zip(&self.roots)
                .map(|(link, root)| format!("{} -> {}\n", link.display(), root.store_path()))
                .collect::<Vec<_>>()
                .concat()
                .into_bytes(),
            (Program::Nix, Some("path-info")) => {
                assert_eq!(args, argv::path_info(&self.roots));
                self.answer.clone()
            }
            _ => panic!("unexpected {program:?} command: {args:?}"),
        };
        Ok(CommandOutput {
            status: Some(0),
            stdout,
            stderr: Vec::new(),
        })
    }

    fn restage(&mut self, _: &StoreBasename, _: &Path) -> io::Result<u64> {
        panic!("a dry run never restages")
    }

    fn remove_root(&mut self, link: &Path) -> io::Result<()> {
        preflight::remove_root_link(link)
    }
}

#[test]
fn a_complete_signed_closure_is_accepted() {
    let fixture = Fixture::new();
    let plan = preflight::plan_path_info(&fixture.args.roots, &answer(&[NAME, DEP])).unwrap();
    let Json::Obj(summary) = offline(&fixture.args).unwrap() else {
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
    let written = offline(&fixture.args).unwrap();
    assert_eq!(fs::read(&descriptor).unwrap(), expected);
    fixture.args.write_descriptor = false;
    assert_eq!(offline(&fixture.args).unwrap(), written);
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
fn a_symlinked_cache_is_refused_before_the_descriptor_is_written() {
    let mut fixture = Fixture::new();
    let target = fixture.args.cache.clone();
    fs::remove_file(target.join(DESCRIPTOR_FILE)).unwrap();
    let link = target.with_file_name("linked-release");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    fixture.args.cache = link;
    fixture.args.write_descriptor = true;
    let refused = fixture.refused();
    assert!(
        !target.join(DESCRIPTOR_FILE).exists(),
        "the descriptor was written through the symlink"
    );
    assert_eq!(
        refused,
        "release refused: 1 problem(s); \".\": expected a directory"
    );
}

#[test]
fn a_derivation_root_is_refused_as_the_publisher_refuses_it() {
    let mut fixture = Fixture::new();
    let descriptor = fixture.args.cache.join(DESCRIPTOR_FILE);
    fs::remove_file(&descriptor).unwrap();
    fixture.args.write_descriptor = true;
    fixture.args.roots.push(root(DERIVATION));
    assert_eq!(
        fixture.refused(),
        format!("{DERIVATION}: expected a realized store object")
    );
    assert!(!descriptor.exists());
}

#[test]
fn the_publishers_dry_run_must_plan_the_same_descriptor() {
    let mut fixture = Fixture::new();
    let plan = preflight::plan_path_info(&fixture.args.roots, &answer(&[NAME, DEP])).unwrap();
    let Json::Obj(summary) = fixture.with_publisher(answer(&[NAME, DEP])).unwrap() else {
        panic!("summary is not an object");
    };
    let descriptor = Json::s(plan.descriptor_id().to_string());
    assert_eq!(
        summary.first(),
        Some(&("descriptor_id".to_owned(), descriptor.clone()))
    );
    assert_eq!(
        summary.get(1),
        Some(&("preflight_descriptor_id".to_owned(), descriptor))
    );
}

#[test]
fn a_dry_run_that_plans_another_closure_is_refused_before_anything_is_written() {
    let mut fixture = Fixture::new();
    let descriptor = fixture.args.cache.join(DESCRIPTOR_FILE);
    fs::remove_file(&descriptor).unwrap();
    fixture.args.write_descriptor = true;
    let mut other = serde_json::from_slice::<serde_json::Value>(&answer(&[NAME, DEP])).unwrap();
    other["info"][DEP]["narSize"] = serde_json::json!(NAR_BYTES.len() + 1);
    let lab = preflight::plan_path_info(&fixture.args.roots, &answer(&[NAME, DEP])).unwrap();
    let publisher =
        preflight::plan_path_info(&fixture.args.roots, &serde_json::to_vec(&other).unwrap())
            .unwrap();
    assert_eq!(
        fixture.with_publisher(serde_json::to_vec(&other).unwrap()),
        Err(format!(
            "publisher dry run planned {}, the path-info answer plans {}",
            publisher.descriptor_id(),
            lab.descriptor_id()
        ))
    );
    assert!(!descriptor.exists());
}

#[test]
fn a_dry_run_refusal_is_the_checkers_refusal() {
    let mut fixture = Fixture::new();
    assert_eq!(
        fixture.with_publisher(answer(&[NAME])),
        Err(format!(
            "publisher dry run: closure refused: 1 problem(s); \
             {NAME}: references {DEP}, which has no record"
        ))
    );
}

#[test]
fn a_path_info_answer_that_is_not_a_regular_file_is_refused_without_reading_it() {
    let mut fixture = Fixture::new();
    let fifo = fixture.args.path_info.with_file_name("answer.fifo");
    nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    fixture.args.path_info = fifo.clone();
    assert_eq!(
        fixture.refused(),
        format!("read {}: not a regular file", fifo.display())
    );
    let link = fifo.with_file_name("answer-link.json");
    symlink(fixture.dir.0.join("path-info.json"), &link).unwrap();
    fixture.args.path_info = link.clone();
    let refused = fixture.refused();
    assert!(
        refused.starts_with(&format!("read {}: ", link.display())),
        "{refused}"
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
    assert_eq!(parsed.preflight, None);
    assert_eq!(
        Args::parse(flags(&["--nix-bin", "/nix-bin", "--roots-dir", "/roots"]))
            .unwrap()
            .preflight,
        Some(Preflight {
            nix_bin: PathBuf::from("/nix-bin"),
            roots_dir: PathBuf::from("/roots"),
        })
    );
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
        (
            vec!["--nix-bin", "/nix-bin"],
            "--nix-bin and --roots-dir go together",
        ),
        (
            vec!["--roots-dir", "/roots"],
            "--nix-bin and --roots-dir go together",
        ),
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
