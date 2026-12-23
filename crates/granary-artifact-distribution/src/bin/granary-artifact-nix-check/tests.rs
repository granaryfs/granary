// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The checker against a two-object cache built like the publisher's: the
//! root references a dependency, and both narinfos are signed with the test
//! key.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;

use super::*;
use granary_artifact_distribution::nix_release::release::DESCRIPTOR_FILE;
use granary_bench::nix_closure::preflight::Program;

#[path = "../../nix_release/tests/cache_fixture.rs"]
#[expect(dead_code, reason = "the checker never runs nix copy")]
mod cache_fixture;
#[path = "../../nix_release/cache_url.rs"]
#[expect(dead_code, reason = "only the shared cache fixture names it")]
mod cache_url;
#[path = "../../nix_release/tests/scratch.rs"]
mod scratch;
#[path = "../../nix_release/tests/scripted_nix.rs"]
mod scripted_nix;

use cache_fixture::{
    CACHE_INFO, KEY, NAME, NAR_BYTES, NAR_HASH, NAR_PATH, NARINFO, signed_narinfo,
    trusted_public_key,
};
use cache_url::file_cache_url;
use scratch::Scratch;
use scripted_nix::{NixCase, ScriptedNix, path_info_answer};

const DEP: &str = "00000000000000000000000000000000-dep-1.0";
const DEP_NARINFO: &str = "00000000000000000000000000000000.narinfo";
const DERIVATION: &str = "11111111111111111111111111111111-dep-1.0.drv";
const OTHER_KEY: &str = "other-1:ERERERERERERERERERERERERERERERERERERERERERE=";
const NIX_KEY: &str = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

fn answer(names: &[&str]) -> Vec<u8> {
    let objects: Vec<(&str, &[&str])> = names
        .iter()
        .map(|&name| {
            let references: &[&str] = if name == NAME { &[DEP, NAME] } else { &[] };
            (name, references)
        })
        .collect();
    path_info_answer(&objects)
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
        offline(&self.args)
            .expect_err("the checker accepted a refused closure")
            .reason
    }

    /// Run the publisher's dry run and staging on a host whose path-info
    /// prints `answer`.
    #[cfg(target_os = "linux")]
    fn with_publisher(&mut self, answer: Vec<u8>) -> Result<Json, String> {
        let host = ScriptedNix::new(&self.args.roots, answer, CheckerCase::default());
        self.with_host(host).map_err(|failure| {
            assert_eq!(failure.stop, None);
            failure.reason
        })
    }

    fn with_host(&mut self, host: ScriptedNix<CheckerCase>) -> Result<Json, Failure> {
        let roots_dir = self.dir.0.join("roots");
        fs::create_dir_all(&roots_dir).unwrap();
        let stage_dir = self.dir.0.join("stage");
        let _ = fs::remove_dir_all(&stage_dir);
        self.args.preflight = Some(Preflight {
            nix_bin: PathBuf::from("/nix/store/qualified-nix/bin"),
            roots_dir: roots_dir.clone(),
            stage_dir,
        });
        let result = check(&self.args, |nix_bin| {
            assert_eq!(nix_bin, Path::new("/nix/store/qualified-nix/bin"));
            Ok(host)
        });
        assert_eq!(
            fs::read_dir(&roots_dir).unwrap().count(),
            0,
            "the preflight left a root"
        );
        result
    }
}

/// Check without the publisher's preflight.
fn offline(args: &Args) -> Result<Json, Failure> {
    check(args, |_| -> Result<ScriptedNix<CheckerCase>, String> {
        panic!("the preflight ran without --nix-bin")
    })
}

/// Every object restages to a directory. The defaults restage a clean tree
/// and raise nothing.
#[derive(Default)]
struct CheckerCase {
    /// An object restaged with a reserved `lib/.gran-meta` entry.
    poison: Option<&'static str>,
    /// Raise SIGTERM while this command runs: `path-info`, `hash`.
    stop_during: Option<&'static str>,
}

impl NixCase for CheckerCase {
    fn during(&mut self, _: Program, step: &str) -> io::Result<()> {
        if self.stop_during == Some(step) {
            nix::sys::signal::raise(nix::sys::signal::Signal::SIGTERM)?;
        }
        Ok(())
    }

    fn restage(&mut self, object: &StoreBasename, dest: &Path) -> io::Result<()> {
        fs::create_dir_all(dest.join("lib"))?;
        fs::write(dest.join("lib/payload"), object.as_str())?;
        if self.poison == Some(object.as_str()) {
            fs::write(dest.join("lib/.gran-meta"), b"x")?;
        }
        Ok(())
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
#[cfg(target_os = "linux")]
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
    assert_eq!(
        summary.get(2),
        Some(&("staged_object_count".to_owned(), Json::UInt(2)))
    );
    let staged: Vec<_> = fs::read_dir(fixture.dir.0.join("stage"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(staged, [OsString::from(DEP), OsString::from(NAME)]);
}

#[test]
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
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
fn a_path_info_answer_over_the_limit_is_refused_by_the_parser() {
    let fixture = Fixture::new();
    // Sparse, so only the bytes the checker reads are ever filled in.
    fs::File::create(&fixture.args.path_info)
        .unwrap()
        .set_len(MAX_ANSWER_BYTES as u64 + 2)
        .unwrap();
    assert_eq!(
        fixture.refused(),
        format!(
            "path-info: path-info answer is {} bytes (max {MAX_ANSWER_BYTES})",
            MAX_ANSWER_BYTES + 1
        )
    );
}

#[test]
fn a_symlinked_cache_spelled_as_a_directory_is_refused_before_anything_is_written() {
    for spelling in ["linked-release/", "linked-release/."] {
        let mut fixture = Fixture::new();
        let target = fixture.args.cache.clone();
        fs::remove_file(target.join(DESCRIPTOR_FILE)).unwrap();
        fs::create_dir(target.join("log")).unwrap();
        symlink(&target, target.with_file_name("linked-release")).unwrap();
        fixture.args.cache = fixture.dir.0.join(spelling);
        fixture.args.write_descriptor = true;
        let refused = fixture.refused();
        assert!(
            !target.join(DESCRIPTOR_FILE).exists(),
            "{spelling}: the descriptor was written through the symlink"
        );
        assert!(
            target.join("log").is_dir(),
            "{spelling}: a directory was removed through the symlink"
        );
        assert_eq!(
            refused, "release refused: 1 problem(s); \".\": expected a directory",
            "{spelling}"
        );
        fs::remove_dir(target.join("log")).unwrap();
        fs::write(
            target.join(DESCRIPTOR_FILE),
            preflight::plan_path_info(&fixture.args.roots, &answer(&[NAME, DEP]))
                .unwrap()
                .descriptor_bytes(),
        )
        .unwrap();
        fixture.args.write_descriptor = false;
        let refused = fixture.refused();
        assert!(
            refused.contains("; \".\": expected a directory;"),
            "{spelling}: a complete cache behind the symlink: {refused}"
        );
    }
}

#[test]
fn a_cache_path_through_a_parent_component_is_refused_before_anything_is_written() {
    let mut fixture = Fixture::new();
    let target = fixture.args.cache.clone();
    let descriptor = target.join(DESCRIPTOR_FILE);
    let bytes = fs::read(&descriptor).unwrap();
    fs::remove_file(&descriptor).unwrap();
    fs::create_dir(target.join("log")).unwrap();
    // front/nar/.. names front, but resolving it follows the nar symlink
    // into the cache and lands on the cache itself.
    let front = fixture.dir.0.join("front");
    fs::create_dir(&front).unwrap();
    symlink(target.join("nar"), front.join("nar")).unwrap();
    fixture.args.cache = front.join("nar/..");
    fixture.args.write_descriptor = true;
    assert_eq!(fixture.refused(), PARENT_COMPONENT);
    assert!(
        !descriptor.exists(),
        "the descriptor was written through .."
    );
    assert!(!front.join(DESCRIPTOR_FILE).exists());
    assert!(target.join("log").is_dir(), "log was removed through ..");
    fs::remove_dir(target.join("log")).unwrap();
    fs::write(&descriptor, bytes).unwrap();
    fixture.args.write_descriptor = false;
    assert_eq!(
        fixture.refused(),
        PARENT_COMPONENT,
        "a complete cache reached through .."
    );
}

/// Run the checker's preflight with these directories and return its
/// refusal, which must come before the publisher's host is started.
fn refused_preflight(fixture: &Fixture, roots_dir: PathBuf, stage_dir: PathBuf) -> Failure {
    let args = Args {
        cache: fixture.args.cache.clone(),
        path_info: fixture.args.path_info.clone(),
        roots: fixture.args.roots.clone(),
        trusted_public_keys: fixture.args.trusted_public_keys.clone(),
        preflight: Some(Preflight {
            nix_bin: PathBuf::from("/nix/store/qualified-nix/bin"),
            roots_dir,
            stage_dir,
        }),
        write_descriptor: true,
    };
    check(&args, |_| -> Result<ScriptedNix<CheckerCase>, String> {
        panic!("the publisher's host was started")
    })
    .expect_err("the checker accepted an overlapping preflight")
}

/// Check that the preflight with these directories is refused for `reason`
/// and nothing is written into the cache or created at `stage_dir`.
fn assert_preflight_refused(fixture: &Fixture, roots_dir: &Path, stage_dir: &Path, reason: &str) {
    let before = cache_entries(&fixture.args.cache);
    let existed = stage_dir.exists();
    assert_eq!(
        refused_preflight(fixture, roots_dir.to_path_buf(), stage_dir.to_path_buf()),
        Failure {
            reason: reason.to_owned(),
            stop: None,
        },
        "--roots-dir {} --stage-dir {}",
        roots_dir.display(),
        stage_dir.display()
    );
    assert_eq!(cache_entries(&fixture.args.cache), before);
    assert_eq!(stage_dir.exists(), existed, "{}", stage_dir.display());
}

/// Check that `stage_dir` is refused for `reason`, with a separate roots
/// directory.
fn assert_stage_dir_refused(fixture: &Fixture, stage_dir: &Path, reason: &str) {
    let roots_dir = fixture.dir.0.join("roots");
    fs::create_dir_all(&roots_dir).unwrap();
    assert_preflight_refused(fixture, &roots_dir, stage_dir, reason);
}

#[test]
fn a_stage_dir_equal_to_the_cache_is_refused_before_anything_is_written() {
    let fixture = Fixture::new();
    let cache = fixture.args.cache.clone();
    for stage_dir in [
        cache.clone(),
        cache.join("."),
        PathBuf::from(format!("{}/", cache.display())),
    ] {
        assert_stage_dir_refused(&fixture, &stage_dir, STAGE_IN_CACHE);
    }
    let link = fixture.dir.0.join("link");
    symlink(&cache, &link).unwrap();
    assert_stage_dir_refused(&fixture, &link, STAGE_IN_CACHE);
}

/// Once the stage directory exists, a dangling link to it names it, so
/// neither the cache nor the roots directory may be given as one.
#[test]
fn a_dangling_link_to_the_stage_dir_is_refused_before_anything_is_written() {
    for spelling in ["link", "link/", "link/."] {
        let mut fixture = Fixture::new();
        let stage_dir = fixture.dir.0.join("stage");
        symlink(&stage_dir, fixture.dir.0.join("link")).unwrap();
        let dangling = fixture.dir.0.join(spelling);
        let refused = |flag: &str| Failure {
            reason: format!(
                "resolve {flag} {}: {}",
                dangling.display(),
                io::Error::from_raw_os_error(nix::libc::ENOENT)
            ),
            stop: None,
        };
        assert_eq!(
            refused_preflight(&fixture, dangling.clone(), stage_dir.clone()),
            refused("--roots-dir")
        );
        fixture.args.cache.clone_from(&dangling);
        let roots_dir = fixture.dir.0.join("roots");
        fs::create_dir(&roots_dir).unwrap();
        assert_eq!(
            refused_preflight(&fixture, roots_dir, stage_dir.clone()),
            refused("--cache")
        );
        assert!(!stage_dir.exists(), "{spelling}");
    }
}

#[test]
fn a_stage_dir_inside_the_cache_is_refused_before_anything_is_written() {
    let fixture = Fixture::new();
    let stage_dir = fixture.args.cache.join("stage");
    assert_stage_dir_refused(&fixture, &stage_dir, STAGE_IN_CACHE);
}

#[test]
fn a_stage_dir_under_a_symlinked_nar_is_refused_before_anything_is_written() {
    let fixture = Fixture::new();
    let cache = &fixture.args.cache;
    // With nar a symlink out of the cache, nar/stage would land outside it.
    let outside = fixture.dir.0.join("outside-nar");
    fs::rename(cache.join("nar"), &outside).unwrap();
    symlink(&outside, cache.join("nar")).unwrap();
    assert_stage_dir_refused(&fixture, &cache.join("nar/stage"), STAGE_IN_CACHE);
    assert!(!outside.join("stage").exists());
}

#[test]
fn a_cache_inside_the_stage_dir_is_refused_before_anything_is_written() {
    let fixture = Fixture::new();
    assert_stage_dir_refused(&fixture, &fixture.dir.0, CACHE_IN_STAGE);
    assert!(fixture.args.cache.join(DESCRIPTOR_FILE).exists());
}

#[test]
fn a_stage_dir_through_an_alias_of_the_cache_is_refused_before_anything_is_written() {
    let fixture = Fixture::new();
    let cache = &fixture.args.cache;
    // alias names the cache, so alias/stage is the cache's stage.
    let alias = fixture.dir.0.join("alias");
    symlink(cache, &alias).unwrap();
    assert_stage_dir_refused(&fixture, &alias.join("stage"), STAGE_IN_CACHE);
    // A real directory holding a symlink to the cache's parent.
    let front = fixture.dir.0.join("front");
    fs::create_dir(&front).unwrap();
    symlink(&fixture.dir.0, front.join("up")).unwrap();
    assert_stage_dir_refused(
        &fixture,
        &front.join("up/release/nar/stage"),
        STAGE_IN_CACHE,
    );
}

#[test]
fn a_stage_dir_with_a_parent_component_is_refused_before_anything_is_written() {
    let mut fixture = Fixture::new();
    // With the cache a symlink, link/../release/stage reads as a sibling of
    // the link but resolves into the cache.
    let real = fixture.dir.0.join("real");
    fs::create_dir(&real).unwrap();
    fs::rename(&fixture.args.cache, real.join("release")).unwrap();
    let link = fixture.dir.0.join("link");
    symlink(real.join("release"), &link).unwrap();
    fixture.args.cache = link.clone();
    let stage_dir = link.join("../release/stage");
    assert_stage_dir_refused(&fixture, &stage_dir, STAGE_PARENT_COMPONENT);
    assert!(!real.join("release/stage").exists());
    // A `..` that names the cache itself is refused the same way.
    let fixture = Fixture::new();
    let stage_dir = fixture.dir.0.join("other/../release");
    assert_stage_dir_refused(&fixture, &stage_dir, STAGE_PARENT_COMPONENT);
}

#[test]
fn a_roots_dir_overlapping_the_cache_is_refused_before_anything_is_written() {
    let fixture = Fixture::new();
    let cache = &fixture.args.cache;
    let stage_dir = fixture.dir.0.join("stage");
    let alias = fixture.dir.0.join("alias");
    symlink(cache, &alias).unwrap();
    for roots_dir in [
        cache.clone(),
        cache.join("nar"),
        alias.join("nar"),
        fixture.dir.0.clone(),
        cache.join("nar/../nar"),
    ] {
        assert_preflight_refused(&fixture, &roots_dir, &stage_dir, ROOTS_AND_CACHE);
    }
    // Spelled outside the cache, but the link before the .. leads into it.
    let through_link = fixture.dir.0.join("nar-link/../nar");
    symlink(cache.join("nar"), fixture.dir.0.join("nar-link")).unwrap();
    assert_preflight_refused(&fixture, &through_link, &stage_dir, ROOTS_AND_CACHE);
    let absent = fixture.dir.0.join("absent/../roots");
    assert_preflight_refused(
        &fixture,
        &absent,
        &stage_dir,
        &format!(
            "resolve --roots-dir {}: a .. follows a directory that does not exist",
            absent.display()
        ),
    );
}

/// Every path under `dir`, to show that a refusal wrote nothing there.
fn cache_entries(dir: &Path) -> BTreeSet<PathBuf> {
    let mut entries = BTreeSet::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path.clone());
            }
            entries.insert(path);
        }
    }
    entries
}

#[test]
#[cfg(not(target_os = "linux"))]
fn the_publishers_preflight_is_refused_before_it_starts_off_linux() {
    let mut fixture = Fixture::new();
    let failure = fixture
        .with_host(ScriptedNix::new(
            &fixture.args.roots,
            answer(&[NAME, DEP]),
            CheckerCase::default(),
        ))
        .unwrap_err();
    assert_eq!(
        failure,
        Failure {
            reason: PREFLIGHT_LINUX_ONLY.to_owned(),
            stop: None,
        }
    );
    assert!(!fixture.dir.0.join("stage").exists());
}

#[test]
#[cfg(target_os = "linux")]
fn a_closure_the_publishers_staging_refuses_is_refused_before_anything_is_written() {
    let mut fixture = Fixture::new();
    let descriptor = fixture.args.cache.join(DESCRIPTOR_FILE);
    fs::remove_file(&descriptor).unwrap();
    fixture.args.write_descriptor = true;
    // The closure is signed and hash-matching: only staging refuses it.
    assert!(
        offline(&fixture.args).is_ok(),
        "the cache itself must be accepted"
    );
    fs::remove_file(&descriptor).unwrap();
    let host = ScriptedNix::new(
        &fixture.args.roots,
        answer(&[NAME, DEP]),
        CheckerCase {
            poison: Some(DEP),
            ..CheckerCase::default()
        },
    );
    assert_eq!(
        fixture.with_host(host).map_err(|failure| failure.reason),
        Err(format!(
            "publisher staging: staging refused: 1 problem(s); \
             {DEP}: \"lib/.gran-meta\": bad name: name starts with reserved prefix '.gran'"
        ))
    );
    assert!(!descriptor.exists());
}

#[test]
#[cfg(target_os = "linux")]
fn a_stop_signal_during_the_preflight_releases_the_roots_and_stops() {
    for step in ["path-info", "hash"] {
        let mut fixture = Fixture::new();
        let descriptor = fixture.args.cache.join(DESCRIPTOR_FILE);
        fs::remove_file(&descriptor).unwrap();
        fixture.args.write_descriptor = true;
        let host = ScriptedNix::new(
            &fixture.args.roots,
            answer(&[NAME, DEP]),
            CheckerCase {
                stop_during: Some(step),
                ..CheckerCase::default()
            },
        );
        let failure = fixture.with_host(host).unwrap_err();
        let expected = if step == "path-info" {
            "publisher dry run: path-info: stop requested"
        } else {
            "publisher staging: hash restaged copy: stop requested"
        };
        assert_eq!(
            failure,
            Failure {
                reason: expected.to_owned(),
                stop: Some(Signal::SIGTERM),
            },
            "{step}"
        );
        assert!(!descriptor.exists(), "{step}");
    }
}

/// A stop signal that is still pending when the preflight ends is the
/// stop, read when the signals are released.
#[test]
#[cfg(target_os = "linux")]
fn a_stop_signal_pending_at_release_is_the_stop() {
    let stops = StopSignals::hold().unwrap();
    nix::sys::signal::raise(Signal::SIGTERM).unwrap();
    assert_eq!(stops.release().unwrap(), Some(Signal::SIGTERM));
    let stops = StopSignals::hold().unwrap();
    assert_eq!(stops.requested().unwrap(), None);
    nix::sys::signal::raise(Signal::SIGINT).unwrap();
    nix::sys::signal::raise(Signal::SIGTERM).unwrap();
    assert_eq!(stops.release().unwrap(), Some(Signal::SIGINT));
}

/// The required flags, each with a value, then `extra`.
fn flags(extra: &[&str]) -> Vec<OsString> {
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
}

#[test]
fn cli_requires_every_flag_and_accepts_repeated_roots_and_keys() {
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
        Args::parse(flags(&[
            "--nix-bin",
            "/nix-bin",
            "--roots-dir",
            "/roots",
            "--stage-dir",
            "/stage"
        ]))
        .unwrap()
        .preflight,
        Some(Preflight {
            nix_bin: PathBuf::from("/nix-bin"),
            roots_dir: PathBuf::from("/roots"),
            stage_dir: PathBuf::from("/stage"),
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
        (vec!["--nix-bin"], "--nix-bin needs a value"),
        (
            vec!["--stage-dir", "--write-descriptor"],
            "--stage-dir needs a value",
        ),
        (
            vec!["--output-dir", "/out"],
            "unknown check option. See --help",
        ),
        (vec!["--root", "/tmp/x"], "--root: "),
        (
            vec!["--nix-bin", "/nix-bin"],
            "--nix-bin, --roots-dir and --stage-dir go together",
        ),
        (
            vec!["--nix-bin", "/nix-bin", "--roots-dir", "/roots"],
            "--nix-bin, --roots-dir and --stage-dir go together",
        ),
        (
            vec!["--stage-dir", "/stage"],
            "--nix-bin, --roots-dir and --stage-dir go together",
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

#[test]
fn a_missing_path_info_flag_is_refused_by_its_own_name() {
    let mut missing = flags(&[]);
    let path_info = missing.iter().position(|arg| arg == "--path-info").unwrap();
    missing.drain(path_info..path_info + 2);
    assert_eq!(Args::parse(missing).unwrap_err(), "--path-info is required");
}
