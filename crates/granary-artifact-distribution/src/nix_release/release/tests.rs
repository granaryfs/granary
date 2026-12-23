// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use super::*;
use crate::nix_release::path_info::{self, Entry, NarHash};
use crate::nix_release::plan::plan;
use crate::nix_release::store_path::StoreBasename;
use crate::nix_release::tests::{
    KEY, NAME, NAR_HASH, NAR_PATH, NARINFO, Scratch, closure, closure_with_ca, narinfo,
    populate_cache, run_bounded, signed_narinfo, trusted_public_key,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};

const OTHER_HASH: &str = "1pmlbxx2p9904n5fdpr24iy97xss25fzm58m3nf6wqwq0jc472jc";
const CA: &str = "fixed:r:sha256:0000000000000000000000000000000000000000000000000000";

fn cache() -> (Scratch, ClosurePlan) {
    cache_with_planned_ca(None)
}

fn cache_with_planned_ca(ca: Option<&str>) -> (Scratch, ClosurePlan) {
    let dir = Scratch::new();
    let plan = closure_with_ca(ca);
    populate_cache(&dir.0);
    fs::write(dir.0.join(DESCRIPTOR_FILE), plan.descriptor_bytes()).unwrap();
    (dir, plan)
}

fn run_check(dir: &Path, plan: &ClosurePlan) -> Result<ReleaseReport, ReleaseError> {
    check_release(dir, plan, &[trusted_public_key()])
}

fn write_narinfo_with_ca(dir: &Path, ca: &str) {
    fs::write(dir.join(NARINFO), format!("{}CA: {ca}\n", narinfo())).unwrap();
}

#[track_caller]
fn assert_ca_refusal(dir: &Path, plan: &ClosurePlan) {
    let err = run_check(dir, plan).expect_err("CA disagreement must refuse the release");
    assert_eq!(
        err.problems,
        [ReleaseProblem {
            path: PathBuf::from(NARINFO),
            reason: "CA differs from plan".into(),
        }]
    );
}

#[test]
fn accepts_equal_ca_and_refuses_different_ca() {
    let (dir, plan) = cache_with_planned_ca(Some(CA));
    write_narinfo_with_ca(&dir.0, CA);
    run_check(&dir.0, &plan).expect("narinfo CA matches the plan");

    write_narinfo_with_ca(&dir.0, &format!("fixed:r:sha256:{OTHER_HASH}"));
    assert_ca_refusal(&dir.0, &plan);
}

#[test]
fn checks_a_format_2_content_address_against_the_narinfo_ca_line() {
    // Observed: Nix 2.34.6 printed this object for a path whose narinfo has
    // `CA: fixed:r:sha256:1f1l...`; another path's line must not pass.
    let sri = "sha256-ZC9jnmoT/hJWt2mz/0FE9wqQ0718VSOdPlkpQKJXNLg=";
    let answer = format!(
        r#"{{"info":{{"{NAME}":{{"ca":{{"hash":"{sri}","method":"nar"}},"narHash":"{sri}","narSize":1,"references":[],"storeDir":"/nix/store","version":2}}}},"storeDir":"/nix/store","version":2}}"#
    );
    let entries = path_info::parse(answer.as_bytes()).unwrap();
    let [Entry::Valid(info)] = entries.as_slice() else {
        panic!("one valid record: {entries:?}");
    };
    let ca = info.content_address.clone().unwrap();
    let (dir, plan) = cache_with_planned_ca(Some(ca.as_str()));
    write_narinfo_with_ca(
        &dir.0,
        "fixed:r:sha256:1f1layi40aar7sfj6mbwpp9r02pp8i0zzcv9nxb15zhkdag66bv4",
    );
    run_check(&dir.0, &plan).expect("narinfo CA matches the object");

    write_narinfo_with_ca(
        &dir.0,
        "fixed:sha256:15sqg1j6gq6081nk0v5c6npadlswb9238l336wb2g9bmmrry779c",
    );
    assert_ca_refusal(&dir.0, &plan);
}

#[test]
fn refuses_missing_ca() {
    let (dir, plan) = cache_with_planned_ca(Some(CA));
    assert_ca_refusal(&dir.0, &plan);
}

#[test]
fn refuses_extra_ca() {
    let (dir, plan) = cache();
    write_narinfo_with_ca(&dir.0, CA);
    assert_ca_refusal(&dir.0, &plan);
}

#[test]
fn accepts_the_closed_release() {
    let (dir, plan) = cache();
    let report = run_check(&dir.0, &plan).unwrap();
    assert_eq!(report.object_count, 1);
    assert_eq!(report.nar_file_count, 1);
    let paths: Vec<_> = report
        .files()
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(paths, [NARINFO, DESCRIPTOR_FILE, NAR_PATH, CACHE_INFO]);
    let nar = report
        .files()
        .iter()
        .find(|file| file.path == NAR_PATH)
        .unwrap();
    assert_eq!(nar.len, 3);
    assert_eq!(
        STANDARD.encode(nar.sha256),
        "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
    );
}

#[test]
fn hash_reader_retries_interrupted_reads() {
    struct InterruptOnce {
        interrupted: bool,
        bytes: &'static [u8],
    }
    impl io::Read for InterruptOnce {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !std::mem::replace(&mut self.interrupted, true) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.bytes.read(buffer)
        }
    }
    let (sha256, len) = hash_reader(
        InterruptOnce {
            interrupted: false,
            bytes: b"abc",
        },
        3,
    )
    .unwrap()
    .unwrap();
    assert_eq!(len, 3);
    assert_eq!(
        STANDARD.encode(sha256),
        "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
    );
}

#[test]
fn refuses_nar_larger_than_planned_even_when_narinfo_allows_it() {
    let (dir, plan) = cache();
    fs::write(dir.0.join(NAR_PATH), b"abcd").unwrap();
    fs::write(
        dir.0.join(NARINFO),
        signed_narinfo(NAME, NAR_HASH, 4, &[NAME]),
    )
    .unwrap();
    let error = run_check(&dir.0, &plan).unwrap_err();
    assert!(
        error.problems.iter().any(|problem| {
            problem.path == Path::new(NAR_PATH)
                && problem.reason.contains("NAR file larger than planned")
        }),
        "{error}"
    );
}

#[test]
fn refuses_crlf_and_other_control_bytes_in_cache_info() {
    let (dir, plan) = cache();
    for text in ["StoreDir: /nix/store\r\n", "StoreDir: /nix/store\t\n"] {
        fs::write(dir.0.join(CACHE_INFO), text).unwrap();
        assert_refusal(&dir.0, &plan, "invalid nix-cache-info");
    }
}

#[test]
fn refuses_cache_info_over_its_size_limit() {
    let (dir, plan) = cache();
    for (len, reason) in [
        (4096, "invalid nix-cache-info"),
        (4097, "file exceeds 4096 bytes"),
        (8192, "file exceeds 4096 bytes"),
    ] {
        fs::write(dir.0.join(CACHE_INFO), vec![b'x'; len]).unwrap();
        assert_refusal(&dir.0, &plan, reason);
    }
}

#[test]
fn refuses_a_corrupted_signature_under_a_trusted_name() {
    let (dir, plan) = cache();
    let text = narinfo();
    let prefix = format!("Sig: {KEY}:");
    let (metadata, tail) = text.split_once(&prefix).unwrap();
    let (signature, rest) = tail.split_once('\n').unwrap();
    let mut bytes = STANDARD.decode(signature).unwrap();
    *bytes.first_mut().unwrap() ^= 1;
    fs::write(
        dir.0.join(NARINFO),
        format!("{metadata}{prefix}{}\n{rest}", STANDARD.encode(bytes)),
    )
    .unwrap();
    assert_refusal(&dir.0, &plan, "no valid trusted signature");
}

#[test]
fn refuses_two_nars_swapped_with_matching_file_hashes_and_sizes() {
    let dir = Scratch::new();
    populate_cache(&dir.0);

    let other_name = "00000000000000000000000000000000-other";
    let other = StoreBasename::parse(other_name).unwrap();
    let other_info_name = "00000000000000000000000000000000.narinfo";
    let other_info = signed_narinfo(other_name, OTHER_HASH, 4, &[]);
    fs::write(dir.0.join(other_info_name), &other_info).unwrap();
    fs::write(dir.0.join(format!("nar/{OTHER_HASH}.nar")), b"defg").unwrap();
    let first = closure();
    let plan = plan(
        &[first.roots().first().unwrap().clone(), other.clone()],
        vec![
            Entry::Valid(first.objects().first().unwrap().clone()),
            Entry::Valid(ObjectInfo {
                name: other,
                nar_hash: NarHash::parse("sha256-TIpDmASYY26cHRWV+l0RWveTfCQi3+aKJSClK3pftN4=")
                    .unwrap(),
                nar_size: 4,
                content_address: None,
                references: vec![],
            }),
        ],
    )
    .unwrap();
    fs::write(dir.0.join(DESCRIPTOR_FILE), plan.descriptor_bytes()).unwrap();
    run_check(&dir.0, &plan).unwrap();

    // Each URL now points to the other object's bytes. Its FileHash and
    // FileSize still match the bytes at the URL, and the signed fields stay intact.
    for (name, info, from, to, old_size, new_size) in [
        (NARINFO, narinfo(), NAR_HASH, OTHER_HASH, 3, 4),
        (other_info_name, other_info, OTHER_HASH, NAR_HASH, 4, 3),
    ] {
        let swapped = info
            .replace(&format!("URL: nar/{from}"), &format!("URL: nar/{to}"))
            .replace(
                &format!("FileHash: sha256:{from}"),
                &format!("FileHash: sha256:{to}"),
            )
            .replace(
                &format!("FileSize: {old_size}"),
                &format!("FileSize: {new_size}"),
            );
        fs::write(dir.0.join(name), swapped).unwrap();
    }
    let error = run_check(&dir.0, &plan).unwrap_err();
    for name in [NARINFO, other_info_name] {
        assert!(error.problems.iter().any(|problem| {
            problem.path == Path::new(name) && problem.reason == "invalid narinfo FileHash"
        }));
    }
}

#[test]
fn refuses_metadata_disagreements() {
    let cases = [
        (
            NAR_HASH.into(),
            OTHER_HASH.into(),
            "NarHash differs from plan",
        ),
        (
            "Size: 3".into(),
            "Size: 4".into(),
            "NarSize differs from plan",
        ),
        (
            format!("References: {NAME}"),
            "References: ".into(),
            "References differ from plan",
        ),
        (
            format!("Sig: {KEY}:"),
            "Sig: untrusted:".into(),
            "no valid trusted signature",
        ),
        (
            "FileSize: 3".into(),
            "FileSize: 4".into(),
            "invalid narinfo FileSize",
        ),
        (
            format!("/nix/store/{NAME}"),
            format!("/nix/store/{}-other", "0".repeat(32)),
            "StorePath differs from plan",
        ),
    ];
    for (from, to, reason) in cases {
        let (dir, plan) = cache();
        fs::write(dir.0.join(NARINFO), narinfo().replace(&from, &to)).unwrap();
        assert_refusal(&dir.0, &plan, reason);
    }
}

#[test]
fn refuses_missing_extra_and_nonregular_entries_and_bad_bytes() {
    type Control = (fn(&Path), &'static str);
    let controls: [Control; 12] = [
        (
            |dir| fs::remove_file(dir.join(NARINFO)).unwrap(),
            "missing file",
        ),
        (
            |dir| {
                fs::write(
                    dir.join("00000000000000000000000000000000.narinfo"),
                    narinfo(),
                )
                .unwrap();
            },
            "unexpected entry",
        ),
        (
            |dir| fs::write(dir.join(NAR_PATH), b"def").unwrap(),
            "FileHash differs from NAR file",
        ),
        (
            |dir| fs::write(dir.join(NAR_PATH), b"defg").unwrap(),
            "NAR file larger than planned",
        ),
        (
            |dir| fs::write(dir.join(NAR_PATH), b"ab").unwrap(),
            "FileSize differs from NAR file",
        ),
        (
            |dir| fs::write(dir.join("nar/extra"), b"extra").unwrap(),
            "unexpected entry",
        ),
        (
            |dir| fs::write(dir.join("extra"), b"extra").unwrap(),
            "unexpected entry",
        ),
        (
            |dir| {
                fs::rename(dir.join(NARINFO), dir.join("target")).unwrap();
                std::os::unix::fs::symlink("target", dir.join(NARINFO)).unwrap();
            },
            "expected a regular file",
        ),
        (
            |dir| fs::write(dir.join(DESCRIPTOR_FILE), b"different").unwrap(),
            "descriptor bytes differ",
        ),
        (
            |dir| fs::write(dir.join("nix-cache-info"), b"StoreDir: /another/store\n").unwrap(),
            "invalid nix-cache-info",
        ),
        (
            |dir| fs::remove_file(dir.join(NAR_PATH)).unwrap(),
            "missing file",
        ),
        (
            |dir| {
                fs::rename(dir.join("nar"), dir.join("target")).unwrap();
                std::os::unix::fs::symlink("target", dir.join("nar")).unwrap();
            },
            "expected a directory",
        ),
    ];
    for (change, reason) in controls {
        let (dir, plan) = cache();
        change(&dir.0);
        assert_refusal(&dir.0, &plan, reason);
    }
}

#[test]
fn a_regular_file_root_spelled_as_a_directory_keeps_the_os_error() {
    let (dir, plan) = cache();
    let file = dir.0.join("release-file");
    fs::write(&file, b"").unwrap();
    let not_a_directory = io::Error::from_raw_os_error(nix::libc::ENOTDIR).to_string();
    for (spelling, reason) in [
        (file.clone(), "expected a directory".to_owned()),
        (dir.0.join("release-file/"), not_a_directory.clone()),
        (dir.0.join("release-file/."), not_a_directory),
    ] {
        let error = run_check(&spelling, &plan).unwrap_err();
        assert_eq!(
            error.problems.first(),
            Some(&ReleaseProblem {
                path: ".".into(),
                reason,
            }),
            "{}",
            spelling.display()
        );
    }
}

#[test]
fn diagnostics_are_bounded_and_ordered() {
    let (dir, plan) = cache();
    for i in (0..20).rev() {
        fs::write(dir.0.join(format!("extra-{i:02}")), b"").unwrap();
    }
    let error = run_check(&dir.0, &plan).unwrap_err();
    assert_eq!(error.total, 20);
    assert_eq!(error.problems.len(), MAX_DIAGNOSTICS);
    assert!(
        error
            .problems
            .windows(2)
            .all(|pair| matches!(pair, [a, b] if a < b))
    );
    assert!(error.to_string().contains("extra-00"));
    assert!(error.to_string().contains("4 more not shown"));
}

fn assert_refusal(dir: &Path, plan: &ClosurePlan, reason: &str) {
    let err = run_check(dir, plan).unwrap_err().to_string();
    assert!(err.contains(reason), "{reason:?} missing from {err:?}");
}

#[test]
fn fifo_replaced_after_enumeration_is_refused_before_reading() {
    let (dir, _) = cache();
    let path = dir.0.clone();
    let problems = run_bounded(
        Duration::from_secs(3),
        "opening a replacement FIFO without a writer must not block",
        move || {
            check_replaced_cache_info(&path, |file| {
                nix::unistd::mkfifo(file, nix::sys::stat::Mode::S_IRUSR).unwrap();
            })
        },
    );
    assert_eq!(
        problems,
        [ReleaseProblem {
            path: CACHE_INFO.into(),
            reason: "expected a regular file".into(),
        }],
        "refuse the opened descriptor before reading FIFO content"
    );
}

#[test]
fn symlink_replaced_after_enumeration_is_refused() {
    let (dir, _) = cache();
    let target = dir.0.join("elsewhere");
    fs::copy(dir.0.join(CACHE_INFO), &target).unwrap();
    let problems = check_replaced_cache_info(&dir.0, |file| {
        std::os::unix::fs::symlink(&target, file).unwrap();
    });
    assert_eq!(problems.len(), 1, "opening the replacement must fail");
    assert_eq!(problems.first().unwrap().path, Path::new(CACHE_INFO));
}

fn check_replaced_cache_info(dir: &Path, replace: impl FnOnce(&Path)) -> Vec<ReleaseProblem> {
    let mut check = Check::new(dir);
    let mut root = check.root_entries();
    assert!(root.get(OsStr::new(CACHE_INFO)).unwrap().is_file());
    let file = dir.join(CACHE_INFO);
    fs::remove_file(&file).unwrap();
    replace(&file);
    check.check_cache_info(&mut root);
    check.problems
}
