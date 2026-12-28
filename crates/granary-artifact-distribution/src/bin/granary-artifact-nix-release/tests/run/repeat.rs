// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Calls that stop, and the repeats that finish their run.

use std::fmt::Write as _;
use std::os::unix::process::ExitStatusExt as _;

use granary_bench::nix_closure::path_info::MAX_ANSWER_BYTES;
use nix::sys::signal::kill;
use nix::unistd::getpid;

use super::*;

const KILL_DIR: &str = "GRANARY_TEST_NIX_RELEASE_KILL_DIR";
const KILL_AT: &str = "GRANARY_TEST_NIX_RELEASE_KILL_AT";

thread_local! {
    static KILL_IN: Cell<Option<usize>> = const { Cell::new(None) };
}

/// Kills this process at the selected point. These steps pass here: every
/// command of Nix except `nix-store --dump` and `--restore`, every state write
/// before and after the bytes, the receipt after its bytes, a new attempt,
/// every sync of a directory, the verification, and the removal of an attempt,
/// of an older release and of the store.
///
/// These do not: the sync of a single file that is already there, the removal
/// of the two empty cache directories of Nix, and the removal of a GC root.
pub(crate) fn pass_kill_point() {
    if let Some(points) = KILL_IN.take() {
        if points == 0 {
            kill(getpid(), Signal::SIGKILL).unwrap();
        }
        KILL_IN.set(Some(points - 1));
    }
}

/// Models what gran and the authority keep: the store has the record of the
/// publication, and without it another call publishes another version.
const LAND_ONCE: &str = "test -d \"$2\" || exit 9
echo 'granary-store-version 1' > \"$2/granary-store\"
test -e \"$2/record\" || { : > \"$2/record\" && echo version >> \"$0.versions\"; } || exit 9
echo call >> \"$0.calls\"";

fn authority_fixture(dir: &Path) -> ReleaseFixture {
    ReleaseFixture::with_report(dir, &landed_report(), LAND_ONCE)
}

pub(super) fn lines(fixture: &ReleaseFixture, extension: &str) -> usize {
    match fs::read_to_string(fixture.gran.with_extension(extension)) {
        Ok(text) => text.lines().count(),
        Err(error) => {
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
            0
        }
    }
}

/// Makes the call of `args` with a verification that leaves files.
pub(super) fn call_with(
    fixture: &ReleaseFixture,
    args: Args,
) -> Result<PublicationReceipt, String> {
    fixture.run_with_verifier(args, &Interrupts::default(), |_, scratch, _, _, _, _| {
        fs::create_dir(scratch.join("verification")).unwrap();
        pass_kill_point();
        Ok(None)
    })
}

fn call(fixture: &ReleaseFixture) -> Result<PublicationReceipt, String> {
    call_with(fixture, authority_args())
}

/// A call that must not need Nix, gran or a mount.
pub(super) fn idle_call(
    fixture: &ReleaseFixture,
    mut args: Args,
) -> Result<PublicationReceipt, String> {
    fixture.fill(&mut args);
    idle_run(args)
}

fn idle_run(args: Args) -> Result<PublicationReceipt, String> {
    let verify: HostVerifier = |_, _, _, _, _, _| panic!("mount started");
    let hosts = Hosts {
        nix: || -> Result<ProcessHost, String> { panic!("Nix was looked for") },
        gran: GranProcess::new("/missing/gran".into()),
        verify,
    };
    run_with(args, hosts, &Interrupts::default())
}

/// Leaves a run that landed, but was not verified.
fn landed_run(dir: &Path) -> ReleaseFixture {
    let fixture = authority_fixture(dir);
    let error = fixture
        .run_with_verifier(
            authority_args(),
            &Interrupts::default(),
            |_, _, _, _, _, _| Err("no FUSE".into()),
        )
        .unwrap_err();
    assert_eq!(
        error,
        format!(
            "{} but mounted verification failed: no FUSE. Repeat the same command to finish this \
             run",
            expected_landing()
        )
    );
    fixture
}

#[track_caller]
fn assert_finished(fixture: &ReleaseFixture, receipt: &PublicationReceipt) {
    assert_eq!(*receipt, fixture.expected_receipt());
    fixture.assert_receipt();
    assert_eq!(lines(fixture, "versions"), 1);
    assert_eq!(
        file_names(&fixture.out),
        [
            "lock",
            "path-info.json",
            "publish.stdout",
            "release",
            "report.json",
            "run.json"
        ]
    );
}

pub(super) fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Makes a call in another process, which is killed at the point `at`.
/// Returns false if that call ended before it.
#[track_caller]
pub(super) fn killed_at(dir: &Path, at: usize) -> bool {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::run::repeat::call_that_is_killed",
            "--ignored",
        ])
        .env(KILL_DIR, dir)
        .env(KILL_AT, at.to_string())
        .output()
        .unwrap();
    let killed = output.status.signal() == Some(nix::libc::SIGKILL);
    assert!(killed || output.status.success(), "{at}: {output:?}");
    killed
}

#[test]
#[ignore = "invoked in a subprocess by the tests of a killed call"]
fn call_that_is_killed() {
    let dir = PathBuf::from(std::env::var_os(KILL_DIR).unwrap());
    let fixture = ReleaseFixture::at(&dir.canonicalize().unwrap(), &landed_report());
    KILL_IN.set(Some(std::env::var(KILL_AT).unwrap().parse().unwrap()));
    // Only the tests of `--replace` leave an answer of `gran newest`.
    let args = if fixture.gran.with_extension("answer").exists() {
        replace::replacing_args()
    } else {
        authority_args()
    };
    call_with(&fixture, args).unwrap();
}

#[test]
fn a_run_that_was_killed_at_any_point_is_finished_by_a_repeat() {
    let (mut points, mut recoveries) = (0, 0);
    loop {
        let dir = Scratch::new();
        let fixture = authority_fixture(&dir.0);
        let killed = killed_at(&dir.0, points);
        let known = saved_publication(&fixture.out);
        // A report on the disk never names a publication that the repeat ignores.
        let reported = fixture.out.join("publish.stdout").exists();
        assert!(known || !reported, "point {points}");
        let has_receipt = fixture.out.join("report.json").exists();
        let receipt = call(&fixture).unwrap_or_else(|error| panic!("point {points}: {error}"));
        assert_finished(&fixture, &receipt);
        if known && !has_receipt {
            let args = fs::read_to_string(fixture.gran.with_extension("args")).unwrap();
            let recovery = format!("\0--recover\0{PUBLICATION_ID}\0");
            assert!(args.ends_with(&recovery), "point {points}: {args}");
            recoveries += 1;
        }
        if !killed {
            break;
        }
        points += 1;
    }
    // Two preflights, the copy, the release, each state and the receipt.
    assert!(points > 30, "only {points} points");
    assert!(recoveries > 3, "only {recoveries} recoveries");
}

/// Whether `run.json` is there and has the ID of the publication.
fn saved_publication(out: &Path) -> bool {
    fs::read(out.join("run.json")).is_ok_and(|bytes| {
        let state: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        state["publication_id"] == PUBLICATION_ID
    })
}

#[test]
fn a_run_survives_one_kill_after_another() {
    let dir = Scratch::new();
    let fixture = authority_fixture(&dir.0);
    let kills = (0..100).take_while(|&at| killed_at(&dir.0, at)).count();
    assert!(kills > 15, "only {kills} kills");
    let receipt = idle_call(&fixture, authority_args()).unwrap();
    assert_finished(&fixture, &receipt);
}

#[test]
fn a_repeat_after_the_submission_needs_no_nix() {
    let dir = Scratch::new();
    let fixture = landed_run(&dir.0);
    assert_eq!(fixture.read_state()["publication_id"], PUBLICATION_ID);
    let mut args = authority_args();
    fixture.fill(&mut args);
    let hosts = Hosts {
        nix: || -> Result<ProcessHost, String> { panic!("Nix was looked for") },
        gran: GranProcess::new(fixture.gran.clone()),
        verify: |_: &mut GranProcess, _: &_, _: &_, _: &_, _: &_, _: &_| Ok(None),
    };

    let receipt = run_with(args, hosts, &Interrupts::default()).unwrap();

    assert_eq!(lines(&fixture, "calls"), 2);
    assert_finished(&fixture, &receipt);
}

#[test]
fn a_landing_that_could_not_be_saved_is_found_again() {
    let dir = Scratch::new();
    let fixture = authority_fixture(&dir.0);
    // A directory stands in the way of the saved report.
    let blocked = fixture.out.join("publish.stdout");
    let script = fs::read_to_string(&fixture.gran).unwrap();
    let blocking = script.replacen('\n', "\nmkdir \"${2%/*}/publish.stdout\"\n", 1);
    fs::write(&fixture.gran, blocking).unwrap();

    let error = call(&fixture).unwrap_err();

    assert!(
        error.starts_with(&format!("{}. save publish.stdout: ", expected_landing())),
        "{error}"
    );
    assert!(
        error.ends_with(". Repeat the same command to finish this run"),
        "{error}"
    );
    fs::write(&fixture.gran, script).unwrap();
    fs::remove_dir(&blocked).unwrap();
    assert_finished(&fixture, &call(&fixture).unwrap());
}

#[test]
fn a_repeat_of_a_finished_run_only_removes_what_is_left() {
    let dir = Scratch::new();
    let fixture = authority_fixture(&dir.0);
    let first = call(&fixture).unwrap();
    for leftover in ["store/objects", "attempt-000000/verification"] {
        fs::create_dir_all(fixture.out.join(leftover)).unwrap();
    }

    assert_eq!(idle_call(&fixture, authority_args()), Ok(first.clone()));

    assert_finished(&fixture, &first);
}

#[test]
fn a_repeat_without_an_authority_never_publishes_again() {
    let dir = Scratch::new();
    let fixture = ReleaseFixture::with_report(&dir.0, "", "exit 1");
    let first = fixture
        .run(&Interrupts::default(), || panic!("mount started"))
        .unwrap_err();
    assert!(first.ends_with(UNKNOWN_LANDING), "{first}");

    let error = idle_call(&fixture, Args::parse(flags()).unwrap()).unwrap_err();

    assert_eq!(
        error,
        format!(
            "the run was interrupted, and it has no authority. Nothing was published now. \
             {UNKNOWN_LANDING}"
        )
    );
    assert_no_receipt(&fixture.out);
}

#[test]
fn a_changed_start_shows_the_version_or_the_option() {
    let dir = Scratch::new();
    let fixture = ReleaseFixture::new(&dir.0, "exit 0");
    fixture.run(&Interrupts::default(), || Ok(None)).unwrap();
    let mut args = flags();
    args.push("--replace".into());
    let error = idle_call(&fixture, Args::parse(args).unwrap()).unwrap_err();
    assert!(
        error.contains(
            "another starting version (--expect-root or --replace): it has \"none\", and this call \
             has \"--replace\""
        ),
        "{error}"
    );
}

#[test]
fn a_finished_run_without_an_authority_can_be_repeated() {
    let dir = Scratch::new();
    let fixture = ReleaseFixture::new(&dir.0, "exit 0");
    let first = fixture.run(&Interrupts::default(), || Ok(None)).unwrap();
    assert_eq!(
        idle_call(&fixture, Args::parse(flags()).unwrap()),
        Ok(first)
    );
}

/// An option and a call that differs in it.
type Change<'a> = (&'a str, &'a dyn Fn(&mut Args));

#[test]
fn another_run_is_refused_and_names_the_value() {
    let dir = Scratch::new();
    let fixture = landed_run(&dir.0);
    let other_seed = dir.0.canonicalize().unwrap().join("other-seed");
    fs::write(&other_seed, []).unwrap();
    fs::write(other_seed.with_extension("pub"), [0xdd; 32]).unwrap();
    let start = GrainId::of(b"other start").to_string();
    let state = fs::read(fixture.out.join("run.json")).unwrap();

    let changes: [Change<'_>; 10] = [
        ("closure (--root)", &|args| {
            args.roots = vec![StoreBasename::from_store_path(ROOT).unwrap()];
        }),
        ("--volume", &|args| {
            args.volume = VolumeName::new("other".to_owned()).unwrap();
        }),
        ("--endpoint", &|args| {
            let endpoint = "https://localhost:8444".to_owned();
            args.connection = Connection::new(endpoint, PINS.map(Into::into).to_vec()).unwrap();
        }),
        ("--pin", &|args| {
            args.connection = Connection::new(ENDPOINT.into(), vec![PINS[0].into()]).unwrap();
        }),
        ("--publish-mode", &|args| {
            args.mode = PublishMode::LegacyServer;
        }),
        ("--credential-context", &|args| {
            let PublishMode::Authority(writer) = &mut args.mode else {
                panic!("{:?}", args.mode)
            };
            writer.credential_context = "other".into();
        }),
        ("public key of --key-seed", &|args| {
            args.key_seed.clone_from(&other_seed);
        }),
        ("--publisher-key", &|args| {
            args.publisher_keys.remove(0);
        }),
        ("--trusted-public-key", &|args| {
            args.trusted_public_keys
                .push(NIX_PUBLIC_KEY.parse().unwrap());
        }),
        ("starting version (--expect-root or --replace)", &|args| {
            args.replace = Replace::parse_expected(&start).unwrap();
            args.given_start = Some(format!("--expect-root {start}"));
        }),
    ];
    for (name, change) in changes {
        let mut args = authority_args();
        fixture.fill(&mut args);
        change(&mut args);
        let error = idle_run(args).unwrap_err();
        assert!(
            error.contains(&format!("belongs to a run with another {name}: it has ")),
            "{name}: {error}"
        );
        assert!(
            error.ends_with(
                "Nothing was changed. Repeat the command of that run, or give a new --output-dir \
                 for this one"
            ),
            "{error}"
        );
        assert_eq!(fs::read(fixture.out.join("run.json")).unwrap(), state);
    }
    assert_eq!(lines(&fixture, "calls"), 1);
}

#[test]
fn the_same_run_in_other_words_is_continued() {
    let dir = Scratch::new();
    let fixture = landed_run(&dir.0);
    let mut args = authority_args();
    args.publisher_keys.reverse();
    let pins = [PINS[1], PINS[0], PINS[1]].map(Into::into).to_vec();
    args.connection = Connection::new(ENDPOINT.into(), pins).unwrap();
    args.given_start = Some("--expect-root none".into());
    let PublishMode::Authority(writer) = &mut args.mode else {
        panic!("{:?}", args.mode)
    };
    // A client certificate can be replaced during a run.
    writer.client_cert = "/keys/next.crt".into();

    let receipt = call_with(&fixture, args).unwrap();

    assert_finished(&fixture, &receipt);
    assert_eq!(
        fixture.read_state()["run"]["start"],
        serde_json::json!({"given": null, "root": "none"})
    );
}

#[test]
fn two_calls_at_once_do_not_share_a_run() {
    let dir = Scratch::new();
    let fixture = authority_fixture(&dir.0);

    let result = fixture.run_with_verifier(
        authority_args(),
        &Interrupts::default(),
        |_, _, _, _, _, _| {
            let error = idle_call(&fixture, authority_args()).unwrap_err();
            assert_eq!(
                error,
                format!(
                    "another call works in {}. Repeat this command when that call has ended",
                    fixture.out.display()
                )
            );
            Ok(None)
        },
    );

    assert_finished(&fixture, &result.unwrap());
}

#[test]
fn a_repeat_never_begins_again_without_the_store() {
    type Damage = fn(&Path);
    let private = "must be a directory of this user with mode 0700, and not a link";
    let damages: [(&str, Damage); 5] = [
        ("No such file", |_| {}),
        (private, |store| fs::write(store, "a file").unwrap()),
        (private, |store| {
            fs::create_dir(store).unwrap();
            fs::set_permissions(store, fs::Permissions::from_mode(0o750)).unwrap();
        }),
        (private, |store| {
            std::os::unix::fs::symlink("release", store).unwrap();
        }),
        (
            "has no store of gran, but gran named a publication",
            |store| {
                create_private_dir(store).unwrap();
            },
        ),
    ];
    for (name, damage) in damages {
        let dir = Scratch::new();
        let fixture = landed_run(&dir.0);
        let store = fixture.out.join("store");
        fs::remove_dir_all(&store).unwrap();
        damage(&store);

        let error = idle_call(&fixture, authority_args()).unwrap_err();

        assert!(error.contains(name), "{error}");
        assert!(error.ends_with(UNKNOWN_LANDING), "{error}");
        assert_no_receipt(&fixture.out);
    }
}

#[test]
fn a_repeat_uses_an_empty_store_when_gran_named_nothing() {
    let dir = Scratch::new();
    let mut fixture = authority_fixture(&dir.0);
    let gran = std::mem::replace(&mut fixture.gran, dir.0.join("missing"));
    let error = call(&fixture).unwrap_err();
    assert!(error.contains("run gran publish: "), "{error}");
    assert_eq!(fixture.read_state()["step"], "publishing");
    fixture.gran = gran;

    assert_finished(&fixture, &call(&fixture).unwrap());
}

#[test]
fn a_repeat_checks_the_release_and_the_saved_closure_again() {
    // The same path with no reference to itself is another closure.
    let other = String::from_utf8(path_info_answer(&[(NAME, &[])])).unwrap();
    for (file, content, reason) in [
        ("release/nix-cache-info", "{}", "Put back what changed"),
        ("path-info.json", "{}", UNKNOWN_LANDING),
        (
            "path-info.json",
            &other,
            "the saved closure is not the one of this run",
        ),
    ] {
        let dir = Scratch::new();
        let fixture = landed_run(&dir.0);
        let path = fixture.out.join(file);
        let original = fs::read(&path).unwrap();
        fs::write(&path, content).unwrap();

        let error = idle_call(&fixture, authority_args()).unwrap_err();

        assert!(error.contains(reason), "{file}: {error}");
        assert_eq!(lines(&fixture, "calls"), 1);
        fs::write(&path, original).unwrap();
        assert_finished(&fixture, &call(&fixture).unwrap());
    }
}

#[test]
fn a_saved_closure_above_the_limit_is_refused() {
    let dir = Scratch::new();
    let fixture = landed_run(&dir.0);
    let path = fs::File::options()
        .write(true)
        .open(fixture.out.join("path-info.json"))
        .unwrap();
    path.set_len(MAX_ANSWER_BYTES as u64 + 1).unwrap();

    let error = idle_call(&fixture, authority_args()).unwrap_err();

    assert_eq!(
        error,
        format!(
            "read path-info.json: larger than {MAX_ANSWER_BYTES} bytes. Nothing was published \
             now. {UNKNOWN_LANDING}"
        )
    );
}

/// A repeat without an authority would refuse the state that is in place now.
#[test]
fn a_new_run_is_the_advice_when_the_last_state_of_a_legacy_run_is_not_synced() {
    let dir = Scratch::new();
    let fixture = authority_fixture(&dir.0);
    AT_LAST_STOP_CHECK.set(Some((fixture.out.clone(), |out| {
        FAIL_SYNC_AT.set(Some(out));
    })));
    let error = call_with(&fixture, Args::parse(flags()).unwrap()).unwrap_err();
    assert_eq!(
        error,
        "save run.json: injected sync failure. Nothing was published. Start again with a new \
         --output-dir"
    );
    assert_eq!(fixture.read_state()["step"], "publishing");
    assert_eq!(lines(&fixture, "calls"), 0);
}

/// The staged copy goes away before the state says `publishing`. So a repeat can
/// prepare again, also in a run without an authority.
#[test]
fn a_staged_copy_that_stays_does_not_end_a_run() {
    let legacy_args = || Args::parse(flags()).unwrap();
    for args in [authority_args, legacy_args as fn() -> Args] {
        let dir = Scratch::new();
        let fixture = authority_fixture(&dir.0);
        AT_LAST_STOP_CHECK.set(Some((fixture.out.clone(), |_| {
            MOUNT_TABLE.set(Some(Vec::new()));
        })));
        assert_eq!(
            call_with(&fixture, args()).unwrap_err(),
            "read mounts: empty or incomplete mount table"
        );
        assert_eq!(fixture.read_state()["step"], "preparing");
        assert_eq!(lines(&fixture, "calls"), 0);

        call_with(&fixture, args()).unwrap();
        assert_eq!(lines(&fixture, "versions"), 1);
    }
}

#[test]
fn a_closure_that_changed_during_the_preparation_is_refused() {
    let dir = Scratch::new();
    let mut fixture = authority_fixture(&dir.0);
    fixture.leak = Some(PreflightPhase::Stage);
    call(&fixture).unwrap_err();
    let state = fixture.out.join("run.json");
    let mut saved = fixture.read_state();
    let descriptor = GrainId::of(b"other closure").to_string();
    saved["descriptor_id"] = descriptor.as_str().into();
    fs::write(&state, saved.to_string()).unwrap();
    fixture.leak = None;

    let error = call(&fixture).unwrap_err();

    assert!(
        error.starts_with(&format!(
            "the closure changed after this run began: its descriptor was {descriptor}, and it is "
        )),
        "{error}"
    );
    assert!(
        error.ends_with("Nothing was published. Give a new --output-dir"),
        "{error}"
    );
    assert_eq!(lines(&fixture, "calls"), 0);
}

#[test]
fn only_the_complete_receipt_of_this_run_finishes_it() {
    let dir = Scratch::new();
    let fixture = authority_fixture(&dir.0);
    let receipt = call(&fixture).unwrap();
    let path = fixture.out.join("report.json");
    let text = fs::read_to_string(&path).unwrap();
    let other_id = GrainId::of(b"other").to_string();
    let descriptor = receipt.descriptor.to_string();
    let root = receipt.root.to_string();
    for (from, to) in [
        // An earlier release of the same closure has another publication.
        (PUBLICATION_ID, "00000000000000000000000000000000"),
        (&*descriptor, &*other_id),
        ("\"volume\": \"release\"", "\"volume\": \"other\""),
        ("\"sequence\": 3", "\"sequence\": 4"),
        (PUBLISHER, NEXT_PUBLISHER),
    ] {
        let changed = text.replace(from, to);
        assert_ne!(changed, text, "{from}");
        fs::write(&path, changed).unwrap();
        let error = idle_call(&fixture, authority_args()).unwrap_err();
        assert!(
            error.contains("is not the receipt of the run in run.json"),
            "{from}: {error}"
        );
    }
    // The root stands twice, and only one of them changed.
    fs::write(&path, text.replacen(&root, &other_id, 1)).unwrap();
    let error = idle_call(&fixture, authority_args()).unwrap_err();
    assert!(
        error.contains("is not the receipt of the run in run.json"),
        "{error}"
    );
    let complete: serde_json::Value = serde_json::from_str(&text).unwrap();
    for field in complete.as_object().unwrap().keys() {
        let mut report = complete.clone();
        report.as_object_mut().unwrap().remove(field);
        assert_incomplete(&fixture, &report);
    }
    for (field, value) in [
        ("seq", serde_json::json!(0)),
        ("seq", serde_json::json!(u64::MAX)),
        ("publication_id", serde_json::json!("7")),
        ("later", serde_json::json!(1)),
    ] {
        let mut report = complete.clone();
        report[field] = value;
        assert_incomplete(&fixture, &report);
    }
    fs::write(&path, &text[..text.len() / 2]).unwrap();
    let error = idle_call(&fixture, authority_args()).unwrap_err();
    assert!(error.contains("is not a complete receipt"), "{error}");
    fs::write(&path, text).unwrap();
    assert_eq!(idle_call(&fixture, authority_args()), Ok(receipt));
}

/// Checks that `report` in place of the receipt is refused before a change.
#[track_caller]
fn assert_incomplete(fixture: &ReleaseFixture, report: &serde_json::Value) {
    fs::write(fixture.out.join("report.json"), report.to_string()).unwrap();
    let attempt = attempt_file(fixture, "file");
    let error = idle_call(fixture, authority_args()).unwrap_err();
    assert!(error.contains("is not a complete receipt: "), "{error}");
    assert!(error.ends_with(". Nothing was changed"), "{error}");
    fs::remove_dir(attempt.parent().unwrap()).unwrap();
}

#[test]
fn a_receipt_without_an_id_is_not_the_one_of_an_authority() {
    let dir = Scratch::new();
    let fixture = authority_fixture(&dir.0);
    call(&fixture).unwrap();
    // Neither file has the ID. Only the route shows that it is missing.
    for file in ["run.json", "report.json"] {
        let path = fixture.out.join(file);
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace(&format!("{PUBLICATION_ID:?}"), "null")).unwrap();
    }
    let error = idle_call(&fixture, authority_args()).unwrap_err();
    assert!(
        error.contains("is not the receipt of the run in run.json"),
        "{error}"
    );
}

#[test]
fn a_receipt_must_be_a_regular_file_of_normal_size() {
    type Make = fn(&Path);
    let makes: [(&str, Make); 3] = [
        ("not a regular file", |path| {
            nix::unistd::mkfifo(path, nix::sys::stat::Mode::S_IRWXU).unwrap();
        }),
        ("read report.json: ", |path| {
            let target = path.with_file_name("moved");
            std::os::unix::fs::symlink(target, path).unwrap();
        }),
        ("larger than ", |path| {
            fs::File::create(path)
                .unwrap()
                .set_len((4 << 20) + 1)
                .unwrap();
        }),
    ];
    for (reason, make) in makes {
        let dir = Scratch::new();
        let fixture = authority_fixture(&dir.0);
        call(&fixture).unwrap();
        let path = fixture.out.join("report.json");
        fs::rename(&path, path.with_file_name("moved")).unwrap();
        make(&path);
        let error = idle_call(&fixture, authority_args()).unwrap_err();
        assert!(error.contains(reason), "{error}");
        assert!(error.ends_with(". Nothing was changed"), "{error}");
    }
}

#[test]
fn a_receipt_is_synced_by_a_repeat_before_the_store_goes_away() {
    let dir = Scratch::new();
    let fixture = authority_fixture(&dir.0);
    let first = fixture.run_with_verifier(
        authority_args(),
        &Interrupts::default(),
        |_, _, _, _, _, _| {
            FAIL_SYNC_AT.set(Some(fixture.out.clone()));
            Ok(None)
        },
    );
    let error = first.unwrap_err();
    assert!(
        error.contains("report write failed: injected sync failure"),
        "{error}"
    );
    assert!(fixture.out.join("report.json").is_file());

    // The first sync of a call is the one of its lock file.
    SYNCS_BEFORE_FAILURE.set(1);
    FAIL_SYNC_AT.set(Some(fixture.out.clone()));
    let error = idle_call(&fixture, authority_args()).unwrap_err();

    assert_eq!(
        error,
        "sync report.json: injected sync failure. Repeat the same command"
    );
    assert!(fixture.out.join("store/record").is_file());
    let receipt = idle_call(&fixture, authority_args()).unwrap();
    assert_finished(&fixture, &receipt);
}

/// The lock file shows whose directory it is. If a power cut keeps an attempt or
/// `run.json.tmp` but not the lock file, a repeat refuses the directory.
#[test]
fn the_lock_file_is_synced_before_a_run_makes_another_file() {
    let dir = Scratch::new();
    let fixture = authority_fixture(&dir.0);
    // The second time the file is there, from a call that did not sync it.
    for _ in 0..2 {
        FAIL_SYNC_AT.set(Some(fixture.out.clone()));
        assert_eq!(
            call(&fixture).unwrap_err(),
            "sync lock: injected sync failure. Repeat the same command"
        );
        assert_eq!(file_names(&fixture.out), ["lock"]);
    }
    assert_finished(&fixture, &call(&fixture).unwrap());
}

#[test]
fn a_state_is_synced_by_a_repeat_before_gran_starts() {
    let dir = Scratch::new();
    let fixture = authority_fixture(&dir.0);
    AT_LAST_STOP_CHECK.set(Some((fixture.out.clone(), |out| {
        FAIL_SYNC_AT.set(Some(out));
    })));
    assert_eq!(
        call(&fixture).unwrap_err(),
        format!("save run.json: injected sync failure{NOT_PUBLISHED}")
    );
    assert_eq!(fixture.read_state()["step"], "publishing");

    // The first sync of a call is the one of its lock file.
    SYNCS_BEFORE_FAILURE.set(1);
    FAIL_SYNC_AT.set(Some(fixture.out.clone()));
    assert_eq!(
        call(&fixture).unwrap_err(),
        "sync run.json: injected sync failure. Repeat the same command"
    );
    assert_eq!(lines(&fixture, "calls"), 0);
    assert_finished(&fixture, &call(&fixture).unwrap());
}

#[test]
fn a_verification_that_cannot_begin_names_the_landing() {
    let dir = Scratch::new();
    let fixture = landed_run(&dir.0);
    FAIL_SYNC_AT.set(Some("attempt-".into()));
    assert_eq!(
        call(&fixture).unwrap_err(),
        format!(
            "{} but mounted verification failed: injected sync failure. Repeat the same command \
             to finish this run",
            expected_landing()
        )
    );
    assert_finished(&fixture, &call(&fixture).unwrap());
}

#[test]
fn a_mount_that_cannot_be_identified_is_only_named() {
    let dir = Scratch::new();
    let fixture = landed_run(&dir.0);
    let mount = attempt(&fixture.out);
    let row = |kind| format!("36 35 98:0 / {} rw - {kind} rw\n", mount.display());
    for table in [row("tmpfs tmpfs"), row("fuse gran").repeat(2)] {
        MOUNT_TABLE.set(Some(table.into_bytes()));
        assert_eq!(
            idle_call(&fixture, authority_args()).unwrap_err(),
            format!(
                "{mount:?} is still mounted: expected one GranaryFS FUSE mount at the managed \
                 path. Nothing was changed. Unmount it, then repeat the same command"
            )
        );
    }
}

#[test]
fn a_record_that_was_refused_is_not_recovered_by_the_next_repeat() {
    let dir = Scratch::new();
    let id = "ab".repeat(16);
    let report = unlanded_report("release", "refused", None, Some("another start"), false)
        .replace("\"authority\"", "null")
        .replace("\"none\"", "\"live\"")
        .replace(
            "\"publication_id\":null",
            &format!("\"publication_id\":\"{id}\""),
        );
    let fixture =
        ReleaseFixture::with_report(&dir.0, &report, "echo \"$*\" >> \"$0.calls\"; exit 4");
    call(&fixture).unwrap_err();
    for _ in 0..2 {
        let error = call(&fixture).unwrap_err();
        assert!(error.contains("The release may have landed"), "{error}");
        assert_eq!(
            fixture.read_state()["publication_id"],
            serde_json::Value::Null
        );
    }
    let calls = fs::read_to_string(fixture.gran.with_extension("calls")).unwrap();
    assert_eq!(calls.lines().count(), 3);
    assert!(
        calls
            .lines()
            .all(|call| call.ends_with(" --expect-root none")),
        "{calls}"
    );
}

#[test]
fn a_mount_that_is_left_stops_the_repeat() {
    let dir = Scratch::new();
    let base = dir.0.join("it's");
    create_private_dir(&base).unwrap();
    let fixture = landed_run(&base);
    let mount = attempt(&fixture.out).join("verification/mount");
    fs::create_dir_all(&mount).unwrap();
    // An attempt without a mount stays too: nothing is removed before.
    let other = attempt_file(&fixture, "file");
    let table = format!(
        "36 35 98:0 / {0} rw,relatime shared:1 - fuse gran rw\n\
         37 36 98:1 / {0}/inner\\040one rw,relatime shared:1 - fuse gran rw\n",
        mount.display()
    );
    // A table that is cut off can miss the mount.
    MOUNT_TABLE.set(Some(table.as_bytes()[..table.len() - 1].into()));
    assert_eq!(
        idle_call(&fixture, authority_args()).unwrap_err(),
        "read mounts: empty or incomplete mount table"
    );
    MOUNT_TABLE.set(Some(table.into_bytes()));

    let error = idle_call(&fixture, authority_args()).unwrap_err();

    assert_eq!(
        error,
        format!(
            "the mount of an earlier call is still there. Nothing was changed. To unmount it, \
             run:\n  '/tools/gran' 'umount' '{}/inner one'\nThen repeat the same command",
            mount.display().to_string().replace('\'', "'\\''")
        )
    );
    assert!(mount.is_dir());
    assert!(other.parent().unwrap().is_dir());
    assert_finished(&fixture, &call(&fixture).unwrap());
}

#[test]
fn the_clean_up_removes_links_and_does_not_follow_them() {
    let dir = Scratch::new();
    let fixture = landed_run(&dir.0);
    let outside = dir.0.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("file"), []).unwrap();
    let link = std::os::unix::fs::symlink::<&Path, PathBuf>;
    link(&outside, fixture.out.join("attempt-linked")).unwrap();
    link(&outside, attempt_file(&fixture, "inner")).unwrap();

    let receipt = call(&fixture).unwrap();

    assert_finished(&fixture, &receipt);
    assert_eq!(file_names(&outside), ["file"]);
}

/// A path in a new directory of an earlier attempt.
fn attempt_file(fixture: &ReleaseFixture, name: &str) -> PathBuf {
    let dir = fixture.out.join("attempt-earlier");
    fs::create_dir(&dir).unwrap();
    dir.join(name)
}

#[test]
fn the_directory_of_a_repeat_must_be_private_and_not_a_link() {
    let dir = Scratch::new();
    let mut fixture = landed_run(&dir.0);
    let out = fixture.out.clone();
    let refuse = |fixture: &ReleaseFixture| {
        let error = idle_call(fixture, authority_args()).unwrap_err();
        assert!(
            error.contains("must be a directory of this user with mode 0700, and not a link"),
            "{error}"
        );
    };
    for mode in [0o750, 0o701] {
        fs::set_permissions(&out, fs::Permissions::from_mode(mode)).unwrap();
        refuse(&fixture);
    }
    fs::set_permissions(&out, fs::Permissions::from_mode(0o700)).unwrap();
    fixture.out = out.with_file_name("link");
    std::os::unix::fs::symlink(&out, &fixture.out).unwrap();
    refuse(&fixture);
}

#[test]
fn every_file_of_a_run_is_private() {
    let dir = Scratch::new();
    let fixture = authority_fixture(&dir.0);
    call(&fixture).unwrap();
    let mut modes = String::new();
    for name in file_names(&fixture.out) {
        let mode = fs::symlink_metadata(fixture.out.join(&name))
            .unwrap()
            .permissions()
            .mode();
        writeln!(modes, "{name} {:o}", mode & 0o777).unwrap();
    }
    assert_eq!(
        modes,
        "lock 600\npath-info.json 600\npublish.stdout 600\nrelease 700\nreport.json 600\n\
         run.json 600\n"
    );
}

#[test]
fn a_state_of_another_format_is_left_alone() {
    let dir = Scratch::new();
    let fixture = landed_run(&dir.0);
    let path = fixture.out.join("run.json");
    let state = fs::read_to_string(&path).unwrap();
    for (from, to) in [
        ("\"format\": 1", "\"format\": 2"),
        ("\"format\": 1", "\"later\": 1, \"format\": 1"),
        ("{", ""),
        // A damaged ID is not the same as none.
        (&format!("{PUBLICATION_ID:?}"), "\"7\""),
        (&format!("\"publication_id\": {PUBLICATION_ID:?},"), ""),
        (
            "\"descriptor_id\": \"blake3:",
            "\"descriptor_id\": \"blake3:0",
        ),
    ] {
        let changed = state.replacen(from, to, 1);
        assert_ne!(changed, state);
        fs::write(&path, &changed).unwrap();
        let error = idle_call(&fixture, authority_args()).unwrap_err();
        assert!(
            error.contains("this version of the tool cannot read"),
            "{error}"
        );
        assert!(error.ends_with(UNKNOWN_LANDING), "{error}");
        assert_eq!(fs::read_to_string(&path).unwrap(), changed);
    }
    fs::File::create(&path)
        .unwrap()
        .set_len((4 << 20) + 1)
        .unwrap();
    let error = idle_call(&fixture, authority_args()).unwrap_err();
    assert_eq!(
        error,
        "read run.json: larger than 4194304 bytes. Nothing was changed"
    );
}

#[test]
fn a_directory_without_a_state_can_belong_to_a_release_that_landed() {
    for (name, next) in [
        ("store", UNKNOWN_LANDING),
        ("publish.stdout", UNKNOWN_LANDING),
        ("release", "Give a new --output-dir"),
    ] {
        let dir = Scratch::new();
        let fixture = authority_fixture(&dir.0);
        create_private_dir(&fixture.out).unwrap();
        fs::write(fixture.out.join(name), []).unwrap();
        let error = idle_nix_call(&fixture);
        assert!(
            error.contains(&format!("has {name:?}, but no run.json")),
            "{error}"
        );
        assert!(error.ends_with(next), "{error}");
    }
}

/// Only the lock file of a run shows that an attempt is not a folder of the user.
/// The refused call leaves none, so the next one refuses too.
#[test]
fn a_directory_that_no_run_made_is_not_changed() {
    let dir = Scratch::new();
    let fixture = authority_fixture(&dir.0);
    create_private_dir(&fixture.out).unwrap();
    let backup = fixture.out.join("attempt-backup");
    fs::create_dir(&backup).unwrap();
    fs::write(backup.join("notes"), "mine").unwrap();
    for _ in 0..2 {
        assert_eq!(
            idle_nix_call(&fixture),
            format!(
                "{} has \"attempt-backup\", but no run.json, so it is not the directory of a run \
                 that can be continued. Give a new --output-dir",
                fixture.out.display()
            )
        );
        assert_eq!(file_names(&fixture.out), ["attempt-backup"]);
        assert_eq!(fs::read_to_string(backup.join("notes")).unwrap(), "mine");
    }

    // A run that stopped in its first steps has the lock file.
    fs::write(fixture.out.join("lock"), []).unwrap();
    assert_finished(&fixture, &call(&fixture).unwrap());
}

/// The error of a call that must end before the first command of Nix.
fn idle_nix_call(fixture: &ReleaseFixture) -> String {
    let error = call(fixture).unwrap_err();
    assert_eq!(fixture.nix_version_runs.get(), 0);
    error
}

#[test]
fn the_lock_must_be_a_regular_file() {
    let dir = Scratch::new();
    let fixture = authority_fixture(&dir.0);
    create_private_dir(&fixture.out).unwrap();
    let lock = fixture.out.join("lock");
    nix::unistd::mkfifo(&lock, nix::sys::stat::Mode::S_IRWXU).unwrap();
    // Nobody reads the FIFO.
    let error = idle_nix_call(&fixture);
    assert!(error.starts_with("open lock: "), "{error}");
    let _reader = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock)
        .unwrap();
    assert_eq!(
        idle_nix_call(&fixture),
        "lock must be a regular file of this user"
    );
}

#[test]
fn a_stop_during_the_first_call_of_gran_prevents_the_recovery() {
    let dir = Scratch::new();
    let report = unlanded_report(
        "release",
        "unresolved",
        None,
        Some("probe interrupted; explicit recovery required"),
        true,
    )
    .replace(
        "\"publication_id\":null",
        &format!("\"publication_id\":\"{PUBLICATION_ID}\""),
    );
    let finish = "echo call >> \"$0.calls\"
: > \"$0.waiting\"
until [ -e \"$0.stopped\" ]; do sleep 0.01; done
exit 5";
    let fixture = ReleaseFixture::with_report(&dir.0, &report, finish);
    let interrupts = Interrupts::default();

    let error = with_marker_observer(
        &fixture.gran.with_extension("waiting"),
        |_| {
            interrupts.record_stop(nix::libc::SIGTERM);
            fs::write(fixture.gran.with_extension("stopped"), []).unwrap();
        },
        || {
            fixture
                .run_with_verifier(authority_args(), &interrupts, |_, _, _, _, _, _| {
                    panic!("mount started")
                })
                .unwrap_err()
        },
    );

    assert!(
        error.starts_with("run gran publish: stop requested. The release may have landed"),
        "{error}"
    );
    assert_eq!(lines(&fixture, "calls"), 1);
    assert_eq!(fixture.read_state()["publication_id"], PUBLICATION_ID);
}
