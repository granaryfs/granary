// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;
use std::collections::VecDeque;
use std::time::Duration;

use super::*;
use crate::nix_release::release::DESCRIPTOR_FILE;
use crate::nix_release::store_path::StoreBasename;
pub(super) use crate::nix_release::tests::PUBLISHER;
use crate::nix_release::tests::{
    NARINFO, Scratch, closure, fake_nix_copy, matching_seed, populate_cache, publication_report,
    run_bounded, trusted_public_key,
};

pub(super) const ROOT: &str =
    "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

pub(super) const MANIFEST: &str =
    "blake3:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

struct Nix {
    release: PathBuf,
    valid: bool,
}

impl NixHost for Nix {
    fn run(&mut self, program: Program, args: &[OsString]) -> io::Result<CommandOutput> {
        fake_nix_copy(&self.release, program, args);
        if !self.valid {
            fs::remove_file(self.release.join(NARINFO)).unwrap();
        }
        Ok(output(Vec::new(), 0))
    }

    fn restage(&mut self, _: &StoreBasename, _: &Path) -> io::Result<u64> {
        panic!("publisher does not restage")
    }

    fn remove_root(&mut self, _: &Path) -> io::Result<()> {
        panic!("publisher does not remove roots")
    }
}

#[derive(Default)]
struct Gran {
    calls: Vec<Vec<OsString>>,
    replies: VecDeque<CommandOutput>,
    stdout_consumed: Vec<usize>,
}

impl GranHost for Gran {
    fn run(&mut self, args: &[OsString]) -> io::Result<CommandOutput> {
        self.calls.push(args.to_vec());
        Ok(self.replies.pop_front().unwrap())
    }

    fn read_stdout<T>(
        &mut self,
        args: &[OsString],
        read: impl FnOnce(&mut dyn io::Read) -> io::Result<T>,
    ) -> io::Result<StreamOutput<T>> {
        let output = self.run(args)?;
        let mut stdout = output.stdout.as_slice();
        let value = read(&mut stdout);
        self.stdout_consumed
            .push(output.stdout.len() - stdout.len());
        Ok(StreamOutput {
            status: output.status,
            stderr: output.stderr,
            value: value?,
        })
    }
}

fn output(stdout: Vec<u8>, status: i32) -> CommandOutput {
    CommandOutput {
        status: Some(status),
        stdout,
        stderr: Vec::new(),
    }
}

fn report(outcome: &str) -> String {
    publication_report("test-volume", outcome, 7, ROOT, MANIFEST)
}

fn connection() -> Connection {
    Connection::new("https://localhost:8443".into(), vec!["sha256/pin".into()]).unwrap()
}

#[test]
fn connection_refusals_name_granaryfs() {
    assert_eq!(
        Connection::new(String::new(), vec!["sha256/pin".into()]).unwrap_err(),
        "a GranaryFS endpoint is required"
    );
    assert_eq!(
        Connection::new("https://localhost:8443".into(), vec![]).unwrap_err(),
        "at least one nonblank GranaryFS TLS pin is required"
    );
}

#[test]
fn each_replace_choice_gives_gran_its_option() {
    let root = GrainId::of(b"root");
    let id = root.to_string();
    for (replace, expected) in [
        (Replace::Expected(None), vec!["--expect-root", "none"]),
        (
            Replace::Expected(Some(root)),
            vec!["--expect-root", id.as_str()],
        ),
        (Replace::Newest, vec!["--replace"]),
    ] {
        let mut args = Vec::new();
        replace.append_to(&mut args);
        assert_eq!(args, expected);
    }
}

pub(super) fn config(base: &Path) -> PublishConfig {
    PublishConfig {
        writer_dir: base.join("writer"),
        release_dir: base.join("release"),
        volume: VolumeName::new("test-volume".into()).unwrap(),
        replace: Replace::parse_expected(ROOT).unwrap(),
        key_seed: matching_seed(base),
        publisher_key: PUBLISHER.into(),
        connection: connection(),
        trusted_public_keys: vec![trusted_public_key()],
    }
}

#[test]
fn validated_release_publishes_with_the_expected_key_and_records_landed_coordinates() {
    let dir = Scratch::new();
    let mut config = config(&dir.0);
    config.release_dir = dir.0.join("release #?%+");
    let plan = closure();
    let mut gran = Gran {
        replies: [output(
            format!("preparing\n{}", report("landed")).into_bytes(),
            0,
        )]
        .into(),
        ..Gran::default()
    };
    let mut nix = Nix {
        release: config.release_dir.clone(),
        valid: true,
    };
    let mut publisher = GranPublisher::new(&mut nix, &mut gran, &config);
    let receipt = publisher.publish(Path::new("stage"), &plan).unwrap();
    let landed = publisher.into_landed_release().unwrap();
    assert_eq!(landed.manifest_root().to_string(), MANIFEST);
    assert_eq!(receipt.root.to_string(), ROOT);
    assert_eq!(receipt.descriptor, plan.descriptor_id());
    assert_eq!(receipt.volume, "test-volume");
    assert_eq!(receipt.seq, 7);
    let expected_calls = vec![vec![
        OsString::from("publish"),
        config.writer_dir.into(),
        config.release_dir.into(),
        "test-volume".into(),
        "--publish-mode".into(),
        "legacy-server".into(),
        "--key-seed".into(),
        config.key_seed.into(),
        "--json".into(),
        "--endpoint".into(),
        "https://localhost:8443".into(),
        "--pin".into(),
        "sha256/pin".into(),
        "--expect-root".into(),
        ROOT.into(),
    ]];
    assert_eq!(gran.calls, expected_calls);
}

#[test]
fn a_release_path_through_a_parent_component_is_still_published() {
    let dir = Scratch::new();
    let mut config = config(&dir.0);
    fs::create_dir(dir.0.join("sub")).unwrap();
    config.release_dir = dir.0.join("sub/../release");
    let plan = closure();
    let mut gran = Gran {
        replies: [output(report("landed").into_bytes(), 0)].into(),
        ..Gran::default()
    };
    let mut nix = Nix {
        release: config.release_dir.clone(),
        valid: true,
    };
    let mut publisher = GranPublisher::new(&mut nix, &mut gran, &config);
    let receipt = publisher.publish(Path::new("stage"), &plan).unwrap();
    assert_eq!(receipt.descriptor, plan.descriptor_id());
    assert_eq!(
        fs::read(dir.0.join("release").join(DESCRIPTOR_FILE)).unwrap(),
        plan.descriptor_bytes()
    );
    assert_eq!(gran.calls.len(), 1);
    assert_eq!(gran.calls[0][2], OsString::from(config.release_dir));
}

#[test]
fn failed_release_never_calls_gran() {
    let dir = Scratch::new();
    let config = config(&dir.0);
    let mut gran = Gran::default();
    let mut nix = Nix {
        release: config.release_dir.clone(),
        valid: false,
    };
    let error = GranPublisher::new(&mut nix, &mut gran, &config)
        .publish(Path::new("stage"), &closure())
        .unwrap_err();
    assert!(error.contains("missing file"), "{error}");
    assert!(gran.calls.is_empty());
}

#[test]
fn stop_at_cache_cleanup_prevents_release_validation() {
    let dir = Scratch::new();
    let config = config(&dir.0);
    let plan = closure();
    let mut gran = Gran::default();
    let mut nix = StopAtCleanup {
        host: Nix {
            release: config.release_dir.clone(),
            valid: false,
        },
        stopped: Cell::new(false),
    };
    let error = GranPublisher::new(&mut nix, &mut gran, &config)
        .publish(Path::new("stage"), &plan)
        .unwrap_err();
    assert!(!config.release_dir.join("realisations").exists());
    assert_eq!(
        fs::read(config.release_dir.join(DESCRIPTOR_FILE)).unwrap(),
        plan.descriptor_bytes()
    );
    assert_eq!(error, "stop requested");
    assert!(gran.calls.is_empty());
}

struct StopAtCleanup {
    host: Nix,
    stopped: Cell<bool>,
}

impl NixHost for StopAtCleanup {
    fn check_stop(&self) -> io::Result<()> {
        if self.stopped.get() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "stop requested"));
        }
        // The post-copy check has sampled the stop state. Record a stop as
        // control passes from that check to local cache cleanup.
        if self.host.release.join("realisations").is_dir() {
            self.stopped.set(true);
        }
        Ok(())
    }

    fn run(&mut self, program: Program, args: &[OsString]) -> io::Result<CommandOutput> {
        self.host.run(program, args)
    }

    fn restage(&mut self, object: &StoreBasename, dest: &Path) -> io::Result<u64> {
        self.host.restage(object, dest)
    }

    fn remove_root(&mut self, link: &Path) -> io::Result<()> {
        self.host.remove_root(link)
    }
}

#[test]
fn refuses_missing_and_nonregular_seeds_before_running_commands() {
    let dir = Scratch::new();
    let mut config = config(&dir.0);
    let symlink = dir.0.join("linked-seed");
    std::os::unix::fs::symlink(&config.key_seed, &symlink).unwrap();
    for seed in [dir.0.join("missing-seed"), dir.0.clone(), symlink] {
        config.key_seed = seed;
        let mut nix = Nix {
            release: config.release_dir.clone(),
            valid: true,
        };
        let mut gran = Gran {
            replies: [output(report("landed").into_bytes(), 0)].into(),
            ..Gran::default()
        };
        let error = GranPublisher::new(&mut nix, &mut gran, &config)
            .publish(Path::new("stage"), &closure())
            .unwrap_err();
        assert!(
            error.contains("--key-seed must name an existing regular file"),
            "{error}"
        );
        assert!(!config.release_dir.exists());
        assert!(gran.calls.is_empty());
    }
}

#[test]
fn oversized_publish_report_is_streamed_and_refused() {
    let dir = Scratch::new();
    let config = config(&dir.0);
    let mut nix = Nix {
        release: config.release_dir.clone(),
        valid: true,
    };
    let mut stdout = report("landed").into_bytes();
    stdout.resize(2 << 20, b' ');
    let mut gran = Gran {
        replies: [output(stdout, 7)].into(),
        ..Gran::default()
    };
    let mut publisher = GranPublisher::new(&mut nix, &mut gran, &config);
    let error = publisher
        .publish(Path::new("stage"), &closure())
        .unwrap_err();
    assert!(
        error.contains("report output too large (exit 7:"),
        "{error}"
    );
    let mut kept = report("landed").into_bytes();
    kept.resize((1 << 20) + 1, b' ');
    assert_eq!(publisher.publish_stdout(), Some(kept.as_slice()));
    assert_eq!(gran.stdout_consumed, [2 << 20]);
}

#[test]
fn refuses_non_landed_double_and_malformed_reports() {
    for (text, reason) in [
        (
            report("landed").replace(&format!(",\"manifest_root\":\"{MANIFEST}\""), ""),
            "invalid completion manifest root",
        ),
        (
            report("landed").replace(MANIFEST, "bad"),
            "invalid completion manifest root",
        ),
        (report("lost"), "publication landing not confirmed"),
        (report("landed").repeat(2), "multiple JSON report lines"),
        (
            report("landed").replace("\"seq\":7", "\"seq\":0"),
            "invalid completion sequence",
        ),
        (
            report("landed").replace("\"seq\":7", "\"seq\":7,\"seq\":8"),
            "invalid completion sequence",
        ),
        (
            report("landed").replace("test-volume", "elsewhere"),
            "unexpected report volume",
        ),
    ] {
        let dir = Scratch::new();
        let config = config(&dir.0);
        let mut nix = Nix {
            release: config.release_dir.clone(),
            valid: true,
        };
        let mut gran = Gran {
            replies: [output(text.into_bytes(), 0)].into(),
            ..Gran::default()
        };
        let error = GranPublisher::new(&mut nix, &mut gran, &config)
            .publish(Path::new("stage"), &closure())
            .unwrap_err();
        assert!(error.contains(reason), "{error:?}");
        assert_eq!(gran.calls.len(), 1);
    }
}

#[test]
fn refused_publish_keeps_status_stderr_and_outcome_details() {
    let volume = VolumeName::new("test-volume".into()).unwrap();
    let kept = "x".repeat(STDERR_KEEP);
    let stderr = format!("{kept}discarded").into_bytes();
    for stdout in [
        Vec::new(),
        br#"{"schema_version":1,"outcome":"unresolved","diagnostic":"connection lost","uncertain":true}"#
            .to_vec(),
    ] {
        let has_report = !stdout.is_empty();
        let result = parse_report(&stdout, Some(7), &stderr, &volume).unwrap_err();
        assert!(result.ends_with(&format!(" (exit 7: {kept})")), "{result}");
        if has_report {
            assert!(result.contains("outcome=\"unresolved\""), "{result}");
            assert!(result.contains("diagnostic=\"connection lost\""), "{result}");
            assert!(result.contains("uncertain=true"), "{result}");
        }
    }
}

#[test]
fn a_non_landed_outcome_is_never_reported_as_not_landed() {
    let volume = VolumeName::new("test-volume".into()).unwrap();
    for report in [
        &br#"{"schema_version":1,"outcome":"unresolved","diagnostic":"connection lost","uncertain":true}"#[..],
        br#"{"schema_version":1,"outcome":"backend-error","diagnostic":"commit started","uncertain":true}"#,
        br#"{"schema_version":1,"outcome":"refused","diagnostic":"archived publication may still land","uncertain":false}"#,
    ] {
        let error = parse_report(report, Some(0), b"", &volume).unwrap_err();
        assert!(
            error.starts_with("gran publish: publication landing not confirmed"),
            "{error}"
        );
        assert!(!error.contains("did not land"), "{error}");
    }
}

#[test]
fn refused_publish_drains_stderr_and_keeps_only_its_prefix() {
    let mut gran = GranProcess::new("/bin/sh".into());
    let script = r#"printf 'cause: ' >&2
i=0
while [ "$i" -lt 4096 ]; do
    printf '%064d' 0 >&2
    i=$((i+1))
done
printf 'discarded' >&2
printf 'stdout'
exit 7"#;
    let args = ["-c".into(), script.into()];
    let StreamOutput {
        status,
        stderr,
        value,
    } = gran
        .read_stdout(&args, |stdout| {
            let mut bytes = Vec::new();
            stdout.read_to_end(&mut bytes)?;
            Ok(bytes)
        })
        .unwrap();
    assert_eq!(value, b"stdout");
    let kept = "0".repeat(STDERR_KEEP - "cause: ".len());
    assert_eq!(
        command_failure(status, &stderr),
        format!("exit 7: cause: {kept}")
    );
}

pub(super) fn checked_release(dir: &Path, plan: &ClosurePlan) -> ReleaseReport {
    populate_cache(dir);
    fs::write(dir.join(DESCRIPTOR_FILE), plan.descriptor_bytes()).unwrap();
    check_release(dir, plan, &[trusted_public_key()]).unwrap()
}

#[test]
fn seed_sidecar_must_name_the_expected_publisher_key() {
    let dir = Scratch::new();
    let seed = dir.0.join("seed");
    fs::File::create_new(&seed).unwrap();
    let missing = check_seed_public_key(&seed, PUBLISHER).unwrap_err();
    assert!(missing.contains(".pub sidecar"), "{missing}");
    fs::write(dir.0.join("seed.pub"), [0xbb_u8; 32]).unwrap();
    let other = check_seed_public_key(&seed, PUBLISHER).unwrap_err();
    assert!(
        other.contains("not the expected --publisher-key"),
        "{other}"
    );
    fs::write(dir.0.join("seed.pub"), [0xaa_u8; 31]).unwrap();
    assert!(check_seed_public_key(&seed, PUBLISHER).is_err());
    fs::write(dir.0.join("seed.pub"), [0xaa_u8; 32]).unwrap();
    check_seed_public_key(&seed, PUBLISHER).unwrap();
}

#[test]
fn symlink_sidecar_is_refused() {
    let dir = Scratch::new();
    let target = dir.0.join("public-key");
    fs::write(&target, [0xaa_u8; 32]).unwrap();
    std::os::unix::fs::symlink(target, dir.0.join("seed.pub")).unwrap();
    assert!(check_seed_public_key(&dir.0.join("seed"), PUBLISHER).is_err());
}

#[test]
fn fifo_sidecar_is_refused_without_a_writer() {
    let dir = Scratch::new();
    nix::unistd::mkfifo(&dir.0.join("seed.pub"), nix::sys::stat::Mode::S_IRUSR).unwrap();
    let seed = dir.0.join("seed");
    let result = run_bounded(
        Duration::from_secs(2),
        "checking a FIFO must return without waiting for a writer",
        move || check_seed_public_key(&seed, PUBLISHER),
    );
    assert!(result.is_err());
}

#[test]
fn oversized_sidecar_is_refused() {
    let dir = Scratch::new();
    fs::write(dir.0.join("seed.pub"), [0xaa_u8; 33]).unwrap();
    assert!(check_seed_public_key(&dir.0.join("seed"), PUBLISHER).is_err());
}
