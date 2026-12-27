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
    NARINFO, PUBLICATION_ID, Scratch, authority_report, closure, fake_nix_copy, matching_seed,
    populate_cache, publication_report, run_bounded, trusted_public_key, unlanded_report,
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
    /// Returned after the reply to the call, or in its place if there is none.
    failure: Option<StreamError>,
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
    ) -> Result<StreamOutput<T>, StreamError> {
        let failure = self.failure.take();
        if self.replies.is_empty()
            && let Some(error) = failure
        {
            return Err(error);
        }
        let output = self.run(args).unwrap();
        let mut stdout = output.stdout.as_slice();
        let value = read(&mut stdout);
        if let Some(error) = failure {
            return Err(error);
        }
        self.stdout_consumed
            .push(output.stdout.len() - stdout.len());
        Ok(StreamOutput {
            status: output.status,
            stderr: output.stderr,
            value: value.map_err(StreamError::Lost)?,
        })
    }

    fn executable(&self) -> &Path {
        Path::new("/tools/gran")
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
    let key_seed = matching_seed(base);
    PublishConfig {
        store_dir: base.join("store"),
        release_dir: base.join("release"),
        volume: VolumeName::new("test-volume".into()).unwrap(),
        mode: PublishMode::LegacyServer,
        replace: Replace::parse_expected(ROOT).unwrap(),

        publisher_keys: PublisherKeys::for_seed(&key_seed, vec![PUBLISHER.into()]).unwrap(),
        key_seed,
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
    assert_eq!(landed.publication().manifest_root.to_string(), MANIFEST);
    assert_eq!(receipt.root.to_string(), ROOT);
    assert_eq!(receipt.descriptor, plan.descriptor_id());
    assert_eq!(receipt.volume, "test-volume");
    assert_eq!(receipt.seq, 7);
    let expected_calls = vec![vec![
        OsString::from("publish"),
        config.store_dir.into(),
        config.release_dir.into(),
        "test-volume".into(),
        "--publish-mode".into(),
        "legacy-server".into(),
        "--key-seed".into(),
        config.key_seed.into(),
        "--endpoint".into(),
        "https://localhost:8443".into(),
        "--pin".into(),
        "sha256/pin".into(),
        "--json".into(),
        "--expect-root".into(),
        ROOT.into(),
    ]];
    assert_eq!(gran.calls, expected_calls);
}

const OTHER_PUBLISHER: &str =
    "ed25519:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

fn authority_config(base: &Path) -> PublishConfig {
    let config = config(base);
    let keys = vec![OTHER_PUBLISHER.into(), PUBLISHER.into()];
    PublishConfig {
        mode: PublishMode::Authority(AuthorityWriter {
            client_cert: base.join("client.crt"),
            client_key: base.join("client.key"),
            credential_context: "team".into(),
        }),
        publisher_keys: PublisherKeys::for_seed(&config.key_seed, keys).unwrap(),
        ..config
    }
}

fn call(config: &PublishConfig) -> PublishCall<'_> {
    PublishCall {
        config,
        gran: "/tools/gran".into(),
        args: config.publish_args(&config.release_dir),
    }
}

/// Publishes with a gran that prints `stdout` and exits with `status`.
fn publish_reply(
    config: &PublishConfig,
    stdout: String,
    status: Option<i32>,
) -> (Result<PublicationReceipt, String>, Vec<Vec<OsString>>) {
    let mut nix = Nix {
        release: std::path::absolute(&config.release_dir).unwrap(),
        valid: true,
    };
    let mut gran = Gran {
        replies: [CommandOutput {
            status,
            stdout: stdout.into_bytes(),
            stderr: Vec::new(),
        }]
        .into(),
        ..Gran::default()
    };
    let result =
        GranPublisher::new(&mut nix, &mut gran, config).publish(Path::new("stage"), &closure());
    (result, gran.calls)
}

#[test]
fn authority_route_passes_the_writer_and_every_publisher_key() {
    let dir = Scratch::new();
    let config = authority_config(&dir.0);
    let landed = authority_report("test-volume", 7, ROOT, MANIFEST, ROOT);
    let (receipt, calls) = publish_reply(&config, landed, Some(0));
    assert_eq!(receipt.unwrap().seq, 7);
    let expected: Vec<OsString> = vec![
        "publish".into(),
        config.store_dir.into(),
        config.release_dir.into(),
        "test-volume".into(),
        "--publish-mode".into(),
        "authority".into(),
        "--client-cert".into(),
        dir.0.join("client.crt").into(),
        "--client-key".into(),
        dir.0.join("client.key").into(),
        "--credential-context".into(),
        "team".into(),
        "--publisher-key".into(),
        OTHER_PUBLISHER.into(),
        "--publisher-key".into(),
        PUBLISHER.into(),
        "--key-seed".into(),
        config.key_seed.into(),
        "--endpoint".into(),
        "https://localhost:8443".into(),
        "--pin".into(),
        "sha256/pin".into(),
        "--json".into(),
        "--expect-root".into(),
        ROOT.into(),
    ];
    assert_eq!(calls, [expected]);
}

#[test]
fn authority_landing_must_name_its_route_and_the_version_it_replaced() {
    let landed = |replaced| authority_report("test-volume", 7, ROOT, MANIFEST, replaced);
    let start = Replace::parse_expected(ROOT).unwrap();
    for (replace, report, reason) in [
        (start, landed(ROOT), None),
        (Replace::Expected(None), landed("none"), None),
        (start, landed("none"), Some("as the replaced version")),
        (start, landed(MANIFEST), Some("as the replaced version")),
        (
            Replace::Expected(None),
            landed(ROOT),
            Some("does not name none as the replaced version"),
        ),
        (
            Replace::Expected(None),
            landed("none").replace("\"none\"", "null"),
            Some("does not name none as the replaced version"),
        ),
        (
            start,
            landed(ROOT).replace(&format!(",\"replaced\":\"{ROOT}\""), ""),
            Some("as the replaced version"),
        ),
        (
            start,
            landed(ROOT).replace("\"route\":\"authority\"", "\"route\":\"server-seam\""),
            Some("does not name the authority route"),
        ),
        (
            start,
            landed(ROOT).replace("\"uncertain\":false", "\"uncertain\":true"),
            Some("does not exclude a doubt"),
        ),
        (
            start,
            landed(ROOT).replace("\"uncertain\":false,", ""),
            Some("does not exclude a doubt"),
        ),
    ] {
        let dir = Scratch::new();
        let config = PublishConfig {
            replace,
            ..authority_config(&dir.0)
        };
        let (result, _) = publish_reply(&config, report, Some(0));
        match reason {
            None => assert_eq!(result.unwrap().root.to_string(), ROOT),
            Some(reason) => {
                let error = result.unwrap_err();
                assert!(error.contains(reason), "{error}");
                assert!(error.contains("The release may have landed"), "{error}");
            }
        }
    }
}

#[test]
fn authority_landing_must_name_one_valid_publication() {
    let landed = authority_report("test-volume", 7, ROOT, MANIFEST, ROOT);
    let named = format!("\"publication_id\":\"{PUBLICATION_ID}\",");
    let id = |id: &str| format!("\"publication_id\":\"{id}\",");
    for (field, valid) in [
        (named.clone(), true),
        (String::new(), false),
        ("\"publication_id\":null,".into(), false),
        ("\"publication_id\":7,".into(), false),
        (id(""), false),
        (id(&PUBLICATION_ID[1..]), false),
        (id(&format!("{PUBLICATION_ID}00")), false),
        (id(&PUBLICATION_ID.to_uppercase()), false),
        (named.repeat(2), false),
    ] {
        let dir = Scratch::new();
        let config = authority_config(&dir.0);
        let report = landed.replace(&named, &field);
        let (result, _) = publish_reply(&config, report, Some(0));
        if valid {
            result.unwrap();
            continue;
        }
        let error = result.unwrap_err();
        assert!(
            error.contains("missing or invalid publication_id"),
            "{field}: {error}"
        );
        assert!(error.contains("The release may have landed"), "{error}");
        assert!(!error.contains("--recover"), "{error}");
    }
}

#[test]
fn authority_refusals_name_the_answer_and_say_that_nothing_was_published() {
    let trusted = format!("Check that the authority trusts {PUBLISHER} for this volume");
    let moved = "test-volume has moved on to seq=8";
    let unenrolled = "publication failed at a remote store call (PUT bin: status 403)";
    let status_refused = "checked status refuses the selected publication route";
    for (outcome, exit, answer, diagnostic, named, step) in [
        (
            "refused",
            4,
            Some((413, "publish-work-limit")),
            None,
            "server_answer=\"publish-work-limit\"",
            "Publish a smaller closure",
        ),
        (
            "refused",
            4,
            Some((400, "invalid-candidate")),
            None,
            "server_answer=\"invalid-candidate\"",
            trusted.as_str(),
        ),
        (
            "refused",
            4,
            Some((403, "not-enrolled")),
            None,
            "server_answer=\"not-enrolled\"",
            "Enroll the client certificate at the authority",
        ),
        (
            "refused",
            4,
            Some((404, "unknown-volume")),
            Some(status_refused),
            "server_answer=\"unknown-volume\"",
            "Correct the cause",
        ),
        (
            "backend-error",
            6,
            None,
            Some(unenrolled),
            unenrolled,
            "Correct the cause",
        ),
        ("refused", 4, None, Some(moved), moved, "Correct the cause"),
        (
            "local-error",
            1,
            None,
            Some("bad key"),
            "bad key",
            "Correct the cause",
        ),
    ] {
        let dir = Scratch::new();
        let config = authority_config(&dir.0);
        let report = match (answer, diagnostic) {
            (Some((_, token)), Some(diagnostic)) => {
                status_report("null", outcome, token, diagnostic)
            }
            _ => unlanded_report("test-volume", outcome, answer, diagnostic, false),
        };
        let (result, calls) = publish_reply(&config, report, Some(exit));
        let error = result.unwrap_err();
        for part in [
            named,
            &format!("outcome=\"{outcome}\""),
            &format!("(exit {exit}: )"),
            "gran publish: nothing was published:",
            &format!("{step}, then start again with a new --output-dir"),
            "--expect-root",
        ] {
            assert!(error.contains(part), "{part}: {error}");
        }
        assert!(!error.contains("may have landed"), "{error}");
        assert_eq!(calls.len(), 1, "a refusal is never tried again");
    }
}

/// The report of a publication that ended without a response, after the
/// question about the volume's status got the answer `token`.
fn status_report(route: &str, outcome: &str, token: &str, diagnostic: &str) -> String {
    unlanded_report("test-volume", outcome, None, Some(diagnostic), false)
        .replace("\"route\":\"authority\"", &format!("\"route\":{route}"))
        .replace(
            "{\"status\":200,\"token\":null,\"kind\":\"observed\"}",
            &format!("{{\"status\":404,\"token\":\"{token}\",\"kind\":\"refused\"}}"),
        )
}

#[test]
fn a_failure_after_the_status_question_does_not_name_its_answer() {
    // Because of this answer, gran left the authority for the legacy route.
    let token = "unknown-target";
    for (route, outcome, exit, diagnostic) in [
        (
            "\"server-seam\"",
            "refused",
            4,
            "test-volume has moved on to seq=8",
        ),
        // Gran could not read the signing key before it used that route.
        ("null", "local-error", 1, "bad key"),
    ] {
        let dir = Scratch::new();
        let report = status_report(route, outcome, token, diagnostic);
        assert!(report.contains(token) && report.contains(route), "{report}");
        let (result, _) = publish_reply(&config(&dir.0), report, Some(exit));
        let error = result.unwrap_err();
        assert!(
            error.contains(&format!("diagnostic=\"{diagnostic}\"")),
            "{error}"
        );
        assert!(!error.contains("server_answer"), "{error}");
    }
}

/// A refusal of this run, which proves that nothing was published.
fn refusal() -> String {
    unlanded_report("test-volume", "refused", None, None, false)
}

/// `refusal` as gran reports it before it reads the volume from its options.
fn usage_error() -> String {
    refusal()
        .replace("refused", "usage-error")
        .replace("\"authority\"", "null")
        .replace("\"test-volume\"", "null")
}

#[track_caller]
fn assert_unpublished(name: &str, stdout: String, status: Option<i32>, unpublished: bool) {
    let dir = Scratch::new();
    let config = authority_config(&dir.0);
    let error = publish_reply(&config, stdout, status).0.unwrap_err();
    for (text, expected) in [
        ("nothing was published", unpublished),
        ("start again with a new --output-dir", unpublished),
        ("The release may have landed. Keep the output", !unpublished),
    ] {
        assert_eq!(error.contains(text), expected, "{name}: {text}: {error}");
    }
}

#[test]
fn a_fitting_refusal_of_this_run_says_that_nothing_was_published() {
    let no_route = refusal().replace("\"authority\"", "null");
    assert_unpublished("refused", refusal(), Some(4), true);
    assert_unpublished("no route yet", no_route, Some(4), true);
    assert_unpublished("usage error", usage_error(), Some(2), true);
    for (outcome, status) in [("local-error", 1), ("backend-error", 6)] {
        let report = refusal().replace("refused", outcome);
        assert_unpublished(outcome, report, Some(status), true);
    }
}

#[test]
fn without_an_authority_no_report_says_that_nothing_was_published() {
    let local_error = refusal()
        .replace("refused", "local-error")
        .replace("\"authority\"", "null");
    for (report, status) in [(local_error, 1), (usage_error(), 2)] {
        assert_unpublished("authority", report.clone(), Some(status), true);
        let dir = Scratch::new();
        let error = publish_reply(&config(&dir.0), report, Some(status))
            .0
            .unwrap_err();
        assert!(!error.contains("nothing was published"), "{error}");
        assert!(
            error.contains("publication landing not confirmed"),
            "{error}"
        );
    }
}

#[test]
fn every_other_report_leaves_a_doubt() {
    for (outcome, status) in [
        ("refused", None),
        ("refused", Some(0)),
        ("refused", Some(6)),
        ("local-error", Some(4)),
        ("backend-error", Some(1)),
        ("pending", Some(3)),
        ("unresolved", Some(5)),
        ("later", Some(4)),
    ] {
        let report = refusal().replace("refused", outcome);
        assert_unpublished(outcome, report, status, false);
    }
    assert_unpublished("usage error", usage_error(), Some(1), false);
    let other = usage_error().replace("\"volume\":null", "\"volume\":\"other\"");
    assert_unpublished("usage error for a volume", other, Some(2), false);
    for (from, to) in [
        ("test-volume", "other"),
        ("\"test-volume\"", "null"),
        ("authority", "server-seam"),
        ("\"route\":\"authority\",", ""),
        ("\"uncertain\":false", "\"uncertain\":true"),
        ("\"uncertain\":false,", ""),
        ("version\":1", "version\":2"),
        ("\"outcome\"", "\"result\""),
        ("{", ""),
    ] {
        let report = refusal().replacen(from, to, 1);
        assert_ne!(report, refusal());
        assert_unpublished(from, report, Some(4), false);
    }
    let landed = authority_report("test-volume", 7, ROOT, MANIFEST, ROOT);
    assert_unpublished("landed", landed, Some(1), false);
}

/// The unresolved report of a publication with the ID `id`.
fn unresolved(id: &str) -> String {
    unlanded_report("test-volume", "unresolved", None, Some("probe"), true).replace(
        "\"publication_id\":null",
        &format!("\"publication_id\":\"{id}\""),
    )
}

#[test]
fn a_doubt_about_a_named_publication_gives_the_command_that_recovers_it() {
    let dir = Scratch::new();
    let mut config = authority_config(&dir.0);
    config.key_seed = dir.0.join("it's a seed");
    fs::write(&config.key_seed, []).unwrap();
    fs::write(dir.0.join("it's a seed.pub"), [0xaa_u8; 32]).unwrap();
    let error = publish_reply(&config, unresolved(PUBLICATION_ID), Some(5))
        .0
        .unwrap_err();
    let base = dir.0.display();
    let command = format!(
        "\n  '/tools/gran' 'publish' '{base}/store' '{base}/release' 'test-volume' \
         '--publish-mode' 'authority' '--client-cert' '{base}/client.crt' \
         '--client-key' '{base}/client.key' '--credential-context' 'team' \
         '--publisher-key' '{OTHER_PUBLISHER}' '--publisher-key' '{PUBLISHER}' \
         '--key-seed' '{base}/it'\\''s a seed' '--endpoint' 'https://localhost:8443' \
         '--pin' 'sha256/pin' '--recover' '{PUBLICATION_ID}'\n"
    );
    assert!(error.contains(&command), "{error}\n{command}");
    assert!(!error.contains("--expect-root"), "{error}");
}

#[test]
fn a_command_that_does_not_fit_on_one_line_is_not_printed() {
    let dir = Scratch::new();
    let mut config = authority_config(&dir.0);
    config.store_dir = dir.0.join("a\nstore");
    let error = publish_reply(&config, unresolved(PUBLICATION_ID), Some(5))
        .0
        .unwrap_err();
    let step = format!(
        "run the gran of this run as `gran publish OUT/store OUT/release test-volume --recover \
         {PUBLICATION_ID}`, where OUT is the full path of the output directory, without links \
         and without `..`. Add "
    );
    assert!(error.contains(&step), "{error}");
    // Every option of the call that the form leaves out is named, and one name
    // does not count for a longer one.
    let named: Vec<&str> = error
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .collect();
    let options = config.publish_args(Path::new("release"));
    let options = options.iter().filter_map(|arg| arg.to_str());
    for option in options.filter(|arg| arg.starts_with("--")) {
        assert!(named.contains(&option), "{option}: {error}");
    }
    let known = format!(
        "The whole command cannot be shown on one line. This reports or continues publication \
         {PUBLICATION_ID}"
    );
    assert!(error.contains(&known), "{error}");
    assert!(!error.contains("/tools/gran"), "{error}");
}

#[test]
fn a_doubt_without_a_publication_prints_no_command() {
    for stdout in [
        unlanded_report("test-volume", "unresolved", None, None, true),
        unresolved("not an id"),
        unresolved(PUBLICATION_ID).replace("test-volume", "other"),
        unresolved(PUBLICATION_ID).replace("version\":1", "version\":2"),
        "no report".into(),
    ] {
        let dir = Scratch::new();
        let config = authority_config(&dir.0);
        let error = publish_reply(&config, stdout, Some(5)).0.unwrap_err();
        assert_unknown_landing(&error, &config);
    }
}

#[track_caller]
fn assert_unknown_landing(error: &str, config: &PublishConfig) {
    let store = config.store_dir.display();
    assert!(
        error.contains(&format!(
            "The release may have landed. Keep the output directory. Look at the store {store} \
             and at publish.stdout first"
        )),
        "{error}"
    );
    for command in ["/tools/gran", "--recover", "start again"] {
        assert!(!error.contains(command), "{command}: {error}");
    }
}

/// Publishes with a gran that prints `stdout`, if any, and then fails.
fn publish_failure(config: &PublishConfig, stdout: Option<String>, failure: StreamError) -> String {
    let mut nix = Nix {
        release: config.release_dir.clone(),
        valid: true,
    };
    let mut gran = Gran {
        replies: stdout
            .map(|stdout| output(stdout.into_bytes(), 0))
            .into_iter()
            .collect(),
        failure: Some(failure),
        ..Gran::default()
    };
    GranPublisher::new(&mut nix, &mut gran, config)
        .publish(Path::new("stage"), &closure())
        .unwrap_err()
}

fn lost() -> StreamError {
    StreamError::Lost(io::Error::other("lost pipe"))
}

#[test]
fn a_lost_gran_may_have_published_and_one_that_never_started_did_not() {
    let landed = authority_report("test-volume", 7, ROOT, MANIFEST, ROOT);
    let cut_off = landed[..landed.len() - 9].to_owned();
    for stdout in [None, Some(String::new()), Some(cut_off)] {
        let dir = Scratch::new();
        let config = authority_config(&dir.0);
        assert_unknown_landing(&publish_failure(&config, stdout, lost()), &config);
    }
    let dir = Scratch::new();
    let not_started = StreamError::NotStarted(io::Error::other("no such file"));
    assert_eq!(
        publish_failure(&authority_config(&dir.0), None, not_started),
        "run gran publish: no such file"
    );
}

#[test]
fn a_lost_gran_whose_report_names_the_publication_can_be_recovered() {
    for report in [
        authority_report("test-volume", 7, ROOT, MANIFEST, ROOT),
        unresolved(PUBLICATION_ID),
        // Without an exit code, even a refusal leaves a doubt.
        unresolved(PUBLICATION_ID)
            .replace("unresolved", "refused")
            .replace("true", "false"),
    ] {
        let dir = Scratch::new();
        let config = authority_config(&dir.0);
        let error = publish_failure(&config, Some(report), lost());
        assert!(
            error.starts_with("run gran publish: lost pipe. The release may have landed."),
            "{error}"
        );
        assert!(
            error.contains(&format!("'--recover' '{PUBLICATION_ID}'\n")),
            "{error}"
        );
    }
}

#[test]
fn the_legacy_route_adds_no_next_step() {
    let dir = Scratch::new();
    let landed = authority_report("test-volume", 7, ROOT, MANIFEST, ROOT);
    let error = publish_failure(&config(&dir.0), Some(landed), lost());
    assert_eq!(error, "run gran publish: lost pipe");
}

#[test]
fn gran_and_the_printed_command_get_the_absolute_release_path() {
    let current = std::env::current_dir().unwrap();
    let dir = Scratch::new();
    let up: PathBuf = current.components().skip(1).map(|_| "..").collect();
    let relative = up.join(dir.0.canonicalize().unwrap().strip_prefix("/").unwrap());
    let config = PublishConfig {
        release_dir: relative.join("release"),
        ..authority_config(&dir.0)
    };
    assert!(config.release_dir.is_relative());
    let (result, calls) = publish_reply(&config, unresolved(PUBLICATION_ID), Some(5));
    let release = std::path::absolute(&config.release_dir).unwrap();
    assert!(release.is_absolute());
    assert_eq!(calls[0][2], release);
    let error = result.unwrap_err();
    assert!(
        error.contains(&format!(" '{}' 'test-volume' ", release.display())),
        "{error}"
    );
}

#[test]
fn a_gran_process_tells_a_failed_start_from_a_failed_read() {
    let dir = Scratch::new();
    let missing = GranProcess::new(dir.0.join("gran")).read_stdout(&[], |_| Ok(()));
    assert!(matches!(missing, Err(StreamError::NotStarted(_))));
    let unread = GranProcess::new("/bin/sh".into()).read_stdout(&["-c".into(), ":".into()], |_| {
        Err::<(), _>(io::Error::other("unreadable"))
    });
    assert!(matches!(unread, Err(StreamError::Lost(error)) if error.to_string() == "unreadable"));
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
fn an_authority_and_the_newest_version_are_refused_before_nix_and_gran() {
    let dir = Scratch::new();
    let config = PublishConfig {
        replace: Replace::Newest,
        ..authority_config(&dir.0)
    };
    let mut nix = NoNix;
    let mut gran = Gran::default();
    let error = GranPublisher::new(&mut nix, &mut gran, &config)
        .publish(Path::new("stage"), &closure())
        .unwrap_err();
    assert_eq!(
        error,
        "--replace is not available with --publish-mode authority. Give --expect-root with the \
         root in report.json of the release that this one was built on"
    );
    assert!(gran.calls.is_empty());
    assert!(!config.release_dir.exists());
}

/// A Nix client that must not be called.
struct NoNix;

impl NixHost for NoNix {
    fn run(&mut self, program: Program, args: &[OsString]) -> io::Result<CommandOutput> {
        panic!("{program:?} was called: {args:?}")
    }

    fn restage(&mut self, object: &StoreBasename, _: &Path) -> io::Result<u64> {
        panic!("{object:?} was restaged")
    }

    fn remove_root(&mut self, link: &Path) -> io::Result<()> {
        panic!("{} was removed", link.display())
    }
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
    let dir = Scratch::new();
    let config = config(&dir.0);
    let kept = "x".repeat(STDERR_KEEP);
    let stderr = format!("{kept}discarded").into_bytes();
    for stdout in [
        Vec::new(),
        br#"{"schema_version":1,"outcome":"unresolved","diagnostic":"connection lost","uncertain":true}"#
            .to_vec(),
    ] {
        let has_report = !stdout.is_empty();
        let result = parse_report(&stdout, Some(7), &stderr, &call(&config)).unwrap_err();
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
    let dir = Scratch::new();
    let config = config(&dir.0);
    for report in [
        &br#"{"schema_version":1,"outcome":"unresolved","diagnostic":"connection lost","uncertain":true}"#[..],
        br#"{"schema_version":1,"outcome":"backend-error","diagnostic":"commit started","uncertain":true}"#,
        br#"{"schema_version":1,"outcome":"refused","diagnostic":"archived publication may still land","uncertain":false}"#,
    ] {
        let error = parse_report(report, Some(0), b"", &call(&config)).unwrap_err();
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
    assert!(other.contains("not an expected --publisher-key"), "{other}");
    fs::write(dir.0.join("seed.pub"), [0xaa_u8; 31]).unwrap();
    assert!(check_seed_public_key(&seed, PUBLISHER).is_err());
    fs::write(dir.0.join("seed.pub"), [0xaa_u8; 32]).unwrap();
    check_seed_public_key(&seed, PUBLISHER).unwrap();
}

#[test]
fn the_signing_key_is_the_listed_key_of_the_seed() {
    let dir = Scratch::new();
    let seed = matching_seed(&dir.0);
    for keys in [
        &[PUBLISHER][..],
        &[OTHER_PUBLISHER, PUBLISHER],
        &[PUBLISHER, OTHER_PUBLISHER],
    ] {
        let keys = PublisherKeys::for_seed(&seed, keys.iter().map(|&key| key.into()).collect());
        assert_eq!(keys.unwrap().signing(), PUBLISHER);
    }
    assert_eq!(
        PublisherKeys::for_seed(&seed, vec![OTHER_PUBLISHER.into()]),
        Err(format!(
            "the key seed's public key {PUBLISHER} is not an expected --publisher-key"
        ))
    );
    let malformed = PublisherKeys::for_seed(&seed, vec![PUBLISHER.into(), "ed25519:00".into()]);
    assert!(malformed.unwrap_err().contains("64 lowercase hex digits"));
}

#[test]
fn missing_client_credential_files_are_found_before_the_closure_is_copied() {
    let dir = Scratch::new();
    let writer = AuthorityWriter {
        client_cert: dir.0.join("client.crt"),
        client_key: dir.0.join("client.key"),
        credential_context: "team".into(),
    };
    for (option, path) in [
        ("--client-cert", &writer.client_cert),
        ("--client-key", &writer.client_key),
    ] {
        let error = check_client_credential(&writer).unwrap_err();
        assert!(
            error.starts_with(&format!("{option}: {}: ", path.display())),
            "{error}"
        );
        fs::write(path, []).unwrap();
    }
    assert_eq!(check_client_credential(&writer), Ok(()));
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
