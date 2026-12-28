// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;

use super::*;
pub(super) use crate::nix_release::tests::PUBLISHER;
use crate::nix_release::tests::{
    NARINFO, PUBLICATION_ID, Scratch, authority_report, closure, matching_seed, publication_report,
    run_bounded, trusted_public_key, unlanded_report, write_release,
};

pub(super) const ROOT: &str =
    "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

pub(super) const MANIFEST: &str =
    "blake3:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

/// One answer of a scripted gran.
struct Reply {
    stdout: Vec<u8>,
    status: Option<i32>,
    /// Returned in place of the exit status, after stdout was read.
    failure: Option<StreamError>,
}

fn reply(stdout: impl Into<Vec<u8>>, status: impl Into<Option<i32>>) -> Reply {
    Reply {
        stdout: stdout.into(),
        status: status.into(),
        failure: None,
    }
}

fn failure(stdout: impl Into<Vec<u8>>, failure: StreamError) -> Reply {
    Reply {
        stdout: stdout.into(),
        status: None,
        failure: Some(failure),
    }
}

#[derive(Default)]
struct Gran {
    calls: Vec<Vec<OsString>>,
    replies: VecDeque<Reply>,
    stdout_consumed: Vec<usize>,
}

impl Gran {
    fn new<const N: usize>(replies: [Reply; N]) -> Self {
        Self {
            replies: replies.into(),
            ..Self::default()
        }
    }
}

impl GranHost for Gran {
    fn read_stdout<T>(
        &mut self,
        args: &[OsString],
        read: impl FnOnce(&mut dyn io::Read) -> io::Result<T>,
    ) -> Result<StreamOutput<T>, StreamError> {
        self.calls.push(args.to_vec());
        let reply = self.replies.pop_front().unwrap();
        if let Some(error @ StreamError::NotStarted(_)) = reply.failure {
            return Err(error);
        }
        let mut stdout = reply.stdout.as_slice();
        let value = read(&mut stdout);
        self.stdout_consumed.push(reply.stdout.len() - stdout.len());
        match reply.failure {
            Some(error) => Err(error),
            None => Ok(StreamOutput {
                status: reply.status,
                stderr: Vec::new(),
                value: value.map_err(StreamError::Lost)?,
            }),
        }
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
    for endpoint in [
        "https://user:secret@localhost:8443",
        "http://user@localhost/",
    ] {
        assert_eq!(
            Connection::new(endpoint.into(), vec!["sha256/pin".into()]).unwrap_err(),
            "--endpoint must not have a user name or a password"
        );
    }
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
        start_again: None,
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
    let mut gran = Gran::new([reply(format!("preparing\n{}", report("landed")), 0)]);
    new_release(&config.release_dir, &plan);
    let mut publisher = GranPublisher::new(&mut gran, &config);
    let (receipt, landed) = publisher.publish(&plan, Call::First).unwrap();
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

/// Publishes the release of `config` with this gran.
fn publish_with(
    config: &PublishConfig,
    gran: &mut Gran,
    call: Call,
) -> Result<PublicationReceipt, String> {
    if !config.release_dir.exists() {
        new_release(&config.release_dir, &closure());
    }
    GranPublisher::new(gran, config)
        .publish(&closure(), call)
        .map(|(receipt, _)| receipt)
}

/// Publishes with a gran that prints `stdout` and exits with `status`.
fn publish_reply(
    config: &PublishConfig,
    stdout: String,
    status: Option<i32>,
) -> (Result<PublicationReceipt, String>, Vec<Vec<OsString>>) {
    let mut gran = Gran::new([reply(stdout, status)]);
    let result = publish_with(config, &mut gran, Call::First);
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
        assert!(error.contains(DOUBT), "{error}");
    }
}

#[test]
fn authority_refusals_name_the_answer_and_say_that_nothing_was_published() {
    let trusted = format!(
        "Check that the authority trusts {PUBLISHER} for this volume, then start again with a new \
         --output-dir"
    );
    let repeat = "Correct the cause, then repeat the same command";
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
            "Publish a smaller closure, then start again with a new --output-dir",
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
            "Enroll the client certificate at the authority, then start again",
        ),
        (
            "refused",
            4,
            Some((404, "unknown-volume")),
            Some(status_refused),
            "server_answer=\"unknown-volume\"",
            "Correct the cause, then start again with a new --output-dir",
        ),
        // Nothing was asked of the server but its status, so the run continues.
        (
            "backend-error",
            6,
            Some((500, "internal")),
            Some(status_refused),
            "server_answer=\"internal\"",
            repeat,
        ),
        (
            "backend-error",
            6,
            None,
            Some(unenrolled),
            unenrolled,
            repeat,
        ),
        (
            "refused",
            4,
            None,
            Some(moved),
            moved,
            "build the release on that version and name it with --expect-root",
        ),
        ("local-error", 1, None, Some("bad key"), "bad key", repeat),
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
            step,
        ] {
            assert!(error.contains(part), "{part}: {error}");
        }
        assert!(!error.contains("may have landed"), "{error}");
        assert_eq!(calls.len(), 1, "a refusal is never tried again");
    }
}

/// Checks complete signer advice for both authority choices and legacy mode.
#[test]
fn an_untrusted_head_requires_mode_specific_advice() {
    let diagnostic = UNKNOWN_HEAD_DIAGNOSTIC;
    let report = unlanded_report(
        "test-volume",
        "backend-error",
        None,
        Some(diagnostic),
        false,
    );
    for (mode, steps) in [
        (
            "--expect-root",
            "Build the release on that version. Start again with a new --output-dir, \
         that key as one more --publisher-key and that version in --expect-root",
        ),
        (
            "--replace",
            "Start again with --replace, a new --output-dir and that key as one more --publisher-key",
        ),
        (
            "legacy-server",
            "Build the release on that version. To publish again, use a new --output-dir, \
         that version in --expect-root, that key as the only --publisher-key and its signing seed in --key-seed",
        ),
    ] {
        let dir = Scratch::new();
        let mut config = if mode == "legacy-server" {
            config(&dir.0)
        } else {
            authority_config(&dir.0)
        };
        if mode == "--replace" {
            config.start_again = Some(StartAgain {
                args: vec![],
                output_dir: dir.0.join("out"),
            });
        }
        let (report, landing, warning) = if config.has_authority() {
            (report.clone(), "nothing was published:", String::new())
        } else {
            (
                report.replace("\"authority\"", "\"server-seam\""),
                "publication landing not confirmed",
                format!("{UNKNOWN_LANDING}. "),
            )
        };
        let error =
            parse_report(report.as_bytes(), Some(6), &[], &config, Call::First).unwrap_err();
        assert_eq!(
            error,
            format!(
                "gran publish: {landing} outcome=\"backend-error\" diagnostic=\"{diagnostic}\" \
                 uncertain=false (exit 6: ). {warning}Get the newest version's key from its owner \
                 over a channel you trust. Verify the version with it. {steps}"
            ),
            "{mode}"
        );
    }
}

const UNKNOWN_HEAD_DIAGNOSTIC: &str = "publication failed verifying remote state: the head root \
    carries no signature by this key; inspect verified remote state before retrying";

/// Checks advice when gran cannot reach submission on a repeat with no record.
#[test]
fn a_repeat_blocked_by_the_newest_signer_keeps_the_landing_warning() {
    let dir = Scratch::new();
    let mut config = authority_config(&dir.0);
    config.start_again = Some(StartAgain {
        args: vec!["--replace".into()],
        output_dir: dir.0.join("out"),
    });
    let report = unlanded_report(
        "test-volume",
        "backend-error",
        None,
        Some(UNKNOWN_HEAD_DIAGNOSTIC),
        false,
    );
    let mut gran = Gran::new([reply(report, 6)]);

    let error = publish_with(&config, &mut gran, REPEAT).unwrap_err();

    assert_eq!(gran.calls.len(), 1);
    assert!(!gran.calls[0].iter().any(|arg| arg == "--recover"));
    assert_eq!(
        error,
        format!(
            "gran publish: publication landing not confirmed outcome=\"backend-error\" \
             diagnostic=\"{UNKNOWN_HEAD_DIAGNOSTIC}\" uncertain=false (exit 6: ). \
             {UNKNOWN_LANDING}. Get the newest version's key from its owner over a channel you \
             trust. Verify the version with it. Start again with --replace, a new --output-dir \
             and that key as one more --publisher-key"
        )
    );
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
        (DOUBT, !unpublished),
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
    let report = unlanded_report("test-volume", "unresolved", None, Some("probe"), true);
    with_id(&report, id)
}

/// A gran that was stopped while it read what had landed.
fn asks_for_recovery() -> String {
    unresolved(PUBLICATION_ID).replace("probe", "probe interrupted; explicit recovery required")
}

fn landed() -> String {
    authority_report("test-volume", 7, ROOT, MANIFEST, ROOT)
}

const OTHER_ID: &str = "00000000000000000000000000000000";

const REPEAT: Call = Call::Repeat {
    publication_id: None,
};

/// A repeat after an earlier report named the publication.
fn known() -> Call {
    Call::Repeat {
        publication_id: parse_hex(PUBLICATION_ID).ok(),
    }
}

/// `report` about the publication `id`.
fn with_id(report: &str, id: &str) -> String {
    report.replace(PUBLICATION_ID, id).replace(
        "\"publication_id\":null",
        &format!("\"publication_id\":\"{id}\""),
    )
}

#[test]
fn a_repeat_makes_the_same_call() {
    let dir = Scratch::new();
    let config = authority_config(&dir.0);
    let mut gran = Gran::new([reply(landed(), 0), reply(landed(), 0)]);
    let first = publish_with(&config, &mut gran, Call::First).unwrap();
    assert_eq!(publish_with(&config, &mut gran, REPEAT), Ok(first));
    assert_eq!(gran.calls[0], gran.calls[1]);
}

#[test]
fn gran_asks_for_a_recovery_in_three_known_sentences() {
    // Its report has no field for this. A changed sentence must fail here, and
    // the ignored test with a real gran shows what each of them leads to.
    let source = include_str!("../../../../granary-client/src/recovery/coordinator.rs");
    let asks: Vec<_> = source
        .lines()
        .filter(|line| line.contains("explicit recovery"))
        .filter_map(|line| line.split('"').nth(1))
        .collect();
    assert_eq!(
        asks,
        [
            "probe interrupted; explicit recovery required",
            "probe unresolved; explicit recovery required",
            "loaded rebase; explicit recovery required",
        ]
    );
    assert!(asks.iter().all(|text| text.ends_with(RECOVERY_REQUEST)));
}

#[test]
fn an_interrupted_probe_is_recovered_once_by_its_id() {
    let still_open = unresolved(PUBLICATION_ID);
    for (answer, status, lands) in [
        (landed(), 0, true),
        (still_open, 5, false),
        // Gran asks again only if the second call was stopped too.
        (asks_for_recovery(), 5, false),
        // The first ID stands, whatever the second report says.
        (landed().replace(PUBLICATION_ID, OTHER_ID), 0, false),
        (String::new(), 5, false),
    ] {
        let dir = Scratch::new();
        let config = authority_config(&dir.0);
        let mut gran = Gran::new([reply(asks_for_recovery(), 5), reply(answer, status)]);
        new_release(&config.release_dir, &closure());
        let mut publisher = GranPublisher::new(&mut gran, &config);
        let result = publisher.publish(&closure(), REPEAT);
        assert_eq!(publisher.publication_id(), parse_hex(PUBLICATION_ID).ok());
        match result {
            Ok((receipt, _)) => assert!(lands && receipt.seq == 7),
            Err(error) => assert!(!lands && error.contains(DOUBT), "{error}"),
        }
        let [ordinary, recovery] = gran.calls.try_into().unwrap();
        assert!(ordinary.ends_with(&["--expect-root".into(), ROOT.into()]));
        let (shared, recover) = recovery.split_at(ordinary.len());
        assert_eq!(shared, ordinary);
        assert_eq!(recover, ["--recover", PUBLICATION_ID]);
    }
}

#[test]
fn only_an_interrupted_probe_of_this_run_leads_to_a_recovery() {
    for (name, report, call) in [
        ("open", unresolved(PUBLICATION_ID), REPEAT),
        (
            "other outcome",
            asks_for_recovery().replace("unresolved", "pending"),
            REPEAT,
        ),
        (
            "other volume",
            asks_for_recovery().replace("test-volume", "other"),
            REPEAT,
        ),
        (
            "other schema",
            asks_for_recovery().replace("version\":1", "version\":2"),
            REPEAT,
        ),
        (
            "no ID",
            asks_for_recovery().replace(PUBLICATION_ID, "no ID"),
            REPEAT,
        ),
        (
            "other publication",
            asks_for_recovery().replace(PUBLICATION_ID, OTHER_ID),
            known(),
        ),
    ] {
        let dir = Scratch::new();
        let config = authority_config(&dir.0);
        let mut gran = Gran::new([reply(report, 5)]);
        let error = publish_with(&config, &mut gran, call).unwrap_err();
        assert!(error.contains(DOUBT), "{name}: {error}");
        assert_eq!(gran.calls.len(), 1, "{name}");
    }
}

#[test]
fn a_stop_before_the_recovery_leaves_the_doubt() {
    let dir = Scratch::new();
    let config = authority_config(&dir.0);
    let stop = StreamError::NotStarted(io::Error::other("stop requested"));
    let mut gran = Gran::new([reply(asks_for_recovery(), 5), failure("", stop)]);
    let error = publish_with(&config, &mut gran, Call::First).unwrap_err();
    assert_eq!(error, format!("run gran publish: stop requested. {DOUBT}"));
}

#[test]
fn a_repeat_must_find_the_publication_of_the_first_call() {
    let known = known();
    let other = Call::Repeat {
        publication_id: Some([7; 16]),
    };
    let dir = Scratch::new();
    let config = authority_config(&dir.0);
    let publish = |stdout, status: i32, call| {
        publish_with(&config, &mut Gran::new([reply(stdout, status)]), call)
    };
    publish(landed(), 0, known).unwrap();
    let error = publish(landed(), 0, other).unwrap_err();
    assert!(
        error.contains("names another publication than the first call"),
        "{error}"
    );
    assert!(error.contains(DOUBT), "{error}");
    // An earlier call had a record, so a gran without one proves nothing.
    for report in [refusal(), with_id(&refusal(), PUBLICATION_ID)] {
        let error = publish(report, 4, known).unwrap_err();
        assert!(error.contains(DOUBT), "{error}");
    }
}

#[test]
fn only_a_report_that_read_the_record_ends_the_doubt_on_a_repeat() {
    let empty = "test-volume is not empty. Its newest version is seq=1. Nothing was published.";
    let archived = "abandoned or missing publication; explicit new acknowledgement required";
    let no_match = "no matching live publication; archived IDs cannot be resumed";
    let moved = "has moved on to seq=8";
    let selection = "retained publication prevents the requested selection";
    let local_work = "this store has unfinished work of a mount or recovery; stop any mount using it before \
         running recovery.";
    let other_start = format!(
        "this store holds publication {PUBLICATION_ID}, which was started on an empty volume, not \
         on the version in --expect-root. The source was not read."
    );
    let other_start = &*other_start;
    let (route, no_route) = ("\"authority\"", "null");
    for (outcome, route, retention, uncertain, diagnostic, unpublished) in [
        // The refusals of gran that a repeat can meet.
        ("refused", route, "none", false, empty, true),
        ("refused", route, "live", false, "invalid-candidate", true),
        ("refused", route, "live", false, moved, true),
        ("refused", route, "live", true, moved, false),
        ("refused", no_route, "live", true, selection, false),
        ("refused", no_route, "unknown", true, selection, false),
        ("refused", route, "unknown", false, selection, false),
        ("refused", no_route, "archive", false, archived, false),
        ("refused", no_route, "archive", false, no_match, false),
        ("refused", route, "archive", false, archived, false),
        ("refused", route, "later", false, "another word", false),
        // These come before gran knows the record, or because of another call.
        ("refused", no_route, "none", false, local_work, false),
        ("refused", no_route, "live", false, other_start, false),
        // An error can also come before gran read the record.
        (
            "local-error",
            no_route,
            "none",
            false,
            "store is in use",
            false,
        ),
        ("local-error", no_route, "live", false, "bad key file", true),
        (
            "local-error",
            no_route,
            "unknown",
            true,
            "bad record",
            false,
        ),
        ("backend-error", route, "none", false, "no answer", false),
        ("backend-error", route, "live", false, "status 403", true),
        ("backend-error", no_route, "live", false, "no route", false),
        ("backend-error", route, "live", true, "status 500", false),
    ] {
        let status = match outcome {
            "refused" => 4,
            "local-error" => 1,
            _ => 6,
        };
        let report = unlanded_report("test-volume", outcome, None, Some(diagnostic), uncertain)
            .replace("\"none\"", &format!("{retention:?}"))
            .replace("\"authority\"", route);
        // Only these refusals name a publication.
        let (report, call) = if diagnostic == other_start {
            (with_id(&report, PUBLICATION_ID), REPEAT)
        } else if diagnostic == no_match {
            (with_id(&report, PUBLICATION_ID), known())
        } else {
            (report, REPEAT)
        };
        let error = error_of_a_repeat(report, status, call);
        // Without a live record a repeat would find out nothing.
        let archived = retention == "archive";
        let doubt = !unpublished && !archived;
        for (text, expected) in [
            ("nothing was published:", unpublished),
            (DOUBT, doubt),
            (UNKNOWN_LANDING, archived),
        ] {
            let name = format!("{outcome} {retention} {diagnostic}");
            assert_eq!(error.contains(text), expected, "{name}: {error}");
        }
    }
    let unnamed = refusal().replace("\"retention\":\"none\",", "");
    for (report, status) in [(unnamed, 4), (usage_error(), 2)] {
        let error = error_of_a_repeat(report, status, REPEAT);
        assert!(error.contains(DOUBT), "{error}");
    }
}

/// Gran does not name a finished publication in the store when it refuses an
/// ordinary call. It only leaves out the question about the status.
#[test]
fn a_refusal_beside_a_finished_publication_does_not_deny_the_landing() {
    let evidence = "\"routing_evidence\":{\"status\":200,\"token\":null,\"kind\":\"observed\"}";
    let refused = |diagnostic| {
        unlanded_report("test-volume", "refused", None, Some(diagnostic), false)
            .replace(evidence, "\"routing_evidence\":null")
    };
    for diagnostic in [
        "the newest version does not have a trusted publisher signature",
        "the server does not show the saved publication or a later version",
        "the signing key differs from the saved publication",
    ] {
        let error = error_of_a_repeat(refused(diagnostic), 4, REPEAT);
        assert!(error.contains(diagnostic), "{error}");
        assert!(
            error.ends_with(&format!(". {FINISHED_BUT_REFUSED}. {UNKNOWN_LANDING}")),
            "{error}"
        );
        assert!(
            !error.to_lowercase().contains("nothing was published"),
            "{error}"
        );
    }
    // Without the explicit null, nobody knows what the store has.
    for (null, other) in [
        ("\"routing_evidence\":null,", ""),
        (
            "\"routing_evidence\":null",
            "\"routing_evidence\":\"observed\"",
        ),
    ] {
        let report = refused("no such field").replace(null, other);
        let error = error_of_a_repeat(report, 4, REPEAT);
        assert!(error.ends_with(DOUBT), "{error}");
        assert!(!error.contains(FINISHED_BUT_REFUSED), "{error}");
    }
    // An earlier report named the publication, so this gran has lost its record.
    let error = error_of_a_repeat(refused("not known here"), 4, known());
    assert!(error.ends_with(DOUBT), "{error}");
}

fn error_of_a_repeat(report: String, status: i32, call: Call) -> String {
    let dir = Scratch::new();
    let config = authority_config(&dir.0);
    publish_with(&config, &mut Gran::new([reply(report, status)]), call).unwrap_err()
}

#[test]
fn an_archived_publication_is_only_one_of_this_run() {
    let archived = refusal()
        .replace("\"none\"", "\"archive\"")
        .replace("\"authority\"", "null");
    let named = with_id(&archived, PUBLICATION_ID);
    for (name, report, status, call, unknown) in [
        ("not named", archived.clone(), 4, REPEAT, true),
        ("the known one", named.clone(), 4, known(), true),
        ("not named, but known", archived, 4, known(), false),
        ("another ID", with_id(&named, OTHER_ID), 4, known(), false),
        ("another status", named.clone(), 5, known(), false),
        (
            "another outcome",
            named.replace("refused", "unresolved"),
            4,
            known(),
            false,
        ),
        (
            "another volume",
            named.replace("test-volume", "other"),
            4,
            known(),
            false,
        ),
        (
            "another schema",
            named.replace("version\":1", "version\":2"),
            4,
            known(),
            false,
        ),
    ] {
        let error = error_of_a_repeat(report, status, call);
        for (text, expected) in [(UNKNOWN_LANDING, unknown), (DOUBT, !unknown)] {
            assert_eq!(error.contains(text), expected, "{name}: {error}");
        }
    }
}

#[test]
fn a_known_publication_is_named_in_the_only_call() {
    let known = known();
    for (answer, status) in [(landed(), 0), (asks_for_recovery(), 5)] {
        let dir = Scratch::new();
        let config = authority_config(&dir.0);
        let mut gran = Gran::new([reply(answer, status)]);
        assert_eq!(publish_with(&config, &mut gran, known).is_ok(), status == 0);
        let [call] = gran.calls.try_into().unwrap();
        assert!(
            call.ends_with(
                &["--expect-root", ROOT, "--recover", PUBLICATION_ID].map(OsString::from)
            )
        );
    }
}

#[test]
fn a_lost_gran_may_have_published_and_one_that_never_started_did_not() {
    let lost = || StreamError::Lost(io::Error::other("lost pipe"));
    let not_started = || StreamError::NotStarted(io::Error::other("no such file"));
    let doubt = format!("run gran publish: lost pipe. {DOUBT}");
    for (reply, call, expected) in [
        (failure("", lost()), Call::First, doubt.clone()),
        // The report is complete, but no exit status confirms it.
        (failure(landed(), lost()), Call::First, doubt.clone()),
        (failure(refusal(), lost()), Call::First, doubt),
        (
            failure("", not_started()),
            Call::First,
            "run gran publish: no such file".into(),
        ),
        (
            failure("", not_started()),
            REPEAT,
            format!("run gran publish: no such file. {DOUBT}"),
        ),
    ] {
        let dir = Scratch::new();
        let config = authority_config(&dir.0);
        assert_eq!(
            publish_with(&config, &mut Gran::new([reply]), call),
            Err(expected)
        );
    }
    let dir = Scratch::new();
    let mut gran = Gran::new([failure(landed(), lost())]);
    assert_eq!(
        publish_with(&config(&dir.0), &mut gran, Call::First),
        Err(format!("run gran publish: lost pipe. {UNKNOWN_LANDING}"))
    );
}

#[test]
fn the_publication_of_a_report_is_known_also_without_an_exit_status() {
    let lost = StreamError::Lost(io::Error::other("lost pipe"));
    for (reply, known) in [
        (failure(landed(), lost), true),
        (reply(unresolved(PUBLICATION_ID), 5), true),
        (
            reply(
                unresolved(PUBLICATION_ID).replace("test-volume", "other"),
                5,
            ),
            false,
        ),
        (
            reply(
                unresolved(PUBLICATION_ID).replace("version\":1", "version\":2"),
                5,
            ),
            false,
        ),
        (reply(refusal(), 4), false),
        (reply(with_id(&refusal(), PUBLICATION_ID), 4), true),
        // Gran refused before it chose a route: the record is of another start.
        (
            reply(
                with_id(&refusal(), PUBLICATION_ID).replace("\"authority\"", "null"),
                4,
            ),
            false,
        ),
    ] {
        let dir = Scratch::new();
        let config = authority_config(&dir.0);
        new_release(&config.release_dir, &closure());
        let mut gran = Gran::new([reply]);
        let mut publisher = GranPublisher::new(&mut gran, &config);
        publisher.publish(&closure(), Call::First).unwrap_err();
        assert_eq!(
            publisher.publication_id(),
            parse_hex(PUBLICATION_ID).ok().filter(|_| known)
        );
    }
}

const RESTART_PROBE: &str = "nix_release::gran_publish::tests::print_restart_advice";
const RESTART_CASE: &str = "GRANARY_TEST_RESTART_CASE";
const RESTART_WORDS: &str = "This release does not start from the newest version. Start again \
                            the same way as this run, with --replace and a new --output-dir";
const RESTART_COMMAND: &str = "This release does not start from the newest version. Start again \
                              with this command, which replaces the version that is the newest \
                              one then:\n  ";

/// Returns the complete advice from a probe with a shell-selected invocation.
fn restart_advice(dir: &Path, path: &std::ffi::OsStr, launch: &str, case: &str) -> String {
    let output = Command::new("/bin/bash")
        .current_dir(dir)
        .env_remove("BASH_ENV")
        .env("PATH", path)
        .env(RESTART_CASE, case)
        .args(["-c", launch, "/bin/bash"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", RESTART_PROBE, "--ignored", "--nocapture"])
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{launch}: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let (_, advice) = stdout.split_once("restart advice:\n").unwrap();
    let (advice, _) = advice.split_once("\nend restart advice").unwrap();
    advice.to_owned()
}

/// Runs the suggested line from outside the folder that the wrapper chose.
#[test]
fn a_restart_from_another_folder_reaches_the_same_relative_file() {
    let dir = Scratch::new();
    let run = dir.0.join("release's files");
    for (folder, contents) in [(&dir.0, "outside"), (&run, "from the release folder")] {
        fs::create_dir_all(folder.join("keys")).unwrap();
        fs::write(folder.join("keys/publisher"), contents).unwrap();
    }
    let advice = restart_advice(
        &dir.0,
        dir.0.as_os_str(),
        r#"cd "release's files" && exec "$@""#,
        "relative",
    );
    let command = advice.strip_prefix(RESTART_COMMAND).unwrap();
    let output = Command::new("/bin/sh")
        .current_dir(&dir.0)
        .env("PATH", &dir.0)
        .env(RESTART_CASE, "read")
        .args(["-c", command])
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success() && stdout.contains("seed: from the release folder"),
        "{command}\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Checks that an executable followed by a slash and a dot is not runnable.
#[test]
fn a_launch_name_ending_in_slash_dot_gives_words_only() {
    let dir = Scratch::new();
    let advice = restart_advice(&dir.0, dir.0.as_os_str(), r#"exec -a "$1/." "$@""#, "");
    assert_eq!(advice, RESTART_WORDS);
}

/// Checks that a path that stops being executable gives words only.
#[test]
fn a_launch_path_that_stops_being_executable_gives_words_only() {
    let dir = Scratch::new();
    let exe = std::env::current_exe().unwrap();
    let copy = dir.0.join("release-copy");
    for case in ["removed", "nonexecutable"] {
        fs::copy(&exe, &copy).unwrap();
        let advice = restart_advice(
            &dir.0,
            dir.0.as_os_str(),
            r#"shift; exec ./release-copy "$@""#,
            case,
        );
        assert_eq!(advice, RESTART_WORDS, "{case}");
    }
}

/// Checks which other launch names can be used to run the printed command.
#[test]
fn restart_command_uses_only_a_verified_absolute_invocation() {
    let dir = Scratch::new();
    let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
    std::os::unix::fs::symlink(&exe, dir.0.join("test")).unwrap();
    for launch in [
        r#"exec -a 'release launcher label' "$@""#,
        r#"exec -a "$0" "$@""#,
    ] {
        let advice = restart_advice(&dir.0, dir.0.as_os_str(), launch, "");
        assert_eq!(advice, RESTART_WORDS, "{launch}");
    }
    let shown = |launch| {
        let advice = restart_advice(&dir.0, dir.0.as_os_str(), launch, "");
        let command = advice.strip_prefix(RESTART_COMMAND).unwrap();
        let (change_dir, words) = command.split_once(" && ").unwrap();
        assert!(change_dir.starts_with("cd "), "{command}");
        let output = Command::new("/bin/sh")
            .env("PATH", "")
            .args([
                "-c",
                &format!("{change_dir} && set -- {words} && printf '%s' \"$1\""),
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{command}: {output:?}");
        assert_eq!(
            output.stdout,
            exe.as_os_str().as_encoded_bytes(),
            "{command}"
        );
    };
    shown(r#"exec -a test "$@""#);
    #[cfg(target_os = "linux")]
    shown(r#"exec -a /proc/self/exe "$@""#);
}

/// Checks that the first executable on PATH controls lookup of a bare name.
#[test]
fn an_earlier_executable_on_path_gives_words_only() {
    let dir = Scratch::new();
    let earlier = dir.0.join("earlier");
    fs::create_dir(&earlier).unwrap();
    std::os::unix::fs::symlink("/bin/sh", earlier.join("test")).unwrap();
    std::os::unix::fs::symlink(std::env::current_exe().unwrap(), dir.0.join("test")).unwrap();
    let path = std::env::join_paths([&earlier, &dir.0]).unwrap();
    let advice = restart_advice(&dir.0, &path, r#"exec -a test "$@""#, "");
    assert_eq!(advice, RESTART_WORDS);
}

/// Checks that an argument spanning terminal lines suppresses a runnable command.
#[test]
fn an_unprintable_restart_argument_gives_words_only() {
    let dir = Scratch::new();
    let advice = restart_advice(&dir.0, dir.0.as_os_str(), r#"exec "$@""#, "unprintable");
    assert_eq!(advice, RESTART_WORDS);
}

/// Tests stale-base advice in the process with the selected invocation.
#[test]
#[ignore = "invoked by the restart advice tests"]
fn print_restart_advice() {
    let Ok(case) = std::env::var(RESTART_CASE) else {
        return;
    };
    if case == "read" {
        let seed = std::env::args_os()
            .skip_while(|arg| arg != "--")
            .nth(1)
            .unwrap();
        println!("seed: {}", fs::read_to_string(seed).unwrap());
        return;
    }
    let cwd = std::env::current_dir().unwrap();
    if matches!(case.as_str(), "removed" | "nonexecutable") {
        let copy = cwd.join("release-copy");
        assert_eq!(
            std::env::current_exe().unwrap().canonicalize().unwrap(),
            copy
        );
        if case == "removed" {
            fs::remove_file(copy).unwrap();
        } else {
            let mut permissions = fs::metadata(&copy).unwrap().permissions();
            permissions.set_mode(permissions.mode() & !0o111);
            fs::set_permissions(copy, permissions).unwrap();
        }
    }
    let dir = Scratch::new();
    let mut config = authority_config(&dir.0);
    config.start_again = Some(StartAgain {
        args: match case.as_str() {
            "relative" => [
                "--exact",
                RESTART_PROBE,
                "--ignored",
                "--nocapture",
                "--",
                "keys/publisher",
            ]
            .map(OsString::from)
            .to_vec(),
            "unprintable" => vec![OsString::from("two\nlines")],
            _ => vec![],
        },
        output_dir: cwd.join("out"),
    });
    let report = Json::parse(r#"{"response":{"token":"stale-base"}}"#).unwrap();
    println!(
        "restart advice:\n{}\nend restart advice",
        next_attempt(&report, &config)
    );
}

/// Checks that the command names an available output directory.
#[test]
fn a_shown_command_needs_an_available_output_directory() {
    let dir = Scratch::new();
    for number in 2..100 {
        fs::create_dir(dir.0.join(format!("taken-{number}"))).unwrap();
    }
    // One more character is too much for a name.
    for name in ["taken", &"x".repeat(255), "missing/free"] {
        let again = StartAgain {
            args: vec![],
            output_dir: dir.0.join(name),
        };
        assert!(again.command(Path::new("/bin/release")).is_none(), "{name}");
    }
}

#[test]
fn a_shown_command_fits_on_one_line_and_quotes_its_words() {
    let shown = |word: &str| shell_command(Path::new("gran"), &[word.into()]);
    assert_eq!(shown("a b").unwrap(), "'gran' 'a b'");
    assert_eq!(shown("it's").unwrap(), r"'gran' 'it'\''s'");
    for word in ["a\nb", "a\u{2028}b", "a\u{7f}"] {
        assert_eq!(shown(word), None);
    }
}

#[test]
fn gran_gets_the_absolute_release_path() {
    let current = std::env::current_dir().unwrap();
    let dir = Scratch::new();
    let up: PathBuf = current.components().skip(1).map(|_| "..").collect();
    let relative = up.join(dir.0.canonicalize().unwrap().strip_prefix("/").unwrap());
    let config = PublishConfig {
        release_dir: relative.join("release"),
        ..authority_config(&dir.0)
    };
    assert!(config.release_dir.is_relative());
    let (result, calls) = publish_reply(&config, landed(), Some(0));
    result.unwrap();
    let release = std::path::absolute(&config.release_dir).unwrap();
    assert!(release.is_absolute());
    assert_eq!(calls[0][2], release);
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
fn an_authority_and_the_newest_version_are_refused_before_gran() {
    let dir = Scratch::new();
    let config = PublishConfig {
        replace: Replace::Newest,
        ..authority_config(&dir.0)
    };
    let mut gran = Gran::default();
    assert_eq!(
        publish_with(&config, &mut gran, Call::First).unwrap_err(),
        "a release through an authority must name the version that it replaces"
    );
    assert!(gran.calls.is_empty());
}

#[test]
fn a_release_that_changed_never_reaches_gran() {
    for call in [Call::First, REPEAT] {
        let dir = Scratch::new();
        let config = authority_config(&dir.0);
        new_release(&config.release_dir, &closure());
        fs::remove_file(config.release_dir.join(NARINFO)).unwrap();
        let mut gran = Gran::default();
        let error = publish_with(&config, &mut gran, call).unwrap_err();
        assert!(error.contains("missing file"), "{error}");
        assert_eq!(
            error.contains("An earlier call may have published this release"),
            call == REPEAT,
            "{error}"
        );
        assert!(gran.calls.is_empty());
    }
}

#[test]
fn missing_and_nonregular_seeds_never_reach_gran() {
    let dir = Scratch::new();
    let mut config = config(&dir.0);
    let symlink = dir.0.join("linked-seed");
    std::os::unix::fs::symlink(&config.key_seed, &symlink).unwrap();
    for seed in [dir.0.join("missing-seed"), dir.0.clone(), symlink] {
        config.key_seed = seed;
        let mut gran = Gran::default();
        let error = publish_with(&config, &mut gran, Call::First).unwrap_err();
        assert!(
            error.contains("--key-seed must name an existing regular file"),
            "{error}"
        );
        assert!(gran.calls.is_empty());
    }
}

#[test]
fn oversized_publish_report_is_streamed_and_refused() {
    let dir = Scratch::new();
    let config = config(&dir.0);
    new_release(&config.release_dir, &closure());
    let mut stdout = report("landed").into_bytes();
    stdout.resize(2 << 20, b' ');
    let mut gran = Gran::new([reply(stdout, 7)]);
    let mut publisher = GranPublisher::new(&mut gran, &config);
    let error = publisher.publish(&closure(), Call::First).unwrap_err();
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
        let mut gran = Gran::new([reply(text, 0)]);
        let error = publish_with(&config, &mut gran, Call::First).unwrap_err();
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
        let result = parse_report(&stdout, Some(7), &stderr, &config, Call::First).unwrap_err();
        assert!(
            result.ends_with(&format!(" (exit 7: {kept}). {UNKNOWN_LANDING}")),
            "{result}"
        );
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
        let error = parse_report(report, Some(0), b"", &config, Call::First).unwrap_err();
        assert!(
            error.starts_with("gran publish: publication landing not confirmed"),
            "{error}"
        );
        assert!(error.ends_with(UNKNOWN_LANDING), "{error}");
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

/// Makes the checked binary cache of `plan` in the new directory `dir`.
fn new_release(dir: &Path, plan: &ClosurePlan) {
    fs::create_dir(dir).unwrap();
    checked_release(dir, plan);
}

#[track_caller]
pub(super) fn checked_release(dir: &Path, plan: &ClosurePlan) -> ReleaseReport {
    write_release(dir, plan);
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
