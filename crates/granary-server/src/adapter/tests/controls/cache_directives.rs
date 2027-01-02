// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `Cache-Control` on every publish, volume status and intent response,
//! with authority routing configured and without it, beside the read
//! directives of a missing object.
//!
//! Each row names one case: the target, the phase that answered it
//! (admission before operation dispatch, the dispatched operation, or a
//! success) and the status, `Granary-Error` token and `Cache-Control`
//! value the response must carry.

use super::*;
use crate::admission::tests::req;
use crate::authority::intent::tests as fixture;
use crate::loopback::answers_on_both_legs;
use granary_core::clock::Clock;
use granary_core::rootstore::format_hint_body;
use granary_core::sheaf::Timestamp;

/// Status, `Granary-Error` and `Cache-Control`, as one comparable value.
type Answered = (u16, Option<String>, Option<String>);

fn answered(response: &Response<ResponsePieces>) -> Answered {
    (
        response.status().as_u16(),
        token(response),
        field(response, &CACHE_CONTROL),
    )
}

fn expected(status: u16, error: Option<&str>, cache: Option<&str>) -> Answered {
    (status, error.map(str::to_owned), cache.map(str::to_owned))
}

/// The cases a test sent, each beside what it answered and what it must
/// answer. Compared whole, so a failure lists every case at once.
#[derive(Default)]
struct Table {
    observed: Vec<(String, Answered)>,
    wanted: Vec<(String, Answered)>,
}

impl Table {
    /// Send one case and record its status, token and directive.
    async fn row<R, B>(
        &mut self,
        service: &GrainService<R>,
        case: &str,
        request: Request<B>,
        want: (u16, Option<&str>, Option<&str>),
    ) where
        R: RootStore + BinStore,
        B: Body<Data = Bytes> + Unpin,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let response = through(service, request).await;
        self.observed.push((case.to_owned(), answered(&response)));
        self.wanted
            .push((case.to_owned(), expected(want.0, want.1, want.2)));
    }

    fn check(self) {
        assert!(
            !self.wanted.is_empty(),
            "a table with no cases checks nothing"
        );
        assert_eq!(self.observed, self.wanted);
    }
}

fn with_epoch<B>(mut request: Request<B>, epoch_hex: &str) -> Request<B> {
    request
        .headers_mut()
        .insert("granary-operation", HeaderValue::from_static("01"));
    request
        .headers_mut()
        .insert("granary-epoch", HeaderValue::from_str(epoch_hex).unwrap());
    request
}

/// The authority venue's served volume, under the adapter's empty base.
fn target(suffix: &str) -> String {
    format!("/volume/{}/{suffix}", fixture::volume().as_str())
}

/// The services that answer with authority routing disabled: the default
/// read-write service and the read-only one.
fn unconfigured() -> [(&'static str, GrainService<FakeSeam>); 2] {
    let service = || GrainService::new(Arc::new(FakeSeam::default()), "", TEST_WORKER_THREADS);
    [
        ("read-write", service()),
        ("read-only", service().with_read_only()),
    ]
}

/// Moves the clock ten seconds. Each row in the `configured_*` tables
/// calls this first, which refills the default burst of five submissions
/// per principal, so no row is refused for its rate.
fn refill(clock: &TestClock, step: &mut i128) {
    *step += 1;
    clock.set_secs(*step * 10);
}

#[test]
fn refill_steps_the_clock_by_ten_seconds() {
    let clock = TestClock::default();
    let mut step = 0;
    for secs in [10, 20] {
        refill(&clock, &mut step);
        assert_eq!(clock.now(), Timestamp { secs, nanos: 0 });
    }
}

#[tokio::test]
async fn configured_admission_refusals_are_no_store() {
    let venue = AuthorityVenue::new("cache-admission").await;
    let service = &venue.fx.service;
    let mut step = 0;
    let anonymous = |method, suffix: &str| request(method, &target(suffix), None, empty());
    let rows = [
        (
            "publish: anonymous POST",
            anonymous(Method::POST, "publish"),
            (403, Some("no-principal"), Some("no-store")),
        ),
        (
            "publish: GET",
            request(Method::GET, &target("publish"), Some(DA), empty()),
            (405, Some("method-not-allowed"), Some("no-store")),
        ),
        (
            "status: POST",
            request(Method::POST, &target("status"), Some(DA), empty()),
            (405, Some("method-not-allowed"), Some("no-store")),
        ),
        (
            "intent: anonymous GET",
            anonymous(Method::GET, "intent"),
            (403, Some("no-principal"), Some("no-store")),
        ),
        (
            "intent: anonymous POST",
            anonymous(Method::POST, "intent"),
            (403, Some("no-principal"), Some("no-store")),
        ),
        (
            "intent release: anonymous POST",
            anonymous(Method::POST, "intent/release"),
            (403, Some("no-principal"), Some("no-store")),
        ),
        (
            "intent release: GET",
            request(Method::GET, &target("intent/release"), Some(DA), empty()),
            (405, Some("method-not-allowed"), Some("no-store")),
        ),
        (
            "intent ownership: anonymous POST",
            anonymous(Method::POST, "intent/ownership"),
            (403, Some("no-principal"), Some("no-store")),
        ),
        (
            "intent ownership: GET",
            request(Method::GET, &target("intent/ownership"), Some(DA), empty()),
            (405, Some("method-not-allowed"), Some("no-store")),
        ),
        (
            "publish: no epoch or operation header",
            request(Method::POST, &target("publish"), Some(DA), empty()),
            (400, Some("bad-request"), Some("no-store")),
        ),
    ];
    let mut table = Table::default();
    for (case, request, want) in rows {
        refill(&venue.fx.clock, &mut step);
        table.row(service, case, request, want).await;
    }
    refill(&venue.fx.clock, &mut step);
    let mut conditional = request(Method::GET, &target("status"), Some(DA), empty());
    conditional
        .headers_mut()
        .insert("if-match", HeaderValue::from_static("*"));
    table
        .row(
            service,
            "status: conditional GET",
            conditional,
            (400, Some("bad-request"), Some("no-store")),
        )
        .await;
    refill(&venue.fx.clock, &mut step);
    table
        .row(
            service,
            "publish: declared length over the cap",
            with_epoch(
                request(
                    Method::POST,
                    &target("publish"),
                    Some(DA),
                    NeverPolled(Some(ROOT_MAX_BYTES + 1)),
                ),
                &venue.epoch_hex,
            ),
            (413, Some("too-large"), Some("no-store")),
        )
        .await;
    venue.stop().await;
    table.check();
}

#[tokio::test]
async fn configured_dispatched_refusals_are_no_store() {
    let venue = AuthorityVenue::new("cache-dispatched").await;
    let service = &venue.fx.service;
    let mut step = 0;
    let owned = fixture::owned(1);
    let rows = [
        (
            "publish: epoch mismatch",
            with_epoch(
                request(
                    Method::POST,
                    &target("publish"),
                    Some(DA),
                    body(fixture::root(1, &fixture::volume())),
                ),
                &"ff".repeat(16),
            ),
            (409, Some("epoch-mismatch"), Some("no-store")),
        ),
        (
            "status: unknown volume",
            request(Method::GET, "/volume/elsewhere/status", Some(DA), empty()),
            (404, Some("unknown-volume"), Some("no-store")),
        ),
        (
            "intent: readback of an unknown volume",
            request(Method::GET, "/volume/elsewhere/intent", Some(DA), empty()),
            (404, Some("unknown-volume"), Some("no-store")),
        ),
        (
            "intent: register without ownership",
            request(
                Method::POST,
                &target("intent"),
                Some(DA),
                body(fixture::register(&owned, 1, 1, 3)),
            ),
            (409, Some("intent-absent"), Some("no-store")),
        ),
        (
            "intent release: no row",
            request(
                Method::POST,
                &target("intent/release"),
                Some(DA),
                body(fixture::release(&owned, 1, 1)),
            ),
            (409, Some("intent-absent"), Some("no-store")),
        ),
        (
            "intent ownership: malformed body",
            request(
                Method::POST,
                &target("intent/ownership"),
                Some(DA),
                body(b"bad".to_vec()),
            ),
            (400, Some("bad-request"), Some("no-store")),
        ),
    ];
    let mut table = Table::default();
    for (case, request, want) in rows {
        refill(&venue.fx.clock, &mut step);
        table.row(service, case, request, want).await;
    }
    venue.stop().await;
    table.check();
}

#[tokio::test]
async fn configured_successes_are_no_store() {
    let venue = AuthorityVenue::new("cache-success").await;
    let service = &venue.fx.service;
    let mut step = 0;
    let owned = fixture::owned(1);
    let register = fixture::register(&owned, 1, 1, 3);
    let live = crate::authority::intent::transition(
        Some(&owned),
        crate::authority::IntentOperation::Register,
        &register,
        &fixture::volume(),
        &fixture::keys(),
        fixture::now(),
    )
    .next
    .unwrap();
    let rows = [
        (
            "publish: accepted",
            with_epoch(
                request(
                    Method::POST,
                    &target("publish"),
                    Some(DA),
                    body(fixture::root(1, &fixture::volume())),
                ),
                &venue.epoch_hex,
            ),
            (202, None, Some("no-store")),
        ),
        (
            "status: served",
            request(Method::GET, &target("status"), Some(DA), empty()),
            (200, None, Some("no-store")),
        ),
        (
            "intent ownership: acquired",
            request(
                Method::POST,
                &target("intent/ownership"),
                Some(DA),
                body(fixture::acquire(1, 2, 0)),
            ),
            (200, None, Some("no-store")),
        ),
        (
            "intent: registered",
            request(Method::POST, &target("intent"), Some(DA), body(register)),
            (200, None, Some("no-store")),
        ),
        (
            "intent: readback",
            request(Method::GET, &target("intent"), Some(DA), empty()),
            (200, None, Some("no-store")),
        ),
        (
            "intent release: released",
            request(
                Method::POST,
                &target("intent/release"),
                Some(DA),
                body(fixture::release(&live, 1, 1)),
            ),
            (200, None, Some("no-store")),
        ),
    ];
    let mut table = Table::default();
    for (case, request, want) in rows {
        refill(&venue.fx.clock, &mut step);
        table.row(service, case, request, want).await;
    }
    venue.stop().await;
    table.check();
}

/// A served status keeps its `no-store` over a real connection, on both
/// ALPN legs.
#[tokio::test]
async fn configured_status_success_is_no_store_on_both_legs() {
    let venue = AuthorityVenue::new("cache-loopback").await;
    let service = venue.fx.service.clone();
    let store = Arc::clone(&service.store);
    let answers = answers_on_both_legs(store, service, "GET", &target("status")).await;
    venue.stop().await;
    for (leg, answer) in ["h1", "h2"].into_iter().zip(answers) {
        let (status, error, _, cache, ..) = answer;
        assert_eq!(
            (status, error, cache),
            expected(200, None, Some("no-store")),
            "{leg}"
        );
    }
}

/// Without authority routing the gate answers every authority target
/// `404` + `unknown-target` before any operation exists. The refusal is
/// still `no-store`: an intermediary that kept it could go on answering
/// `unknown-target` after the operator enables the authority.
#[tokio::test]
async fn unconfigured_authority_targets_are_no_store() {
    let rows = [
        (Method::POST, "publish"),
        (Method::GET, "publish"),
        (Method::GET, "status"),
        (Method::GET, "intent"),
        (Method::POST, "intent"),
        (Method::POST, "intent/release"),
        (Method::POST, "intent/ownership"),
    ];
    let mut table = Table::default();
    for (mode, service) in unconfigured() {
        for (method, suffix) in &rows {
            table
                .row(
                    &service,
                    &format!("{mode}: {method} {suffix}"),
                    request(method.clone(), &target(suffix), Some(DA), empty()),
                    (404, Some("unknown-target"), Some("no-store")),
                )
                .await;
        }
    }
    table.check();
}

/// A cache never answers from an old miss of an object that a later
/// publish can create, whichever way the authority is configured: an
/// empty `max-seq` and a missing root are `no-store`, and a missing hint
/// is `no-cache`.
#[tokio::test]
async fn read_misses_keep_their_directives() {
    async fn reads(table: &mut Table, service: &GrainService<FakeSeam>, mode: &str) {
        table
            .row(
                service,
                &format!("{mode}: max-seq of a volume without roots"),
                request(Method::GET, &target("max-seq"), None, empty()),
                (404, Some("not-found"), Some("no-store")),
            )
            .await;
        table
            .row(
                service,
                &format!("{mode}: missing hint"),
                request(Method::GET, &target("hint"), None, empty()),
                (404, Some("not-found"), Some("no-cache")),
            )
            .await;
        table
            .row(
                service,
                &format!("{mode}: missing root"),
                request(
                    Method::GET,
                    &target(&format!("root/{}", format_hint_body(2))),
                    None,
                    empty(),
                ),
                (404, Some("not-found"), Some("no-store")),
            )
            .await;
    }
    let mut table = Table::default();
    for (mode, service) in unconfigured() {
        reads(&mut table, &service, mode).await;
    }
    let venue = AuthorityVenue::new("cache-reads").await;
    reads(&mut table, &venue.fx.service, "authority").await;
    venue.stop().await;
    table.check();
}

/// The store-only door renders the wire contract with no adapter in
/// front of it: `crate::admit` refuses every authority target as
/// `unknown-target`, and `crate::dispatch` answers an authority operation
/// the same way. Both carry `no-store` on the `Outcome` itself.
#[tokio::test]
async fn store_only_door_refusals_are_no_store() {
    fn outcome_answered(outcome: &Outcome) -> Answered {
        (
            outcome.status().as_u16(),
            outcome.error().map(|token| token.as_str().to_owned()),
            outcome
                .cache_control()
                .map(|directive| directive.as_str().to_owned()),
        )
    }
    let store = FakeSeam::default();
    let unknown = expected(404, Some("unknown-target"), Some("no-store"));
    let mut observed = Vec::new();
    let mut wanted = Vec::new();
    for (method, suffix) in [
        ("POST", "publish"),
        ("GET", "status"),
        ("GET", "intent"),
        ("POST", "intent"),
        ("POST", "intent/release"),
        ("POST", "intent/ownership"),
    ] {
        let path = target(suffix);
        let head = req(method, &path);
        let refused = match admit(&head) {
            Ok(admitted) => panic!(
                "admit: {method} {suffix} admitted {:?}",
                admitted.operation()
            ),
            Err(refusal) => refusal.into_outcome(),
        };
        observed.push((
            format!("admit: {method} {suffix}"),
            outcome_answered(&refused),
        ));
        wanted.push((format!("admit: {method} {suffix}"), unknown.clone()));

        let Ok(admitted) = crate::admission::admit_service(
            &head,
            None,
            crate::admission::AdmissionMode::Authority,
        ) else {
            panic!("admit_service: {method} {suffix} refused in authority mode");
        };
        let dispatched =
            crate::handlers::dispatch(&store, admitted, Vec::new(), VerifyPolicy::seam_only())
                .await;
        observed.push((
            format!("dispatch: {method} {suffix}"),
            outcome_answered(&dispatched),
        ));
        wanted.push((format!("dispatch: {method} {suffix}"), unknown.clone()));
    }
    assert_eq!(observed, wanted);
}
