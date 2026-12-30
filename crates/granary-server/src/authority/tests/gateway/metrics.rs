// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Drives the authority adapter with typed replies delivered by a test inbox.

use super::*;
use crate::ValidationError;
use crate::authority::{HandleInner, intent_worker::ResultValue, worker::Request};
use crate::metrics::tests::{assert_limits, new_metrics, sample, sources};
use crate::metrics::{Limit, MetricsMode};
use crate::wire::{ContentType, ErrorToken, Outcome, Status};
use tokio::sync::{Semaphore, mpsc};

/// Lets the queue time out or starts draining after the request parks.
async fn finish_queue_wait(
    fx: &Fx,
    req: hyper::Request<Full<Bytes>>,
    drain: bool,
) -> Response<ResponsePieces> {
    let mut response = std::pin::pin!(fx.send(req));
    if drain {
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(response.as_mut().poll(&mut context).is_pending());
        fx.service.draining().begin();
    }
    response.await
}

/// Checks typed authority refusals and a publication submission through the adapter.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "The table exercises each typed cause through the same authority inbox and adapter"
)]
async fn request_metrics_authority_limit_refusals() {
    use Limit::*;
    let path = format!("/volume/{}/intent", a().as_str());
    for log in ["off", "info"] {
        let _default = crate::metrics::tests::set_log_filter(log);
        for (limit, method, status, token, end) in [
            (PrincipalSubmissionRate, "POST", 429, "rate-limited", ""),
            (IntentLookupPermit, "GET", 503, "unavailable", ""),
            (IntentLookupPermit, "GET", 503, "unavailable", "drain"),
            (IntentLookupPermit, "GET", 503, "unavailable", "closed-pool"),
            (IntentReadbackPlace, "GET", 503, "unavailable", ""),
            (IntentReadbackPlace, "GET", 503, "unavailable", "drain"),
            (IntentReadbackPlace, "GET", 503, "stopped", "stopped"),
            (IntentReplyTime, "GET", 503, "unavailable", ""),
            (IntentReplyTime, "GET", 503, "unavailable", "drain"),
            (IntentReplyTime, "GET", 503, "stopped", "dropped-reply"),
            // Both rows exhaust the response budget. The empty row has no reply to charge.
            (IntentReplyTime, "GET", 503, "unavailable", "shed"),
            (IntentReplyTime, "GET", 503, "unavailable", "empty"),
            (IntentReplyTime, "POST", 503, "unavailable", ""),
            (IntentReplyTime, "POST", 503, "unavailable", "drain"),
            (IntentReplyTime, "POST", 503, "stopped", "dropped-reply"),
            (IntentReplyTime, "POST", 503, "stopped", "stopped"),
            (IntentQuota, "POST", 409, "intent-quota", ""),
            (PublishWork, "PUBLISH", 413, "publish-work-limit", ""),
            (PublishLength, "PUBLISH", 413, "publish-work-limit", ""),
            (PublishReplyTime, "PUBLISH", 503, "unavailable", ""),
            (PublishReplyTime, "PUBLISH", 503, "unavailable", "drain"),
            (PublishReplyTime, "PUBLISH", 503, "stopped", "stopped"),
        ] {
            let (fx, _driver) = Fx::new(false, &[a()], &[]).await;
            let mut fx = fx.with_dispatch_deadline(Duration::from_secs(1));
            let metrics = Arc::new(new_metrics(MetricsMode::Authority));
            let (sender, mut inbox) = mpsc::channel(1);
            let places = Arc::new(Semaphore::new(1));
            let handle = AuthorityHandle {
                inner: Arc::new(HandleInner {
                    shared: fx.handle.inner.shared.clone(),
                    ended: fx.handle.inner.ended.clone(),
                    views: fx.handle.inner.views.clone(),
                    inboxes: BTreeMap::from([(a(), sender)]),
                    readback_places: BTreeMap::from([(a(), places.clone())]),
                }),
            };
            let counters = fx.service.refusal_counters().unwrap();
            if end == "stopped" {
                handle.inner.shared.stop.request();
            }
            fx.service = fx
                .service
                .with_authority_writes(
                    fx.reader.clone(),
                    fx.controls.clone(),
                    counters,
                    &fx.config,
                    handle,
                )
                .with_metrics(metrics.clone());
            let req = if method == "PUBLISH" {
                publish(1, good_root(&a(), 1, None, 1))
            } else {
                request(method, &path, Full::default())
            };
            let _charge = matches!(end, "shed" | "empty").then(|| {
                fx.service
                    .read_budget()
                    .take(
                        crate::adapter::READ_BODY_BUDGET_BYTES,
                        crate::adapter::ReadKind::Small,
                    )
                    .unwrap()
            });
            let response = match (limit, end) {
                (_, "stopped") => fx.send(req).await,
                (PrincipalSubmissionRate, _) => {
                    for _ in 0..5 {
                        drop(fx.controls.admit(PRINCIPAL, true).unwrap());
                    }
                    fx.send(req).await
                }
                (IntentLookupPermit, _) => {
                    let pool = fx.service.read_permits_handle();
                    if end == "closed-pool" {
                        pool.close();
                        fx.send(req).await
                    } else {
                        let _held = pool
                            .try_acquire_many(pool.available_permits().try_into().unwrap())
                            .unwrap();
                        finish_queue_wait(&fx, req, end == "drain").await
                    }
                }
                (IntentReadbackPlace, _) => {
                    let _held = places.try_acquire().unwrap();
                    finish_queue_wait(&fx, req, end == "drain").await
                }
                _ => {
                    let mut response = std::pin::pin!(fx.send(req));
                    let crate::race::Raced::Second(Some(message)) =
                        crate::race::race(response.as_mut(), std::pin::pin!(inbox.recv())).await
                    else {
                        panic!("missing worker handoff for {limit:?}");
                    };
                    match (limit, message) {
                        (IntentReplyTime, Request::Intent { reply, place, .. }) => {
                            if end == "shed" {
                                reply
                                    .send((
                                        ResultValue::Answer(Outcome::intent(
                                            Status::Ok,
                                            None,
                                            ContentType::IntentReadback,
                                            vec![1],
                                        )),
                                        place,
                                    ))
                                    .unwrap();
                                let response = response.await;
                                check(&response, status, Some(token));
                                assert_limits(&metrics, &[(ReadResponseBudget, 1)]);
                                continue;
                            }
                            if end == "dropped-reply" {
                                drop(reply);
                                response.await
                            } else {
                                if end == "drain" {
                                    fx.service.draining().begin();
                                }
                                let response = response.await;
                                assert!(reply.is_closed());
                                response
                            }
                        }
                        (IntentQuota, Request::Intent { place, reply, .. }) => {
                            reply
                                .send((
                                    ResultValue::Answer(Outcome::intent_refused(
                                        Status::Conflict,
                                        ErrorToken::IntentQuota,
                                    )),
                                    place,
                                ))
                                .unwrap();
                            response.await
                        }
                        (PublishReplyTime, Request::Submit { reply, .. }) => {
                            if end == "drain" {
                                fx.service.draining().begin();
                            }
                            let response = response.await;
                            assert!(reply.is_closed());
                            response
                        }
                        (PublishWork | PublishLength, Request::Submit { reply, .. }) => {
                            let error = if limit == PublishWork {
                                ValidationError::WorkLimit
                            } else {
                                ValidationError::LengthLimit
                            };
                            reply.send(Answer::Validation(error)).unwrap();
                            response.await
                        }
                        (_, message) => {
                            panic!("unexpected worker handoff for {limit:?}: {message:?}")
                        }
                    }
                }
            };
            check(&response, status, Some(token));
            if limit == PublishWork {
                let text = metrics.snapshot(sources()).render_prometheus().unwrap();
                assert_eq!(
                    sample(&text, "publication_submissions_total{result=\"refused\"}"),
                    1
                );
            }
            if matches!(end, "" | "empty") {
                assert_limits(&metrics, &[(limit, 1)]);
            } else {
                assert_limits(&metrics, &[]);
            }
        }
    }
}
