// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::fmt::Write as _;
use std::future::{pending, ready};
use std::pin::{Pin, pin};
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Waker};

use granary_core::sheaf::Timestamp;
use hyper::{body::Bytes, http::Extensions};
use object_store::client::{HttpError, HttpRequest, HttpResponse, HttpService};
use object_store::{ListResult, ObjectStoreExt};

use super::*;

struct Fixed;
impl Clock for Fixed {
    fn now(&self) -> Timestamp {
        Timestamp { secs: 1, nanos: 0 }
    }
}

/// An absent backend produces neither read nor listing observations.
#[tokio::test]
async fn unavailable_validator_records_no_storage_calls() {
    use crate::metrics::MetricsMode;
    use crate::metrics::tests::{assert_storage, new_metrics};

    let metrics = Arc::new(new_metrics(MetricsMode::Authority));
    let source = Admission::unavailable().with_metrics(metrics.clone());
    let volume = VolumeName::new("vol-a".to_owned()).unwrap();
    let mut attempt = source.validator.preflight(Arc::new(Fixed));
    assert!(matches!(
        source.read(ValidationObject::Root(&volume, 1), 64).await,
        Err(ValidationReadError::Unavailable)
    ));
    assert_eq!(
        max_seq(&source, &mut attempt, &volume, None).await,
        Err(ValidationError::Unavailable)
    );
    assert_storage(&metrics, &[]);
}

#[tokio::test]
async fn a_partial_listing_never_supplies_a_maximum() {
    for (reads, intake) in [(1, false), (2, false), (1, true)] {
        let validator = PublicationValidator::new(
            ValidationLimits {
                reads,
                ..ValidationLimits::default()
            },
            1,
        );
        let mut attempt = if intake {
            validator.begin_intake(Arc::new(Fixed)).await.unwrap()
        } else {
            validator.begin(Arc::new(Fixed)).await.unwrap()
        };
        let prefix = Path::from("root/vol-a");
        let store = InMemory::new();
        let key = Path::from("source");
        store.put(&key, "fixture".into()).await.unwrap();
        let template = store.head(&key).await.unwrap();
        let mut calls = 0;
        let listed = scan_pages(
            &mut attempt,
            &prefix,
            Some(1),
            Some(format!("{prefix}/{:020}", 1)),
            |opts| {
                calls += 1;
                assert_eq!(
                    opts.page_token.as_deref(),
                    if calls == 1 { None } else { Some("next") }
                );
                assert_eq!(opts.max_keys, Some(1_000));
                let seq = calls + 1;
                let mut extensions = Extensions::new();
                extensions.insert(PageSize(128));
                ready(Ok(PaginatedListResult {
                    result: ListResult {
                        common_prefixes: vec![],
                        objects: vec![ObjectMeta {
                            location: Path::from(format!("{prefix}/{seq:020}")),
                            ..template.clone()
                        }],
                        extensions,
                    },
                    page_token: (calls == 1).then(|| "next".to_owned()),
                }))
            },
        )
        .await;
        if reads == 1 && !intake {
            assert_eq!(calls, 1);
            assert_eq!(listed, Err(ValidationError::WorkLimit));
        } else {
            assert_eq!(calls, 2);
            assert_eq!(listed, Ok(Some(3)));
        }
    }
}

/// Builds an S3 root-listing page for the synthetic HTTP connector.
pub(in crate::authority) fn root_list_page(
    volume: &VolumeName,
    sequences: impl IntoIterator<Item = u64>,
    truncated: bool,
) -> Bytes {
    let mut xml = String::from("<ListBucketResult>");
    if truncated {
        xml.push_str(
            "<IsTruncated>true</IsTruncated><NextContinuationToken>next</NextContinuationToken>",
        );
    } else {
        xml.push_str("<IsTruncated>false</IsTruncated>");
    }
    for seq in sequences {
        write!(
            xml,
            "<Contents><Key>root/{volume}/{seq:020}</Key>\
             <LastModified>2026-01-01T00:00:00Z</LastModified><ETag>fixture</ETag>\
             <Size>128</Size></Contents>",
            volume = volume.as_str(),
        )
        .unwrap();
    }
    xml.push_str("</ListBucketResult>");
    Bytes::from(xml)
}

#[derive(Debug, Default, Clone)]
struct S3Page {
    continued: Arc<AtomicUsize>,
    reads: Arc<AtomicUsize>,
    last_page: Option<Bytes>,
}

impl HttpService for S3Page {
    /// Serves the first page and either serves or stalls the continuation.
    /// Direct root reads always stall.
    fn call<'a, 'future>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = std::result::Result<HttpResponse, HttpError>> + Send + 'future>>
    where
        'a: 'future,
        Self: 'future,
    {
        if request.uri().path() == "/root/vol-a/00000000000000000001" {
            self.reads.fetch_add(1, Ordering::Relaxed);
            return Box::pin(pending());
        }
        assert!(request.extensions().get::<PageCap>().is_some());
        let query = request.uri().query().unwrap();
        assert!(query.contains("max-keys=1000"));
        let xml = if query.contains("continuation-token=next") {
            self.continued.fetch_add(1, Ordering::Relaxed);
            let Some(page) = self.last_page.clone() else {
                return Box::pin(pending());
            };
            page
        } else {
            root_list_page(&VolumeName::new("vol-a".to_owned()).unwrap(), [], true)
        };
        Box::pin(ready(Ok(HttpResponse::new(xml.into()))))
    }
}

/// Counts each bounded S3 scan once, including a scan with a root on page two.
#[tokio::test]
async fn s3_pages_pass_through_the_bounded_connector() {
    use crate::metrics::MetricsMode;
    use crate::metrics::tests::{assert_storage, new_metrics};

    let volume = VolumeName::new("vol-a".to_owned()).unwrap();
    let empty = root_list_page(&volume, [], false);
    let listed = root_list_page(&volume, [7], false);
    for log in ["off", "info"] {
        let _default = crate::metrics::tests::set_log_filter(log);
        let metrics = Arc::new(new_metrics(MetricsMode::Authority));
        for (bytes, page, expected, continued) in [
            (16, empty.clone(), Err(ValidationError::WorkLimit), 0),
            (512, empty.clone(), Ok(None), 1),
            (512, listed.clone(), Ok(Some(7)), 1),
        ] {
            let wire = S3Page {
                last_page: Some(page),
                ..S3Page::default()
            };
            let admission = s3_fixture(wire.clone())
                .with_metrics(metrics.clone())
                .with_limits(
                    ValidationLimits {
                        bytes,
                        ..ValidationLimits::default()
                    },
                    1,
                );
            let mut attempt = admission.preflight(Arc::new(Fixed)).unwrap().unwrap();
            assert_eq!(
                max_seq(&admission, &mut attempt, &volume, None).await,
                expected
            );
            assert_eq!(wire.continued.load(Ordering::Relaxed), continued);
        }
        assert_storage(
            &metrics,
            &[
                (StorageOperation::MaxSeq, StorageResult::Error, 1),
                (StorageOperation::MaxSeq, StorageResult::Missing, 1),
                (StorageOperation::MaxSeq, StorageResult::Ok, 1),
            ],
        );
    }
}

/// Counts a dropped direct read and a dropped paginated scan after each reaches S3.
#[tokio::test]
async fn storage_metrics_record_cancelled_validator_calls() {
    use crate::metrics::MetricsMode;
    use crate::metrics::tests::{assert_storage, new_metrics};

    for log in ["off", "info"] {
        let _default = crate::metrics::tests::set_log_filter(log);
        let metrics = Arc::new(new_metrics(MetricsMode::Authority));
        let wire = S3Page::default();
        let source = s3_fixture(wire.clone()).with_metrics(metrics.clone());
        let volume = VolumeName::new("vol-a".to_owned()).unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        {
            let mut read = pin!(source.read(ValidationObject::Root(&volume, 1), 64));
            assert!(read.as_mut().poll(&mut cx).is_pending());
            assert_eq!(wire.reads.load(Ordering::Relaxed), 1);
        }
        let mut attempt = source.preflight(Arc::new(Fixed)).unwrap().unwrap();
        {
            let mut scan = pin!(max_seq(&source, &mut attempt, &volume, None));
            assert!(scan.as_mut().poll(&mut cx).is_pending());
            assert_eq!(wire.continued.load(Ordering::Relaxed), 1);
        }
        assert_storage(
            &metrics,
            &[
                (StorageOperation::GetRoot, StorageResult::Cancelled, 1),
                (StorageOperation::MaxSeq, StorageResult::Cancelled, 1),
            ],
        );
    }
}

/// Counts direct validator reads under the logical key operation.
#[tokio::test]
async fn storage_metrics_record_validator_reads() {
    use crate::metrics::MetricsMode;
    use crate::metrics::tests::{assert_storage, new_metrics};
    use StorageOperation::*;
    use StorageResult::{Error, Missing};
    use granary_core::hash::GrainId;
    use granary_core::rootstore::RootStore;

    for log in ["off", "info"] {
        let _default = crate::metrics::tests::set_log_filter(log);
        let metrics = Arc::new(new_metrics(MetricsMode::Authority));
        let store = Arc::new(InMemory::new());
        let origin = GranaryStore::new(store.clone());
        let volume = VolumeName::new("vol-a".to_owned()).unwrap();
        let bytes = b"fixture";
        let id = GrainId::of(bytes);
        origin.put_bin(id.digest(), bytes.to_vec()).await.unwrap();
        origin
            .put_meta(volume.as_str(), &id, bytes.to_vec())
            .await
            .unwrap();
        origin
            .put_root(volume.as_str(), 1, bytes.to_vec())
            .await
            .unwrap();
        let source = Admission::memory(store).with_metrics(metrics.clone());
        assert_eq!(
            source
                .read(ValidationObject::Bin(*id.digest()), 7)
                .await
                .unwrap(),
            bytes
        );
        assert_eq!(
            source
                .read(ValidationObject::BinRange(*id.digest(), 0, 7), 7)
                .await
                .unwrap(),
            bytes
        );
        assert_eq!(
            source
                .read(ValidationObject::Meta(&volume, id), 7)
                .await
                .unwrap(),
            bytes
        );
        assert_eq!(
            source
                .read(ValidationObject::Root(&volume, 1), 7)
                .await
                .unwrap(),
            bytes
        );
        assert!(matches!(
            source.read(ValidationObject::Root(&volume, 2), 7).await,
            Err(ValidationReadError::Missing)
        ));
        assert!(matches!(
            source.read(ValidationObject::Bin(*id.digest()), 1).await,
            Err(ValidationReadError::OverCap)
        ));
        assert!(matches!(
            source
                .read(ValidationObject::BinRange(*id.digest(), 0, 7), 1)
                .await,
            Err(ValidationReadError::OverCap)
        ));
        assert_storage(
            &metrics,
            &[
                (GetBin, StorageResult::Ok, 1),
                (GetBin, Error, 1),
                (GetBinRange, StorageResult::Ok, 1),
                (GetMeta, StorageResult::Ok, 1),
                (GetRoot, StorageResult::Ok, 1),
                (GetRoot, Missing, 1),
            ],
        );
    }
}

pub(in crate::authority) fn s3_fixture(
    service: impl object_store::client::HttpService + Clone,
) -> Admission {
    use connector::BoundedListing;
    use object_store::RetryConfig;
    use object_store::aws::AmazonS3Builder;
    use object_store::client::{HttpClient, HttpConnector, HttpService};

    #[derive(Debug, Clone)]
    struct Connector<S>(S);
    impl<S: Clone + HttpService> HttpConnector for Connector<S> {
        fn connect(&self, _: &object_store::ClientOptions) -> object_store::Result<HttpClient> {
            Ok(HttpClient::new(BoundedListing(HttpClient::new(
                self.0.clone(),
            ))))
        }
    }

    Admission::s3(
        AmazonS3Builder::new()
            .with_bucket_name("fixture")
            .with_region("us-east-1")
            .with_access_key_id("fixture")
            .with_secret_access_key("fixture")
            .with_virtual_hosted_style_request(true)
            .with_retry(RetryConfig {
                max_retries: 0,
                ..RetryConfig::default()
            })
            .with_http_connector(Connector(service))
            .build()
            .unwrap(),
    )
}
