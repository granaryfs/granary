// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Translates native simulator replies at the numbered probe's store boundary.

use std::fmt;

use futures_util::future::BoxFuture;
use futures_util::stream::{self, BoxStream, StreamExt};
use granary_store::backend::CreateOutcome;
use granary_store::testkit::numbered::NumberedClient;
use object_store::list::{PaginatedListOptions, PaginatedListResult, PaginatedListStore};
use object_store::path::Path;
use object_store::{
    Attributes, CopyOptions, Error, Extensions, GetOptions, GetResult, GetResultPayload,
    ListResult, MultipartUpload, ObjectMeta, ObjectStore, PutMultipartOptions, PutOptions,
    PutPayload, PutResult, Result, UpdateVersion,
};

use super::super::super::{NamedCreate, NamedRevision, RootStoreError, SimStore};
use crate::sched::yield_once;

/// One probe handle backed by one simulated node and its fault schedule.
#[derive(Debug)]
pub(super) struct Client {
    pub(super) store: SimStore,
    /// Adds an admission yield for this key so the peer can reach the store first.
    pub(super) delay_create: Option<Path>,
}

impl fmt::Display for Client {
    /// Names the simulated handle in store diagnostics.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("simulated numbered store")
    }
}

/// Encodes the simulator's world-local revision as the adapter's version field.
fn version(revision: NamedRevision) -> String {
    revision.number().to_string()
}

/// Carries a simulator failure without claiming whether the operation executed.
fn store_error(source: RootStoreError) -> Error {
    Error::Generic {
        store: "numbered simulation",
        source: Box::new(source),
    }
}

/// Builds metadata from the name, size and revision returned by the simulator.
fn metadata(location: Path, size: usize, revision: NamedRevision) -> ObjectMeta {
    ObjectMeta {
        location,
        last_modified: std::time::UNIX_EPOCH.into(),
        size: u64::try_from(size).unwrap(),
        e_tag: None,
        version: Some(version(revision)),
    }
}

impl NumberedClient for Client {
    fn reader(&self) -> &dyn ObjectStore {
        self
    }

    /// Reports occupancy for unchanged bytes as well as a conflicting name.
    async fn create(&self, path: &Path, payload: PutPayload) -> CreateOutcome {
        if self.delay_create.as_ref() == Some(path) {
            yield_once().await;
        }
        let bytes = payload
            .iter()
            .flat_map(|chunk| chunk.iter().copied())
            .collect();
        match self.store.create_named(path.as_ref(), bytes).await {
            Ok(NamedCreate::Created(revision)) => CreateOutcome::Created(UpdateVersion {
                e_tag: None,
                version: Some(version(revision)),
            }),
            Ok(NamedCreate::Unchanged(_)) | Err(RootStoreError::AlreadyExists) => {
                CreateOutcome::Occupied
            }
            Err(source) => CreateOutcome::Unknown(store_error(source)),
        }
    }
}

impl ObjectStore for Client {
    /// Delivers the bytes and revision in the simulator's exact GET reply.
    fn get_opts<'a, 'b, 'f>(
        &'a self,
        path: &'b Path,
        options: GetOptions,
    ) -> BoxFuture<'f, Result<GetResult>>
    where
        'a: 'f,
        'b: 'f,
        Self: 'f,
    {
        assert!(options.range.is_none() && !options.head);
        assert!(
            options.version.is_none()
                && options.if_match.is_none()
                && options.if_none_match.is_none()
        );
        assert!(options.if_modified_since.is_none() && options.if_unmodified_since.is_none());
        Box::pin(async move {
            let (bytes, revision) = self
                .store
                .get_named(path.as_ref())
                .await
                .map_err(store_error)?
                .ok_or_else(|| Error::NotFound {
                    path: path.to_string(),
                    source: Box::new(RootStoreError::NotFound),
                })?;
            let meta = metadata(path.clone(), bytes.len(), revision);
            let range = 0..meta.size;
            Ok(GetResult {
                payload: GetResultPayload::Stream(stream::iter([Ok(bytes.into())]).boxed()),
                meta,
                range,
                attributes: Attributes::new(),
                extensions: Extensions::new(),
            })
        })
    }

    /// Rejects writes that bypass classified creates.
    fn put_opts<'a, 'b, 'f>(
        &'a self,
        _: &'b Path,
        _: PutPayload,
        _: PutOptions,
    ) -> BoxFuture<'f, Result<PutResult>>
    where
        'a: 'f,
        'b: 'f,
        Self: 'f,
    {
        panic!("numbered creates must use the classified create seam")
    }

    /// Rejects multipart writes outside the probe contract.
    fn put_multipart_opts<'a, 'b, 'f>(
        &'a self,
        _: &'b Path,
        _: PutMultipartOptions,
    ) -> BoxFuture<'f, Result<Box<dyn MultipartUpload>>>
    where
        'a: 'f,
        'b: 'f,
        Self: 'f,
    {
        panic!("unexpected multipart upload")
    }

    /// Rejects attempts to remove retained scratch keys.
    fn delete_stream(
        &self,
        _: BoxStream<'static, Result<Path>>,
    ) -> BoxStream<'static, Result<Path>> {
        panic!("numbered checks retain their keys")
    }

    /// Rejects listings that bypass the paginated interface.
    fn list(&self, _: Option<&Path>) -> BoxStream<'static, Result<ObjectMeta>> {
        panic!("numbered listings must use pagination")
    }

    /// Rejects delimiter listings outside the probe contract.
    fn list_with_delimiter<'a, 'b, 'f>(
        &'a self,
        _: Option<&'b Path>,
    ) -> BoxFuture<'f, Result<ListResult>>
    where
        'a: 'f,
        'b: 'f,
        Self: 'f,
    {
        panic!("unexpected delimiter listing")
    }

    /// Rejects copies outside the probe contract.
    fn copy_opts<'a, 'b, 'c, 'f>(
        &'a self,
        _: &'b Path,
        _: &'c Path,
        _: CopyOptions,
    ) -> BoxFuture<'f, Result<()>>
    where
        'a: 'f,
        'b: 'f,
        'c: 'f,
        Self: 'f,
    {
        panic!("unexpected copy")
    }
}

impl PaginatedListStore for Client {
    /// Forwards the request and preserves the returned order and continuation token.
    fn list_paginated<'a, 'b, 'f>(
        &'a self,
        prefix: Option<&'b str>,
        options: PaginatedListOptions,
    ) -> BoxFuture<'f, Result<PaginatedListResult>>
    where
        'a: 'f,
        'b: 'f,
        Self: 'f,
    {
        assert!(options.delimiter.is_none() && options.offset.is_none());
        Box::pin(async move {
            let page = self
                .store
                .list_prefix_page(
                    prefix.unwrap(),
                    options.max_keys.unwrap(),
                    options.page_token.as_deref(),
                )
                .await
                .map_err(store_error)?;
            let objects = page
                .objects
                .into_iter()
                .map(|object| {
                    metadata(
                        Path::parse(object.name).unwrap(),
                        object.size,
                        object.revision,
                    )
                })
                .collect();
            Ok(PaginatedListResult {
                result: ListResult {
                    objects,
                    common_prefixes: Vec::new(),
                    extensions: Extensions::new(),
                },
                page_token: page.next_cursor,
            })
        })
    }
}
