// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use object_store::ClientOptions;
use object_store::client::{HttpClient, HttpConnector};

/// An in-process DNS resolver that counts lookups and leaves them pending.
#[derive(Clone, Debug, Default)]
pub(super) struct StalledResolver(Arc<AtomicUsize>);

impl StalledResolver {
    /// Returns the number of lookups started through this resolver and its clones.
    pub(super) fn lookup_count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

impl reqwest::dns::Resolve for StalledResolver {
    /// Leaves resolution pending without performing DNS or opening a socket.
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        assert_eq!(name.as_str(), "fixture.invalid");
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(std::future::pending())
    }
}

impl HttpConnector for StalledResolver {
    /// Installs the in-process resolver on a client with a short connect timeout.
    fn connect(&self, _: &ClientOptions) -> object_store::Result<HttpClient> {
        Ok(HttpClient::new(
            reqwest::Client::builder()
                .no_proxy()
                .connect_timeout(Duration::from_millis(100))
                .dns_resolver(Arc::new(self.clone()))
                .build()
                .unwrap(),
        ))
    }
}
