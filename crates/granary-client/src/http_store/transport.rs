// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Typed failure evidence from the store's HTTP transport.

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll};

use granary_core::rootstore::{RootStoreError, TransportCause};
use granary_net::pin::is_tls_error;
use hyper_util::client::legacy::connect::dns::{GaiAddrs, GaiResolver, Name};
use tower_service::Service;

/// The system resolver with a typed label at the point of lookup.
#[derive(Debug, Clone)]
pub(super) struct NameResolver(GaiResolver);

impl NameResolver {
    /// Wraps hyper-util's system resolver.
    pub(super) fn new() -> Self {
        Self(GaiResolver::new())
    }
}

/// The system resolver's error with its original diagnostic chain.
#[derive(Debug)]
pub(super) struct NameLookupError(io::Error);

impl fmt::Display for NameLookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Error for NameLookupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0.source()
    }
}

impl Service<Name> for NameResolver {
    type Response = GaiAddrs;
    type Error = NameLookupError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx).map_err(NameLookupError)
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let lookup = self.0.call(name);
        Box::pin(async move { lookup.await.map_err(NameLookupError) })
    }
}

/// A Hyper body failure with any retained TLS evidence from the preceding attempt.
#[derive(Debug)]
pub(crate) struct ResponseBodyError {
    pub(super) source: hyper::Error,
    pub(super) prior_tls_error: bool,
}

impl fmt::Display for ResponseBodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.source.fmt(f)
    }
}

impl Error for ResponseBodyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.source)
    }
}

/// Preserves typed failure evidence without changing the supplied diagnostic.
pub(super) fn store_failure(
    error: &(dyn Error + 'static),
    message: String,
    prior_tls_error: bool,
) -> RootStoreError {
    // A TLS error or retained TLS evidence keeps the outcome in Backend,
    // with the last failure's diagnostic.
    if prior_tls_error
        || error
            .downcast_ref::<ResponseBodyError>()
            .is_some_and(|body| body.prior_tls_error)
        || is_tls_error(error)
    {
        return RootStoreError::Backend(message);
    }
    match transport_cause(error) {
        Some(cause) => RootStoreError::Transport { cause, message },
        None => RootStoreError::Backend(message),
    }
}

/// Finds typed connection evidence after TLS errors have been excluded.
fn transport_cause(error: &(dyn Error + 'static)) -> Option<TransportCause> {
    // Hyper's incomplete-message error and h2's BrokenPipe can also arise
    // when the client's live connection task is dropped. HttpStore gives
    // those tasks to the runtime, which only cancels them at shutdown.
    let mut link = Some(error);
    let mut cause = None;
    for _ in 0..super::CHAIN_MAX {
        let Some(current) = link else { return cause };
        link = current.source();
        if let Some(lookup) = current.downcast_ref::<NameLookupError>() {
            // GaiFuture reports cancellation of the background lookup as Interrupted.
            return (lookup.0.kind() != ErrorKind::Interrupted)
                .then_some(TransportCause::NameLookup);
        }
        if let Some(error) = current.downcast_ref::<hyper::Error>() {
            if error.is_parse() {
                return None;
            }
            if error.is_timeout() {
                cause = Some(TransportCause::TimedOut);
            } else if error.is_incomplete_message() {
                cause = Some(TransportCause::CutOff);
            }
        }
        if let Some(error) = current.downcast_ref::<h2::Error>() {
            if let Some(io) = error.get_io() {
                if is_tls_error(io) {
                    return None;
                }
                link = Some(io);
            } else {
                // A peer draining the connection can strand an outstanding request.
                // Stream resets and nonzero GOAWAY reasons carry protocol outcomes.
                return (error.is_go_away()
                    && error.is_remote()
                    && error.reason() == Some(h2::Reason::NO_ERROR))
                .then_some(TransportCause::CutOff);
            }
        }
        if let Some(error) = current.downcast_ref::<io::Error>() {
            cause = match error.kind() {
                ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable => {
                    Some(TransportCause::Unreachable)
                }
                ErrorKind::ConnectionRefused => Some(TransportCause::ConnectionRefused),
                ErrorKind::ConnectionReset => Some(TransportCause::ConnectionReset),
                ErrorKind::TimedOut => Some(TransportCause::TimedOut),
                ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe | ErrorKind::ConnectionAborted => {
                    Some(TransportCause::CutOff)
                }
                ErrorKind::InvalidData | ErrorKind::InvalidInput => return None,
                _ => cause,
            };
            // io::Error::source skips the payload itself.
            if let Some(inner) = error.get_ref() {
                link = Some(inner);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests;
