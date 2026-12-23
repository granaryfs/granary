// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

mod policy;
#[cfg(test)]
mod tests;

use std::convert::Infallible;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use granary_artifact_distribution::{Catalog, managed_path};
use http_body_util::Empty;
use hyper::body::{Bytes, Incoming};
use hyper::header::{AUTHORIZATION, CACHE_CONTROL, HeaderMap, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use policy::Policy;
use tokio::net::UnixListener;
use tokio::sync::Semaphore;

#[expect(
    clippy::disallowed_methods,
    reason = "composition root owns the live Unix accept loop"
)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if matches!(args.as_slice(), [arg] if arg == "--version") {
        std::io::Write::write_all(
            &mut io::stdout().lock(),
            concat!("granary-artifact-gateway ", env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
        )?;
        return Ok(());
    }
    let [directory, credentials, socket] = args.as_slice() else {
        return Err(io::Error::other(
            "usage: granary-artifact-gateway CATALOG CREDENTIALS SOCKET",
        ));
    };
    let policy = Arc::new(Policy {
        catalog: Catalog::new(PathBuf::from(directory)),
        credentials: PathBuf::from(credentials),
    });
    #[cfg(target_os = "linux")]
    if std::env::var_os("NOTIFY_SOCKET").is_some() {
        policy.check_ready()?;
    }
    let socket = Path::new(socket);
    // The supervisor creates an owner-only directory before launch.
    let listener = UnixListener::bind(socket)?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    #[cfg(target_os = "linux")]
    granary_artifact_distribution::notify_ready()?;

    let permits = Arc::new(Semaphore::new(128));
    loop {
        let permit = Arc::clone(&permits)
            .acquire_owned()
            .await
            .map_err(io::Error::other)?;
        let (stream, _) = listener.accept().await?;
        let policy = Arc::clone(&policy);
        tokio::spawn(async move {
            let _permit = permit;
            let connection = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5))
                .keep_alive(false)
                .serve_connection(
                    TokioIo::new(stream),
                    service_fn(move |request| respond(request, Arc::clone(&policy))),
                );
            let _ = connection.await;
        });
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "boundary for bounded local catalog and policy file reads"
)]
async fn respond(
    request: Request<Incoming>,
    policy: Arc<Policy>,
) -> Result<Response<Empty<Bytes>>, Infallible> {
    let endpoint = request.uri();
    let managed = endpoint == "/authorize-managed";
    let (status, serving_root) =
        if request.method() == Method::GET && (managed || endpoint == "/authorize") {
            tokio::task::spawn_blocking(move || admission(request.headers(), &policy, managed))
                .await
                .unwrap_or((StatusCode::SERVICE_UNAVAILABLE, None))
        } else {
            (StatusCode::NOT_FOUND, None)
        };
    let mut response = Response::new(Empty::new());
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(root) = serving_root {
        response
            .headers_mut()
            .insert("x-granary-serving-root", root);
    }
    Ok(response)
}

fn admission(
    headers: &HeaderMap,
    policy: &Policy,
    managed: bool,
) -> (StatusCode, Option<HeaderValue>) {
    fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
        let all = headers.get_all(name);
        let mut values = all.iter();
        let value = values.next()?.to_str().ok()?;
        values.next().is_none().then_some(value)
    }

    let Some(authorization) = single(headers, AUTHORIZATION.as_str()) else {
        return (StatusCode::FORBIDDEN, None);
    };
    let (Some(id), Some(root), Some(method), Some(uri)) = (
        single(headers, "x-granary-release"),
        single(headers, "x-granary-root"),
        single(headers, "x-forwarded-method"),
        single(headers, "x-forwarded-uri"),
    ) else {
        return (StatusCode::BAD_REQUEST, None);
    };
    let tls_edge = single(headers, "x-granary-scheme") == Some("https");
    let status = policy.admit(id, root, method, uri, authorization, tls_edge);
    if status != StatusCode::NO_CONTENT || !managed {
        return (status, None);
    }
    let serving_root = managed_path(id, root)
        .ok()
        .and_then(|path| HeaderValue::from_str(path.to_str()?).ok());
    if serving_root.is_none() {
        return (StatusCode::SERVICE_UNAVAILABLE, None);
    }
    (status, serving_root)
}
