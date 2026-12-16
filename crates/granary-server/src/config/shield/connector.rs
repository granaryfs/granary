// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bound unsuccessful S3 responses before the SDK collects their bodies.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use granary_store::http_client::NoRedirectConnector;
use http_body_util::combinators::Collect;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::{Body, Bytes, Frame};
use object_store::ClientOptions;
use object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpErrorKind, HttpRequest, HttpResponse,
    HttpResponseBody, HttpService,
};

const ERROR_BODY_MAX: usize = 8192;

#[derive(Debug)]
pub(super) struct BoundedErrorBodyConnector;

impl HttpConnector for BoundedErrorBodyConnector {
    fn connect(&self, options: &ClientOptions) -> object_store::Result<HttpClient> {
        Ok(HttpClient::new(BoundedErrorBody(
            NoRedirectConnector.connect(options)?,
        )))
    }
}

#[derive(Debug)]
struct BoundedErrorBody(HttpClient);

impl HttpService for BoundedErrorBody {
    fn call<'a, 'future>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send + 'future>>
    where
        'a: 'future,
        Self: 'future,
    {
        Box::pin(async move {
            let response = self.0.execute(request).await?;
            if response.status().is_success() {
                return Ok(response);
            }
            let (parts, body) = response.into_parts();
            let body = ErrorBody(Some(Limited::new(body, ERROR_BODY_MAX).collect()));
            Ok(HttpResponse::from_parts(parts, HttpResponseBody::new(body)))
        })
    }
}

// Collect only when the SDK polls a terminal error body. A length-limit
// error would make the SDK lose the HTTP status, so emit the diagnostic
// as the whole body and then end the stream.
struct ErrorBody(Option<Collect<Limited<HttpResponseBody>>>);

impl Body for ErrorBody {
    type Data = Bytes;
    type Error = HttpError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, HttpError>>> {
        let Some(body) = self.0.as_mut() else {
            return Poll::Ready(None);
        };
        let result = ready!(Pin::new(body).poll(cx));
        self.0 = None;
        let data = match result {
            Ok(body) => Ok(body.to_bytes()),
            Err(error) if error.is::<LengthLimitError>() => Ok(Bytes::from(format!(
                "S3 error response body exceeds {ERROR_BODY_MAX} bytes"
            ))),
            Err(error) => Err(match error.downcast::<HttpError>() {
                Ok(error) => *error,
                Err(error) => HttpError::new_boxed(HttpErrorKind::Decode, error),
            }),
        };
        Poll::Ready(Some(data.map(Frame::data)))
    }
}

#[cfg(test)]
mod tests;
