// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn resolver_origin_types_a_name_lookup_failure() {
    let text = "fixture name lookup error";
    let unresolved = NameLookupError(io::Error::other(text));
    assert_eq!(unresolved.to_string(), text);
    assert_eq!(
        store_failure(&unresolved, text.to_owned(), false),
        RootStoreError::Transport {
            cause: TransportCause::NameLookup,
            message: text.to_owned(),
        }
    );

    let without_resolver_evidence = io::Error::other(text);
    let interrupted_lookup = NameLookupError(io::Error::new(ErrorKind::Interrupted, text));
    for error in [
        &without_resolver_evidence as &dyn Error,
        &interrupted_lookup,
    ] {
        assert_eq!(
            store_failure(error, text.to_owned(), false),
            RootStoreError::Backend(text.to_owned())
        );
    }
}

#[test]
fn prior_tls_error_keeps_the_resend_failure_unclassified() {
    let error = io::Error::new(ErrorKind::UnexpectedEof, "fixture cutoff");
    assert_eq!(
        store_failure(&error, error.to_string(), true),
        RootStoreError::Backend(error.to_string())
    );
}

#[tokio::test]
async fn h2_graceful_goaway_is_a_cutoff_and_stream_resets_stay_backend() {
    use crate::retry::tests::{ServerBehaviour, one_client_h2_error};

    let goaway = one_client_h2_error(ServerBehaviour::GoAway(h2::Reason::NO_ERROR)).await;
    assert_eq!(transport_cause(&goaway), Some(TransportCause::CutOff));
    for reason in [
        h2::Reason::NO_ERROR,
        h2::Reason::REFUSED_STREAM,
        h2::Reason::PROTOCOL_ERROR,
    ] {
        let reset = one_client_h2_error(ServerBehaviour::RemoteReset(reason)).await;
        assert!(reset.is_reset() && reset.is_remote(), "{reset:?}");
        assert_eq!(reset.reason(), Some(reason));
        assert_eq!(transport_cause(&reset), None, "{reset:?}");
    }
}

#[tokio::test]
async fn h2_remote_error_goaway_stays_backend() {
    use crate::retry::tests::{ServerBehaviour, one_client_h2_error};

    let reason = h2::Reason::PROTOCOL_ERROR;
    let error = one_client_h2_error(ServerBehaviour::GoAway(reason)).await;
    assert!(error.is_go_away() && error.is_remote(), "{error:?}");
    assert_eq!(error.reason(), Some(reason));
    assert_eq!(
        store_failure(&error, error.to_string(), false),
        RootStoreError::Backend(error.to_string())
    );
}

#[tokio::test]
async fn h2_local_no_error_goaway_stays_backend() {
    let (client_io, server_io) = tokio::io::duplex(4096);
    let client = async move {
        let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
        let request = hyper::Request::builder()
            .uri("https://example.invalid/")
            .body(())
            .unwrap();
        // Keep the request body open so the server observes the local GOAWAY on it.
        let (_response, _body) = sender.send_request(request, false).unwrap();
        let _ = connection.await;
    };
    let server = async {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let (request, _respond) = connection.accept().await.unwrap().unwrap();
        connection.abrupt_shutdown(h2::Reason::NO_ERROR);
        request.into_body().data().await.unwrap().unwrap_err()
    };
    let tasks = tokio::task::LocalSet::new();
    let drive = tasks.run_until(async {
        let client = tokio::task::spawn_local(client);
        let error = server.await;
        client.await.unwrap();
        error
    });
    let error = tokio::time::timeout(std::time::Duration::from_secs(5), drive)
        .await
        .unwrap();
    assert!(error.is_go_away() && !error.is_remote(), "{error:?}");
    assert_eq!(error.reason(), Some(h2::Reason::NO_ERROR));
    assert_eq!(
        store_failure(&error, error.to_string(), false),
        RootStoreError::Backend(error.to_string())
    );
}
