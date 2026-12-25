// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Honest peers on slow links, at the server's limits.

use super::*;
use granary_core::testkit::fill;

/// The statuses of a root, a hint, a max-seq and a metadata request.
async fn read_statuses(server: &Loopback) -> [u16; 4] {
    let mut client = server.h2().await;
    let mut statuses = [0; 4];
    let targets = [
        root_target(),
        format!("/volume/{VOLUME}/hint"),
        format!("/volume/{VOLUME}/max-seq"),
        meta_target(),
    ];
    for (status, target) in statuses.iter_mut().zip(targets) {
        *status = client.request("GET", &target, &[]).await.status;
    }
    statuses
}

/// Three downloads that nobody reads fill the part of the read budget that
/// downloads may use. Another client still gets the small answers, metadata
/// is refused, and the end of the downloads frees everything.
#[tokio::test]
async fn small_answers_are_served_while_slow_downloads_hold_the_read_budget() {
    const EXTENT: usize = 256 * 1024;
    const DOWNLOADS: usize = 3;
    /// Bin ranges may use exactly the three downloads' bytes of it.
    const BUDGET: u64 = 838_860;
    assert_eq!(BUDGET - BUDGET / 16, (EXTENT * DOWNLOADS) as u64);
    let server = Loopback::bind(|store| {
        GrainService::for_test(
            store,
            BASE,
            VerifyPolicy::verifying(),
            Some(DECLARED_MAX_EXTENT),
            WRITE_BODY_BUDGET_BYTES,
            BUDGET,
            VERIFY_PERMIT_MAX_WAIT,
            None,
        )
    })
    .await;
    let bin = fill(7, EXTENT);
    let target = target_for(&bin);
    let digest = *GrainId::of(&bin).digest();
    assert!(server.store.put_bin(&digest, bin).await.is_ok());
    assert_eq!(read_statuses(&server).await, [200; 4], "before");

    // Each response is larger than the client's flow-control window, and
    // the client never releases any of it.
    let range = format!("bytes=0-{}", EXTENT - 1);
    let mut slow = Vec::new();
    for _ in 0..DOWNLOADS {
        let mut client = server.h2().await;
        let (response, _send) = client
            .open("GET", &target, &[("range", &range)], true)
            .await;
        let response = await_head(response).await;
        assert_eq!(response.status().as_u16(), 206, "premise: served");
        slow.push((client, response));
    }
    let held = server.service.read_budget().in_flight();
    assert_eq!(held, (EXTENT * DOWNLOADS) as u64);
    assert_eq!(read_statuses(&server).await, [200, 200, 200, 503], "during");
    drop(slow);
    for _ in 0..500 {
        if server.service.read_budget().in_flight() == 0 {
            break;
        }
        pause(Duration::from_millis(10)).await;
    }
    assert_eq!(server.service.read_budget().in_flight(), 0);
    assert_eq!(read_statuses(&server).await, [200; 4], "after");
}

/// Send `bin` in even pieces over `span`; the answer's status.
async fn paced_upload(server: &Loopback, bin: &[u8], span: Duration) -> u16 {
    const PIECES: u32 = 30;
    let mut client = server.h2().await;
    let (response, mut send) = client.open("PUT", &target_for(bin), &[], false).await;
    let mut pieces = bin
        .chunks(bin.len().div_ceil(PIECES as usize).max(1))
        .peekable();
    while let Some(piece) = pieces.next() {
        let last = pieces.peek().is_none();
        if send.send_data(Bytes::copy_from_slice(piece), last).is_err() {
            break;
        }
        if !last {
            pause(span / PIECES).await;
        }
    }
    collect(response).await.status
}

/// A steady upload is stored although it outlasts the time that one step of
/// progress may take.
#[tokio::test]
async fn a_steady_upload_that_outlasts_the_accept_clock_is_stored() {
    let server = Loopback::start().await;
    let bin = bin_of(&[fill(7, 1024 * 1024), fill(11, 1024 * 1024)]);
    let objects = server.store.objects();
    let status = paced_upload(&server, &bin, WRITE_ACCEPT_MAX_WAIT * 2).await;
    assert_eq!((status, server.store.objects() - objects), (201, 1));
}
