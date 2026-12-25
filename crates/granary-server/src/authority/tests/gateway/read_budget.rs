// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What each request is answered once large answers have used up their part
//! of the read budget.

use super::*;
use crate::adapter::{READ_BODY_BUDGET_BYTES, ReadKind};
use granary_core::binstore::BinStore;

/// The last sixteenth answers roots, hints, max-seq and volume status. It
/// answers no bin range, metadata or readback, however small.
#[tokio::test]
async fn the_last_sixteenth_of_the_read_budget_is_for_small_answers() {
    let (fx, driver) = Fx::new(true, &[], &[]).await;
    let mut tasks = spawn_driver(driver);
    fx.handle.initialise(&a()).await.unwrap();
    fx.service.maintain_intents().await.unwrap();
    let object = b"a small object";
    let id = GrainId::of(object);
    let volume = format!("/volume/{}", a().as_str());
    fx.store
        .put_root(a().as_str(), 1, object.to_vec())
        .await
        .unwrap();
    fx.store.write_hint(a().as_str(), 1).await.unwrap();
    fx.store
        .put_meta(a().as_str(), &id, object.to_vec())
        .await
        .unwrap();
    fx.store
        .put_bin(id.digest(), object.to_vec())
        .await
        .unwrap();
    let small = [
        direct(&a()),
        format!("{volume}/hint"),
        format!("{volume}/max-seq"),
        format!("{volume}/status"),
    ];
    let bulk = [
        (format!("/bin/{}", id.digest_hex()), 206),
        (format!("{volume}/meta/{id}"), 200),
        (format!("{volume}/intent"), 200),
    ];
    let status = async |path: &str| {
        fx.status(path, path.starts_with("/bin/").then_some(2))
            .await
    };
    // The charge counts bytes and allocates none.
    let reserve = READ_BODY_BUDGET_BYTES / 16;
    let held = fx
        .service
        .read_budget()
        .take(READ_BODY_BUDGET_BYTES - reserve, ReadKind::Bulk)
        .unwrap();
    for path in &small {
        assert_eq!(status(path).await, 200, "{path}");
    }
    for (path, _) in &bulk {
        assert_eq!(status(path).await, 503, "{path}");
    }
    let rest = fx
        .service
        .read_budget()
        .take(reserve, ReadKind::Small)
        .unwrap();
    for path in &small {
        assert_eq!(status(path).await, 503, "{path}, budget full");
    }
    drop((held, rest));
    for path in &small {
        assert_eq!(status(path).await, 200, "{path}, budget free");
    }
    for (path, expected) in &bulk {
        assert_eq!(status(path).await, *expected, "{path}, budget free");
    }
    assert_eq!(fx.service.read_budget().in_flight(), 0);
    fx.handle.stop().await;
    assert_eq!(tasks.join_next().await.unwrap().unwrap(), RunEnd::Stopped);
}
