// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::overlay_test_support::{remote_handle, vol};
use std::sync::Arc;

/// The held length follows what was kept and dropped, so a dropped copy makes
/// room again.
#[test]
fn copies_stay_within_the_limit() {
    let volume = vol("v");
    let maps = DriveMaps::new(volume.clone());
    let (first, second, third) = ([1; 40], [2; 40], [3; 40]);
    maps.put(GrainId::of(&first), &first, 80);
    maps.put(GrainId::of(&first), &first, 80);
    maps.put(GrainId::of(&second), &second, 80);
    maps.put(GrainId::of(&third), &third, 80);
    let held = |bytes: &[u8]| maps.get(&GrainId::of(bytes)).is_some();
    assert_eq!(
        (held(&first), held(&second), held(&third)),
        (true, true, false)
    );
    assert_eq!(maps.damage_for_test(), 2);
    assert_eq!((held(&first), held(&second)), (false, false));
    assert_eq!(maps.lock().bytes, 0);
    maps.put(GrainId::of(&third), &third, 80);
    assert!(held(&third));

    let none = DriveMaps::new(volume);
    none.put(GrainId::of(&first), &first, 0);
    assert!(none.get(&GrainId::of(&first)).is_none());
}

#[test]
fn bytes_of_another_id_are_not_kept() {
    let maps = DriveMaps::new(vol("v"));
    maps.put(GrainId::of(b"asked for"), b"answered", 1_000);
    assert!(maps.lock().objects.is_empty());
}

/// Simulates a full byte counter without allocating the bytes it represents.
#[test]
fn an_overflowing_total_refuses_a_copy() {
    let maps = DriveMaps::new(vol("v"));
    maps.lock().bytes = u64::MAX;
    let bytes = b"encoded map object";
    maps.put(GrainId::of(bytes), bytes, u64::MAX);
    assert!(maps.lock().objects.is_empty());
}

/// A name outside the held volume still gets the store's own answer.
#[tokio::test]
async fn a_held_copy_keeps_the_volume_check() {
    let remote = remote_handle(&Arc::default());
    let volume = vol("v");
    let maps = DriveMaps::new(volume.clone());
    let bytes = b"encoded map object";
    let id = GrainId::of(bytes);
    remote
        .put_meta(volume.as_str(), &id, bytes.to_vec())
        .await
        .unwrap();
    let reader = MapReader {
        remote: &remote,
        maps: &maps,
        limit: 1_000,
    };
    assert_eq!(reader.get_meta(volume.as_str(), &id).await.unwrap(), bytes);
    assert!(maps.get(&id).is_some(), "premise: the copy is held");
    assert!(matches!(
        reader.get_meta("other-volume", &id).await,
        Err(RootStoreError::NotFound)
    ));
    assert!(matches!(
        reader.get_meta("not/a/volume", &id).await,
        Err(RootStoreError::InvalidVolume { .. })
    ));
}
