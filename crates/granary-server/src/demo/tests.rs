// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use granary_client::{ResolveTarget, RootVerifier, resolve_at_verified};

use super::{GranaryStore, InMemory, Name, SigningKey, Timestamp, VolumeName, seed_sample};

#[tokio::test]
async fn the_seeded_sample_resolves_with_its_publisher_key() {
    let volume = VolumeName::from_bytes(b"example").unwrap();
    let store = GranaryStore::new(InMemory::new());
    let signer = SigningKey::from_seed(&[1; 32]).unwrap();
    let timestamp = Timestamp { secs: 1, nanos: 0 };
    seed_sample(&store, &volume, &signer, [2; 16], timestamp)
        .await
        .unwrap();

    let verifier = RootVerifier::trusting(*signer.public_key()).unwrap();
    let path = [Name::new(b"hello".to_vec()).unwrap()];
    let mut bytes = Vec::new();
    resolve_at_verified(
        &store,
        volume.as_str(),
        1,
        &verifier,
        None,
        ResolveTarget::Path(&path),
        &mut |_, content| {
            bytes.extend_from_slice(content);
            Ok(())
        },
    )
    .await
    .unwrap();
    assert_eq!(bytes, b"Hello from Granary\n");
}
