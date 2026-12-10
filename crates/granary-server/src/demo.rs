// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The standalone, read-only loopback trial.

use std::convert::Infallible;
use std::error::Error;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;

use granary_core::binfmt::{self, PackedFrame};
use granary_core::binmap::{self, ShardEntry};
use granary_core::clock::Clock as _;
use granary_core::hash::GrainId;
use granary_core::manifest::{DirEntry, EntryKind, FileGrains, GrainRef, Name, encode_dir_leaf};
use granary_core::root::{self, RootDoc, RootSig, VolumeName};
use granary_core::rootstore::RootStore as _;
use granary_core::secure_random::SecureRandom as _;
use granary_core::sheaf::{SheafDoc, SheafOp, Timestamp, encode_sheaf};
use granary_core::thresh::CHUNKER_SPEC;
use granary_net::accept::AcceptConfig;
use granary_net::connection_card::{ConnectionCard, ProfileName, encode};
use granary_net::pin::spki_digest;
use granary_net::secure_random::OsSecureRandom;
use granary_net::tls::{ClientAuth, server_tls_config};
use granary_server::{GrainService, serve_and_exit, shutdown_trigger, worker_threads};
use granary_store::backend::GranaryStore;
use granary_store::codec::GrainCodec;
use granary_store::crypto::SigningKey;
use object_store::memory::InMemory;
use rustls_pki_types::PrivatePkcs8KeyDer;
use tokio::net::TcpListener;

const ADDRESS: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8443);
const SAMPLE: &[u8] = b"Hello from Granary\n";
pub(super) const USAGE: &str = "usage: granary-server demo\n";

pub(super) fn run() -> Result<Infallible, Box<dyn Error>> {
    let workers = worker_threads();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?;

    let (listener, signal) = runtime.block_on(async {
        let signal = shutdown_trigger()?;
        let listener = TcpListener::bind(ADDRESS).await.map_err(|error| {
            let detail = if error.kind() == io::ErrorKind::AddrInUse {
                format!(
                    "{ADDRESS} is already in use. If you control the process, stop the earlier demo and rerun 'granary-server demo'."
                )
            } else {
                format!("cannot listen on {ADDRESS}: {error}")
            };
            io::Error::new(error.kind(), detail)
        })?;
        Ok::<_, io::Error>((listener, signal))
    })?;

    let tls_identity = rcgen::generate_simple_self_signed(vec![ADDRESS.ip().to_string()])?;
    let cert = tls_identity.cert.der().clone();
    let pin = spki_digest(&cert)?;
    let key = PrivatePkcs8KeyDer::from(tls_identity.signing_key.serialize_der());
    let tls = Arc::new(server_tls_config(vec![cert], key.into(), ClientAuth::None)?);
    drop(tls_identity);
    let mut instance_id = [0; 16];
    OsSecureRandom::new().fill(&mut instance_id)?;
    let signer = SigningKey::generate()?.0;
    let volume = VolumeName::from_bytes(b"example")?;
    let store = Arc::new(GranaryStore::new(InMemory::new()));
    runtime.block_on(seed_sample(
        &store,
        &volume,
        &signer,
        instance_id,
        super::WallClock.now(),
    ))?;
    let card = encode(&ConnectionCard {
        suggested_profile: ProfileName::parse(b"demo")?,
        instance_id,
        endpoint: format!("https://{ADDRESS}"),
        pins: vec![pin],
        volume,
        publisher_key: *signer.public_key(),
    })?;
    drop(signer);

    let service = GrainService::new(store, "", workers).with_read_only();
    let draining = service.draining();
    super::write_demo_output(&format!("{card}\n"))?;
    serve_and_exit(
        runtime,
        listener,
        tls,
        service,
        AcceptConfig::default(),
        async move {
            signal.await;
            draining.begin();
        },
        None,
    )
}

/// Build the two-grain sample with the same canonical encoders the publisher
/// uses. The binmap takes its extents from the encoded bin's own index.
async fn seed_sample(
    store: &GranaryStore<InMemory>,
    volume: &VolumeName,
    signer: &SigningKey,
    writer_uuid: [u8; 16],
    timestamp: Timestamp,
) -> Result<(), Box<dyn Error>> {
    let length = u32::try_from(SAMPLE.len())?;
    let content_id = GrainId::of(SAMPLE);
    let manifest = encode_dir_leaf(&[DirEntry {
        name: Name::new(b"hello".to_vec())?,
        kind: EntryKind::File {
            exec: false,
            size: u64::from(length),
            grains: FileGrains::Inline(vec![GrainRef {
                id: content_id,
                unpacked_len: length,
            }]),
        },
    }])?;
    let manifest_root = GrainId::of(&manifest);
    let mut codec = GrainCodec::new()?;
    let bin = binfmt::encode_bin(&[
        PackedFrame {
            id: content_id,
            frame: codec.compress_grain(SAMPLE)?,
        },
        PackedFrame {
            id: manifest_root,
            frame: codec.compress_grain(&manifest)?,
        },
    ])?;
    let digest = *GrainId::of(&bin).digest();
    let mut entries: Vec<_> = binfmt::decode_bin(&bin)?
        .into_iter()
        .map(|entry| ShardEntry {
            id: entry.id,
            bin_ordinal: 0,
            offset: entry.offset,
            comp_len: entry.comp_len,
        })
        .collect();
    entries.sort_unstable_by_key(|entry| entry.id);
    store.put_bin(&digest, bin).await?;

    let table = put_meta(store, volume, binmap::encode_bin_table(&[digest])?).await?;
    let shard = put_meta(store, volume, binmap::encode_shard(&entries)?).await?;
    let binmap_index = put_meta(
        store,
        volume,
        binmap::encode_binmap_index(0, table, &[shard])?,
    )
    .await?;
    let sheaf = encode_sheaf(&SheafDoc {
        parent: None,
        manifest_root,
        timestamp,
        ops: vec![SheafOp::PublishTree],
    })?;
    let sheaf_head = put_meta(store, volume, sheaf).await?;

    let mut root = RootDoc {
        volume: volume.clone(),
        seq: 1,
        parent: None,
        writer_uuid,
        epoch: 1,
        timestamp,
        chunker_spec: CHUNKER_SPEC.to_string(),
        manifest_root,
        binmap_index,
        sheaf_head,
        sigs: Vec::new(),
    };
    root.sigs.push(RootSig {
        key_id: signer.key_id(),
        sig: signer.sign(&root::signing_prefix_of(&root)?),
    });
    store
        .put_root(volume.as_str(), root.seq, root::encode_root(&root)?)
        .await?;
    store.write_hint(volume.as_str(), root.seq).await?;
    Ok(())
}

async fn put_meta(
    store: &GranaryStore<InMemory>,
    volume: &VolumeName,
    bytes: Vec<u8>,
) -> Result<GrainId, granary_core::rootstore::RootStoreError> {
    let id = GrainId::of(&bytes);
    store.put_meta(volume.as_str(), &id, bytes).await?;
    Ok(id)
}

#[cfg(test)]
mod tests {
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
}
