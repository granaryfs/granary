// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

pub(super) struct Peer {
    pub(super) remote: GranaryStore<InMemory>,
    pub(super) status: Mutex<VecDeque<StatusResponse>>,
    pub(super) posts: AtomicUsize,
    pub(super) operations: Mutex<Vec<Vec<u8>>>,
    pub(super) puts: AtomicUsize,
    pub(super) uploads: AtomicUsize,
    pub(super) fail_bin_upload: AtomicBool,
    pub(super) probes: AtomicUsize,
    pub(super) root_reads: AtomicUsize,
    pub(super) fail_root_read: AtomicBool,
    pub(super) hints: Mutex<Vec<u64>>,
    pub(super) fail_hint: bool,
    pub(super) status_unreachable: bool,
    pub(super) lock_path: Option<PathBuf>,
    /// Root bytes that another publisher writes just before our direct write.
    pub(super) rival_root: Option<Vec<u8>>,
    /// Time spent on each of the listing and root reads.
    pub(super) head_read_delay: Option<std::time::Duration>,
    /// A fixture object to remove during the next bin PUT.
    pub(super) lose_on_bin_upload: Mutex<Option<(GrainId, PathBuf)>>,
    /// A competing publication to commit when the next candidate is submitted.
    pub(super) rival_on_publish: Mutex<Option<Prepared>>,
    /// A second signer to add to the next submitted root before returning stale-base.
    pub(super) cosigner_on_publish: Mutex<Option<SigningKey>>,
    /// One submission receives a reply naming a different envelope.
    pub(super) alternate_on_publish: AtomicBool,
}
impl Peer {
    /// Waits as long as a slow store would. A test that sets a delay starts with
    /// a paused clock.
    async fn delay_head_read(&self) {
        if let Some(delay) = self.head_read_delay {
            granary_client::SyncRuntime::sleep(&granary_client::TokioSyncRuntime, delay).await;
        }
    }
    /// Creates a fresh peer with queued status answers and empty request counts.
    pub(super) fn new(statuses: Vec<StatusResponse>) -> Self {
        Self {
            remote: GranaryStore::new(InMemory::new()),
            status: Mutex::new(statuses.into()),
            posts: AtomicUsize::new(0),
            operations: Mutex::new(Vec::new()),
            puts: AtomicUsize::new(0),
            uploads: AtomicUsize::new(0),
            fail_bin_upload: AtomicBool::new(false),
            probes: AtomicUsize::new(0),
            root_reads: AtomicUsize::new(0),
            fail_root_read: AtomicBool::new(false),
            hints: Mutex::new(Vec::new()),
            fail_hint: false,
            status_unreachable: false,
            lock_path: None,
            rival_root: None,
            head_read_delay: None,
            rival_on_publish: Mutex::new(None),
            cosigner_on_publish: Mutex::new(None),
            alternate_on_publish: AtomicBool::new(false),
            lose_on_bin_upload: Mutex::new(None),
        }
    }
}
impl RootStore for Peer {
    /// Counts the write, checks lock custody, and lets a scripted rival write first.
    async fn put_root(&self, volume: &str, seq: u64, bytes: Vec<u8>) -> Result<(), RootStoreError> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        if let Some(path) = &self.lock_path {
            let path = path.clone();
            assert!(
                std::thread::spawn(move || Store::open(&path).is_err())
                    .join()
                    .unwrap(),
                "the selected Store lock must remain held through direct commit"
            );
        }
        if let Some(rival) = &self.rival_root {
            self.remote.put_root(volume, seq, rival.clone()).await?;
        }
        self.remote.put_root(volume, seq, bytes).await
    }
    async fn get_root(&self, volume: &str, seq: u64) -> Result<Option<Vec<u8>>, RootStoreError> {
        self.root_reads.fetch_add(1, Ordering::SeqCst);
        if self.fail_root_read.swap(false, Ordering::SeqCst) {
            return Err(RootStoreError::Backend("fixture numbered root read".into()));
        }
        self.delay_head_read().await;
        self.remote.get_root(volume, seq).await
    }
    async fn read_hint(
        &self,
        volume: &str,
        cached: Option<&HintToken>,
    ) -> Result<HintRead, RootStoreError> {
        self.remote.read_hint(volume, cached).await
    }
    /// Records each hint attempt, then injects a failure or forwards the write.
    async fn write_hint(&self, volume: &str, seq: u64) -> Result<(), RootStoreError> {
        self.hints.lock().unwrap().push(seq);
        if self.fail_hint {
            return Err(RootStoreError::Backend("TEST_SENTINEL".into()));
        }
        self.remote.write_hint(volume, seq).await
    }
    async fn max_seq(&self, volume: &str) -> Result<Option<u64>, RootStoreError> {
        self.delay_head_read().await;
        self.remote.max_seq(volume).await
    }

    async fn max_seq_above(&self, volume: &str, floor: u64) -> Result<Option<u64>, RootStoreError> {
        self.remote.max_seq_above(volume, floor).await
    }
}
impl BinStore for Peer {
    /// Counts bin uploads and applies any scheduled local loss or upload refusal.
    async fn put_bin(&self, digest: &[u8; 32], bytes: Vec<u8>) -> Result<bool, RootStoreError> {
        self.uploads.fetch_add(1, Ordering::SeqCst);
        if self.fail_bin_upload.load(Ordering::SeqCst) {
            return Err(RootStoreError::Backend("fixture bin upload failed".into()));
        }
        if let Some((id, path)) = self.lose_on_bin_upload.lock().unwrap().take() {
            let index = granary_core::binfmt::decode_bin(&bytes).unwrap();
            assert!(index.iter().all(|entry| entry.id != id));
            rename(&path, &path.with_extension("lost"));
        }
        self.remote.put_bin(digest, bytes).await
    }
    /// Counts metadata uploads before forwarding them to the fixture store.
    async fn put_meta(
        &self,
        volume: &str,
        id: &GrainId,
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.uploads.fetch_add(1, Ordering::SeqCst);
        self.remote.put_meta(volume, id, bytes).await
    }
    async fn get_meta(&self, volume: &str, id: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        self.remote.get_meta(volume, id).await
    }
    async fn get_bin_range(
        &self,
        digest: &[u8; 32],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, RootStoreError> {
        self.remote.get_bin_range(digest, offset, len).await
    }
}
impl AuthorityTransport for Peer {
    /// Answers the next status read or reports an unreachable fixture peer.
    async fn status_once(&self, _: &str) -> Result<StatusResponse, AuthorityError> {
        if self.status_unreachable {
            return Err(AuthorityError::Elapsed);
        }
        Ok(self
            .status
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected status"))
    }
    async fn probe_root_once(
        &self,
        volume: &str,
        seq: u64,
    ) -> Result<Option<Vec<u8>>, RootStoreError> {
        self.probes.fetch_add(1, Ordering::SeqCst);
        self.get_root(volume, seq).await
    }
    /// Applies a scheduled competing write or lands the submitted candidate.
    async fn publish_once(
        &self,
        request: &PublishRequest,
    ) -> Result<PublishResponse, AuthorityError> {
        self.posts.fetch_add(1, Ordering::SeqCst);
        self.operations
            .lock()
            .unwrap()
            .push(request.operation().to_vec());
        if let Some(path) = &self.lock_path {
            assert!(
                Store::open(path).is_err(),
                "the original Store lock must remain held through POST"
            );
        }
        let candidate = request.candidate();
        if self.alternate_on_publish.swap(false, Ordering::SeqCst) {
            return validate_publish_answer(
                request,
                200,
                None,
                &authority_answer::encode(PublishAnswer::Landed {
                    receipt: Receipt {
                        position: Position {
                            epoch: request.epoch(),
                            entry_seq: 77,
                        },
                        root_seq: candidate.seq(),
                        stored_id: GrainId::of(b"alternate envelope"),
                    },
                    head: None,
                })
                .unwrap(),
            );
        }
        let cosigner = self.cosigner_on_publish.lock().unwrap().take();
        if let Some(cosigner) = cosigner {
            let stored = granary_store::testkit::cosign_root(candidate.bytes(), &cosigner);
            let head = authority_answer::Head::new(Some((candidate.seq(), GrainId::of(&stored))));
            self.remote
                .put_root(request.volume(), candidate.seq(), stored)
                .await
                .unwrap();
            return validate_publish_answer(
                request,
                409,
                Some("stale-base"),
                &authority_answer::encode(PublishAnswer::StaleBase(head)).unwrap(),
            );
        }
        let rival = self.rival_on_publish.lock().unwrap().take();
        if let Some(rival) = rival {
            assert_eq!(candidate.seq(), rival.seq());
            let id = GrainId::of(&rival.root_bytes);
            let seq = commit(&self.remote, rival).await.unwrap().seq;
            let head = authority_answer::Head::new(Some((seq, id)));
            return validate_publish_answer(
                request,
                409,
                Some("stale-base"),
                &authority_answer::encode(PublishAnswer::StaleBase(head)).unwrap(),
            );
        }
        self.remote
            .put_root(
                request.volume(),
                candidate.seq(),
                candidate.bytes().to_vec(),
            )
            .await
            .unwrap();
        let answer = PublishAnswer::Landed {
            receipt: Receipt {
                position: Position {
                    epoch: request.epoch(),
                    entry_seq: 77,
                },
                root_seq: candidate.seq(),
                stored_id: candidate.id(),
            },
            head: None,
        };
        validate_publish_answer(
            request,
            200,
            None,
            &authority_answer::encode(answer).unwrap(),
        )
    }
}
