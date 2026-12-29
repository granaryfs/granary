// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Read admission and activation of verified shield releases.

#[cfg(all(feature = "codec", feature = "crypto"))]
use {
    super::eligibility::{VerificationError, verify_release},
    super::{ShieldBuilder, ShieldedStore, Table, lock},
    crate::crypto::TrustedKeys,
    granary_core::{binstore::BinStore, hash::GrainId, rootstore::RootStore},
    std::fmt,
    std::ops::Bound::{Excluded, Unbounded},
    std::sync::atomic::Ordering,
    std::sync::{Mutex, MutexGuard, PoisonError, RwLock},
};

#[cfg(any(test, all(feature = "codec", feature = "crypto")))]
use {super::Verification, std::sync::Arc};

use super::{FrameCheck, FrameKey, Key};

/// Rules used to admit a range to shared work.
#[derive(Debug)]
pub(super) enum Policy {
    LengthOnly,
    #[cfg(any(test, all(feature = "codec", feature = "crypto")))]
    Verified(Option<Arc<Verification>>),
}

/// Fixed serving avoids a lock and following owns its activation state.
#[derive(Debug)]
pub(super) enum PolicyState {
    Fixed(Policy),
    #[cfg(all(feature = "codec", feature = "crypto"))]
    Following(Box<Following>),
}

impl PolicyState {
    /// Reads from the policy while it is available, keeping the lock local.
    fn with_policy<T>(&self, read: impl FnOnce(&Policy) -> T) -> T {
        match self {
            Self::Fixed(policy) => read(policy),
            #[cfg(all(feature = "codec", feature = "crypto"))]
            Self::Following(state) => {
                read(&state.policy.read().unwrap_or_else(PoisonError::into_inner))
            }
        }
    }

    /// Copies the frame check, or reports that verified sharing has no proof.
    pub(super) fn check_for(&self, key: &Key) -> Result<Option<FrameCheck>, ()> {
        #[cfg(not(any(test, all(feature = "codec", feature = "crypto"))))]
        let _ = key;
        let check = self.with_policy(|policy| match policy {
            Policy::LengthOnly => Ok(None),
            #[cfg(any(test, all(feature = "codec", feature = "crypto")))]
            Policy::Verified(active) => active
                .as_ref()
                .and_then(|v| v.check_for(key))
                .map(Some)
                .ok_or(()),
        });
        #[cfg(all(test, feature = "codec", feature = "crypto"))]
        run_test_hook(PolicyPoint::ProofLookup);
        check
    }

    /// Rechecks a frame's admission under the caller's table lock.
    ///
    /// The caller already obtained any required proof from `check_for`.
    /// A fixed policy returns `true` because its admission decision cannot change.
    pub(super) fn permits_sharing(&self, key: FrameKey) -> bool {
        #[cfg(not(all(feature = "codec", feature = "crypto")))]
        let _ = key;
        match self {
            Self::Fixed(_) => true,
            #[cfg(all(feature = "codec", feature = "crypto"))]
            Self::Following(_) => self.with_policy(
                |policy| matches!(policy, Policy::Verified(Some(active)) if active.proves(key)),
            ),
        }
    }

    /// Checks a settling fill's eligibility for retention under the table lock.
    pub(super) fn permits_retention(&self, key: FrameKey) -> bool {
        let permits = self.permits_sharing(key);
        #[cfg(all(test, feature = "codec", feature = "crypto"))]
        if matches!(self, Self::Following(_)) {
            run_test_hook(PolicyPoint::RetentionCheck);
        }
        permits
    }
}

/// Activation state belonging to one shield and configured release.
#[cfg(all(feature = "codec", feature = "crypto"))]
#[derive(Debug)]
pub(super) struct Following {
    identity: Arc<()>,
    volume: String,
    configured: (u64, GrainId),
    keys: TrustedKeys,
    // Lock order: adoption, ShieldedStore::table, policy.
    adoption: Mutex<()>,
    // Checks hold this permit across search and content, outside the adoption lock order.
    #[cfg(feature = "backend")]
    check_slot: Arc<tokio::sync::Semaphore>,
    policy: RwLock<Policy>,
}

/// The completed verification of a release for one shield and base.
///
/// ```compile_fail,E0616
/// use granary_store::shield::ReleaseCheck;
/// fn change_base(check: &mut ReleaseCheck) {
///     check.base.0 += 1;
/// }
/// ```
#[cfg(all(feature = "codec", feature = "crypto"))]
#[derive(Debug)]
pub struct ReleaseCheck {
    store: Arc<()>,
    base: (u64, GrainId),
    verification: Verification,
    #[cfg(feature = "backend")]
    deadline: Option<tokio::time::Instant>,
}

/// Why a shield declined a completed release check.
#[cfg(all(feature = "codec", feature = "crypto"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdoptError {
    /// Length-only shields cannot accept a verified release.
    LengthOnly,
    /// A shield built for a fixed release cannot switch.
    FixedPolicy,
    /// The check was made for a different shield instance.
    WrongStore,
    /// The checked release is for a different volume.
    WrongVolume,
    /// The check's base differs from the current release or configured anchor.
    WrongBase,
    /// The sequence does not advance the current release.
    SequenceNotHigher,
    /// The followed release's content window expired before publication.
    ContentExpired,
}

#[cfg(all(feature = "codec", feature = "crypto"))]
impl fmt::Display for AdoptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LengthOnly => "shield shares by length only",
            Self::FixedPolicy => "shield uses a fixed release",
            Self::WrongStore => "release check belongs to another shield",
            Self::WrongVolume => "release check names a different volume",
            Self::WrongBase => "release check has a different base",
            Self::SequenceNotHigher => "release does not advance the sequence",
            Self::ContentExpired => "release check content window expired",
        })
    }
}

#[cfg(all(feature = "codec", feature = "crypto"))]
impl std::error::Error for AdoptError {}

#[cfg(all(feature = "codec", feature = "crypto"))]
impl<B: BinStore + RootStore> ShieldBuilder<B> {
    /// Builds a verified shield that passes reads through until its first adoption.
    ///
    /// The configured volume, sequence, root hash and trusted keys bind
    /// the check produced by [`ShieldedStore::check_configured_release`].
    #[must_use]
    pub fn build_pending(
        self,
        volume: String,
        seq: u64,
        keys: TrustedKeys,
        root: GrainId,
    ) -> ShieldedStore<B> {
        self.finish(PolicyState::Following(Box::new(Following {
            identity: Arc::new(()),
            volume,
            configured: (seq, root),
            keys,
            adoption: Mutex::new(()),
            #[cfg(feature = "backend")]
            check_slot: Arc::new(tokio::sync::Semaphore::new(1)),
            policy: RwLock::new(Policy::Verified(None)),
        })))
    }
}

#[cfg(all(feature = "codec", feature = "crypto"))]
impl<B: BinStore + RootStore> ShieldedStore<B> {
    /// Verifies the configured release against its pinned root and trusted keys.
    ///
    /// Fixed shields return `Ok(None)`. The check can be adopted as the
    /// first active release of this shield.
    ///
    /// # Errors
    /// Reports root, metadata, manifest, codec or work-limit verification errors.
    ///
    /// # Cancellation safety
    /// Dropping the future discards the partial walk.
    pub async fn check_configured_release(
        &self,
        max_work: u64,
        refill_attempts: u8,
    ) -> Result<Option<ReleaseCheck>, VerificationError> {
        let PolicyState::Following(state) = &self.policy else {
            return Ok(None);
        };
        let (seq, root) = state.configured;
        let (verification, signed_root) = verify_release(
            &self.inner,
            &state.volume,
            seq,
            &state.keys,
            Some(root),
            max_work,
            refill_attempts,
        )
        .await?;
        #[cfg(not(feature = "backend"))]
        let _ = signed_root;
        #[cfg(feature = "backend")]
        let verification = Verification {
            signed_root: Some(Arc::new(signed_root)),
            ..verification
        };
        Ok(Some(ReleaseCheck {
            store: Arc::clone(&state.identity),
            base: state.configured,
            verification,
            #[cfg(feature = "backend")]
            deadline: None,
        }))
    }
}

#[cfg(all(feature = "codec", feature = "crypto"))]
impl<B> ShieldedStore<B> {
    /// Returns the volume, sequence and root hash of the active verified release.
    /// Returns `None` when the shield has no active proof table.
    ///
    /// ```compile_fail,E0599
    /// use granary_core::{binstore::BinStore, rootstore::RootStore};
    /// use granary_store::{crypto::TrustedKeys, shield::ShieldedStore};
    /// async fn rebind<B: BinStore + RootStore>(store: ShieldedStore<B>, keys: &TrustedKeys) {
    ///     let _ = store.build_verified("volume", 2, keys, 100, 0).await;
    /// }
    /// ```
    #[must_use]
    pub fn release(&self) -> Option<(String, u64, GrainId)> {
        self.policy.with_policy(|policy| match policy {
            Policy::LengthOnly | Policy::Verified(None) => None,
            Policy::Verified(Some(active)) => Some(active.release.clone()),
        })
    }

    /// Installs a completed release check and removes retained frames it does not prove.
    ///
    /// # Errors
    /// Refuses fixed or length-only shields, checks for another shield or
    /// volume, checks with a different base, and releases that do not advance
    /// the sequence. Also refuses a followed check whose content window has
    /// expired. The configured release can be installed as the first proof.
    pub fn adopt(&self, check: ReleaseCheck) -> Result<(), AdoptError> {
        let state = match &self.policy {
            PolicyState::Fixed(Policy::LengthOnly) => return Err(AdoptError::LengthOnly),
            PolicyState::Fixed(Policy::Verified(_)) => return Err(AdoptError::FixedPolicy),
            PolicyState::Following(state) => state,
        };
        if !Arc::ptr_eq(&state.identity, &check.store) {
            return Err(AdoptError::WrongStore);
        }
        let (volume, seq, root) = &check.verification.release;
        if state.volume != *volume {
            return Err(AdoptError::WrongVolume);
        }

        #[cfg(test)]
        run_test_hook(PolicyPoint::AdoptionLock);
        let adoption = lock(&state.adoption);
        let (base, first) = self.policy.with_policy(|policy| {
            if let Policy::Verified(Some(active)) = policy {
                ((active.release.1, active.release.2), false)
            } else {
                (state.configured, true)
            }
        });
        if check.base != base {
            return Err(AdoptError::WrongBase);
        }
        if *seq <= base.0 && !(first && (*seq, *root) == state.configured) {
            return Err(AdoptError::SequenceNotHigher);
        }

        let active = Arc::new(check.verification);
        let published = Policy::Verified(Some(Arc::clone(&active)));
        let retired = {
            let _table = self.lock_publication_table();
            let mut policy = state.policy.write().unwrap_or_else(PoisonError::into_inner);
            #[cfg(feature = "backend")]
            if check
                .deadline
                .is_some_and(|deadline| check::now() >= deadline)
            {
                return Err(AdoptError::ContentExpired);
            }
            let retired = std::mem::replace(&mut *policy, published);
            #[cfg(test)]
            run_test_hook(PolicyPoint::Publish);
            retired
        };
        self.remove_unproved(&active);
        drop(adoption);
        #[cfg(test)]
        run_test_hook(PolicyPoint::RetiredDrop);
        drop(retired);
        Ok(())
    }

    /// Locks the publication table, signalling contention in backend tests before blocking.
    fn lock_publication_table(&self) -> MutexGuard<'_, Table> {
        #[cfg(all(test, feature = "backend"))]
        match self.table.try_lock() {
            Ok(table) => return table,
            Err(std::sync::TryLockError::Poisoned(error)) => return error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                run_test_hook(PolicyPoint::PublicationTableBlocked);
            }
        }
        lock(&self.table)
    }

    /// Removes unproved retained entries, testing at most 64 entries per batch.
    ///
    /// In debug builds, a batch that removes entries also checks the retained index
    /// under the table lock.
    fn remove_unproved(&self, active: &Verification) {
        const BATCH: usize = 64;
        let mut cursor = None;
        loop {
            let (inspected, removed) = {
                let mut table = lock(&self.table);
                let start = cursor.map_or(Unbounded, Excluded);
                let mut inspected = 0;
                let mut victims = Vec::new();
                for (&key, _) in table.retained.range((start, Unbounded)).take(BATCH) {
                    inspected += 1;
                    cursor = Some(key);
                    if !active.proves(key) {
                        victims.push(key);
                    }
                }
                let removed: Vec<_> = victims
                    .into_iter()
                    .filter_map(|key| table.remove_retained(key))
                    .collect();
                if !removed.is_empty() {
                    self.counters.release_removals.fetch_add(
                        u64::try_from(removed.len()).unwrap_or(u64::MAX),
                        Ordering::Relaxed,
                    );
                    table.record_resident(&self.counters);
                    table.debug_assert_index_invariant();
                }
                (inspected, removed)
            };
            #[cfg(test)]
            if inspected != 0 {
                run_test_hook(PolicyPoint::RemovalBatch);
            }
            drop(removed);
            if inspected < BATCH {
                break;
            }
            // Entries inserted between batches already passed the active proof check.
        }
    }
}

#[cfg(all(test, feature = "codec", feature = "crypto"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PolicyPoint {
    AdoptionLock,
    #[cfg(feature = "backend")]
    PublicationTableBlocked,
    ProofLookup,
    Publish,
    RetentionCheck,
    RemovalBatch,
    RetiredDrop,
}

#[cfg(all(test, feature = "codec", feature = "crypto"))]
type PolicyHook = (PolicyPoint, Box<dyn FnOnce()>);

#[cfg(all(test, feature = "codec", feature = "crypto"))]
thread_local! {
    pub(super) static TEST_HOOK: std::cell::Cell<Option<PolicyHook>> = const { std::cell::Cell::new(None) };
}

/// Calls the current thread's one-shot hook at its selected checkpoint.
#[cfg(all(test, feature = "codec", feature = "crypto"))]
fn run_test_hook(point: PolicyPoint) {
    TEST_HOOK.with(|hook| match hook.take() {
        Some((target, run)) if target == point => run(),
        other => hook.set(other),
    });
}

#[cfg(all(test, feature = "codec", feature = "crypto"))]
mod tests;

#[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
mod check;

#[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
pub(super) use check::CheckControl;
#[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
pub use check::{
    ReleaseCheckError, ReleaseCheckLimits, ReleaseCheckpoint, ReleaseSearch, ReleaseSearchEnd,
};
