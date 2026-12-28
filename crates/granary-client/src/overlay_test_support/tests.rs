// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn writable_daemon_support_builds_both_profiles() {
    let mut cases = 0;
    for profile in [SyncProfile::DurablePrepared, SyncProfile::Published] {
        let parts = writable_daemon_parts(profile, Duration::from_secs(1)).unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "positive control for the fixture-owned mountpoint and writable store"
        )]
        let observed = (
            parts.control.head_seq(),
            parts.control.registrations(),
            parts.control.registration_requests_since(0).len(),
            parts.control.publications(),
            parts.control.shutdown().report(),
            parts
                .control
                .kept_state()
                .map(|state| (state.authority_intent, state.local_intent)),
            parts.control.mountpoint().is_dir(),
            parts.control.store_path().is_dir(),
        );
        assert_eq!(
            observed,
            (1, 1, 1, 0, None, Ok((true, true)), true, true),
            "profile={profile:?}: shared daemon support"
        );
        let released = parts
            .control
            .shutdown()
            .begin(crate::ShutdownTrigger::SessionEnd)
            .outcome;
        let after_release = parts
            .control
            .kept_state()
            .map(|state| (state.authority_intent, state.local_intent));
        assert_eq!(
            (released, after_release),
            (crate::ShutdownOutcome::Clean, Ok((false, false)))
        );
        cases += 1;
    }
    assert_eq!(cases, 2);
}
