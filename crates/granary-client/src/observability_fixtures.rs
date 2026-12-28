// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Samples of every diagnostic and event, with the names and fields that each
//! must show, shared by the observability tests of the client and the CLI.
//!
//! Some occur more than once, with other values. Outside the client's own tests,
//! the two fault events need the feature `overlay-fault-tests`.

use crate::observe::RecoverEvent;
use crate::{
    Age, BackoffCause, BackoffOutcome, CacheAction, ClientEvent, CommitStopCause, FailureClass,
    FilterDetail, FilterRejection, FilterSource, HttpSeam, IndexFileKind, LogDestination,
    LogFormat, MetricsFailureClass, OperationKind, OperatorDiagnostic, Outcome, ProxyVariableName,
    PublishOperationId, RecoveryClass, RetryReason, SignalKind, TeardownCause, WalkOutcome,
    WireRetryClass,
};
#[cfg(any(test, feature = "overlay-fault-tests"))]
use crate::{FaultPhase, OverlayFaultPoint, SyncFaultPhase, SyncFaultPoint, SyncObjectKind};

/// Builds samples of every diagnostic, in the order of [`INVENTORY`].
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive typed constructor fixtures"
)]
#[must_use]
pub fn diagnostics() -> Vec<OperatorDiagnostic> {
    vec![
        OperatorDiagnostic::cache_journal_is_broken_after_a_failed_reopen_mid(),
        OperatorDiagnostic::cache_journal_flush_failed_records_stay_buffered(FailureClass::Io),
        OperatorDiagnostic::cache_compaction_failed_journal_left_uncompacted(FailureClass::Io),
        OperatorDiagnostic::cache_journal_buffer_exceeded_its_cap_under_sustained_free(7, 7),
        OperatorDiagnostic::cache_journal_flush_refused_by_the_free_space_watermark(),
        OperatorDiagnostic::cache_compaction_refused_by_the_free_space_watermark_snapshot(),
        OperatorDiagnostic::cache_compaction_refused_by_the_free_space_watermark_before(),
        OperatorDiagnostic::cache_eviction_found_nothing_left_to_evict_the_insert(7, 7),
        OperatorDiagnostic::cache_insert_the_object_path_has_no_fanout_parent(),
        OperatorDiagnostic::cache_insert_refused_the_object_fanout_is_not_a(FailureClass::Io),
        OperatorDiagnostic::cache_insert_declined_a_directory_occupies_the_object_path(),
        OperatorDiagnostic::cache_insert_a_foreign_entry_sits_at_the_object(),
        OperatorDiagnostic::cache_insert_failed_to_inspect_the_object_path(FailureClass::Io),
        OperatorDiagnostic::cache_insert_refused_object_is_larger_than_the_whole(7, 7),
        OperatorDiagnostic::cache_insert_failed_to_stage_the_object_nothing_was(FailureClass::Io),
        OperatorDiagnostic::cache_insert_refused_by_the_free_space_watermark(7),
        OperatorDiagnostic::cache_insert_failed_to_create_its_fanout_directory(FailureClass::Io),
        OperatorDiagnostic::cache_insert_failed_to_write_the_object(FailureClass::Io),
        OperatorDiagnostic::cache_insert_object_too_large_to_index_the_file(7),
        OperatorDiagnostic::cache_root_write_skipped_the_root_path_has_no(7),
        OperatorDiagnostic::cache_root_write_skipped_the_volume_directory_is_not(
            7,
            FailureClass::Io,
        ),
        OperatorDiagnostic::cache_root_write_skipped_a_directory_occupies_the_destination(7),
        OperatorDiagnostic::cache_root_write_a_foreign_entry_sits_at_the(7),
        OperatorDiagnostic::cache_root_write_skipped_the_destination_could_not_be(
            7,
            FailureClass::Io,
        ),
        OperatorDiagnostic::cache_root_write_refused_by_the_free_space_watermark(7, 7),
        OperatorDiagnostic::cache_root_write_failed_to_create_its_volume_directory(
            FailureClass::Io,
        ),
        OperatorDiagnostic::cache_root_write_failed(7, FailureClass::Io),
        OperatorDiagnostic::anchor_floor_candidate_is_an_absent_class_seq_refusing(7),
        OperatorDiagnostic::hint_token_is_empty_an_etag_less_backend_retaining(),
        OperatorDiagnostic::hint_is_unpersistable_token_bytes_length_stamp_sign_or(),
        OperatorDiagnostic::cache_anchor_write_failed_to_create_its_directory(FailureClass::Io),
        OperatorDiagnostic::cache_anchor_write_failed(FailureClass::Io),
        OperatorDiagnostic::mount_anchor_floor_candidate_is_an_absent_class_seq(7),
        OperatorDiagnostic::cache_root_eviction_skipped_the_root_path_has_no(7),
        OperatorDiagnostic::cache_root_eviction_skipped_the_volume_directory_is_not(
            7,
            FailureClass::Io,
        ),
        OperatorDiagnostic::cache_root_eviction_failed_to_remove_the_file(7, FailureClass::Io),
        OperatorDiagnostic::cache_guard_present_at_open_the_previous_writer_did(),
        OperatorDiagnostic::cache_lock_held_by_another_process_opening_read_only(),
        OperatorDiagnostic::cache_read_refused_the_object_fanout_is_not_a(FailureClass::Io),
        OperatorDiagnostic::cache_object_failed_hash_verification_unlinking_and_evicting(),
        OperatorDiagnostic::cache_object_exceeds_the_size_bound_treating_it_as(7),
        OperatorDiagnostic::cache_root_read_refused_by_volume_directory_check(7, FailureClass::Io),
        OperatorDiagnostic::cached_root_exceeds_the_size_bound_treating_it_as(7, 7),
        OperatorDiagnostic::cache_maintain_journal_flush_failed_skipping_compaction_this_cycle(
            FailureClass::Io,
        ),
        OperatorDiagnostic::cache_maintain_compaction_failed(FailureClass::Io),
        OperatorDiagnostic::set_in_the_environment_and_ignored_the_direct_s3(
            ProxyVariableName::HttpsUpper,
        ),
        OperatorDiagnostic::wire_snapshot_publish_the_temp_file_could_not_be(FailureClass::Io),
        OperatorDiagnostic::a_cache_dir_is_present_but_a_transport_down(),
        OperatorDiagnostic::the_transport_gave_no_answer_falling_back_to_the(7, Age::Seconds(12)),
        OperatorDiagnostic::store_an_object_path_has_no_fanout_parent_reporting(),
        OperatorDiagnostic::store_an_object_fanout_is_not_a_real_directory(FailureClass::Io),
        OperatorDiagnostic::store_an_object_leaf_is_not_a_regular_file(),
        OperatorDiagnostic::store_an_object_leaf_could_not_be_classified_reporting(
            FailureClass::Io,
        ),
        OperatorDiagnostic::store_put_the_object_fanout_is_not_a_real(FailureClass::Io),
        OperatorDiagnostic::store_put_an_object_leaf_is_not_a_regular(),
        OperatorDiagnostic::store_get_the_object_fanout_is_not_a_real(FailureClass::Io),
        OperatorDiagnostic::store_established_open_txn_is_not_a_real_directory(),
        OperatorDiagnostic::store_established_open_an_orphaned_txn_entry_could_not(
            FailureClass::Io,
        ),
        OperatorDiagnostic::store_established_open_swept_orphaned_txn_staging_files(7, 7),
        OperatorDiagnostic::seam_attempt_failed_retrying_once(
            HttpSeam::PutMeta,
            WireRetryClass::Unsent,
            FailureClass::Io,
        ),
        OperatorDiagnostic::seam_attempt_failed_retrying_once(
            HttpSeam::PutMeta,
            WireRetryClass::ConnectionFailed,
            FailureClass::Io,
        ),
        OperatorDiagnostic::seam_attempt_failed_retrying_once(
            HttpSeam::GetMeta,
            WireRetryClass::ConnectionFailed,
            FailureClass::Unavailable,
        ),
        OperatorDiagnostic::writable_shutdown_coordination_failed(FailureClass::Io, true),
        OperatorDiagnostic::mount_session_shutdown_closing_the_cache_failed_the_crash(
            FailureClass::Io,
        ),
        OperatorDiagnostic::mount_startup_preamble_counters_before_the_read_phase(
            101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114,
        ),
        OperatorDiagnostic::mount_teardown_read_path_counters_for_the_read_phase(
            TeardownCause::Shutdown,
            201,
            202,
            203,
            204,
            205,
            206,
            207,
            208,
            209,
            210,
            211,
            212,
            213,
            214,
            215,
            216,
            217,
            218,
            219,
            220,
        ),
        OperatorDiagnostic::mount_session_drop_closing_the_cache_failed_the_crash(FailureClass::Io),
        OperatorDiagnostic::cache_anchor_file_exceeds_the_size_bound_treating_it(7),
        OperatorDiagnostic::cache_anchor_file_failed_strict_parse_treating_it_as(),
        OperatorDiagnostic::mount_anchor_file_carries_a_hint_line_which_its(),
        OperatorDiagnostic::refusing_to_unlink_an_object_path_that_has_no(CacheAction::Evict),
        OperatorDiagnostic::refusing_to_unlink_an_object_through_a_foreign_fanout(
            CacheAction::Evict,
        ),
        OperatorDiagnostic::refusing_to_unlink_an_object_under_a_fanout_that(
            FailureClass::Io,
            CacheAction::Evict,
        ),
        OperatorDiagnostic::an_object_leaf_could_not_be_unlinked_it_stays(
            FailureClass::Io,
            CacheAction::Evict,
        ),
        OperatorDiagnostic::cold_rebuild_walk_skipping_a_non_digest_file_name(),
        OperatorDiagnostic::cold_rebuild_walk_skipping_a_file_whose_name_does(),
        OperatorDiagnostic::cold_rebuild_walk_skipping_an_entry_whose_metadata_could(
            FailureClass::Io,
        ),
        OperatorDiagnostic::cold_rebuild_walk_skipping_a_non_regular_file_entry(),
        OperatorDiagnostic::cold_rebuild_walk_skipping_an_oversized_foreign_file(7),
        OperatorDiagnostic::cold_rebuild_walk_skipping_a_size_that_cannot_fit(7),
        OperatorDiagnostic::cold_rebuild_walk_skipping_a_non_fanout_entry_under(),
        OperatorDiagnostic::cold_rebuild_walk_skipping_a_fanout_entry_whose_type(FailureClass::Io),
        OperatorDiagnostic::cold_rebuild_walk_skipping_a_non_directory_entry_under(),
        OperatorDiagnostic::cold_rebuild_walk_the_adoption_cap_was_reached_the(7, 7),
        OperatorDiagnostic::cold_rebuild_walk_snapshot_rewrite_and_journal_reset_refused(),
        OperatorDiagnostic::cache_index_file_exceeds_the_size_bound_treating_it(
            7,
            IndexFileKind::Journal,
        ),
        OperatorDiagnostic::cache_index_file_grew_past_the_size_bound_between(
            7,
            IndexFileKind::Journal,
        ),
        OperatorDiagnostic::cache_snapshot_present_with_no_journal_a_creation_crash(),
        OperatorDiagnostic::cache_writer_open_an_orphaned_txn_entry_could_not(FailureClass::Io),
        OperatorDiagnostic::cache_writer_open_swept_orphaned_txn_staging_files(7, 7),
        structure_walk(WalkOutcome::Need),
        OperatorDiagnostic::gran_mount_unmount_failed_falling_back_to_a_lazy(FailureClass::Io),
        OperatorDiagnostic::gran_mount_the_mount_was_lazily_detached_mnt_detach(),
        OperatorDiagnostic::gran_mount_both_the_plain_unmount_and_the_mnt(
            FailureClass::Io,
            FailureClass::Io,
        ),
        OperatorDiagnostic::gran_mount_a_signal_readiness_report_never_arrived_before(),
        OperatorDiagnostic::gran_mount_a_cached_root_and_the_wire_root(),
        OperatorDiagnostic::gran_mount_could_not_build_a_runtime_for_sigint(),
        OperatorDiagnostic::gran_mount_could_not_register_a_sigint_handler_this(FailureClass::Io),
        OperatorDiagnostic::gran_mount_the_sigint_stream_ended_without_delivering_a(),
        OperatorDiagnostic::gran_mount_could_not_build_a_runtime_for_sigterm(),
        OperatorDiagnostic::gran_mount_could_not_register_a_sigterm_handler_this(),
        OperatorDiagnostic::gran_mount_detach_target_unavailable_lazy_detach_cannot_be(
            FailureClass::Refused,
        ),
        OperatorDiagnostic::gran_mount_received_signal_unmounting(SignalKind::Terminate),
        OperatorDiagnostic::gran_mount_the_fuse_session_ended_with_an_error(FailureClass::Io),
        OperatorDiagnostic::gran_mount_the_fuse_session_did_not_end_after_its_unmount(
            crate::MountListing::Gone,
            crate::FuseConnection::Alive,
        ),
        OperatorDiagnostic::gran_mount_the_fuse_session_thread_panicked(),
        OperatorDiagnostic::mount_worker_panic(),
        OperatorDiagnostic::gran_mount_could_not_capture_the_mount_identity(FailureClass::Corrupt),
        OperatorDiagnostic::gran_mount_the_fuse_session_ended_econnaborted_racing_its_unmount(),
        OperatorDiagnostic::sync_registration_timing_sample_unavailable(),
    ]
}

/// Builds the structure walk diagnostic of a step that ended with `outcome`.
pub(crate) fn structure_walk(outcome: WalkOutcome) -> OperatorDiagnostic {
    OperatorDiagnostic::structure_walk(7, outcome, 7, 7, 7, 7, 7)
}

/// The name and the fields that each entry of [`diagnostics`] must show.
pub const INVENTORY: &[(&str, &[&str])] = &[
    (
        "client.cache.journal_appends_stopped",
        &["event", "message"],
    ),
    (
        "client.cache.journal_flush_failed",
        &["event", "message", "error"],
    ),
    (
        "client.cache.compaction_failed",
        &["event", "message", "error"],
    ),
    (
        "client.cache.journal_buffer_overflow",
        &["event", "message", "dropped_records", "dropped_bytes"],
    ),
    (
        "client.cache.journal_flush_low_space",
        &["event", "message"],
    ),
    ("client.cache.compaction_low_space", &["event", "message"]),
    (
        "client.cache.journal_truncate_low_space",
        &["event", "message"],
    ),
    (
        "client.cache.eviction_exhausted",
        &["event", "message", "total_bytes", "quota"],
    ),
    (
        "client.cache.insert_parentless",
        &["event", "message", "id"],
    ),
    (
        "client.cache.insert_bad_fanout",
        &["event", "message", "id", "error"],
    ),
    (
        "client.cache.insert_directory_collision",
        &["event", "message", "id", "path"],
    ),
    (
        "client.cache.insert_foreign_entry",
        &["event", "message", "id", "path"],
    ),
    (
        "client.cache.insert_inspect_failed",
        &["event", "message", "id", "error"],
    ),
    (
        "client.cache.insert_over_quota",
        &["event", "message", "id", "len", "quota"],
    ),
    (
        "client.cache.insert_stage_failed",
        &["event", "message", "id", "error"],
    ),
    (
        "client.cache.insert_low_space",
        &["event", "message", "id", "len"],
    ),
    (
        "client.cache.insert_fanout_create_failed",
        &["event", "message", "id", "error"],
    ),
    (
        "client.cache.insert_write_failed",
        &["event", "message", "id", "error"],
    ),
    (
        "client.cache.insert_unindexable_size",
        &["event", "message", "id", "len"],
    ),
    (
        "client.cache.root_write_parentless",
        &["event", "message", "volume", "seq"],
    ),
    (
        "client.cache.root_write_bad_volume_dir",
        &["event", "message", "volume", "seq", "error"],
    ),
    (
        "client.cache.root_write_directory_collision",
        &["event", "message", "volume", "seq", "path"],
    ),
    (
        "client.cache.root_write_foreign_entry",
        &["event", "message", "volume", "seq", "path"],
    ),
    (
        "client.cache.root_write_unclassified",
        &["event", "message", "volume", "seq", "error"],
    ),
    (
        "client.cache.root_write_low_space",
        &["event", "message", "volume", "seq", "len"],
    ),
    (
        "client.cache.root_write_volume_create_failed",
        &["event", "message", "volume", "error"],
    ),
    (
        "client.cache.root_write_failed",
        &["event", "message", "volume", "seq", "error"],
    ),
    (
        "client.cache.anchor_floor_absent_class",
        &["event", "message", "volume", "candidate"],
    ),
    (
        "client.cache.anchor_hint_token_empty",
        &["event", "message", "volume"],
    ),
    (
        "client.cache.anchor_hint_unpersistable",
        &["event", "message", "volume"],
    ),
    (
        "client.cache.anchor_dir_create_failed",
        &["event", "message", "volume", "error"],
    ),
    (
        "client.cache.anchor_write_failed",
        &["event", "message", "volume", "error"],
    ),
    (
        "client.cache.mount_anchor_floor_absent_class",
        &["event", "message", "volume", "candidate"],
    ),
    (
        "client.cache.root_evict_parentless",
        &["event", "message", "volume", "seq"],
    ),
    (
        "client.cache.root_evict_bad_volume_dir",
        &["event", "message", "volume", "seq", "error"],
    ),
    (
        "client.cache.root_evict_failed",
        &["event", "message", "volume", "seq", "error"],
    ),
    ("client.cache.unclean_close", &["event", "message", "root"]),
    (
        "client.cache.locked_read_only",
        &["event", "message", "root"],
    ),
    (
        "client.cache.read_bad_fanout",
        &["event", "message", "id", "error"],
    ),
    (
        "client.cache.object_hash_mismatch",
        &["event", "message", "id"],
    ),
    (
        "client.cache.object_oversized",
        &["event", "message", "id", "len"],
    ),
    (
        "client.cache.root_read_bad_volume_dir",
        &["event", "message", "volume", "seq", "error"],
    ),
    (
        "client.cache.root_oversized",
        &["event", "message", "volume", "seq", "len"],
    ),
    (
        "client.cache.maintain_flush_failed",
        &["event", "message", "error"],
    ),
    (
        "client.cache.maintain_compaction_failed",
        &["event", "message", "error"],
    ),
    (
        "client.transport.proxy_variable_ignored",
        &["event", "message", "variable"],
    ),
    (
        "client.snapshot.temp_file_left",
        &["event", "message", "from", "to", "error"],
    ),
    (
        "client.transport.degraded_serve_keyless",
        &["event", "message", "volume"],
    ),
    (
        "client.transport.cached_head_fallback",
        &["event", "message", "volume", "seq", "age"],
    ),
    (
        "client.store.object_parentless",
        &["event", "message", "path"],
    ),
    (
        "client.store.object_bad_fanout",
        &["event", "message", "fanout", "error"],
    ),
    (
        "client.store.object_irregular_leaf",
        &["event", "message", "path"],
    ),
    (
        "client.store.object_leaf_unclassified",
        &["event", "message", "path", "error"],
    ),
    (
        "client.store.put_bad_fanout",
        &["event", "message", "fanout", "error"],
    ),
    (
        "client.store.put_irregular_leaf",
        &["event", "message", "path"],
    ),
    (
        "client.store.get_bad_fanout",
        &["event", "message", "fanout", "error"],
    ),
    (
        "client.store.open_bad_txn_dir",
        &["event", "message", "path"],
    ),
    (
        "client.store.open_txn_orphan_stuck",
        &["event", "message", "path", "error"],
    ),
    (
        "client.store.open_txn_swept",
        &["event", "message", "swept", "skipped"],
    ),
    (
        "client.seam.attempt_retry",
        &["event", "message", "seam", "class", "error"],
    ),
    (
        "client.seam.attempt_retry",
        &["event", "message", "seam", "class", "error"],
    ),
    (
        "client.seam.attempt_retry",
        &["event", "message", "seam", "class", "error"],
    ),
    (
        "client.writable.shutdown_coordination_failed",
        &["event", "message", "coordination", "cache_closed"],
    ),
    (
        "client.mount.shutdown_cache_close_failed",
        &["event", "message", "root", "error"],
    ),
    (
        "client.mount.startup_counters",
        &[
            "event",
            "message",
            "preamble_us",
            "head_hint_requests",
            "head_root_requests",
            "head_max_seq_requests",
            "inflight_high_water",
            "window",
            "origin_requests",
            "origin_sheds",
            "origin_requests_total",
            "wants_bin",
            "wants_meta",
            "wants_total",
            "cache_hits",
            "cache_misses",
        ],
    ),
    (
        "client.mount.read_counters",
        &[
            "event",
            "message",
            "via",
            "inflight_high_water",
            "window",
            "origin_requests",
            "origin_sheds",
            "origin_requests_total",
            "wants_bin",
            "wants_meta",
            "wants_total",
            "cache_hits",
            "cache_misses",
            "ram_hits",
            "ram_misses",
            "ram_evictions",
            "ram_oversized_bypasses",
            "ram_entries",
            "ram_bytes",
            "ram_peak_entries",
            "ram_peak_bytes",
            "ram_max_entries",
            "ram_max_bytes",
        ],
    ),
    (
        "client.mount.drop_cache_close_failed",
        &["event", "message", "root", "error"],
    ),
    (
        "client.cache.anchor_oversized",
        &["event", "message", "volume", "len"],
    ),
    (
        "client.cache.anchor_unparsable",
        &["event", "message", "volume"],
    ),
    (
        "client.cache.mount_anchor_hint_line",
        &["event", "message", "volume"],
    ),
    (
        "client.object.unlink_parentless",
        &["event", "message", "path", "context"],
    ),
    (
        "client.object.unlink_foreign_fanout",
        &["event", "message", "fanout", "context"],
    ),
    (
        "client.object.unlink_unclassified_fanout",
        &["event", "message", "fanout", "error", "context"],
    ),
    (
        "client.object.unlink_failed",
        &["event", "message", "path", "error", "context"],
    ),
    (
        "client.rebuild.skip_non_digest_name",
        &["event", "message", "name"],
    ),
    (
        "client.rebuild.skip_misplaced_name",
        &["event", "message", "name", "dir"],
    ),
    (
        "client.rebuild.skip_unreadable_metadata",
        &["event", "message", "path", "error"],
    ),
    (
        "client.rebuild.skip_irregular_file",
        &["event", "message", "path"],
    ),
    (
        "client.rebuild.skip_oversized_file",
        &["event", "message", "path", "len"],
    ),
    (
        "client.rebuild.skip_unindexable_size",
        &["event", "message", "path", "len"],
    ),
    (
        "client.rebuild.skip_non_fanout_name",
        &["event", "message", "name"],
    ),
    (
        "client.rebuild.skip_unreadable_fanout",
        &["event", "message", "path", "error"],
    ),
    (
        "client.rebuild.skip_non_directory",
        &["event", "message", "path"],
    ),
    (
        "client.rebuild.adoption_cap_reached",
        &["event", "message", "dropped", "adoption_cap"],
    ),
    ("client.rebuild.rewrite_low_space", &["event", "message"]),
    (
        "client.cache.index_oversized",
        &["event", "message", "path", "len", "what"],
    ),
    (
        "client.cache.index_grew_during_read",
        &["event", "message", "path", "len", "what"],
    ),
    (
        "client.cache.journal_missing",
        &["event", "message", "root"],
    ),
    (
        "client.cache.open_txn_orphan_stuck",
        &["event", "message", "path", "error"],
    ),
    (
        "client.cache.open_txn_swept",
        &["event", "message", "swept", "skipped"],
    ),
    (
        "client.structure.walk",
        &[
            "event",
            "message",
            "round",
            "outcome",
            "needs",
            "hints",
            "admits",
            "pool_len",
            "pool_used",
        ],
    ),
    (
        "client.mount.unmount_failed",
        &["event", "message", "error"],
    ),
    ("client.mount.lazy_detach", &["event", "message"]),
    (
        "client.mount.detach_failed",
        &["event", "message", "unmount_error", "detach_error"],
    ),
    (
        "client.mount.signal_readiness_missing",
        &["event", "message"],
    ),
    (
        "client.mount.root_mismatch",
        &["event", "message", "volume", "finding"],
    ),
    ("client.mount.sigint_runtime_failed", &["event", "message"]),
    (
        "client.mount.sigint_handler_failed",
        &["event", "message", "error"],
    ),
    ("client.mount.sigint_stream_ended", &["event", "message"]),
    ("client.mount.sigterm_runtime_failed", &["event", "message"]),
    ("client.mount.sigterm_handler_failed", &["event", "message"]),
    (
        "client.mount.detach_target_unavailable",
        &["event", "message", "error"],
    ),
    (
        "client.mount.signal_unmount",
        &["event", "message", "signal"],
    ),
    ("client.mount.session_error", &["event", "message", "error"]),
    (
        "client.mount.session_outlived_unmount",
        &["event", "message", "listed", "connection"],
    ),
    ("client.mount.session_panic", &["event", "message"]),
    ("client.mount.worker_panic", &["event", "message"]),
    (
        "client.mount.identity_unavailable",
        &["event", "message", "error"],
    ),
    ("client.mount.session_aborted", &["event", "message"]),
    (
        "client.sync.registration_timing_unavailable",
        &["event", "message"],
    ),
];

/// Builds samples of every event, in the order of [`EVENT_INVENTORY`].
///
/// # Panics
/// Panics if the fixed bytes give no publish operation id.
#[must_use]
pub fn events() -> Vec<ClientEvent> {
    vec![
        ClientEvent::commit_contention(4, 1),
        ClientEvent::commit_backoff(BackoffCause::Outage, BackoffOutcome::Entered),
        ClientEvent::commit_backoff(
            BackoffCause::Stall,
            BackoffOutcome::Recovered { attempts: 3 },
        ),
        ClientEvent::workspace_exhausted(1_073_741_825, 1_073_741_824),
        ClientEvent::overlay_cap_exhausted(134_217_728, 96_624_009, 33_814_682, 34_180, 98_685_463),
        ClientEvent::commit_stopped(CommitStopCause::Fenced),
        ClientEvent::recover(RecoverEvent::JournalFinished(7)),
        ClientEvent::recover(RecoverEvent::JournalBlocked("release")),
        ClientEvent::recover(RecoverEvent::Nothing),
        ClientEvent::recovery_signing_key_refused(),
        ClientEvent::recover(RecoverEvent::Subsumed(crate::SubsumedRelation::Equal, 9)),
        ClientEvent::recover(RecoverEvent::Stale),
        ClientEvent::recover(RecoverEvent::Landed(9)),
        ClientEvent::recover(RecoverEvent::ArchivedLanded(9)),
        ClientEvent::recover(RecoverEvent::Rebased(2)),
        ClientEvent::recover(RecoverEvent::Conflict),
        ClientEvent::recover(RecoverEvent::SelectionChanged("none")),
        ClientEvent::recover(RecoverEvent::LandedUnowned),
        ClientEvent::recover(RecoverEvent::FenceSettled("released")),
        ClientEvent::recover(RecoverEvent::Unresolved(2)),
        ClientEvent::recover(RecoverEvent::Resent(2)),
        ClientEvent::conflict_detail(),
        ClientEvent::overlay_recovery(
            RecoveryClass::Repaired,
            7,
            800,
            9,
            4096,
            true,
            crate::OverlayOwed {
                owed: 512,
                stages: 2048,
                projected: 256,
                ownership: 1024,
                completion: 1732,
                writer: 64,
                journal: 117,
            },
            [2, 12],
        ),
        ClientEvent::stage_rolled_back(9, 2, 10, 8, 6, crate::RollbackMethod::Undone, true),
        ClientEvent::stage_rolled_back(10, 3, 6, 0, 6, crate::RollbackMethod::RolledBack, false),
        ClientEvent::overlay_refused(FailureClass::Corrupt, 9, 7, 800),
        ClientEvent::overlay_discard_refused(crate::OverlayRefusal::ForeignCustody),
        ClientEvent::overlay_reconcile_refused(crate::OverlayRefusal::Unresolved),
        ClientEvent::overlay_sweep(7, 800),
        ClientEvent::overlay_failures_dropped(3),
        #[cfg(any(test, feature = "overlay-fault-tests"))]
        ClientEvent::overlay_fault(OverlayFaultPoint::StageWrite, FaultPhase::Before, 2, 9),
        #[cfg(any(test, feature = "overlay-fault-tests"))]
        ClientEvent::sync_fault(
            SyncFaultPoint::Capture,
            SyncFaultPhase::After,
            2,
            SyncObjectKind::None,
        ),
        ClientEvent::op_begin(OperationKind::Commit),
        ClientEvent::op_end(OperationKind::Commit, Outcome::Ok),
        ClientEvent::op_retry(OperationKind::Rebase, 3, RetryReason::Conflict),
        ClientEvent::op_failed(OperationKind::Fsync, FailureClass::Io),
        ClientEvent::metrics_export_failed(MetricsFailureClass::Internal),
        ClientEvent::publish_bound(
            PublishOperationId::draw(&mut SeedRandom, 8)
                .unwrap_or_else(|error| panic!("{error:?}")),
        ),
        ClientEvent::log_config(LogFormat::Json, LogDestination::File),
        ClientEvent::log_filter_rejected(
            FilterSource::RustLog,
            FilterRejection::Malformed,
            FilterDetail::Malformed,
        ),
        ClientEvent::mount_view(crate::ViewCause::Landed, crate::ViewOutcome::Installed, 9),
        ClientEvent::mount_view(crate::ViewCause::Landed, crate::ViewOutcome::Refused, 9),
        ClientEvent::mount_unmounted(
            crate::UnmountTrigger::SessionEnd,
            crate::UnmountOutcome::Committed,
            9,
            12,
        ),
        ClientEvent::mount_unmount_left(
            crate::UnmountTrigger::SessionEnd,
            crate::UnmountOutcome::Incomplete,
            crate::UnmountCause::Deadline,
            Some([1, 2, 3]),
            12,
        ),
        ClientEvent::mount_unmount_left(
            crate::UnmountTrigger::Start,
            crate::UnmountOutcome::Incomplete,
            crate::UnmountCause::Internal,
            None,
            12,
        ),
    ]
}

/// Randomness that always gives the same byte, for ids that tests compare.
#[derive(Debug)]
pub struct SeedRandom;
impl granary_core::secure_random::SecureRandom for SeedRandom {
    fn fill(
        &mut self,
        bytes: &mut [u8],
    ) -> Result<(), granary_core::secure_random::EntropyUnavailable> {
        bytes.fill(42);
        Ok(())
    }
}

/// The name and the fields that each entry of [`events`] must show.
pub const EVENT_INVENTORY: &[(&str, &[&str])] = &[
    ("commit.contention", &["event", "commits", "conflicts"]),
    ("commit.backoff", &["event", "cause", "outcome"]),
    ("commit.backoff", &["event", "cause", "outcome", "attempts"]),
    (
        "sync.workspace_exhausted",
        &["event", "reason", "needed", "limit"],
    ),
    (
        "overlay.cap_exhausted",
        &[
            "event", "reason", "cap", "charged", "reserved", "captured", "needed",
        ],
    ),
    ("commit.stopped", &["event", "cause"]),
    ("recover.journal_finished", &["event", "base_seq"]),
    ("recover.journal_blocked", &["event", "reason"]),
    ("recover.nothing", &["event"]),
    ("recover.signing_key_refused", &["event"]),
    ("recover.subsumed", &["event", "relation", "seq"]),
    ("recover.stale", &["event"]),
    ("recover.landed", &["event", "seq"]),
    ("recover.archived_landed", &["event", "seq"]),
    ("recover.rebased", &["event", "chain_len"]),
    ("recover.conflict", &["event", "path"]),
    ("recover.selection_changed", &["event", "token"]),
    ("recover.landed_unowned", &["event"]),
    ("recover.fence_settled", &["event", "how"]),
    ("recover.unresolved", &["event", "seq"]),
    ("recover.resent", &["event", "seq"]),
    ("op.conflict", &["event", "path", "class"]),
    (
        "overlay.recovery",
        &[
            "event",
            "outcome",
            "files",
            "bytes",
            "record_index",
            "cap",
            "commit_requested",
            "owed",
            "stage_reserve",
            "projected_reserve",
            "ownership_reserve",
            "completion_reserve",
            "writer_reserve",
            "journal_reserve",
            "rolled_back_stages",
            "rolled_back_bytes",
        ],
    ),
    (
        "overlay.stage_rolled_back",
        &[
            "event",
            "rollback_seq",
            "stage_id",
            "old_size",
            "restored_size",
            "discarded_bytes",
            "how",
            "path",
        ],
    ),
    (
        "overlay.stage_rolled_back",
        &[
            "event",
            "rollback_seq",
            "stage_id",
            "old_size",
            "restored_size",
            "discarded_bytes",
            "how",
        ],
    ),
    (
        "overlay.refused",
        &["event", "class", "record_index", "files", "bytes"],
    ),
    ("overlay.discard_refused", &["event", "reason"]),
    ("overlay.reconcile_refused", &["event", "reason"]),
    ("overlay.sweep", &["event", "files", "bytes"]),
    ("overlay.failures_dropped", &["event", "dropped"]),
    #[cfg(any(test, feature = "overlay-fault-tests"))]
    (
        "overlay.fault",
        &["event", "point", "phase", "occurrence", "record_index"],
    ),
    #[cfg(any(test, feature = "overlay-fault-tests"))]
    (
        "sync.fault",
        &["event", "point", "phase", "occurrence", "object_kind"],
    ),
    ("op.begin", &["event", "kind"]),
    ("op.end", &["event", "kind", "outcome"]),
    ("op.retry", &["event", "kind", "attempt", "reason"]),
    ("op.failed", &["event", "kind", "class"]),
    ("metrics.export_failed", &["event", "class"]),
    ("op.publish_bound", &["event", "publish_operation"]),
    ("log.config", &["event", "format", "destination"]),
    (
        "log.filter_rejected",
        &["event", "source", "reason", "detail"],
    ),
    ("mount.view", &["event", "cause", "outcome", "seq"]),
    ("mount.view", &["event", "cause", "outcome", "seq"]),
    (
        "mount.unmount",
        &["event", "trigger", "outcome", "seq", "elapsed_ms"],
    ),
    (
        "mount.unmount",
        &[
            "event",
            "trigger",
            "outcome",
            "cause",
            "files",
            "bytes",
            "operations",
            "elapsed_ms",
        ],
    ),
    (
        "mount.unmount",
        &["event", "trigger", "outcome", "cause", "elapsed_ms"],
    ),
];

/// Returns whether one log line belongs to the event `name`.
#[must_use]
pub fn has_identity(record: &str, name: &str) -> bool {
    // The encoders escape quotes inside a value, so a message or a path that
    // mentions an event never contains these exact characters.
    record.contains(&format!("\"event\":\"{name}\""))
        || record.contains(&format!(" event=\"{name}\""))
        // The text form of the structure walk has a header instead of the field.
        // The first target in a text record is its own: its fields follow it.
        || (name == "client.structure.walk"
            && record.starts_with(" INFO ")
            && record
                .split_once(" granary_client::")
                .is_some_and(|(_, rest)| rest.starts_with("resolve: structure walk ")))
}
