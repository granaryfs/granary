// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The recent-logs member's record check: one JSON object line, scanned for
//! the restricted grammar the client's records already satisfy, and held to
//! the closed key set of the event it names.
use crate::support::{Result, SupportError, require};

/// Most top-level keys a record may carry before it is refused outright.
const KEYS_MAX: usize = 32;
/// The keys of one operation span inside a record's `spans` array.
const SPAN_KEYS: &[&str] = &["name", "op", "kind"];
/// Keys every tracing-encoded record carries or may carry besides its fields.
const TRACED_KEYS: &[&str] = &["level", "target", "event", "spans"];
/// Records the client writes outside the tracing encoder, with their exact keys.
const FIXED_EVENTS: &[(&str, &[&str])] = &[
    ("log.record_refused", &["level", "event", "reason"]),
    ("log.line", &["event", "message", "path", "class"]),
    (
        "log.sink_loss",
        &["event", "telemetry_dropped", "protected_lost", "local_lost"],
    ),
];
/// Every tracing-encoded event with its fields other than `event`. A record
/// carries those and `TRACED_KEYS`.
const TRACED_EVENTS: &[(&str, &[&str])] = &[
    ("op.conflict", &["path", "class"]),
    ("overlay.discard_refused", &["reason"]),
    ("overlay.reconcile_refused", &["reason"]),
    ("recover.signing_key_refused", &[]),
    (
        "overlay.recovery",
        &[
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
        "overlay.refused",
        &["class", "record_index", "files", "bytes"],
    ),
    ("overlay.sweep", &["files", "bytes"]),
    (
        "overlay.fault",
        &["point", "phase", "occurrence", "record_index"],
    ),
    (
        "sync.fault",
        &["point", "phase", "occurrence", "object_kind"],
    ),
    ("op.begin", &["kind"]),
    ("op.end", &["kind", "outcome"]),
    ("op.retry", &["kind", "attempt", "reason"]),
    ("op.failed", &["kind", "class"]),
    ("metrics.export_failed", &["class"]),
    ("overlay.failures_dropped", &["dropped"]),
    ("commit.contention", &["commits", "conflicts"]),
    ("commit.backoff", &["cause", "outcome", "attempts"]),
    ("sync.workspace_exhausted", &["reason", "needed", "limit"]),
    (
        "overlay.cap_exhausted",
        &["reason", "cap", "charged", "reserved", "captured", "needed"],
    ),
    ("commit.stopped", &["cause"]),
    ("recover.nothing", &[]),
    ("recover.subsumed", &["relation", "seq"]),
    ("recover.stale", &[]),
    ("recover.landed", &["seq"]),
    ("recover.archived_landed", &["seq"]),
    ("recover.rebased", &["chain_len"]),
    ("recover.conflict", &["path"]),
    ("recover.selection_changed", &["token"]),
    ("recover.landed_unowned", &[]),
    ("recover.fence_settled", &["how"]),
    ("recover.journal_finished", &["base_seq"]),
    ("recover.journal_blocked", &["reason"]),
    ("recover.unresolved", &["seq"]),
    ("recover.resent", &["seq"]),
    ("op.publish_bound", &["publish_operation"]),
    ("log.config", &["format", "destination"]),
    ("log.filter_rejected", &["source", "reason", "detail"]),
    ("mount.view", &["cause", "outcome", "seq"]),
    // Every field any of the event's levels carries: a record holds the
    // ones its own level does.
    (
        "mount.unmount",
        &[
            "trigger",
            "outcome",
            "seq",
            "cause",
            "files",
            "bytes",
            "operations",
            "elapsed_ms",
        ],
    ),
    ("client.cache.journal_appends_stopped", &["message"]),
    ("client.cache.journal_flush_failed", &["message", "error"]),
    ("client.cache.compaction_failed", &["message", "error"]),
    (
        "client.cache.journal_buffer_overflow",
        &["message", "dropped_records", "dropped_bytes"],
    ),
    ("client.cache.journal_flush_low_space", &["message"]),
    ("client.cache.compaction_low_space", &["message"]),
    ("client.cache.journal_truncate_low_space", &["message"]),
    (
        "client.cache.eviction_exhausted",
        &["message", "total_bytes", "quota"],
    ),
    ("client.cache.insert_parentless", &["message", "id"]),
    (
        "client.cache.insert_bad_fanout",
        &["message", "id", "error"],
    ),
    (
        "client.cache.insert_directory_collision",
        &["message", "id", "path"],
    ),
    (
        "client.cache.insert_foreign_entry",
        &["message", "id", "path"],
    ),
    (
        "client.cache.insert_inspect_failed",
        &["message", "id", "error"],
    ),
    (
        "client.cache.insert_over_quota",
        &["message", "id", "len", "quota"],
    ),
    (
        "client.cache.insert_stage_failed",
        &["message", "id", "error"],
    ),
    ("client.cache.insert_low_space", &["message", "id", "len"]),
    (
        "client.cache.insert_fanout_create_failed",
        &["message", "id", "error"],
    ),
    (
        "client.cache.insert_write_failed",
        &["message", "id", "error"],
    ),
    (
        "client.cache.insert_unindexable_size",
        &["message", "id", "len"],
    ),
    (
        "client.cache.root_write_parentless",
        &["message", "volume", "seq"],
    ),
    (
        "client.cache.root_write_bad_volume_dir",
        &["message", "volume", "seq", "error"],
    ),
    (
        "client.cache.root_write_directory_collision",
        &["message", "volume", "seq", "path"],
    ),
    (
        "client.cache.root_write_foreign_entry",
        &["message", "volume", "seq", "path"],
    ),
    (
        "client.cache.root_write_unclassified",
        &["message", "volume", "seq", "error"],
    ),
    (
        "client.cache.root_write_low_space",
        &["message", "volume", "seq", "len"],
    ),
    (
        "client.cache.root_write_volume_create_failed",
        &["message", "volume", "error"],
    ),
    (
        "client.cache.root_write_failed",
        &["message", "volume", "seq", "error"],
    ),
    (
        "client.cache.anchor_floor_absent_class",
        &["message", "volume", "candidate"],
    ),
    (
        "client.cache.anchor_hint_token_empty",
        &["message", "volume"],
    ),
    (
        "client.cache.anchor_hint_unpersistable",
        &["message", "volume"],
    ),
    (
        "client.cache.anchor_dir_create_failed",
        &["message", "volume", "error"],
    ),
    (
        "client.cache.anchor_write_failed",
        &["message", "volume", "error"],
    ),
    (
        "client.cache.mount_anchor_floor_absent_class",
        &["message", "volume", "candidate"],
    ),
    (
        "client.cache.root_evict_parentless",
        &["message", "volume", "seq"],
    ),
    (
        "client.cache.root_evict_bad_volume_dir",
        &["message", "volume", "seq", "error"],
    ),
    (
        "client.cache.root_evict_failed",
        &["message", "volume", "seq", "error"],
    ),
    ("client.cache.unclean_close", &["message", "root"]),
    ("client.cache.locked_read_only", &["message", "root"]),
    ("client.cache.read_bad_fanout", &["message", "id", "error"]),
    ("client.cache.object_hash_mismatch", &["message", "id"]),
    ("client.cache.object_oversized", &["message", "id", "len"]),
    (
        "client.cache.root_read_bad_volume_dir",
        &["message", "volume", "seq", "error"],
    ),
    (
        "client.cache.root_oversized",
        &["message", "volume", "seq", "len"],
    ),
    ("client.cache.maintain_flush_failed", &["message", "error"]),
    (
        "client.cache.maintain_compaction_failed",
        &["message", "error"],
    ),
    (
        "client.transport.proxy_variable_ignored",
        &["message", "variable"],
    ),
    (
        "client.snapshot.temp_file_left",
        &["message", "from", "to", "error"],
    ),
    (
        "client.transport.degraded_serve_keyless",
        &["message", "volume"],
    ),
    (
        "client.transport.cached_head_fallback",
        &["message", "volume", "seq", "age"],
    ),
    ("client.store.object_parentless", &["message", "path"]),
    (
        "client.store.object_bad_fanout",
        &["message", "fanout", "error"],
    ),
    ("client.store.object_irregular_leaf", &["message", "path"]),
    (
        "client.store.object_leaf_unclassified",
        &["message", "path", "error"],
    ),
    (
        "client.store.put_bad_fanout",
        &["message", "fanout", "error"],
    ),
    ("client.store.put_irregular_leaf", &["message", "path"]),
    (
        "client.store.get_bad_fanout",
        &["message", "fanout", "error"],
    ),
    ("client.store.open_bad_txn_dir", &["message", "path"]),
    (
        "client.store.open_txn_orphan_stuck",
        &["message", "path", "error"],
    ),
    (
        "client.store.open_txn_swept",
        &["message", "swept", "skipped"],
    ),
    (
        "client.seam.attempt_retry",
        &["message", "seam", "class", "error"],
    ),
    (
        "client.writable.shutdown_coordination_failed",
        &["message", "coordination", "cache_closed"],
    ),
    (
        "client.mount.shutdown_cache_close_failed",
        &["message", "root", "error"],
    ),
    (
        "client.mount.startup_counters",
        &[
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
        &["message", "root", "error"],
    ),
    (
        "client.cache.anchor_oversized",
        &["message", "volume", "len"],
    ),
    ("client.cache.anchor_unparsable", &["message", "volume"]),
    (
        "client.cache.mount_anchor_hint_line",
        &["message", "volume"],
    ),
    (
        "client.object.unlink_parentless",
        &["message", "path", "context"],
    ),
    (
        "client.object.unlink_foreign_fanout",
        &["message", "fanout", "context"],
    ),
    (
        "client.object.unlink_unclassified_fanout",
        &["message", "fanout", "error", "context"],
    ),
    (
        "client.object.unlink_failed",
        &["message", "path", "error", "context"],
    ),
    ("client.rebuild.skip_non_digest_name", &["message", "name"]),
    (
        "client.rebuild.skip_misplaced_name",
        &["message", "name", "dir"],
    ),
    (
        "client.rebuild.skip_unreadable_metadata",
        &["message", "path", "error"],
    ),
    ("client.rebuild.skip_irregular_file", &["message", "path"]),
    (
        "client.rebuild.skip_oversized_file",
        &["message", "path", "len"],
    ),
    (
        "client.rebuild.skip_unindexable_size",
        &["message", "path", "len"],
    ),
    ("client.rebuild.skip_non_fanout_name", &["message", "name"]),
    (
        "client.rebuild.skip_unreadable_fanout",
        &["message", "path", "error"],
    ),
    ("client.rebuild.skip_non_directory", &["message", "path"]),
    (
        "client.rebuild.adoption_cap_reached",
        &["message", "dropped", "adoption_cap"],
    ),
    ("client.rebuild.rewrite_low_space", &["message"]),
    (
        "client.cache.index_oversized",
        &["message", "path", "len", "what"],
    ),
    (
        "client.cache.index_grew_during_read",
        &["message", "path", "len", "what"],
    ),
    ("client.cache.journal_missing", &["message", "root"]),
    (
        "client.cache.open_txn_orphan_stuck",
        &["message", "path", "error"],
    ),
    (
        "client.cache.open_txn_swept",
        &["message", "swept", "skipped"],
    ),
    (
        "client.structure.walk",
        &[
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
    ("client.mount.unmount_failed", &["message", "error"]),
    ("client.mount.lazy_detach", &["message"]),
    (
        "client.mount.detach_failed",
        &["message", "unmount_error", "detach_error"],
    ),
    ("client.mount.signal_readiness_missing", &["message"]),
    (
        "client.mount.root_mismatch",
        &["message", "volume", "finding"],
    ),
    ("client.mount.sigint_runtime_failed", &["message"]),
    ("client.mount.sigint_handler_failed", &["message", "error"]),
    ("client.mount.sigint_stream_ended", &["message"]),
    ("client.mount.sigterm_runtime_failed", &["message"]),
    ("client.mount.sigterm_handler_failed", &["message"]),
    (
        "client.mount.detach_target_unavailable",
        &["message", "error"],
    ),
    ("client.mount.signal_unmount", &["message", "signal"]),
    ("client.mount.session_error", &["message", "error"]),
    (
        "client.mount.session_outlived_unmount",
        &["message", "listed", "connection"],
    ),
    ("client.mount.session_panic", &["message"]),
    ("client.mount.worker_panic", &["message"]),
    ("client.mount.identity_unavailable", &["message", "error"]),
    ("client.mount.session_aborted", &["message"]),
    ("client.sync.registration_timing_unavailable", &["message"]),
];

/// Earlier client diagnostic names, each with the current event that replaces
/// it. An archive an earlier client wrote names these, and such a record is held
/// to the current event's key set. The guide
/// `docs/operating-client-observability.md` publishes the same table. A later
/// change to a current name needs a new row here, and the existing row for that
/// event must point to the new name, so both rows then share it.
const RENAMED_EVENTS: &[(&str, &str)] = &[
    (
        "client.cache.journal.is.broken.after.a.failed.reopen.mid",
        "client.cache.journal_appends_stopped",
    ),
    (
        "client.cache.journal.flush.failed.records.stay.buffered",
        "client.cache.journal_flush_failed",
    ),
    (
        "client.cache.compaction.failed.journal.left.uncompacted",
        "client.cache.compaction_failed",
    ),
    (
        "client.cache.journal.buffer.exceeded.its.cap.under.sustained.free",
        "client.cache.journal_buffer_overflow",
    ),
    (
        "client.cache.journal.flush.refused.by.the.free.space.watermark",
        "client.cache.journal_flush_low_space",
    ),
    (
        "client.cache.compaction.refused.by.the.free.space.watermark.snapshot",
        "client.cache.compaction_low_space",
    ),
    (
        "client.cache.compaction.refused.by.the.free.space.watermark.before",
        "client.cache.journal_truncate_low_space",
    ),
    (
        "client.cache.eviction.found.nothing.left.to.evict.the.insert",
        "client.cache.eviction_exhausted",
    ),
    (
        "client.cache.insert.the.object.path.has.no.fanout.parent",
        "client.cache.insert_parentless",
    ),
    (
        "client.cache.insert.refused.the.object.fanout.is.not.a",
        "client.cache.insert_bad_fanout",
    ),
    (
        "client.cache.insert.declined.a.directory.occupies.the.object.path",
        "client.cache.insert_directory_collision",
    ),
    (
        "client.cache.insert.a.foreign.entry.sits.at.the.object",
        "client.cache.insert_foreign_entry",
    ),
    (
        "client.cache.insert.failed.to.inspect.the.object.path",
        "client.cache.insert_inspect_failed",
    ),
    (
        "client.cache.insert.refused.object.is.larger.than.the.whole",
        "client.cache.insert_over_quota",
    ),
    (
        "client.cache.insert.failed.to.stage.the.object.nothing.was",
        "client.cache.insert_stage_failed",
    ),
    (
        "client.cache.insert.refused.by.the.free.space.watermark",
        "client.cache.insert_low_space",
    ),
    (
        "client.cache.insert.failed.to.create.its.fanout.directory",
        "client.cache.insert_fanout_create_failed",
    ),
    (
        "client.cache.insert.failed.to.write.the.object",
        "client.cache.insert_write_failed",
    ),
    (
        "client.cache.insert.object.too.large.to.index.the.file",
        "client.cache.insert_unindexable_size",
    ),
    (
        "client.cache.root.write.skipped.the.root.path.has.no",
        "client.cache.root_write_parentless",
    ),
    (
        "client.cache.root.write.skipped.the.volume.directory.is.not",
        "client.cache.root_write_bad_volume_dir",
    ),
    (
        "client.cache.root.write.skipped.a.directory.occupies.the.destination",
        "client.cache.root_write_directory_collision",
    ),
    (
        "client.cache.root.write.a.foreign.entry.sits.at.the",
        "client.cache.root_write_foreign_entry",
    ),
    (
        "client.cache.root.write.skipped.the.destination.could.not.be",
        "client.cache.root_write_unclassified",
    ),
    (
        "client.cache.root.write.refused.by.the.free.space.watermark",
        "client.cache.root_write_low_space",
    ),
    (
        "client.cache.root.write.failed.to.create.its.volume.directory",
        "client.cache.root_write_volume_create_failed",
    ),
    (
        "client.cache.root.write.failed",
        "client.cache.root_write_failed",
    ),
    (
        "client.anchor.floor.candidate.is.an.absent.class.seq.refusing",
        "client.cache.anchor_floor_absent_class",
    ),
    (
        "client.hint.token.is.empty.an.etag.less.backend.retaining",
        "client.cache.anchor_hint_token_empty",
    ),
    (
        "client.hint.is.unpersistable.token.bytes.length.stamp.sign.or",
        "client.cache.anchor_hint_unpersistable",
    ),
    (
        "client.cache.anchor.write.failed.to.create.its.directory",
        "client.cache.anchor_dir_create_failed",
    ),
    (
        "client.cache.anchor.write.failed",
        "client.cache.anchor_write_failed",
    ),
    (
        "client.mount.anchor.floor.candidate.is.an.absent.class.seq",
        "client.cache.mount_anchor_floor_absent_class",
    ),
    (
        "client.cache.root.eviction.skipped.the.root.path.has.no",
        "client.cache.root_evict_parentless",
    ),
    (
        "client.cache.root.eviction.skipped.the.volume.directory.is.not",
        "client.cache.root_evict_bad_volume_dir",
    ),
    (
        "client.cache.root.eviction.failed.to.remove.the.file",
        "client.cache.root_evict_failed",
    ),
    (
        "client.cache.guard.present.at.open.the.previous.writer.did",
        "client.cache.unclean_close",
    ),
    (
        "client.cache.lock.held.by.another.process.opening.read.only",
        "client.cache.locked_read_only",
    ),
    (
        "client.cache.read.refused.the.object.fanout.is.not.a",
        "client.cache.read_bad_fanout",
    ),
    (
        "client.cache.object.failed.hash.verification.unlinking.and.evicting",
        "client.cache.object_hash_mismatch",
    ),
    (
        "client.cache.object.exceeds.the.size.bound.treating.it.as",
        "client.cache.object_oversized",
    ),
    (
        "client.cached.root.exceeds.the.size.bound.treating.it.as",
        "client.cache.root_oversized",
    ),
    (
        "client.cache.maintain.journal.flush.failed.skipping.compaction.this.cycle",
        "client.cache.maintain_flush_failed",
    ),
    (
        "client.cache.maintain.compaction.failed",
        "client.cache.maintain_compaction_failed",
    ),
    (
        "client.set.in.the.environment.and.ignored.the.direct.s3",
        "client.transport.proxy_variable_ignored",
    ),
    (
        "client.wire.snapshot.publish.the.temp.file.could.not.be",
        "client.snapshot.temp_file_left",
    ),
    (
        "client.a.cache.dir.is.present.but.a.transport.down",
        "client.transport.degraded_serve_keyless",
    ),
    (
        "client.the.transport.gave.no.answer.falling.back.to.the",
        "client.transport.cached_head_fallback",
    ),
    (
        "client.store.an.object.path.has.no.fanout.parent.reporting",
        "client.store.object_parentless",
    ),
    (
        "client.store.an.object.fanout.is.not.a.real.directory",
        "client.store.object_bad_fanout",
    ),
    (
        "client.store.an.object.leaf.is.not.a.regular.file",
        "client.store.object_irregular_leaf",
    ),
    (
        "client.store.an.object.leaf.could.not.be.classified.reporting",
        "client.store.object_leaf_unclassified",
    ),
    (
        "client.store.put.the.object.fanout.is.not.a.real",
        "client.store.put_bad_fanout",
    ),
    (
        "client.store.put.an.object.leaf.is.not.a.regular",
        "client.store.put_irregular_leaf",
    ),
    (
        "client.store.get.the.object.fanout.is.not.a.real",
        "client.store.get_bad_fanout",
    ),
    (
        "client.store.established.open.txn.is.not.a.real.directory",
        "client.store.open_bad_txn_dir",
    ),
    (
        "client.store.established.open.an.orphaned.txn.entry.could.not",
        "client.store.open_txn_orphan_stuck",
    ),
    (
        "client.store.established.open.swept.orphaned.txn.staging.files",
        "client.store.open_txn_swept",
    ),
    (
        "client.seam.attempt.failed.retrying.once",
        "client.seam.attempt_retry",
    ),
    (
        "client.writable.shutdown.coordination.failed",
        "client.writable.shutdown_coordination_failed",
    ),
    (
        "client.mount.session.shutdown.closing.the.cache.failed.the.crash",
        "client.mount.shutdown_cache_close_failed",
    ),
    (
        "client.mount.startup.preamble.counters.before.the.read.phase",
        "client.mount.startup_counters",
    ),
    (
        "client.mount.teardown.read.path.counters.for.the.read.phase",
        "client.mount.read_counters",
    ),
    (
        "client.mount.session.drop.closing.the.cache.failed.the.crash",
        "client.mount.drop_cache_close_failed",
    ),
    (
        "client.cache.anchor.file.exceeds.the.size.bound.treating.it",
        "client.cache.anchor_oversized",
    ),
    (
        "client.cache.anchor.file.failed.strict.parse.treating.it.as",
        "client.cache.anchor_unparsable",
    ),
    (
        "client.mount.anchor.file.carries.a.hint.line.which.its",
        "client.cache.mount_anchor_hint_line",
    ),
    (
        "client.refusing.to.unlink.an.object.path.that.has.no",
        "client.object.unlink_parentless",
    ),
    (
        "client.refusing.to.unlink.an.object.through.a.foreign.fanout",
        "client.object.unlink_foreign_fanout",
    ),
    (
        "client.refusing.to.unlink.an.object.under.a.fanout.that",
        "client.object.unlink_unclassified_fanout",
    ),
    (
        "client.an.object.leaf.could.not.be.unlinked.it.stays",
        "client.object.unlink_failed",
    ),
    (
        "client.cold.rebuild.walk.skipping.a.non.digest.file.name",
        "client.rebuild.skip_non_digest_name",
    ),
    (
        "client.cold.rebuild.walk.skipping.a.file.whose.name.does",
        "client.rebuild.skip_misplaced_name",
    ),
    (
        "client.cold.rebuild.walk.skipping.an.entry.whose.metadata.could",
        "client.rebuild.skip_unreadable_metadata",
    ),
    (
        "client.cold.rebuild.walk.skipping.a.non.regular.file.entry",
        "client.rebuild.skip_irregular_file",
    ),
    (
        "client.cold.rebuild.walk.skipping.an.oversized.foreign.file",
        "client.rebuild.skip_oversized_file",
    ),
    (
        "client.cold.rebuild.walk.skipping.a.size.that.cannot.fit",
        "client.rebuild.skip_unindexable_size",
    ),
    (
        "client.cold.rebuild.walk.skipping.a.non.fanout.entry.under",
        "client.rebuild.skip_non_fanout_name",
    ),
    (
        "client.cold.rebuild.walk.skipping.a.fanout.entry.whose.type",
        "client.rebuild.skip_unreadable_fanout",
    ),
    (
        "client.cold.rebuild.walk.skipping.a.non.directory.entry.under",
        "client.rebuild.skip_non_directory",
    ),
    (
        "client.cold.rebuild.walk.the.adoption.cap.was.reached.the",
        "client.rebuild.adoption_cap_reached",
    ),
    (
        "client.cold.rebuild.walk.snapshot.rewrite.and.journal.reset.refused",
        "client.rebuild.rewrite_low_space",
    ),
    (
        "client.cache.index.file.exceeds.the.size.bound.treating.it",
        "client.cache.index_oversized",
    ),
    (
        "client.cache.index.file.grew.past.the.size.bound.between",
        "client.cache.index_grew_during_read",
    ),
    (
        "client.cache.snapshot.present.with.no.journal.a.creation.crash",
        "client.cache.journal_missing",
    ),
    (
        "client.cache.writer.open.an.orphaned.txn.entry.could.not",
        "client.cache.open_txn_orphan_stuck",
    ),
    (
        "client.cache.writer.open.swept.orphaned.txn.staging.files",
        "client.cache.open_txn_swept",
    ),
    (
        "client.gran.mount.unmount.failed.falling.back.to.a.lazy",
        "client.mount.unmount_failed",
    ),
    (
        "client.gran.mount.the.mount.was.lazily.detached.mnt.detach",
        "client.mount.lazy_detach",
    ),
    (
        "client.gran.mount.both.the.plain.unmount.and.the.mnt",
        "client.mount.detach_failed",
    ),
    (
        "client.gran.mount.a.signal.readiness.report.never.arrived.before",
        "client.mount.signal_readiness_missing",
    ),
    (
        "client.gran.mount.a.cached.root.and.the.wire.root",
        "client.mount.root_mismatch",
    ),
    (
        "client.gran.mount.could.not.build.a.runtime.for.sigint",
        "client.mount.sigint_runtime_failed",
    ),
    (
        "client.gran.mount.could.not.register.a.sigint.handler.this",
        "client.mount.sigint_handler_failed",
    ),
    (
        "client.gran.mount.the.sigint.stream.ended.without.delivering.a",
        "client.mount.sigint_stream_ended",
    ),
    (
        "client.gran.mount.could.not.build.a.runtime.for.sigterm",
        "client.mount.sigterm_runtime_failed",
    ),
    (
        "client.gran.mount.could.not.register.a.sigterm.handler.this",
        "client.mount.sigterm_handler_failed",
    ),
    (
        "client.gran.mount.detach.target.unavailable.lazy.detach.cannot.be",
        "client.mount.detach_target_unavailable",
    ),
    (
        "client.gran.mount.received.signal.unmounting",
        "client.mount.signal_unmount",
    ),
    (
        "client.gran.mount.the.fuse.session.ended.with.an.error",
        "client.mount.session_error",
    ),
    (
        "client.gran.mount.the.fuse.session.did.not.end.after.its.unmount",
        "client.mount.session_outlived_unmount",
    ),
    (
        "client.gran.mount.the.fuse.session.thread.panicked",
        "client.mount.session_panic",
    ),
    (
        "client.gran.mount.could.not.capture.the.mount.identity",
        "client.mount.identity_unavailable",
    ),
    (
        "client.gran.mount.the.fuse.session.ended.econnaborted.racing.its.unmount",
        "client.mount.session_aborted",
    ),
    (
        "client.sync.registration.timing.sample.unavailable",
        "client.sync.registration_timing_unavailable",
    ),
];

/// Every current event name a record may carry. The earlier names a record
/// may also carry are in [`bundle_record_renames`].
pub fn bundle_record_events() -> impl Iterator<Item = &'static str> {
    TRACED_EVENTS
        .iter()
        .chain(FIXED_EVENTS)
        .map(|(name, _)| *name)
}

/// Every earlier client diagnostic name, with the current event name that
/// replaced it. A record may carry either.
pub fn bundle_record_renames() -> impl Iterator<Item = (&'static str, &'static str)> {
    RENAMED_EVENTS.iter().copied()
}

/// The complete closed set of top-level keys a record of this event may
/// carry, or `None` for a name no record uses. An earlier name from
/// [`bundle_record_renames`] has its current event's set.
#[must_use]
pub fn bundle_record_keys(event: &str) -> Option<impl Iterator<Item = &'static str> + Clone> {
    let event = RENAMED_EVENTS
        .iter()
        .find(|(earlier, _)| *earlier == event)
        .map_or(event, |(_, current)| *current);
    let (shared, own) =
        if let Some((_, keys)) = FIXED_EVENTS.iter().find(|(name, _)| *name == event) {
            (&[][..], *keys)
        } else {
            let (_, fields) = TRACED_EVENTS.iter().find(|(name, _)| *name == event)?;
            (TRACED_KEYS, *fields)
        };
    Some(shared.iter().chain(own).copied())
}

/// Whether every key is in `allowed` and none repeats.
fn distinct_keys_in(keys: &[&str], allowed: &(impl Iterator<Item = &'static str> + Clone)) -> bool {
    keys.iter().enumerate().all(|(i, key)| {
        allowed.clone().any(|name| name == *key) && !keys.iter().skip(i + 1).any(|k| k == key)
    })
}

fn syntax() -> SupportError {
    SupportError("log record syntax")
}

fn take(rest: &mut &str, prefix: &str) -> bool {
    rest.strip_prefix(prefix).is_some_and(|tail| {
        *rest = tail;
        true
    })
}

/// A quoted string, returned as written between its quotes. Only the escapes
/// the client's encoder produces are admitted: `\"`, `\\` and `\u` with four
/// lowercase hex digits naming a control character.
fn string<'a>(rest: &mut &'a str) -> Result<&'a str> {
    let body = rest.strip_prefix('"').ok_or_else(syntax)?;
    let mut chars = body.char_indices();
    while let Some((at, ch)) = chars.next() {
        match ch {
            '"' => {
                let (text, tail) = body.split_at_checked(at).ok_or_else(syntax)?;
                *rest = tail.strip_prefix('"').ok_or_else(syntax)?;
                return Ok(text);
            }
            '\\' => match chars.next() {
                Some((_, '"' | '\\')) => {}
                Some((_, 'u')) => {
                    let mut code = 0_u32;
                    for _ in 0..4 {
                        let digit = match chars.next() {
                            Some((_, hex @ ('0'..='9' | 'a'..='f'))) => hex.to_digit(16),
                            _ => None,
                        };
                        code = code * 16 + digit.ok_or_else(syntax)?;
                    }
                    require(
                        char::from_u32(code).is_some_and(char::is_control),
                        "log record syntax",
                    )?;
                }
                _ => return Err(syntax()),
            },
            _ => {}
        }
    }
    Err(syntax())
}

/// A string, a canonical unsigned decimal (a value that fits a u64) or a boolean.
fn scalar<'a>(rest: &mut &'a str) -> Result<&'a str> {
    match rest.chars().next() {
        Some('"') => string(rest),
        Some('0'..='9') => {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            let (number, tail) = rest.split_at_checked(digits).ok_or_else(syntax)?;
            require(
                number.parse::<u64>().is_ok() && (digits == 1 || !number.starts_with('0')),
                "log record syntax",
            )?;
            *rest = tail;
            Ok(number)
        }
        _ => {
            require(
                take(rest, "true") || take(rest, "false"),
                "log record syntax",
            )?;
            Ok("")
        }
    }
}

/// One flat object. The record's own object may carry the `spans` array, whose
/// elements are flat objects of their own.
fn object<'a>(
    rest: &mut &'a str,
    outer: bool,
    keys: &mut Vec<&'a str>,
    event: &mut Option<&'a str>,
) -> Result<()> {
    require(take(rest, "{"), "log record syntax")?;
    loop {
        let key = string(rest)?;
        require(take(rest, ":"), "log record syntax")?;
        require(keys.len() < KEYS_MAX, "log record key")?;
        keys.push(key);
        if outer && key == "spans" {
            spans(rest)?;
        } else {
            let value = scalar(rest)?;
            if outer && key == "event" {
                require(event.replace(value).is_none(), "log record event")?;
            }
        }
        if !take(rest, ",") {
            return require(take(rest, "}"), "log record syntax");
        }
    }
}

fn spans(rest: &mut &str) -> Result<()> {
    require(take(rest, "["), "log record syntax")?;
    loop {
        let mut keys = Vec::new();
        object(rest, false, &mut keys, &mut None)?;
        require(
            distinct_keys_in(&keys, &SPAN_KEYS.iter().copied()),
            "log record key",
        )?;
        if !take(rest, ",") {
            return require(take(rest, "]"), "log record syntax");
        }
    }
}

/// Check one complete record, newline included: framing, control characters,
/// the grammar, a known event and that event's key set.
pub(super) fn check(record: &str) -> Result<()> {
    let mut rest = record
        .strip_suffix('\n')
        .filter(|body| body.starts_with('{') && body.ends_with('}'))
        .ok_or(SupportError("log record framing"))?;
    require(!rest.chars().any(char::is_control), "log record control")?;
    let (mut keys, mut event) = (Vec::new(), None);
    object(&mut rest, true, &mut keys, &mut event)?;
    require(rest.is_empty(), "log record syntax")?;
    let allowed = event
        .and_then(bundle_record_keys)
        .ok_or(SupportError("log record event"))?;
    require(distinct_keys_in(&keys, &allowed), "log record key")
}
