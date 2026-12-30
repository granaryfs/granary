#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Deterministic fixture controls for the fleet model. No sockets."""

from collections import Counter
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import csv
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
import warnings
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "fleet_model", Path(__file__).with_name("fleet-model.py")
)
model = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(model)
LOADGEN_SPEC = importlib.util.spec_from_file_location(
    "fleet_loadgen", Path(__file__).with_name("fleet-loadgen.py")
)
loadgen = importlib.util.module_from_spec(LOADGEN_SPEC)
LOADGEN_SPEC.loader.exec_module(loadgen)

SMALL = {"installed_clients": 40, "sites": 4, "horizon_s": 900.0}


def run(**params):
    return model.run_projection(SMALL, params)


@contextmanager
def temporary_trace(data=None):
    with tempfile.TemporaryDirectory() as scratch:
        path = Path(scratch) / "trace.json"
        if isinstance(data, bytes):
            path.write_bytes(data)
        elif data is not None:
            path.write_text(json.dumps(data), encoding="utf-8")
        yield str(path)


class Determinism(unittest.TestCase):
    def test_copied_script_runs_standalone(self):
        tiny_run = ("--scenario", "sync-release", "--set", "installed_clients=1",
                    "--set", "mount=false", "--set", "data_reads_per_client=1")
        with tempfile.TemporaryDirectory() as scratch:
            script = shutil.copyfile(SPEC.origin, Path(scratch) / "fleet-model.py")
            for args in (("--help",), tiny_run):
                with self.subTest(args=args):
                    proc = subprocess.run([sys.executable, "-I", script, *args], cwd=scratch,
                                          capture_output=True, text=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    if args == ("--help",):
                        self.assertIn("--scenario", proc.stdout)
                    else:
                        row, = csv.DictReader(io.StringIO(proc.stdout))
                        self.assertEqual((row["label"], row["successful_clients"], row["client_gets"]),
                                         ("modeled", "1", "1"))

    def assert_usage_error(self, args):
        with redirect_stderr(io.StringIO()) as error, self.assertRaises(SystemExit) as refused:
            model.main(args)
        self.assertEqual(refused.exception.code, 2)
        return error.getvalue()

    def test_nonfinite_projection_refused(self):
        for params in (dict(head_poll_s=1e-316), dict(backend_bytes_per_s=1e-307),
                       dict(backend_latency_s=1e308, granary_overhead_s=1e308)):
            with self.subTest(params=params), self.assertRaises(ValueError):
                run(installed_clients=1, arrival_fraction=0, **params)

    def test_same_output_file_is_refused_before_it_is_opened(self):
        with tempfile.TemporaryDirectory() as scratch:
            target = Path(scratch) / "result"
            link = Path(scratch) / "link"
            link.symlink_to(target)
            hard_link = Path(scratch) / "hard-link"
            for exists in (False, True):
                others = [target, os.path.join(scratch, ".", "result"), link]
                if exists:
                    target.write_text("keep", encoding="utf-8")
                    hard_link.hardlink_to(target)
                    others.append(hard_link)
                for other in others:
                    with (self.subTest(exists=exists, other=other),
                          patch.object(model, "run_named",
                                       side_effect=AssertionError("started the run"))):
                        error = self.assert_usage_error(["--scenario", "normal",
                                                         "--json", str(target),
                                                         "--csv", str(other)])
                        self.assertIn("argument --csv:", error)
                        self.assertEqual(target.exists(), exists)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_both_outputs_may_be_the_null_device(self):
        with redirect_stdout(io.StringIO()):
            status = model.main(["--scenario", "normal", "--set", "installed_clients=0",
                                 "--json", "/dev/null", "--csv", "/dev/null"])
        self.assertEqual(status, 0)

    def test_modes_checked_without_clients(self):
        for key in ("content", "release"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                model.Fleet({"installed_clients": 0, key: "typo"})

    def test_parameter_validation_rejects_invalid_site_cache(self):
        with self.assertRaisesRegex(ValueError, "site_cache"):
            model.validate_params(dict(model.DEFAULTS, site_cache="typo"))

    def test_duplicate_scenarios_are_usage_errors(self):
        for names in (("normal", "normal"), ("all", "normal"), ("all", "all")):
            with self.subTest(names=names), redirect_stdout(io.StringIO()):
                error = self.assert_usage_error(["--scenario", names[0], "--scenario", names[1],
                                                 "--set", "installed_clients=0"])
                self.assertIn("duplicate scenario", error)

    def test_limits_match_protocol_table(self):
        checker = runpy.run_path(str(Path(__file__).with_name("check-protocol-constants.py")))
        limits = checker["read_expected"]()["Limit"]
        for name in ("DECLARED_MAX_EXTENT", "MAX_CONNECTIONS", "H2_MAX_CONCURRENT_STREAMS"):
            with self.subTest(protocol_limit=name):
                self.assertEqual(getattr(model, name), int(limits[name]))

    def test_fetch_window_adjustments_round_and_clamp(self):
        self.assertEqual(model.decrease_fetch_window(11), 5)
        self.assertEqual(model.decrease_fetch_window(7), 4)
        self.assertEqual(model.grow_fetch_window(30), 31)
        self.assertEqual(model.grow_fetch_window(32), 32)

    def test_percentiles_use_nearest_ranks_and_preserve_empty_samples(self):
        self.assertEqual([model.percentile([30, 10, 20], q) for q in (0, 33, 34, 67, 100)],
                         [10, 10, 20, 30, 30])
        self.assertIsNone(model.percentile([], 50))
        self.assertEqual(model.percentile_summary(list(range(20, 0, -1))),
                         {"p50": 10, "p95": 19, "p99": 20})
        self.assertEqual(model.time_percentiles([1_500_000_000]),
                         {"p50": 1.5, "p95": 1.5, "p99": 1.5})
        for summary in (model.percentile_summary, model.time_percentiles):
            with self.subTest(summary=summary.__name__):
                self.assertEqual(summary([]), {"p50": None, "p95": None, "p99": None})

    def test_shared_limits_and_helpers_match_the_load_generator(self):
        for name in ("FETCH_WINDOW", "FETCH_INFLIGHT_BYTES", "GRAIN_UNPACKED_MAX",
                     "FRAME_COMP_MAX", "WINDOW_FLOOR", "UNAVAILABLE_RETRY_WAITS_S",
                     "DECLARED_MAX_EXTENT", "MAX_CONNECTIONS"):
            with self.subTest(limit=name):
                self.assertEqual(getattr(model, name), getattr(loadgen, name))
        for name in ("decrease_fetch_window", "grow_fetch_window"):
            for window in range(model.WINDOW_FLOOR, model.FETCH_WINDOW + 1):
                with self.subTest(helper=name, window=window):
                    self.assertEqual(getattr(model, name)(window), getattr(loadgen, name)(window))
        for size in (0, 1, 2, 3, 20, 101):
            sample = [index * 7 % 101 for index in range(size)]
            with self.subTest(sample_size=size):
                self.assertEqual(model.percentile_summary(sample),
                                 loadgen.percentile_summary(sample))
                for q in range(101):
                    self.assertEqual(model.percentile(sample, q), loadgen.percentile(sample, q))
        with tempfile.TemporaryDirectory() as scratch:
            existing = Path(scratch) / "existing"
            existing.write_text("", encoding="utf-8")
            missing = Path(scratch) / "missing"
            link = Path(scratch) / "link"
            link.symlink_to(existing)
            for first, second, same in ((existing, existing, True), (missing, missing, True),
                                        (existing, link, True), (existing, missing, False),
                                        (Path("/dev/null"), Path("/dev/null"), False)):
                with self.subTest(first=first.name, second=second.name):
                    self.assertIs(model.same_file(first, second), same)
                    self.assertIs(loadgen.same_file(first, second), same)
        for script in (model, loadgen):
            with (self.subTest(script=script.__name__, working_directory="deleted"),
                  patch.object(script.os, "getcwd", side_effect=FileNotFoundError)):
                self.assertIs(script.same_file("missing", "missing"), False)

    def test_sweep_rejects_conflicting_axes(self):
        for key, value in (("arrival_fraction", 0.5), ("site_cache", "none"),
                           ("release", "uniform")):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                model.sweep_rows({"installed_clients": 1, key: value})

    def test_sweep_applies_axes_to_the_requested_population(self):
        rows = model.sweep_rows({"installed_clients": 100, "data_reads_per_client": 1,
                                 "mount": False, "horizon_s": 0})
        self.assertEqual(
            [(row["params"]["release"], row["params"]["site_cache"], row["clients"]["active"])
             for _, row in rows],
            [("sync", cache, active) for active in (1, 5, 10, 25, 50, 100)
             for cache in ("none", "retain", "degraded")])

    def test_bad_trace_is_usage_error(self):
        for data in (None, {}, {"origin_requests": {"first_run": []}},
                     {"origin_requests": {"mount_preamble": {}, "first_run": []}},
                     {"origin_requests": {"mount_preamble": [], "first_run": [
                         {"op": "get_bin_range", "requested_bytes": None, "bytes": 1}]}}):
            with self.subTest(data=data), temporary_trace(data) as path:
                self.assert_usage_error(["--scenario", "normal", "--set", "installed_clients=1",
                                         "--set", f"trace={path}"])

    def test_bad_cli_parameters_get_usage_error(self):
        for args, diagnostic in (
                (["--scenario", "missing"], "unknown scenario 'missing'"),
                (["--scenario", "normal", "--set", "seed"], "bad --set 'seed'"),
                (["--scenario", "normal", "--set", "unknown=0"], "bad --set 'unknown=0'"),
                (["--scenario", "sync-release", "--set", "granary_processes=0"],
                 "granary_processes")):
            with self.subTest(args=args):
                error = self.assert_usage_error(args)
                self.assertTrue(error.startswith("usage: "))
                self.assertIn(diagnostic, error)

    def test_same_inputs_give_identical_json(self):
        params = {"content": "sparse", "release": "uniform", "release_window_s": 30.0}
        first = json.dumps(run(**params), sort_keys=True)
        second = json.dumps(run(**params), sort_keys=True)
        self.assertEqual(first, second)

    def test_seed_changes_a_sparse_draw(self):
        def draw(seed):
            return model.Fleet({"content": "sparse", "seed": seed}).range_keys(0)
        self.assertNotEqual(draw(1), draw(2))

    def test_parameter_precision_survives_export(self):
        row = model.run_named("sync-release", dict(SMALL, granary_overhead_s=1e-7))
        self.assertEqual(row["params"]["granary_overhead_s"], 1e-7)

    def test_invalid_domains_are_refused_before_simulation(self):
        for key, value in (("horizon_s", float("nan")), ("backend_latency_s", -1),
                           ("granary_processes", 0), ("sites", 0), ("head_poll_s", 0),
                           ("site_bytes_per_s", 0), ("backend_bytes_per_s", float("inf")),
                           ("wan_bytes_per_s", -1), ("arrival_fraction", 1.1),
                           ("cohort_overlap", -0.1), ("range_pool", 0), ("overfetch", 0),
                           ("outage_sites", 21), ("site_cache_bytes", -1)):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                model.Fleet({key: value})

    def test_boolean_typos_are_refused(self):
        with self.assertRaises(ValueError):
            model.parse_overrides(["shield=treu"])

    def test_every_result_is_labelled_modeled(self):
        self.assertEqual(run()["label"], "modeled")

    def test_unknown_parameter_is_refused(self):
        with self.assertRaises(ValueError):
            model.Fleet({"no_such_knob": 1})


class ColdMount(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = run(installed_clients=1, sites=1)

    def test_cold_mount_includes_manifest_and_four_metadata_reads(self):
        client = self.result["layers"]["client"]
        self.assertEqual(self.result["granary"]["permit_reads_offered"], 202)
        self.assertEqual(client["data_gets"], 198)
        self.assertEqual(client["meta_gets"], 4)
        self.assertEqual(client["head_checks"], 0)
        self.assertEqual(client["discovery_lists"], 1)
        self.assertEqual(client["root_reads"], 1)
        backend = self.result["layers"]["backend"]
        self.assertEqual(backend["data_gets"] + backend["meta_gets"], 202)
        self.assertEqual(backend["discovery_lists"], 1)

    def test_an_idle_server_sheds_nothing(self):
        self.assertEqual(self.result["layers"]["granary"]["shed_503"], 0)
        self.assertEqual(self.result["clients"]["terminal_failed"], 0)
        # One client's window of 32 already exceeds the 8 permits, so it
        # queues behind itself, but never for as long as the shed bound.
        self.assertLess(self.result["granary"]["permit_wait_s"]["p99"],
                        model.PERMIT_WAIT_S)
        self.assertEqual(self.result["granary"]["peak_permits_busy"], model.READ_PERMITS)

    def test_bytes_are_counted_at_each_layer(self):
        expected = 198 * model.DEFAULTS["range_bytes"] + 4 * model.DEFAULTS["meta_bytes"]
        backend = self.result["layers"]["backend"]["response_body_bytes"]
        # The client also receives the max-seq response to a backend LIST.
        # One v1 signature, no parent, five-byte volume and 58-byte chunker spec.
        self.assertEqual(backend, expected + 320)
        client = self.result["layers"]["client"]
        self.assertEqual(client["useful_bytes"], expected + 20 + 320)

    def test_csv_separates_gets_and_lists(self):
        row = model.summary_row("cold", self.result)
        # One root, four metadata objects, one manifest and 197 workload reads.
        self.assertEqual((row["client_gets"], row["backend_gets"]), (203, 203))
        self.assertEqual((row["client_lists"], row["backend_lists"]), (1, 1))


class OneClient(unittest.TestCase):
    def test_delivery_exactly_at_horizon_counts_as_successful(self):
        params = dict(installed_clients=1, mount=False, data_reads_per_client=1,
                      release_window_s=0, range_bytes=200_000)
        # The WAN RTT, backend latency, two transfers and overhead total 45.2 ms.
        for horizon, successful in ((0.045199999, 0), (0.0452, 1)):
            with self.subTest(horizon=horizon):
                clients = run(**params, horizon_s=horizon)["clients"]
                self.assertEqual(clients["successful"], successful)
                self.assertEqual(clients["pending_at_horizon"], 1 - successful)

    def test_sparse_batch_fetches_each_key_once(self):
        result = run(installed_clients=1, mount=False, content="sparse",
                     data_reads_per_client=32, range_pool=1)
        self.assertEqual((result["layers"]["client"]["data_gets"],
                          result["granary"]["permit_reads_admitted"],
                          result["layers"]["backend"]["data_gets"]), (1, 1, 1))
        self.assertEqual(result["clients"]["successful"], 1)

    def test_local_hit_waits_for_fifo_bytes(self):
        params = dict(installed_clients=1, mount=False, release_window_s=0,
                      data_reads_per_client=9, range_bytes=8 * 1024**2,
                      change_fraction=8 / 9, client_warm_fraction=1)
        early = run(**params, horizon_s=0.011)
        self.assertEqual(early["granary"]["permit_reads_admitted"], 8)
        self.assertEqual(early["layers"]["client"]["hits"], 0)
        full = run(**params)
        self.assertEqual(full["layers"]["client"]["hits"], 1)
        self.assertGreater(full["clients"]["first_data_s"]["p50"], 0)

    def test_overfetch_uses_extent_limit_after_frame_check(self):
        params = dict(installed_clients=1, mount=False, data_reads_per_client=1,
                      range_bytes=1_000_000)
        try:
            result = run(**params, overfetch=78.479383)
        except ValueError as exc:
            self.fail(f"valid extent refused: {exc}")
        self.assertEqual(result["layers"]["backend"]["response_body_bytes"], 78_479_383)
        self.assertEqual(result["layers"]["client"]["useful_bytes"], 1_000_000)
        with self.assertRaises(ValueError):
            run(**params, overfetch=78.479384)

    def test_largest_compressed_frame_reserves_at_most_one_grain(self):
        result = run(installed_clients=1, release_window_s=0, mount=False,
                     data_reads_per_client=9, range_bytes=8_421_385, horizon_s=0.011)
        self.assertEqual(result["granary"]["permit_reads_offered"], 8)

    def test_size_scaled_seam_warning(self):
        # 118000 bytes gives a 46 s deadline. Include both halves of the RTT.
        params = dict(installed_clients=1, mount=False, data_reads_per_client=1,
                      release_window_s=0, wan_rtt_s=2)
        with self.assertWarnsRegex(UserWarning, "client.*seam"):
            result = run(**params, wan_bytes_per_s=2650)
        self.assertEqual(result["clients"]["successful"], 1)
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            run(**params, wan_bytes_per_s=2700)

    def test_pending_call_warns_at_seam_deadline(self):
        with self.assertWarnsRegex(UserWarning, "client.*seam"):
            result = run(installed_clients=1, mount=False, data_reads_per_client=1,
                         release_window_s=0, wan_bytes_per_s=2400, horizon_s=47)
        self.assertEqual(result["clients"]["pending_at_horizon"], 1)

    def test_response_limits(self):
        for params in (dict(meta_bytes=16_777_217), dict(range_bytes=9, overfetch=2),
                       dict(range_bytes=8_421_386),
                       dict(range_bytes=8_000_000, overfetch=10)):
            with self.subTest(params=params), self.assertRaises(ValueError):
                run(installed_clients=1, data_reads_per_client=1, **params)
        result = run(installed_clients=1, data_reads_per_client=1,
                     meta_bytes=16_777_216, range_bytes=8_421_385)
        self.assertEqual(result["clients"]["successful"], 1)

    def test_transient_ceiling_uses_the_shipped_vector_reads(self):
        result = run(installed_clients=1, data_reads_per_client=1)
        self.assertEqual(result["granary"]["permitted_transient_ceiling_bytes"], 384 * 1024**2)

    def test_slow_dispatch_warns_about_s3_deadline(self):
        for key in ("backend_latency_s", "backend_list_latency_s"):
            with self.subTest(key=key), self.assertWarnsRegex(UserWarning, "S3.*30"):
                run(installed_clients=1, data_reads_per_client=1, **{key: 31})

    def test_s3_warning_waits_for_dispatch_deadline(self):
        # Dispatch begins one second after release, after the outbound half RTT.
        params = dict(installed_clients=1, mount=False, release_window_s=0, wan_rtt_s=2,
                      data_reads_per_client=1, backend_latency_s=40)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            run(**params, horizon_s=30.99)
        self.assertFalse(any("S3" in str(w.message) for w in caught))
        with self.assertWarnsRegex(UserWarning, "S3.*30"):
            run(**params, horizon_s=31)


class Shield(unittest.TestCase):
    PARAMS = dict(installed_clients=2, mount=False, data_reads_per_client=1,
                  release_window_s=0, backend_latency_s=1.0, shield=True)

    def test_copies_hold_permits_after_fill(self):
        # Origin finishes at 51.17 ms. A 4 MiB copy takes another 8.39 ms.
        for clients, reads, shared in ((1, 9, 0), (9, 1, 7)):
            params = dict(installed_clients=clients, data_reads_per_client=reads,
                          mount=False, shield=True, range_bytes=4 * 1024**2, release_window_s=0)
            with self.subTest(clients=clients):
                early = run(**params, horizon_s=0.055)
                backend = early["layers"]["backend"]
                self.assertEqual(backend["coalesced"], shared)
                self.assertEqual(backend["response_body_bytes"], (8 - shared) * 4 * 1024**2)
                self.assertEqual(early["granary"]["permit_reads_completed"], 0)
                self.assertEqual(early["granary"]["permit_reads_admitted"], 8)
                later = run(**params, horizon_s=0.0596)["granary"]
                self.assertEqual(later["permit_reads_completed"], 8)
                self.assertEqual(later["permit_reads_admitted"], 9)

    def test_fill_copy_crosses_dispatch_deadline(self):
        # Neither the origin nor the copy alone crosses 30 s.
        with self.assertWarnsRegex(UserWarning, "S3.*30"):
            result = run(**self.PARAMS, range_bytes=29_500, site_bytes_per_s=1000,
                         horizon_s=30.1)
        self.assertEqual(result["granary"]["permit_reads_in_service_at_horizon"], 2)

    def test_shield_pass_through_limits(self):
        # Two clients request A then B each. All four reads hold permits.
        for limits, gets, shared in (
                ({"shield_max_fills": 1}, 3, 1),
                ({"shield_max_fills": 0}, 4, 0),
                ({"shield_max_waiters_per_fill": 0}, 4, 0),
                ({"shield_max_extent": 235_999}, 4, 0),
                ({"shield_max_extent": 236_000}, 2, 2)):
            with self.subTest(limits=limits):
                result = run(**dict(self.PARAMS, data_reads_per_client=2, overfetch=2),
                             **limits)
                backend = result["layers"]["backend"]
                self.assertEqual((backend["data_gets"], backend["coalesced"]), (gets, shared))
                self.assertEqual(result["clients"]["successful"], 2)

    def test_excess_waiter_bypasses_without_displacing_fill(self):
        result = run(**dict(self.PARAMS, installed_clients=4),
                     shield_max_waiters_per_fill=1, shield_max_fills=1)
        backend = result["layers"]["backend"]
        self.assertEqual((backend["data_gets"], backend["coalesced"]), (3, 1))
        self.assertEqual(result["clients"]["successful"], 4)

    def test_shield_warns_about_retention_assumption(self):
        with self.assertWarnsRegex(UserWarning, "shield.*retention.*64 entries.*1 MiB"):
            run(**self.PARAMS)

    def test_late_waiter_pays_remaining_overhead(self):
        # Publication at 1.1005. A waiter at 1.1 still owes 99.5 ms
        # overhead plus a 1 ms copy, even with negligible WAN delivery.
        params = dict(self.PARAMS, cohorts=2, cohort_offset_s=1.1, cohort_overlap=1,
                      range_bytes=100_000, wan_rtt_s=0, wan_bytes_per_s=1e12,
                      granary_overhead_s=0.1, site_bytes_per_s=1e8)
        early = run(**params, horizon_s=1.2)
        self.assertEqual(early["layers"]["backend"]["coalesced"], 1)
        self.assertEqual(early["granary"]["permit_reads_in_service_at_horizon"], 1)
        self.assertEqual(run(**params)["clients"]["completion_s"]["p50"], 0.101)

    def test_s3_warning_includes_slow_retained_read(self):
        # Both copies cross 30 s. The hit starts at 2.01 s, after publication
        # but while the leader still holds its permit.
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            result = run(**self.PARAMS, cohorts=2, cohort_offset_s=2, cohort_overlap=1,
                         range_bytes=31_000, site_bytes_per_s=1_000, horizon_s=32.5)
        self.assertEqual(sum("S3" in str(w.message) for w in caught), 2)
        self.assertEqual(result["layers"]["backend"]["hits"], 1)
        self.assertEqual(result["granary"]["permit_reads_completed"], 1)

    def test_waiter_holds_permit_until_successful_fill(self):
        early = run(**self.PARAMS, horizon_s=0.5)
        self.assertEqual(early["clients"]["successful"], 0)
        self.assertEqual(early["granary"]["permit_reads_in_service_at_horizon"], 2)
        self.assertEqual(early["layers"]["backend"]["hits"], 0)
        result = run(**self.PARAMS)
        self.assertEqual(result["clients"]["successful"], 2)
        self.assertGreaterEqual(result["clients"]["completion_s"]["p50"], 1.02315)
        backend = result["layers"]["backend"]
        self.assertEqual((backend["data_gets"], backend["coalesced"], backend["hits"]),
                         (1, 1, 0))
        self.assertEqual(backend["response_body_bytes"], 118000)
        self.assertEqual(result["granary"]["peak_response_bytes_in_flight"], 236000)

    def test_only_later_reads_are_hits(self):
        result = run(**dict(self.PARAMS, installed_clients=9))
        backend = result["layers"]["backend"]
        self.assertEqual((backend["data_gets"], backend["coalesced"], backend["hits"]),
                         (1, 7, 1))

    def test_arrival_at_fill_completion_sees_the_retained_range(self):
        # The fill finishes 5.79 ms after it arrives (0.2 ms overhead, 5 ms
        # latency and 0.59 ms transfer). The second cohort arrives at that
        # instant. With a 12 ms RTT its arrival is scheduled before the
        # fill's completion, but publication still runs first.
        for rtt in (0.008, 0.012):
            with self.subTest(wan_rtt_s=rtt):
                result = run(**dict(self.PARAMS, backend_latency_s=0.005), cohorts=2,
                             cohort_offset_s=0.00579, cohort_overlap=1,
                             shield_max_waiters_per_fill=0, wan_rtt_s=rtt)
                backend = result["layers"]["backend"]
                self.assertEqual((backend["data_gets"], backend["coalesced"], backend["hits"]),
                                 (1, 0, 1))
                self.assertEqual(result["clients"]["successful"], 2)

    def test_processes_have_distinct_shields(self):
        result = run(**self.PARAMS, granary_processes=2)
        self.assertEqual(result["layers"]["backend"]["data_gets"], 2)


class PermitPool(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sync_result = run(installed_clients=200, release="sync")

    def test_retry_after_500ms_gets_fresh_queue_time(self):
        result = run(installed_clients=1, mount=False, data_reads_per_client=9,
                     backend_latency_s=5.2, release_window_s=0)
        self.assertEqual(result["granary"]["permit_wait_s"]["p99"], 5.0)

    def test_permit_released_at_deadline_is_available_to_queued_read(self):
        for shield in (False, True):
            for offset_ns in (-1, 0, 1):
                with self.subTest(shield=shield, offset_ns=offset_ns):
                    # The origin transfer takes one second. Shield copies take another.
                    latency = (3 if shield else 4) + offset_ns / 1_000_000_000
                    granary = run(installed_clients=9, mount=False, data_reads_per_client=1,
                                  release_window_s=0, horizon_s=5, wan_rtt_s=0,
                                  granary_overhead_s=0, range_bytes=1000, backend_bytes_per_s=1000,
                                  site_bytes_per_s=1000, backend_latency_s=latency,
                                  shield=shield)["granary"]
                    expected = (8, 1) if offset_ns > 0 else (9, 0)
                    self.assertEqual((granary["permit_reads_admitted"],
                                      granary["permit_reads_shed"]), expected)

    def test_one_connection_can_only_reach_one_pool(self):
        result = run(installed_clients=1, mount=False, granary_processes=4,
                     data_reads_per_client=32, release_window_s=0, horizon_s=0.011)
        g = result["granary"]
        self.assertEqual(g["peak_permits_busy"], 8)
        self.assertEqual(g["permit_reads_queued_at_horizon"], 24)

    def test_backend_bytes_wait_for_completion(self):
        result = run(installed_clients=1, mount=False, data_reads_per_client=1,
                     release_window_s=0, horizon_s=0.011)
        backend = result["layers"]["backend"]
        self.assertEqual(backend["data_gets"], 1)
        self.assertEqual(backend["response_body_bytes"], 0)

    def test_backend_counts_wait_for_get_and_list_service_start(self):
        for mount, counter in ((False, "data_gets"), (True, "discovery_lists")):
            with self.subTest(operation=counter):
                params = dict(installed_clients=1, mount=mount, data_reads_per_client=1,
                              release_window_s=0, wan_rtt_s=0, granary_overhead_s=1.25,
                              backend_latency_s=1, backend_list_latency_s=1)
                for horizon, count in ((1, 0), (1.25, 1)):
                    result = run(horizon_s=horizon, **params)
                    self.assertEqual(result["layers"]["granary"][counter], 1)
                    self.assertEqual(result["layers"]["backend"][counter], count)
                    self.assertEqual(result["backend"]["peak_started_requests_per_s"], count)
                    self.assertEqual(result["layers"]["backend"]["response_body_bytes"], 0)

    def test_backend_peak_buckets_use_service_start_time(self):
        fleet = model.Fleet(dict(installed_clients=2, mount=False, data_reads_per_client=1,
                                release_window_s=0, cohorts=2, cohort_offset_s=0.75,
                                wan_rtt_s=0, granary_overhead_s=0.5))
        result = fleet.run()
        self.assertEqual(result["layers"]["backend"]["data_gets"], 2)
        # Both arrive in second zero, but start service at 0.50 and 1.25 s.
        self.assertEqual(result["backend"]["peak_started_requests_per_s"], 1)

    def test_peaks_put_exact_second_boundaries_in_the_next_bucket(self):
        result = run(installed_clients=88, mount=False, data_reads_per_client=1,
                     release_window_s=0, range_bytes=200_000, backend_latency_s=0.199,
                     wan_rtt_s=0, granary_overhead_s=0)
        # Eight reads per batch at exactly 200 ms per batch give five batches
        # in the busiest second, including the batch on its opening boundary.
        for layer, field in (("backend", "peak_started_requests_per_s"),
                             ("granary", "peak_completed_permit_reads_per_s")):
            with self.subTest(layer=layer):
                self.assertEqual(result[layer][field], 40)

    def test_permit_peaks_exclude_same_instant_releases(self):
        # Two waves of eight reads. Each read takes 5.79 ms of service. At
        # 5.79 ms the second wave arrives as the first releases its permits,
        # so no read waits. Arriving 10 us earlier, the waves overlap.
        for processes, offset, queue, busy in ((1, 0.00579, 0, 8), (2, 0.00579, 0, 8),
                                               (1, 0.00578, 8, 8), (2, 0.00578, 0, 16)):
            for rtt in (0.008, 0.012):
                with self.subTest(processes=processes, offset=offset, wan_rtt_s=rtt):
                    result = run(installed_clients=16, mount=False, data_reads_per_client=1,
                                 release_window_s=0, cohorts=2, cohort_offset_s=offset,
                                 cohort_overlap=0, backend_latency_s=0.005,
                                 granary_processes=processes, wan_rtt_s=rtt)
                    g = result["granary"]
                    self.assertEqual((g["peak_permit_queue"], g["peak_permits_busy"]),
                                     (queue, busy))
                    if queue == 0:
                        self.assertEqual(g["permit_wait_s"]["p99"], 0.0)

    def test_throughput_stays_under_the_permit_ceiling(self):
        g = self.sync_result["granary"]
        # One-second buckets may hold a few extra completions from the
        # bucket boundary; anything above that is a modelling bug.
        self.assertLessEqual(g["peak_completed_permit_reads_per_s"],
                             g["nominal_permit_capacity_reads_per_s"] + g["read_permits"])
        self.assertLessEqual(g["peak_permits_busy"], g["read_permits"])

    def test_horizon_separates_offered_admitted_and_completed_reads(self):
        result = run(installed_clients=1, mount=False, data_reads_per_client=9,
                     release_window_s=0.0, horizon_s=0.011)
        g = result["granary"]
        self.assertEqual(g["permit_reads_offered"], 9)
        self.assertEqual(g["permit_reads_admitted"], 8)
        self.assertEqual(g["permit_reads_completed"], 0)
        self.assertEqual(g["permit_reads_queued_at_horizon"], 1)
        self.assertEqual(g["permit_reads_in_service_at_horizon"], 8)
        self.assertEqual(g["permit_reads_shed"], 0)
        self.assertEqual(g["peak_completed_permit_reads_per_s"], 0)

    def test_overload_sheds_and_each_want_is_polled_at_most_three_times(self):
        attempts = Counter()

        class ObservedFleet(model.Fleet):
            def client_send(self, op):
                if op.client.done_at is None:
                    attempts[op.client.cid, op.key] += 1
                super().client_send(op)

        result = ObservedFleet(dict(SMALL, installed_clients=200, release="sync")).run()
        self.assertGreater(result["layers"]["granary"]["shed_503"], 0)
        self.assertEqual(max(attempts.values()), 3)
        self.assertLessEqual(result["granary"]["permit_wait_s"]["p99"],
                             model.PERMIT_WAIT_S)

    def test_shed_reads_never_reach_the_backend(self):
        g = self.sync_result["layers"]["granary"]
        b = self.sync_result["layers"]["backend"]
        self.assertEqual(g["meta_gets"] + g["data_gets"],
                         b["meta_gets"] + b["data_gets"] + g["shed_503"])

    def test_more_processes_raise_the_ceiling(self):
        one = run(installed_clients=100, release="sync")
        four = run(installed_clients=100, release="sync", granary_processes=4)
        self.assertEqual(four["granary"]["read_permits"], 4 * model.READ_PERMITS)
        self.assertGreater(one["layers"]["granary"]["shed_503"], 0)
        self.assertLess(four["layers"]["granary"]["shed_503"],
                        one["layers"]["granary"]["shed_503"])

    def test_a_staggered_release_sheds_less_than_a_synchronized_one(self):
        spread = run(installed_clients=200, release="uniform", release_window_s=600.0)
        self.assertLess(spread["layers"]["granary"]["shed_503"],
                        self.sync_result["layers"]["granary"]["shed_503"])


class SiteCache(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.retained_params = dict(release="uniform", release_window_s=60.0, site_cache="retain")
        cls.retained_result = run(**cls.retained_params)

    def test_decimal_overfetch_controls_retention(self):
        params = dict(installed_clients=2, sites=1, cohorts=2, cohort_overlap=1,
                      release_window_s=0, mount=False, data_reads_per_client=1,
                      range_bytes=100_000, overfetch=1.15, site_cache="retain")
        for capacity, gets in ((114_999, 2), (115_000, 1)):
            with self.subTest(capacity=capacity):
                layers = run(**params, site_cache_bytes=capacity)["layers"]
                self.assertEqual(layers["backend"]["data_gets"], gets)
                self.assertEqual(layers["backend"]["response_body_bytes"], gets * 115_000)
                self.assertEqual(layers["site"]["hits"], 2 - gets)

    def test_shed_counts_each_coalesced_reply(self):
        # The ninth fill sheds after 5 s. Its retry gets a permit at 6 s.
        layers = run(installed_clients=2, sites=1, release_window_s=0, mount=False,
                     site_cache="retain", data_reads_per_client=9, range_bytes=10,
                     backend_latency_s=6)["layers"]
        for layer, attempts, bodies, sheds in (("granary", 10, 9, 1),
                                               ("site", 20, 18, 2),
                                               ("client", 20, 18, 2)):
            with self.subTest(layer=layer):
                counts = layers[layer]
                self.assertEqual((counts["data_gets"], counts["response_body_bytes"],
                                  counts["shed_503"]), (attempts, bodies * 10, sheds))

    def test_oversized_fill_preserves_hits(self):
        cache = model.SiteCache(100, True)
        cache.insert("small", 80)
        cache.insert("large", 101)
        self.assertEqual(cache.retained, {"small": 80})
        self.assertEqual(cache.bytes, 80)

    def test_only_active_sites_allocated(self):
        fleet = model.Fleet(dict(sites=100, installed_clients=1, site_cache="retain"))
        fleet.run()
        self.assertEqual(len(fleet.sites), 1)

    def test_overlap_changes_reuse_at_every_site(self):
        gets = []
        for overlap in (0, 0.5, 1):
            result = model.run_named("overlapping-cohorts", dict(
                installed_clients=80, data_reads_per_client=4, mount=False,
                release_window_s=0, cohort_overlap=overlap))
            gets.append(result["layers"]["backend"]["data_gets"])
        self.assertEqual(gets, [160, 120, 80])

    def test_site_bytes_wait_for_policy(self):
        for offset in (0, 0.06):
            with self.subTest(offset=offset):
                params = dict(installed_clients=2, sites=1, site_cache="retain", mount=False,
                              cohorts=2, cohort_overlap=1, cohort_offset_s=offset,
                              release_window_s=0, data_reads_per_client=1, policy_rtt_s=1)
                site = run(**params, horizon_s=0.1)["layers"]["site"]
                self.assertEqual(site["policy_calls"], 1)
                self.assertEqual((site["response_body_bytes"], site["useful_bytes"]),
                                 (118_000, 118_000))
                self.assertEqual(run(**params)["layers"]["site"]["response_body_bytes"], 236_000)

    def test_policy_delays_each_coalesced_release(self):
        for mode in ("retain", "degraded"):
            params = dict(installed_clients=3, sites=1, site_cache=mode, mount=False,
                          release_window_s=0, data_reads_per_client=1, policy_rtt_s=0.25)
            checked = run(**params)
            off = run(**params, policy_per_hit=False)
            site = checked["layers"]["site"]
            self.assertEqual(site["coalesced"], 2)
            self.assertEqual(site["policy_calls"], 2)
            self.assertEqual(off["layers"]["site"]["policy_calls"], 0)
            self.assertAlmostEqual(checked["clients"]["completion_s"]["p50"]
                                   - off["clients"]["completion_s"]["p50"], 0.25)

    def test_useful_bytes_exclude_overfetch(self):
        layers = run(installed_clients=2, sites=1, site_cache="retain", mount=False,
                     data_reads_per_client=1, range_bytes=100, overfetch=2,
                     release_window_s=0)["layers"]
        self.assertEqual(layers["site"]["useful_bytes"], 200)
        self.assertEqual(layers["backend"]["useful_bytes"], 100)
        self.assertEqual(layers["backend"]["response_body_bytes"], 200)

    def test_retried_site_fill_keeps_attempt(self):
        layers = run(installed_clients=1, sites=1, site_cache="retain", mount=False,
                     data_reads_per_client=9, backend_latency_s=6, release_window_s=0)["layers"]
        for layer in ("client", "site", "granary", "backend"):
            with self.subTest(layer=layer):
                self.assertEqual(layers[layer]["retries"], 1)

    def test_retention_bounds_backend_gets_by_sites(self):
        layers = self.retained_result["layers"]
        backend = layers["backend"]["data_gets"]
        self.assertGreaterEqual(backend, 198)
        self.assertLessEqual(backend, 4 * 198)
        site = layers["site"]
        self.assertGreater(site["hits"] + site["coalesced"], 0)

    def test_policy_calls_follow_hits_and_waiters(self):
        site = self.retained_result["layers"]["site"]
        self.assertEqual(site["policy_calls"], site["hits"] + site["coalesced"])
        off = run(**self.retained_params, policy_per_hit=False)
        self.assertEqual(off["layers"]["site"]["policy_calls"], 0)

    def test_degraded_admission_only_coalesces(self):
        # Two simultaneous readers in each of two well-separated waves.
        params = dict(installed_clients=4, sites=1, cohorts=2, cohort_overlap=1,
                      mount=False, data_reads_per_client=1, release_window_s=0)
        for mode, hits, coalesced, gets in (("degraded", 0, 2, 2), ("retain", 2, 1, 1)):
            with self.subTest(mode=mode):
                layers = run(**params, site_cache=mode)["layers"]
                site = layers["site"]
                self.assertEqual((site["hits"], site["coalesced"]), (hits, coalesced))
                self.assertEqual(layers["backend"]["data_gets"], gets)

    def test_mount_discovery_bypasses_the_site_cache(self):
        result = run(site_cache="retain")
        for kind in ("discovery_lists", "root_reads"):
            self.assertEqual(result["layers"]["site"][kind], 0)
            self.assertEqual(result["layers"]["granary"][kind], 40)


class Fleet(unittest.TestCase):
    def test_cohorts_cover_all_waves_even_with_few_sites(self):
        fleet = model.Fleet(dict(installed_clients=200, sites=20, cohorts=100,
                                 cohort_offset_s=1, release_window_s=0,
                                 data_reads_per_client=0, mount=False))
        fleet.run()
        self.assertEqual(Counter(c.start / model.NS_PER_S for c in fleet.clients),
                         {i: 2 for i in range(100)})
        for site in range(20):
            self.assertEqual(len({c.start for c in fleet.clients if c.site == site}), 10)

    def test_outage_population_and_fraction(self):
        for installed, outage, fraction, active in ((21, 20, 1, 21), (2, 3, 1, 2),
                                                     (43, 2, 1, 6), (43, 2, 0.5, 3)):
            with self.subTest(installed=installed, outage=outage, fraction=fraction):
                result = run(installed_clients=installed, sites=20, outage_sites=outage,
                             arrival_fraction=fraction, data_reads_per_client=1)
                self.assertEqual(result["clients"]["active"], active)

    def test_outage_head_poll_rate_uses_surviving_installed_population(self):
        result = run(installed_clients=43, sites=20, outage_sites=2, arrival_fraction=0.5,
                     head_poll_s=2, mount=False, data_reads_per_client=1)
        self.assertEqual(result["clients"]["active"], 3)
        self.assertEqual(result["granary"]["nominal_head_polls_per_s_installed"], 3.0)

    def test_work_budget_before_client_allocation(self):
        # A zero-length workload still costs a client. Include mount and data.
        for params in (dict(installed_clients=100_001, mount=False, data_reads_per_client=0),
                       dict(installed_clients=1, data_reads_per_client=3_000_000),
                       dict(installed_clients=10_000, data_reads_per_client=210)):
            with (self.subTest(params=params),
                  patch.object(model.Fleet, "synthetic_wants",
                               side_effect=AssertionError("built wants before checking budget")),
                  self.assertRaisesRegex(ValueError, "budget")):
                model.Fleet(params).build_clients()

    def test_staggered_connections_follow_permit_routing(self):
        result = run(installed_clients=18_000, sites=21, cohorts=2, granary_processes=2,
                     mount=False, data_reads_per_client=1, cohort_offset_s=60,
                     release_window_s=0, horizon_s=1)
        self.assertEqual(result["granary"]["peak_connections_per_process"], 9_000)
        self.assertTrue(result["granary"]["connections_over_limit"])
        self.assertEqual(result["transport_status"], "conditional")
        # Three clients, then site zero maps to process one, not process zero.
        cached = run(installed_clients=3, sites=1, granary_processes=2,
                     site_cache="retain", mount=False, data_reads_per_client=1)
        self.assertEqual(cached["granary"]["peak_connections_per_process"], 2)

    def test_owned_body_warning_tracks_concurrent_bytes_per_process(self):
        # Fifteen simultaneous 64 MiB responses fit exactly, and one more does
        # not. Eighteen fit when split across two processes or two waves that
        # do not overlap.
        for clients, processes, cohorts, warned in ((15, 1, 1, False), (16, 1, 1, True),
                                                    (18, 2, 1, False), (18, 1, 2, False)):
            with (self.subTest(clients=clients, processes=processes, cohorts=cohorts),
                  warnings.catch_warnings(record=True) as caught):
                warnings.simplefilter("always")
                result = run(installed_clients=clients, granary_processes=processes,
                             cohorts=cohorts, release_window_s=0, mount=False,
                             data_reads_per_client=1, range_bytes=8 * 1024**2,
                             overfetch=8, wan_bytes_per_s=16 * 1024**2)
                self.assertEqual(result["clients"]["successful"], clients)
                self.assertEqual(sum("1 GiB" in str(w.message) for w in caught), int(warned))

    def test_response_byte_peak_excludes_bodies_delivered_at_the_same_instant(self):
        # Eight bodies served at 1 s leave at 2 s, when the next eight are
        # served. Queueing and cohort release create the same body lifetimes.
        for cohorts in (1, 2):
            with (self.subTest(cohorts=cohorts), warnings.catch_warnings(record=True) as caught,
                  patch.object(model, "BULK_READ_BUDGET_BYTES", 800_000)):
                warnings.simplefilter("always")
                result = run(installed_clients=16, mount=False, data_reads_per_client=1,
                             release_window_s=0, cohorts=cohorts, cohort_offset_s=1,
                             range_bytes=100_000, granary_overhead_s=0,
                             backend_latency_s=0, backend_bytes_per_s=100_000,
                             wan_rtt_s=0, wan_bytes_per_s=100_000)
                peak = result["granary"]["peak_response_bytes_in_flight"]
                warned = any("owned body" in str(w.message) for w in caught)
                self.assertEqual((peak, warned), (800_000, False))

    def test_connection_limit_is_reported(self):
        small = run(installed_clients=100, release="uniform", release_window_s=60.0)
        self.assertFalse(small["granary"]["connections_over_limit"])
        self.assertEqual(small["transport_status"], "within_modeled_limits")
        big = model.Fleet({"installed_clients": 9000, "data_reads_per_client": 1,
                           "release": "uniform", "release_window_s": 60.0}).run()
        self.assertTrue(big["granary"]["connections_over_limit"])
        self.assertEqual(big["transport_status"], "conditional")

    def test_shared_site_connection_can_exceed_the_stream_limit(self):
        result = run(installed_clients=4, sites=1, mount=False, site_cache="degraded",
                     content="sparse", range_pool=1_000_000, data_reads_per_client=32,
                     release_window_s=0.0, horizon_s=0.011)
        g = result["granary"]
        self.assertEqual(g["peak_streams_per_connection"], 128)
        self.assertTrue(g["streams_over_limit"])
        self.assertFalse(g["connections_over_limit"])
        self.assertEqual(result["transport_status"], "conditional")

    def test_client_outcomes_and_latency_samples_are_disjoint(self):
        result = run(installed_clients=24, mount=False, data_reads_per_client=4,
                     release_window_s=0.0, horizon_s=18.0, backend_latency_s=2.0)
        c = result["clients"]
        self.assertEqual(c["successful"], 6)
        self.assertEqual(c["terminal_failed"], 11)
        self.assertEqual(c["pending_at_horizon"], 7)
        self.assertEqual(c["active"], c["successful"] + c["terminal_failed"]
                         + c["pending_at_horizon"])
        self.assertEqual(c["completion_s"]["p99"], 6.02473)
        self.assertEqual(c["first_data_s"]["p99"], 6.02473)
        g = result["granary"]
        self.assertGreater(g["permit_reads_shed"], 0)
        self.assertEqual(g["permit_reads_offered"], g["permit_reads_admitted"]
                         + g["permit_reads_queued_at_horizon"] + g["permit_reads_shed"])
        self.assertEqual(g["permit_reads_admitted"], g["permit_reads_completed"]
                         + g["permit_reads_in_service_at_horizon"])

    def test_first_data_percentiles_exclude_unfinished_and_failed_clients(self):
        # Each horizon has a client with a range response later than every
        # successful client's first response. It is pending at 17 s, and one
        # is terminally failed at 19 s.
        for horizon in (17.0, 19.0):
            with self.subTest(horizon=horizon):
                result = run(installed_clients=24, mount=False, data_reads_per_client=7,
                             release_window_s=0.0, horizon_s=horizon, backend_latency_s=2.0)
                self.assertEqual(result["clients"]["first_data_s"]["p99"], 4.02394)

    def test_warm_clients_with_no_change_fetch_no_data(self):
        result = run(client_warm_fraction=1.0, change_fraction=0.0, mount=False)
        self.assertEqual(result["layers"]["client"]["data_gets"], 0)
        self.assertEqual(result["layers"]["client"]["hits"], 40 * 197)

    def test_mixture_change_fetches_only_the_changed_share(self):
        result = run(client_warm_fraction=1.0, change_fraction=0.2, mount=False,
                     release="uniform", release_window_s=60.0)
        self.assertEqual(result["layers"]["client"]["data_gets"], 40 * 39)

    def test_csv_has_one_row_per_run(self):
        rows = [("a", run()), ("b", run(site_cache="retain"))]
        buffer = io.StringIO()
        model.write_csv(rows, buffer)
        lines = buffer.getvalue().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[0].startswith("label,scenario,"))
        self.assertTrue(lines[1].startswith("modeled,a,"))
        self.assertIn("transport_status", lines[0].split(","))
        self.assertIn("granary_permit_reads_completed", lines[0].split(","))

    def test_output_file_errors_preserve_other_outputs(self):
        for bad_format in ("json", "csv"):
            with self.subTest(bad_format=bad_format), tempfile.TemporaryDirectory() as scratch:
                valid = Path(scratch) / "result"
                missing = Path(scratch) / "missing" / "result"
                json_path, csv_path = (missing, valid) if bad_format == "json" else (valid, missing)
                proc = subprocess.run(
                    [sys.executable, "-I", SPEC.origin, "--scenario", "normal",
                     "--set", "installed_clients=0", "--json", str(json_path), "--csv", str(csv_path)],
                    capture_output=True, text=True, timeout=10,
                )
                self.assertTrue(valid.is_file(), proc.stderr)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(f"--{bad_format}", proc.stderr)
                self.assertIn(str(missing), proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)
                row, = csv.DictReader(io.StringIO(proc.stdout))
                self.assertEqual(row["scenario"], "normal")
                content = valid.read_text(encoding="utf-8")
                if bad_format == "json":
                    self.assertEqual(content, proc.stdout)
                else:
                    self.assertEqual(json.loads(content)["normal"]["label"], "modeled")


class TraceReplay(unittest.TestCase):
    def test_header_only_request_vs_short_body(self):
        record = {"op": "get_bin_range", "bytes": 9}
        self.TRACE = self.trace_data([record])
        with self.assertRaisesRegex(ValueError, "frame"):
            self.run_trace(installed_clients=1)
        record["requested_bytes"] = 10
        short = self.run_trace(installed_clients=1)
        self.assertEqual(short["clients"]["terminal_failed"], 1)
        self.assertEqual(short["layers"]["backend"]["response_body_bytes"], 9)

    def test_error_bodies_only_travel_downstream(self):
        for status in (404, 500):
            record = {"op": "get_bin_range", "status": status, "bytes": 65_536}
            self.TRACE = self.trace_data([record])
            with self.subTest(status=status):
                result = self.run_trace(installed_clients=1, release_window_s=0,
                                        backend_bytes_per_s=1000, horizon_s=2, site_cache="retain")
                self.assertEqual(result["clients"]["terminal_failed"], 1)
                for name, layer in result["layers"].items():
                    self.assertEqual(layer["response_body_bytes"], 0 if name == "backend" else 65_536)
                    self.assertEqual(layer["failed"], 1)
                    self.assertEqual(layer["useful_bytes"], 0)

    def test_range_404_distinguishes_refusal_from_store_miss(self):
        record = {"op": "get_bin_range", "status": 404, "bytes": 0,
                  "error_token": "unknown-target"}
        self.TRACE = self.trace_data([record])
        # A permit queue here would shed nine clients twice.
        result = self.run_trace(installed_clients=17, release_window_s=0,
                                backend_latency_s=20, sites=1, site_cache="retain")
        g = result["granary"]
        self.assertEqual((g["permit_reads_offered"], g["permit_reads_admitted"],
                          g["permit_reads_shed"], result["layers"]["backend"]["data_gets"]),
                         (0, 0, 0, 0))
        for name in ("client", "site", "granary"):
            layer = result["layers"][name]
            self.assertEqual((layer["data_gets"], layer["failed"], layer["retries"]), (17, 17, 0))
        self.assertEqual(result["clients"]["terminal_failed"], 17)

        record["error_token"] = "not-found"
        miss = self.run_trace(installed_clients=1)
        self.assertEqual(miss["granary"]["permit_reads_admitted"], 1)
        self.assertEqual(miss["layers"]["backend"]["data_gets"], 1)
        self.assertEqual(miss["layers"]["backend"]["failed"], 1)
        self.assertEqual(miss["clients"]["terminal_failed"], 1)

    def test_range_404_rejects_unrecognized_tokens(self):
        for token in ("no-log", "unknown-volume", "other"):
            self.TRACE = self.trace_data([
                {"op": "get_bin_range", "status": 404, "bytes": 0, "error_token": token}])
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "404.*error_token"):
                self.run_trace(installed_clients=1)

    def test_range_admission_precedes_response(self):
        # At 11 ms no response has arrived. Eight 8 MiB wants fill the FIFO.
        # A 4 MiB want still reserves 4 MiB when overfetch doubles its extent.
        for status, size, requested, offered, body in (
                (206, 4_194_304, 4_194_304, 16, 8_388_608),
                (206, 8_388_608, 8_388_608, 8, 16_777_216),
                (206, 1, 8_388_608, 8, 1),
                (404, 0, 8_388_608, 8, 0),
                (500, 65_536, 8_388_608, 8, 65_536),
                (404, 0, None, 8, 0),
                (500, 65_536, None, 8, 65_536)):
            record = {"op": "get_bin_range", "status": status, "bytes": size}
            if requested is not None:
                record["requested_bytes"] = requested
            self.TRACE = self.trace_data([record] * 32)
            with self.subTest(record=record):
                params = dict(installed_clients=1, release_window_s=0, overfetch=2,
                              range_bytes=118_000 if requested else 8_388_608)
                early = self.run_trace(**params, horizon_s=0.011)["granary"]
                self.assertEqual((early["permit_reads_offered"],
                                  early["permit_reads_queued_at_horizon"]), (offered, offered - 8))
                full = self.run_trace(**params)
                self.assertEqual(full["clients"]["pending_at_horizon"], 0)
                self.assertEqual(full["layers"]["client"]["response_body_bytes"], 32 * body)

    def test_trace_refuses_pre_dispatch_ranges(self):
        for status, requested in ((416, 100), (400, 100), (413, 100), (404, 0)):
            record = {"op": "get_bin_range", "status": status, "bytes": 0,
                      "requested_bytes": requested}
            self.TRACE = self.trace_data([record])
            with self.subTest(record=record), self.assertRaisesRegex(
                    ValueError, str(status) if requested else "requested_bytes"):
                self.run_trace(installed_clients=1)

    def test_read_hint_is_a_sequential_unpermitted_get(self):
        hint = {"op": "read_hint", "bytes": 20, "status": 200}
        self.TRACE = self.trace_data([
            hint, {"op": "get_bin_range", "bytes": 10}])
        early = self.run_trace(installed_clients=1, release_window_s=0, horizon_s=0.011)
        self.assertEqual(early["layers"]["backend"]["head_checks"], 1)
        self.assertEqual(early["granary"]["permit_reads_offered"], 0)
        full = self.run_trace(installed_clients=1)
        self.assertEqual(full["layers"]["client"]["response_body_bytes"], 30)
        self.assertEqual(full["granary"]["permit_reads_offered"], 1)
        self.assertEqual(full["clients"]["successful"], 1)
        hint["bytes"] = 19
        with self.assertRaisesRegex(ValueError, "read_hint"):
            self.run_trace(installed_clients=1)

    def test_trace_input_budget(self):
        oversized = json.dumps(self.TRACE).encode() + b" " * (8 * 1024**2)
        with temporary_trace(oversized) as path, self.assertRaisesRegex(ValueError, "budget"):
            run(trace=path, installed_clients=1)

    def test_trace_budget_includes_both_phases(self):
        meta = {"op": "get_meta", "bytes": 1}
        self.TRACE = self.trace_data([meta] * 21, mount_preamble=[meta])
        with (patch.object(model, "Client", side_effect=AssertionError("allocated a client")),
              self.assertRaisesRegex(ValueError, "budget")):
            self.run_trace(installed_clients=100_000)

    def test_head_misses_are_empty_reads(self):
        for op in ("read_hint", "max_seq", "get_root"):
            self.TRACE = self.trace_data([
                {"op": op, "bytes": 0, "status": 404}])
            with self.subTest(op=op):
                result = self.run_trace(installed_clients=1)
                self.assertEqual(result["clients"]["successful"], 1)
                row = model.summary_row("missing", result)
                expected_gets = 0 if op == "max_seq" else 1
                self.assertEqual((row["client_gets"], row["backend_gets"]),
                                 (expected_gets, expected_gets))
                for layer in ("client", "granary", "backend"):
                    counts = result["layers"][layer]
                    self.assertEqual((counts["failed"], counts["response_body_bytes"]), (0, 0))
                    self.assertEqual(counts["discovery_lists"], int(op == "max_seq"))

    def test_missing_hint_and_negative_probe_allow_discovery(self):
        missing = {"op": "get_root", "bytes": 0, "status": 404}
        for discovery in ([{"op": "read_hint", "bytes": 0, "status": 404},
                           {"op": "max_seq", "bytes": 20}],
                          [{"op": "read_hint", "bytes": 20}, missing],
                          [missing, {"op": "max_seq", "bytes": 20}]):
            self.TRACE = self.trace_data(
                [{"op": "get_bin_range", "bytes": 100}],
                mount_preamble=discovery + [{"op": "get_root", "bytes": 320}])
            with self.subTest(discovery=discovery):
                result = self.run_trace(installed_clients=1)
                self.assertEqual(result["clients"]["successful"], 1)
                self.assertEqual(result["layers"]["client"]["useful_bytes"], 440)

    def test_no_head_stops_mount_without_a_failed_read(self):
        for op in ("max_seq", "get_root"):
            self.TRACE = self.trace_data(
                [{"op": "get_bin_range", "bytes": 100}],
                mount_preamble=[{"op": op, "bytes": 0, "status": 404, "error_token": "not-found"},
                                {"op": "get_meta", "bytes": 100}])
            with self.subTest(op=op):
                result = self.run_trace(installed_clients=1)
                self.assertEqual(result["clients"]["terminal_failed"], 1)
                self.assertEqual(result["layers"]["client"]["failed"], 0)
                self.assertEqual(result["granary"]["permit_reads_offered"], 0)

    def test_empty_mount_metadata_stops_before_dependent_reads(self):
        self.TRACE = self.trace_data(
            [{"op": "get_bin_range", "bytes": 100}],
            mount_preamble=[{"op": "get_root", "bytes": 320},
                            {"op": "get_meta", "status": 200, "bytes": 0},
                            {"op": "get_meta", "bytes": 100}])
        result = self.run_trace(installed_clients=1)
        self.assertEqual(result["clients"]["terminal_failed"], 1)
        # The store succeeded. The mount cannot decode the empty index.
        for name in ("client", "granary", "backend"):
            layer = result["layers"][name]
            self.assertEqual((layer["meta_gets"], layer["data_gets"], layer["failed"]), (1, 0, 0))

    def test_empty_first_run_metadata_fails_the_client_read(self):
        self.TRACE = self.trace_data([
            {"op": "get_meta", "status": 200, "bytes": 0},
            {"op": "get_bin_range", "bytes": 100},
        ])
        result = self.run_trace(installed_clients=1)
        self.assertEqual(result["clients"]["terminal_failed"], 1)
        self.assertEqual(result["clients"]["successful"], 0)
        self.assertIsNone(result["clients"]["completion_s"]["p50"])
        client = result["layers"]["client"]
        self.assertEqual((client["meta_gets"], client["data_gets"], client["failed"]), (1, 1, 1))
        self.assertEqual(result["layers"]["backend"]["failed"], 0)

    def test_not_found_metadata_stops_mount_before_dependent_reads(self):
        self.TRACE = self.trace_data(
            [{"op": "get_bin_range", "bytes": 100}],
            mount_preamble=[{"op": "get_root", "bytes": 320},
                            {"op": "get_meta", "status": 404, "bytes": 0,
                             "error_token": "not-found"},
                            {"op": "get_meta", "bytes": 100}])
        result = self.run_trace(installed_clients=1)
        self.assertEqual(result["clients"]["terminal_failed"], 1)
        self.assertEqual(result["granary"]["permit_reads_completed"], 1)
        for name in ("client", "granary", "backend"):
            layer = result["layers"][name]
            self.assertEqual((layer["meta_gets"], layer["data_gets"], layer["failed"]), (1, 0, 1))

    def test_not_found_first_run_metadata_counts_one_failed_read(self):
        self.TRACE = self.trace_data([{"op": "get_meta", "status": 404, "bytes": 0}])
        result = self.run_trace(installed_clients=1)
        self.assertEqual(result["clients"]["terminal_failed"], 1)
        self.assertEqual(result["layers"]["client"]["failed"], 1)
        self.assertEqual(result["layers"]["backend"]["failed"], 1)

    def test_failed_non_range_is_refused(self):
        for record in ({"op": "get_meta", "bytes": 0, "status": 404, "error_token": "unknown-target"},
                       {"op": "get_meta", "bytes": 1, "status": 404},
                       {"op": "get_root", "bytes": 0, "status": 404, "error_token": "unknown-target"},
                       {"op": "read_hint", "bytes": 20, "status": 404},
                       {"op": "max_seq", "bytes": 20, "status": 500}):
            self.TRACE = self.trace_data([{"op": "get_bin_range", "bytes": 100}],
                                         mount_preamble=[record])
            op = record["op"]
            error = (f"invalid {op} absence" if record["status"] == 404
                     else f"unsupported {op} status: {record['status']}")
            with self.subTest(record=record), self.assertRaisesRegex(ValueError, error):
                self.run_trace(installed_clients=2, sites=1, site_cache="retain")

    def test_v1_root_size_bounds(self):
        for size in (0, 64, 258, 259, 320, 707, 708):
            self.TRACE = self.trace_data(
                [{"op": "get_bin_range", "bytes": 100}],
                mount_preamble=[{"op": "get_root", "bytes": size, "status": 200}])
            with self.subTest(size=size):
                if size in (259, 320, 707):
                    self.assertEqual(self.run_trace(installed_clients=1)["clients"]["successful"], 1)
                else:
                    with self.assertRaisesRegex(ValueError, "get_root"):
                        self.run_trace(installed_clients=1)

    def test_trace_congestion_is_refused(self):
        for status in (429, 503):
            self.TRACE = self.trace_data([
                {"op": "get_bin_range", "status": status, "requested_bytes": 100, "bytes": 0}])
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, str(status)):
                self.run_trace(installed_clients=1)

    def test_trace_bounds_before_client_allocation(self):
        for record in ({"op": "get_meta", "bytes": 16_777_217},
                       {"op": "get_root", "bytes": 65_537},
                       {"op": "get_bin_range", "bytes": 1, "requested_bytes": 8_421_386},
                       {"op": "max_seq", "bytes": 19}, {"op": "max_seq", "bytes": 21},
                       {"op": "get_bin_range", "status": 404, "bytes": 0,
                        "requested_bytes": 100_000_000},
                       {"op": "get_bin_range", "status": 404, "bytes": 65_537,
                        "requested_bytes": 100}):
            self.TRACE = self.trace_data([record])
            with (self.subTest(record=record),
                  patch.object(model, "Client", side_effect=AssertionError("allocated a client")),
                  self.assertRaises(ValueError)):
                self.run_trace(installed_clients=1)

    def test_trace_seam_deadline_matches_wire_extent(self):
        # Both issue a 236000-byte request. The 47.2 s transfer fits
        # its 48 s deadline but would exceed a single frame's 46 s.
        self.TRACE = self.trace_data([
            {"op": "get_bin_range", "bytes": 118_000}])
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            for runner in (run, self.run_trace):
                result = runner(installed_clients=1, mount=False, data_reads_per_client=1,
                                overfetch=2, wan_bytes_per_s=5000)
                self.assertEqual(result["clients"]["successful"], 1)
        self.assertEqual([str(w.message) for w in caught], [])

    def test_trace_nominal_overfetch_cannot_overflow(self):
        self.TRACE = self.trace_data([])
        with self.assertRaises(ValueError):
            self.run_trace(installed_clients=0, overfetch=1e308)

    def test_list_only_reports_logical_operations_and_get_payload_scope(self):
        self.TRACE = self.trace_data([
            {"op": "max_seq", "bytes": 20}])
        result = self.run_trace(installed_clients=1)
        row = model.summary_row("discovery", result)
        self.assertEqual((row["backend_lists"], row["backend_gets"], row["backend_bytes"]),
                         (1, 0, 0))
        self.assertEqual(result["layers"]["client"]["response_body_bytes"], 20)
        for scope in (row.get("backend_accounting"), result["backend"].get("accounting")):
            self.assertEqual(scope, "GET payload bytes, logical LIST operations")

    def test_discovery_does_not_grow_fetch_window(self):
        data = {"op": "get_bin_range", "bytes": 100}
        for op, horizon in (("get_root", 16.5), ("max_seq", 11)):
            # Ninth request sheds at 5 s. Eight successes and one retry take
            # the window from 16 to 25. Discovery precedes the next batch.
            self.TRACE = self.trace_data(
                [data] * 9 + [{"op": op, "bytes": 320 if op == "get_root" else 20}] + [data] * 26)
            with self.subTest(op=op):
                result = self.run_trace(installed_clients=1, release_window_s=0,
                                        backend_latency_s=5.2, horizon_s=horizon)
                self.assertEqual(result["layers"]["client"]["retries"], 1)
                self.assertEqual(result["granary"]["permit_reads_offered"], 10 + 25)

    def test_overfetch_only_full_ranges(self):
        self.TRACE = self.trace_data([
            {"op": "get_meta", "bytes": 10}, {"op": "get_bin_range", "status": 404, "bytes": 5},
            {"op": "get_bin_range", "bytes": 80, "requested_bytes": 100},
            {"op": "get_bin_range", "bytes": 100}])
        result = self.run_trace(installed_clients=1, overfetch=2)
        self.assertEqual(result["layers"]["backend"]["response_body_bytes"], 290)
        self.assertEqual(result["layers"]["client"]["response_body_bytes"], 295)

    def test_terminal_sheds_stop_at_failed_mount_step(self):
        self.TRACE = self.trace_data([{"op": "read_hint", "bytes": 20}],
                                     mount_preamble=[{"op": "get_bin_range", "bytes": 118_000}] * 2)
        result = self.run_trace(installed_clients=17, release_window_s=0, backend_latency_s=20)
        client = result["layers"]["client"]
        self.assertEqual(result["clients"]["terminal_failed"], 9)
        self.assertEqual(result["clients"]["pending_at_horizon"], 0)
        self.assertEqual((client["data_gets"], client["retries"]), (43, 18))
        self.assertEqual(client["head_checks"], 8)

    def test_failed_mount_skips_dependent_metadata(self):
        self.TRACE = self.trace_data(
            [{"op": "get_bin_range", "bytes": 100}],
            mount_preamble=([{"op": "get_bin_range", "status": 404, "bytes": 0}]
                            + [{"op": "get_meta", "bytes": 100}] * 5
                            + [{"op": "max_seq", "bytes": 20}]))
        result = self.run_trace(installed_clients=1, release_window_s=0)
        client = result["layers"]["client"]
        self.assertEqual((client["meta_gets"], client["response_body_bytes"]), (0, 0))
        self.assertEqual((client["discovery_lists"], client["data_gets"]), (0, 1))
        self.assertEqual(result["clients"]["terminal_failed"], 1)

    def test_short_mount_aborts_workload(self):
        self.TRACE = self.trace_data(
            [{"op": "get_bin_range", "bytes": 10}],
            mount_preamble=[{"op": "get_bin_range", "requested_bytes": 100, "bytes": 80}])
        result = self.run_trace(installed_clients=1)
        self.assertEqual(result["layers"]["client"]["data_gets"], 1)
        self.assertEqual(result["clients"]["terminal_failed"], 1)

    def test_site_bypasses_failed_and_short_ranges(self):
        for status, size in ((404, 0), (206, 80)):
            self.TRACE = self.trace_data([
                {"op": "get_bin_range", "status": status, "bytes": size, "requested_bytes": 100}])
            with self.subTest(status=status):
                result = self.run_trace(installed_clients=4, sites=1, cohorts=2,
                                        release_window_s=0, site_cache="retain")
                site = result["layers"]["site"]
                self.assertEqual((site["coalesced"], site["hits"]), (0, 0))
                self.assertEqual(result["layers"]["backend"]["data_gets"], 4)
                self.assertEqual(result["clients"]["terminal_failed"], 4)

    def test_failed_range_is_never_published(self):
        self.TRACE = self.trace_data([
            {"op": "get_bin_range", "status": 404, "bytes": 10}])
        # The ninth read can check retention only after the leader releases a permit.
        result = self.run_trace(installed_clients=9, release_window_s=0, shield=True)
        backend = result["layers"]["backend"]
        self.assertEqual(backend["data_gets"], 9)
        self.assertEqual(backend["hits"] + backend["coalesced"], 0)
        self.assertEqual(result["clients"]["terminal_failed"], 9)

    def test_s3_deadline_includes_shield_wait_before_fallback(self):
        for status, size in ((206, 80), (404, 0)):
            self.TRACE = self.trace_data([
                {"op": "get_bin_range", "status": status, "requested_bytes": 100, "bytes": size}])
            params = dict(installed_clients=2, release_window_s=0, shield=True,
                          backend_latency_s=16, cohorts=2, wan_rtt_s=1)
            # Arriving 3 s later leaves 13 s plus the leader's overhead
            # before the 16 s fallback. The wait covers the waiter's own
            # overhead. The 1 s WAN round trip is outside dispatch.
            for offset, overhead, warned in ((0, 0, True), (3, 0, False),
                                             (3, 0.6, False), (3, 1.1, True)):
                with (self.subTest(status=status, offset=offset, overhead=overhead),
                      warnings.catch_warnings(record=True) as caught):
                    warnings.simplefilter("always")
                    result = self.run_trace(**params, cohort_offset_s=offset,
                                            granary_overhead_s=overhead)
                    self.assertEqual(result["layers"]["backend"]["data_gets"], 2)
                    self.assertEqual(any("S3" in str(w.message) for w in caught), warned)

    def test_shield_fallback_count_waits_for_remaining_overhead(self):
        self.TRACE = self.trace_data([
            {"op": "get_bin_range", "bytes": 10, "requested_bytes": 20},
        ])
        params = dict(installed_clients=2, cohorts=2, cohort_offset_s=0.75,
                      release_window_s=0, wan_rtt_s=0, granary_overhead_s=1,
                      backend_latency_s=0.1, shield=True)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            early = self.run_trace(horizon_s=1.5, **params)
            started = self.run_trace(horizon_s=1.75, **params)
        self.assertEqual(early["granary"]["permit_reads_admitted"], 2)
        self.assertEqual(early["layers"]["backend"]["data_gets"], 1)
        self.assertEqual(started["layers"]["backend"]["data_gets"], 2)

    def test_late_fallback_pays_only_remaining_overhead(self):
        self.TRACE = self.trace_data([
            {"op": "get_bin_range", "status": 404, "bytes": 0}])
        # The fill fails at 1.5 s. The waiter arrives at 1.25 s, finishes
        # overhead at 1.75 s and holds its permit until 2.75 s.
        params = dict(installed_clients=2, cohorts=2, cohort_offset_s=1.25,
                      release_window_s=0, shield=True, wan_rtt_s=0,
                      granary_overhead_s=0.5, backend_latency_s=1)
        early = self.run_trace(**params, horizon_s=2.6)
        self.assertEqual(early["granary"]["permit_reads_in_service_at_horizon"], 1)
        late = self.run_trace(**params, horizon_s=2.8)
        self.assertEqual(late["granary"]["permit_reads_completed"], 2)
        self.assertEqual(late["clients"]["terminal_failed"], 2)

    def test_short_fill_waiters_read_independently_without_retention(self):
        self.TRACE = self.trace_data([
            {"op": "get_bin_range", "status": 206, "requested_bytes": 100, "bytes": 80}])
        params = dict(installed_clients=9, release_window_s=0, shield=True,
                      backend_latency_s=1)
        early = self.run_trace(**params, horizon_s=1.5)
        self.assertEqual(early["clients"]["terminal_failed"], 1)
        self.assertEqual(early["clients"]["pending_at_horizon"], 8)
        result = self.run_trace(**params)
        backend = result["layers"]["backend"]
        self.assertEqual(backend["data_gets"], 9)
        self.assertEqual(backend["response_body_bytes"], 720)
        self.assertEqual(backend["hits"] + backend["coalesced"], 0)
        self.assertEqual(result["clients"]["terminal_failed"], 9)
        self.assertIsNone(result["clients"]["first_data_s"]["p50"])
        self.assertEqual(result["layers"]["client"]["failed"], 9)
        self.assertEqual(result["layers"]["client"]["useful_bytes"], 0)

    def test_workload_metadata_budget_is_fifo_and_released(self):
        # 48 MiB + ten bytes leaves room for the last range but not the next meta.
        meta = {"op": "get_meta", "bytes": 100}
        data = {"op": "get_bin_range", "bytes": 10}
        self.TRACE = self.trace_data([meta] * 3 + [data] + [meta] * 7 + [data])
        result = self.run_trace(installed_clients=1, release_window_s=0, horizon_s=0.011)
        self.assertEqual(result["granary"]["permit_reads_offered"], 4)
        full = self.run_trace(installed_clients=1, release_window_s=0)
        self.assertEqual(full["layers"]["client"]["meta_gets"], 10)
        self.assertEqual(full["layers"]["client"]["data_gets"], 2)
        self.assertEqual(full["clients"]["successful"], 1)

    def test_trace_arrivals_ignore_synthetic_draws(self):
        def offered(count):
            result = self.run_trace(installed_clients=30, data_reads_per_client=count,
                                    release="uniform", horizon_s=0.5)
            return result["layers"]["client"]
        self.assertEqual(offered(1), offered(200))

    TRACE = {
        "schema": "granary.nix-closure-trace/0",
        "origin_requests": {
            "mount_preamble": [
                {"op": "max_seq", "status": 200, "bytes": 20},
                {"op": "get_root", "status": 200, "bytes": 320},
                {"op": "get_meta", "status": 200, "bytes": 3000},
                {"op": "get_bin_range", "status": 206, "bytes": 150},
                {"op": "get_bin_range", "status": 206, "bytes": 150},
            ],
            "first_run": [
                {"op": "get_bin_range", "status": 206, "bytes": 7000},
            ],
        },
    }

    @staticmethod
    def trace_data(first_run, *, mount_preamble=()):
        return {"origin_requests": {"mount_preamble": list(mount_preamble), "first_run": first_run}}

    def run_trace(self, **params):
        with temporary_trace(self.TRACE) as path:
            return run(trace=path, **params)

    def test_every_client_replays_the_recorded_requests(self):
        result = self.run_trace(installed_clients=3, sites=1)
        client = result["layers"]["client"]
        self.assertEqual(client["discovery_lists"], 3)
        self.assertEqual(client["root_reads"], 3)
        self.assertEqual(client["meta_gets"], 3)
        self.assertEqual(client["data_gets"], 9)
        self.assertEqual(client["useful_bytes"], 3 * (20 + 320 + 3000 + 150 + 150 + 7000))
        self.assertEqual(result["clients"]["successful"], 3)
        self.assertEqual(result["clients"]["pending_at_horizon"], 0)

    def test_mount_reads_are_serial(self):
        self.TRACE = self.trace_data(
            [], mount_preamble=([{"op": "max_seq", "bytes": 20}, {"op": "get_root", "bytes": 320}]
                                + [{"op": "get_meta", "bytes": 3000}] * 4
                                + [{"op": "get_bin_range", "bytes": 150}] * 2))
        result = self.run_trace(installed_clients=1, release_window_s=0)
        self.assertEqual(result["granary"]["peak_permits_busy"], 1)
        self.assertEqual(result["granary"]["permit_reads_admitted"], 6)
        self.assertGreater(result["clients"]["completion_s"]["p50"], 0.35)
        self.assertIsNone(result["clients"]["first_data_s"]["p50"])

    def test_trace_mount_discloses_omitted_metadata_budget(self):
        for op, size, mount, warned in (("get_meta", 1, True, True),
                                       ("get_bin_range", 10, True, True),
                                       ("get_meta", 1, False, False),
                                       ("max_seq", 20, True, False)):
            with (self.subTest(op=op, mount=mount), warnings.catch_warnings(record=True) as seen):
                warnings.simplefilter("always")
                self.TRACE = self.trace_data([], mount_preamble=[{"op": op, "bytes": size}])
                self.run_trace(installed_clients=1, mount=mount)
                budget_warnings = [str(w.message) for w in seen if "metadata budget" in str(w.message)]
                self.assertEqual(len(budget_warnings), int(warned))
                if warned:
                    self.assertRegex(budget_warnings[0], "excludes.*256 MiB")

    def test_workload_waits_for_all_preamble_responses(self):
        # The second mount range is in flight. The workload is still gated.
        result = self.run_trace(installed_clients=1, release_window_s=0.0,
                                backend_bytes_per_s=200_000, horizon_s=0.22)
        self.assertEqual(result["layers"]["client"]["data_gets"], 2)
        self.assertEqual(result["layers"]["client"]["meta_gets"], 1)

    def test_mount_false_skips_only_the_recorded_preamble(self):
        self.TRACE = self.trace_data(
            [{"op": "get_root", "bytes": 320}, {"op": "get_meta", "bytes": 3000},
             {"op": "get_bin_range", "bytes": 7000}],
            mount_preamble=self.TRACE["origin_requests"]["mount_preamble"])
        result = self.run_trace(installed_clients=1, mount=False)
        client = result["layers"]["client"]
        self.assertEqual(client["discovery_lists"], 0)
        self.assertEqual(client["root_reads"], 1)
        self.assertEqual(client["meta_gets"], 1)
        self.assertEqual(client["data_gets"], 1)
        self.assertEqual(client["useful_bytes"], 10_320)

    def test_first_data_waits_for_a_workload_range(self):
        self.TRACE = self.trace_data(
            [{"op": "get_meta", "bytes": 3000}],
            mount_preamble=self.TRACE["origin_requests"]["mount_preamble"])
        result = self.run_trace(installed_clients=1)
        self.assertIsNone(result["clients"]["first_data_s"]["p50"])
        self.assertEqual(result["clients"]["successful"], 1)

    def test_terminal_preamble_failure_never_offers_workload(self):
        self.TRACE = self.trace_data(self.TRACE["origin_requests"]["first_run"],
                                     mount_preamble=[{"op": "get_meta", "bytes": 100}])
        result = self.run_trace(installed_clients=17, release_window_s=0.0,
                                backend_latency_s=20.0, horizon_s=18.0)
        self.assertEqual(result["layers"]["client"]["data_gets"], 0)
        self.assertEqual(result["clients"]["terminal_failed"], 9)
        self.assertEqual(result["clients"]["pending_at_horizon"], 8)

    def test_an_unknown_trace_operation_is_refused(self):
        requests = self.TRACE["origin_requests"]
        self.TRACE = self.trace_data(
            [*requests["first_run"], {"op": "put_bin", "bytes": 1}],
            mount_preamble=requests["mount_preamble"])
        with self.assertRaisesRegex(ValueError, "trace op not modelled: put_bin"):
            self.run_trace()


if __name__ == "__main__":
    unittest.main()
