#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Deterministic fixture controls for the fleet model. No sockets."""

import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "fleet_model", Path(__file__).with_name("fleet-model.py")
)
model = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(model)

SMALL = {"installed_clients": 40, "sites": 4, "horizon_s": 900.0}


def run(**params):
    merged = dict(SMALL)
    merged.update(params)
    return model.rounded(model.Fleet(merged).run())


class Determinism(unittest.TestCase):
    def test_same_inputs_give_identical_json(self):
        params = {"content": "sparse", "release": "uniform", "release_window_s": 30.0}
        first = json.dumps(run(**params), sort_keys=True)
        second = json.dumps(run(**params), sort_keys=True)
        self.assertEqual(first, second)

    def test_seed_changes_a_sparse_draw(self):
        params = {"content": "sparse", "release": "uniform", "release_window_s": 30.0}
        self.assertNotEqual(
            json.dumps(run(seed=1, **params), sort_keys=True),
            json.dumps(run(seed=2, **params), sort_keys=True),
        )

    def test_every_result_is_labelled_modeled(self):
        self.assertEqual(run()["label"], "modeled")

    def test_unknown_parameter_is_refused(self):
        with self.assertRaises(ValueError):
            model.Fleet({"no_such_knob": 1})


class OneClient(unittest.TestCase):
    def setUp(self):
        self.result = run(installed_clients=1, sites=1)

    def test_request_counts_match_the_published_cold_build(self):
        client = self.result["layers"]["client"]
        self.assertEqual(client["data_gets"], 197)
        self.assertEqual(client["meta_gets"], 3)
        self.assertEqual(client["head_checks"], 1)
        self.assertEqual(client["discovery_lists"], 1)
        self.assertEqual(client["root_reads"], 1)
        backend = self.result["layers"]["backend"]
        self.assertEqual(backend["data_gets"] + backend["meta_gets"], 200)
        self.assertEqual(backend["discovery_lists"], 1)

    def test_an_idle_server_sheds_nothing(self):
        self.assertEqual(self.result["layers"]["granary"]["shed_503"], 0)
        self.assertEqual(self.result["clients"]["with_failed_reads"], 0)
        # One client's window of 32 already exceeds the 8 permits, so it
        # queues behind itself, but never for as long as the shed bound.
        self.assertLess(self.result["granary"]["permit_wait_s"]["p99"],
                        model.PERMIT_WAIT_S)
        self.assertEqual(self.result["granary"]["peak_permits_busy"], model.READ_PERMITS)

    def test_bytes_are_counted_at_each_layer(self):
        expected = 197 * model.DEFAULTS["range_bytes"] + 3 * model.DEFAULTS["meta_bytes"]
        backend = self.result["layers"]["backend"]["response_body_bytes"]
        # Plus the unpermitted hint and root GETs, 64 bytes each here.
        self.assertEqual(backend, expected + 2 * 64)
        client = self.result["layers"]["client"]
        self.assertEqual(client["useful_bytes"], expected + 3 * 64)


class PermitPool(unittest.TestCase):
    def test_throughput_stays_under_the_permit_ceiling(self):
        result = run(installed_clients=200, release="sync")
        g = result["granary"]
        # One-second buckets may hold a few extra completions from the
        # bucket boundary; anything above that is a modelling bug.
        self.assertLessEqual(g["peak_permitted_reads_per_s"],
                             g["permit_ceiling_reads_per_s"] + g["read_permits"])
        self.assertLessEqual(g["peak_permits_busy"], g["read_permits"])

    def test_overload_sheds_and_each_want_is_polled_at_most_twice(self):
        result = run(installed_clients=200, release="sync")
        self.assertGreater(result["layers"]["granary"]["shed_503"], 0)
        client = result["layers"]["client"]
        self.assertLessEqual(client["data_gets"], 2 * 200 * 197)
        self.assertLessEqual(result["granary"]["permit_wait_s"]["p99"],
                             model.PERMIT_WAIT_S)

    def test_shed_reads_never_reach_the_backend(self):
        result = run(installed_clients=200, release="sync")
        g = result["layers"]["granary"]
        b = result["layers"]["backend"]
        self.assertEqual(g["meta_gets"] + g["data_gets"],
                         b["meta_gets"] + b["data_gets"] + g["shed_503"])

    def test_more_processes_raise_the_ceiling(self):
        one = run(installed_clients=100, release="sync")
        four = run(installed_clients=100, release="sync", granary_processes=4)
        self.assertEqual(four["granary"]["read_permits"], 4 * model.READ_PERMITS)
        self.assertLessEqual(four["layers"]["granary"]["shed_503"],
                             one["layers"]["granary"]["shed_503"])

    def test_a_staggered_release_sheds_less_than_a_synchronized_one(self):
        sync = run(installed_clients=200, release="sync")
        spread = run(installed_clients=200, release="uniform", release_window_s=600.0)
        self.assertLess(spread["layers"]["granary"]["shed_503"],
                        sync["layers"]["granary"]["shed_503"])


class SiteCache(unittest.TestCase):
    def test_retention_bounds_backend_gets_by_sites(self):
        result = run(release="uniform", release_window_s=60.0, site_cache="retain")
        backend = result["layers"]["backend"]["data_gets"]
        self.assertGreaterEqual(backend, 197)
        self.assertLessEqual(backend, 4 * 197)
        site = result["layers"]["site"]
        self.assertGreater(site["hits"] + site["coalesced"], 0)

    def test_policy_calls_follow_hits(self):
        result = run(release="uniform", release_window_s=60.0, site_cache="retain")
        site = result["layers"]["site"]
        self.assertEqual(site["policy_calls"], site["hits"])
        off = run(release="uniform", release_window_s=60.0, site_cache="retain",
                  policy_per_hit=False)
        self.assertEqual(off["layers"]["site"]["policy_calls"], 0)

    def test_degraded_admission_only_coalesces(self):
        retain = run(release="uniform", release_window_s=60.0, site_cache="retain")
        degraded = run(release="uniform", release_window_s=60.0, site_cache="degraded")
        self.assertEqual(degraded["layers"]["site"]["hits"], 0)
        self.assertGreaterEqual(degraded["layers"]["backend"]["data_gets"],
                                retain["layers"]["backend"]["data_gets"])

    def test_head_checks_bypass_the_site_cache(self):
        result = run(site_cache="retain")
        self.assertEqual(result["layers"]["site"]["head_checks"], 0)
        self.assertEqual(result["layers"]["granary"]["head_checks"], 40)


class Fleet(unittest.TestCase):
    def test_connection_limit_is_reported(self):
        small = run(installed_clients=100, release="uniform", release_window_s=60.0)
        self.assertFalse(small["granary"]["connections_over_limit"])
        big = model.Fleet({"installed_clients": 9000, "data_reads_per_client": 1,
                           "release": "uniform", "release_window_s": 60.0}).run()
        self.assertTrue(big["granary"]["connections_over_limit"])

    def test_warm_clients_with_no_change_fetch_no_data(self):
        result = run(client_warm_fraction=1.0, change_fraction=0.0)
        self.assertEqual(result["layers"]["client"]["data_gets"], 0)
        self.assertEqual(result["layers"]["client"]["hits"], 40 * 197)

    def test_mixture_change_fetches_only_the_changed_share(self):
        result = run(client_warm_fraction=1.0, change_fraction=0.2,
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


class TraceReplay(unittest.TestCase):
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

    def run_trace(self, **params):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "trace.json"
            path.write_text(json.dumps(self.TRACE), encoding="utf-8")
            return run(trace=str(path), **params)

    def test_every_client_replays_the_recorded_requests(self):
        result = self.run_trace(installed_clients=3, sites=1)
        client = result["layers"]["client"]
        self.assertEqual(client["discovery_lists"], 3)
        self.assertEqual(client["root_reads"], 3)
        self.assertEqual(client["meta_gets"], 3)
        self.assertEqual(client["data_gets"], 9)
        self.assertEqual(client["useful_bytes"], 3 * (20 + 320 + 3000 + 150 + 150 + 7000))
        self.assertEqual(result["clients"]["completed"], 3)
        self.assertEqual(result["clients"]["incomplete_at_horizon"], 0)

    def test_an_unknown_trace_operation_is_refused(self):
        self.TRACE = json.loads(json.dumps(self.TRACE))
        self.TRACE["origin_requests"]["first_run"].append({"op": "put_bin", "bytes": 1})
        with self.assertRaises(ValueError):
            self.run_trace()


if __name__ == "__main__":
    unittest.main()
