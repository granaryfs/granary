<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# `bench/`

Benchmark inputs and published results.

| directory | what it holds |
|---|---|
| `datasets/` | the pinned corpus definitions a run measures against — `*.config` describing a dataset and `*.pin`/`*.pins` fixing the exact revisions a run is allowed to use |
| `results/` | the raw data behind published measurements. [`origin-shield.jsonl`](results/origin-shield.jsonl) belongs to the [origin shield benchmark](../docs/origin-shield-benchmark.md), [`version-pickup.jsonl`](results/version-pickup.jsonl) and [`version-pickup-20000-files.jsonl`](results/version-pickup-20000-files.jsonl) to the [plan for moving mounts](../docs/moving-mounts-plan.md) |
