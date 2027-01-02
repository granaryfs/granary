<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Origin shield benchmark

This benchmark compares a `granary-server` with and without its
[origin shield](operating-the-server.md#origin-shield) on one machine. It shows how many reads
reach the object store, and what the server uses for them. It does not recommend a setting,
and it does not show how many clients a server can carry.

## Run it

You need Linux, the [Rust toolchain](dev-environment.md), Python 3.11 or newer with
OpenSSL 3.5 or later, `curl`, `openssl`, `git` and `shasum`. You do not need root.
From a clean checkout:

```sh
python3 scripts/shield-benchmark.py run --results ~/shield-benchmark
```

The command builds `gran` and `granary-server` for release and downloads the pinned MinIO.
Then it measures for about 12 minutes and prints the two tables below. To measure the
programs of a release archive, add `--gran PATH --granary-server PATH`.

The directory must be new. Other users must not be able to write to a directory above it, so
`/tmp` does not work. `results.jsonl` in it holds the measurements. The other files are the
report of the publication (`publish-1.json`), the logs, and one CSV file with every request
for each pass. To check a result again:

```sh
python3 scripts/shield-benchmark.py check ~/shield-benchmark
python3 scripts/shield-benchmark.py check bench/results/origin-shield.jsonl
```

## What it does

1. It publishes 60 files of 209,000 random bytes with `gran publish` to a local MinIO. The
   random bytes come from a fixed seed, so every run has the same files. They become one bin
   with 70 frames, 179 KB on average and 209 KB at most.
2. For each cell it starts a new `granary-server`. A proxy between the server and MinIO holds
   every answer for 20 ms, except in the cell `no shield, no delay`.
3. 32 clients start together, and each reads all 70 frames in the same order. This is the
   cold pass. The same reads again are the warm pass. The clients compare the SHA-256 of
   every frame with the published bytes.
4. All cells run three times. Each run starts at another cell, so that every cell is once
   near the start, once in the middle and once near the end. The raw data has the order.

**Start conditions.** A new server process starts with an empty shield. MinIO is not cold: it
runs the whole time, and Linux keeps its files in the page cache. "Cold" is about the shield
only.

**Reads that MinIO counts.** The benchmark compares MinIO's own count of `GetObject` requests
before and after each pass. Besides the frames, each pass has one more read: the clients
first ask for bytes from position 0, to see that the server answers. This is not a frame, so
the shield does not share it. With a shield, the server also reads 5 objects before it
listens, to verify the release. They are in the raw data and not in the table. Before the
first cell, the benchmark itself reads the whole bin once, to know the SHA-256 of every frame.

## Cells

| Cell | Added delay | Ceiling | Retained | Pin cap | Average frames that fit the pin cap |
| --- | --- | --- | --- | --- | --- |
| no shield, no delay | 0 ms | - | - | - | - |
| no shield | 20 ms | - | - | - | - |
| collapse | 20 ms | 32 MiB | off | off | - |
| retain | 20 ms | 32 MiB | 16 MiB | off | - |
| retain, pin 1 MiB | 20 ms | 32 MiB | 16 MiB | 1 MiB | 5 |
| retain, pin 4 MiB | 20 ms | 32 MiB | 16 MiB | 4 MiB | 23 |
| retain, pin 8 MiB | 20 ms | 32 MiB | 16 MiB | 8 MiB | 46 |
| retain, pin 16 MiB | 20 ms | 32 MiB | 16 MiB | 16 MiB | 93 |
| retain, small | 20 ms | 4 MiB | 4 MiB | off | - |

The fixture has 70 frames, so a pin cap of 16 MiB can hold all of them. The cell `retain, small`
has less memory than the frames need.

## What the checker refuses

`run` ends with the same check as `check`. It refuses a result when:

- a client got wrong bytes, or a read failed, was refused, ended early or is missing;
- a pass ran out of time, not all 32 clients finished, or the load generator had an error of
  its own;
- the load generator reports another delay than the cell has;
- the buffer of the delay proxy was full;
- a cell or a pass is missing or there twice, or a cell was not at its place in the order;
- the server reports other shield settings at its start than the table has;
- the shield's `origin_reads` and MinIO's count moved by different numbers during a pass;
- MinIO counted fewer reads than the clients got in a pass without a shield;
- the server is a debug build, or not the same program in every cell.

It never refuses a result because it is slow.

## Result

Measured on December 27, 2026 on a Linux virtual machine: kernel 6.18, 4 threads of an Intel
Xeon at 2.10 GHz, 16 GB of memory. Commit `89122e2fcc3d9b2edd63980a6410050267a5ac34`, release build.

Each number is the lowest and the highest of the three runs. "Last client done" is the time
until all 32 clients had all frames. The time of a read includes the wait for one of the
server's eight read permits. "Copied by the shield" is what the shield copied from shared
frames into responses. "(limit)" means that the load generator used 90% of a core or more in at
least one of the three runs. Its CPU seconds are in the raw data as `sender_cpu_s`.

| Cell | Pass | Last client done, s | Read p50, ms | Read p99, ms | Reads from MinIO | Copied by the shield, MiB | Server CPU, s | Server memory, MiB | Load generator, % of a core |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| no shield, no delay | cold | 2.7 to 3.5 | 267 to 1002 | 2186 to 2522 | 2241 | - | 1.8 to 2.3 | 71 to 75 | 84 to 95 (limit) |
| no shield, no delay | warm | 2.4 to 3.5 | 711 to 932 | 1563 to 2224 | 2241 | - | 1.6 to 2.2 | 80 to 84 | 93 (limit) |
| no shield | cold | 7.6 to 8.4 | 2799 to 3308 | 4041 to 4325 | 2241 | - | 2.2 to 2.8 | 72 to 74 | 39 to 47 |
| no shield | warm | 8.4 to 8.8 | 3231 to 3329 | 4303 to 4677 | 2241 | - | 2.4 to 2.8 | 81 to 86 | 42 to 48 |
| collapse | cold | 7.2 to 8.5 | 2655 to 3264 | 4073 to 4638 | 2100 to 2123 | 383 | 2.6 to 3.1 | 75 to 78 | 41 to 50 |
| collapse | warm | 7.8 to 8.4 | 3196 to 3308 | 4034 to 4543 | 2091 to 2141 | 383 | 2.6 to 3.0 | 86 to 87 | 41 to 44 |
| retain | cold | 2.4 to 3.6 | 243 to 797 | 1954 to 2534 | 71 | 383 | 1.1 | 81 to 119 | 86 to 100 (limit) |
| retain | warm | 2.1 to 2.4 | 478 to 521 | 1389 to 1651 | 1 | 383 | 0.8 to 0.9 | 89 to 97 | 99 to 100 (limit) |
| retain, pin 1 MiB | cold | 2.4 to 3.2 | 232 to 671 | 1935 to 2515 | 71 | 23 to 60 | 1.0 to 1.1 | 84 to 106 | 97 to 99 (limit) |
| retain, pin 1 MiB | warm | 2.2 to 2.9 | 479 to 520 | 1455 to 2135 | 1 | 0 | 0.9 | 78 to 86 | 100 (limit) |
| retain, pin 4 MiB | cold | 2.5 to 2.7 | 314 to 393 | 2071 to 2234 | 71 | 12 to 21 | 1.1 | 80 to 86 | 97 to 98 (limit) |
| retain, pin 4 MiB | warm | 2.4 to 3.1 | 538 to 636 | 1600 to 2155 | 1 | 0 | 0.9 to 1.0 | 79 to 90 | 99 to 100 (limit) |
| retain, pin 8 MiB | cold | 2.3 to 2.9 | 224 to 492 | 1896 to 2314 | 71 | 0 | 1.0 to 1.2 | 69 to 74 | 95 to 98 (limit) |
| retain, pin 8 MiB | warm | 2.7 to 3.1 | 549 to 657 | 1757 to 2196 | 1 | 0 | 0.9 to 1.0 | 75 to 77 | 100 (limit) |
| retain, pin 16 MiB | cold | 2.7 to 3.6 | 486 to 679 | 2171 to 2766 | 71 | 0 | 1.1 | 72 to 79 | 98 to 100 (limit) |
| retain, pin 16 MiB | warm | 2.3 to 2.9 | 534 to 620 | 1542 to 1969 | 1 | 0 | 0.8 to 1.0 | 75 to 86 | 99 to 100 (limit) |
| retain, small | cold | 5.9 to 6.8 | 2088 to 2591 | 3559 to 3929 | 1614 to 1787 | 383 | 2.5 to 2.6 | 77 to 81 | 49 to 54 |
| retain, small | warm | 6.6 to 7.9 | 2677 to 3173 | 3447 to 4320 | 1653 to 1941 | 383 | 2.4 to 3.0 | 90 to 92 | 43 to 47 |

What these numbers show:

- **Reads from MinIO:** `retain` with room for all frames made 71 reads in the cold pass
  instead of 2,241, and 1 in the warm pass. `collapse` made 2,091 to 2,141. It only shares
  reads that run at the same time, and the server runs at most eight. With less memory than
  the frames need, `retain` made 1,614 to 1,941.
- **Copies:** without a pin cap, the shield copied 383 MiB in each pass. With any of the four
  caps it copied nothing in the warm pass. In the cold pass, 8 MiB and 16 MiB also avoided
  every copy.
- **Added delay:** without a shield, the last client was done after 7.6 to 8.8 s with the 20 ms
  and after 2.4 to 3.5 s without. The load generator was the limit in the second case, so the
  server alone may be faster.

What they do not show:

- **The load generator was the limit in the cells marked "(limit)".** It is one Python process,
  and there it used about a whole core in at least one run. Those times show how fast the
  clients are. Do not compare the pin caps by them.
- Everything shares one machine, and all clients read the same frames in the same order over
  HTTP/1.1. Slow clients, separate reads and failures are not part of this benchmark.

A read waits at most 5 seconds for a permit. Then the server answers `503`, and the checker
refuses the result. On a slower machine this can happen in the cells that read a lot from
MinIO. There the highest p99 of a pass was 4.7 s here, with the connection setup and the
transfer.

The [raw data](../bench/results/origin-shield.jsonl) has one line for the machine, the fixture
and the SHA-256 of each program, one for each cell and one for each pass.
