<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Measuring the server metrics recorder

Run from the repository root on a machine with the pinned toolchain and offline dependencies.

```sh
mkdir -p target/tmp && TMPDIR="$(pwd)/target/tmp" CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo nextest run --offline --locked -p granary-server --target-dir target --lib --run-ignored only --nocapture metrics_recorder_cost
```

The test prints seven batch timings for recording off and on, alternating their
order, and the median for each. It runs with one worker and with four workers
sharing the same operation and result cells. Each batch measures 250,000 calls
per worker and reports picoseconds per request using the slowest worker's time.
Divide by 1,000 for nanoseconds. The recorder and thread setup are outside the
timed loop. The command uses the repository's test profile. It measures the
recorder and optional request guard in isolation, without data I/O or scrapes.

Run the second measurement with the release profile to include the real
adapter. It runs a successful GET hint against the in-memory store through
the same adapter future as the HTTP service. The timed loop prepares the
request, selects the reply and collects its body. TLS and socket I/O are
outside this measurement.

```sh
mkdir -p target/tmp && TMPDIR="$(pwd)/target/tmp" CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo nextest run --offline --locked -p granary-server --target-dir target --release --lib --run-ignored only --nocapture metrics_adapter_cost
```

The adapter test warms up each mode and reports seven alternating timings
and their medians in picoseconds per request. Each batch runs 250,000 requests
on one worker with tracing disabled.

The recorder row also reports seven snapshot-plus-render timings for each
mode, in nanoseconds per scrape. Those timings exclude the TLS worker and
transport.

## Linux release comparison

Use one quiet machine with a supported filesystem and Python 3.11 or later.
Run the existing authority measurement venue with the mixed workload row.

```sh
mkdir -p target/tmp/metrics-bench/authority
TMPDIR="$(pwd)/target/tmp" CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  python3 -B scripts/measure-authority.py --row metrics --seconds 20 \
  --directory target/tmp/metrics-bench/authority \
  --output target/tmp/metrics-bench/authority.json
```

That row runs the same release executable for all cells and checks its
SHA-256 after each one. It drives the shipped authority fixture with an
in-memory content store, an enrolled writer and a separate readback
connection. The log is on the venue's filesystem. Each cycle submits a new
root, reads the publication status and waits for an accepted root to
become visible. The server runs without the default limit of 46 submissions a
second, so a closed loop measures saturation for this writer.
The first off cell also sets the fixed offer to half its successful
publication throughput. The venue reverses the order on alternate rounds. Each
cell preserves raw statuses and latencies, publish and readback p50/p95/p99,
success rates, CPU accounting, RSS and signal-to-exit observations. The
client is an optimized test build, because it needs the crash-points
feature. The server it starts is the release build without that feature.
Active and stalled cells confirm a successful scrape before starting
the data workload. The stalled cell waits for a fresh hold before signalling
the server and collects the scraper's result after exit. The authority row
records raw CPU counters from before and after the workload. Leave that
binary in place for the read comparison below.

Run the warm read mix and the delayed-origin cells from the repository root.
The read fixture uses a loopback data listener on port 8443 and a metrics
listener on 9843. Provision the metrics files once in
`target/tmp/metrics-bench/metrics` using the
[operating guide](../../../../docs/operating-the-server.md#server-metrics).
The controlled fixture layout is:

| Fixture input | Purpose |
|---|---|
| `data.env` | The lab server's existing data TLS settings and `GRANARY_LISTEN=127.0.0.1:8443`. Store paths are absolute. |
| `bin` | One valid packed GranaryFS bin from the seeded release. The command derives the digest and length from these bytes. |
| `shield.env` | The seeded delayed-origin release's existing S3 and verified shield settings. It includes the bucket, volume, sequence, trust key, expected root and budgets. Set the retain and delivery budgets here for the retain cell. |

Use a retain budget of at least 118,000 bytes and a ceiling that can hold the
frame and up to 8 MiB of verification scratch. The workload picks the first
frame of at most 118,000 bytes from the seeded bin's index. Use a bin from the
release whose binmap the shield verifies at startup.

Keep the lab's original origin request log so the unshielded cell can also
report origin call counts. Run the existing delay proxy in a separate
terminal for a MinIO origin on loopback port 9000.

```sh
python3 -B scripts/fleet-loadgen.py delay-proxy --upstream 127.0.0.1:9000 \
  --listen-port 9001 --delay-s 0.025
```

Use the following shell functions in Bash on the measurement machine. Each
cell starts a fresh server. The warm cell loads the same verified bin
before the read mix. The delay cells read the exact encoded range through
the proxy, so requests can join one fill or hit the retain cache.

```bash
export LC_ALL=C
bench="$(realpath target/tmp/metrics-bench)"
server="$(realpath target/release/granary-server)"
generator="$(realpath scripts/fleet-loadgen.py)"
digest="$(b3sum "$bench/bin" | cut -d ' ' -f 1)"
size="$(wc -c < "$bench/bin")"
frame="$(python3 -B "$generator" bin-frame "$bench/bin")" || exit 1
read -r frame_start frame_len <<< "$frame"
sha256sum "$server" > "$bench/read-binary.sha256"

# Runs one cell and preserves its reports even when a sweep fails.
run_cell() (
  set -euo pipefail
  store=$1 mode=$2 rate=$3 tag=$4
  set -a
  source "$bench/data.env"
  unset GRANARY_SHIELD "${!GRANARY_SHIELD_@}"
  if [[ $store == warm ]]; then
    GRANARY_STORE=memory:
    GRANARY_ALLOW_UNAUTHENTICATED_WRITES=true
  else
    source "$bench/shield.env"
    GRANARY_STORE_ENDPOINT=http://127.0.0.1:9001
    unset GRANARY_ALLOW_UNAUTHENTICATED_WRITES
    case "$store" in
      delay-off) unset GRANARY_SHIELD "${!GRANARY_SHIELD_@}" ;;
      delay-collapse) GRANARY_SHIELD=collapse; unset GRANARY_SHIELD_RETAIN_BYTES ;;
      delay-retain) GRANARY_SHIELD=retain ;;
    esac
  fi
  GRANARY_METRICS_CREDENTIALS_DIR="$bench/metrics"
  GRANARY_METRICS_LISTEN=on
  if [[ $mode == off ]]; then GRANARY_METRICS_LISTEN=off; fi
  set +a
  prefix="$bench/$tag-$store-$mode"
  RUST_LOG="${RUST_LOG:-info},granary_server::debug_grant=info" \
    "$server" 2>"$prefix.server.log" &
  pid=$! sampler= full= small=
  trap 'for child in "$sampler" "$full" "$small" "$pid"; do
          [[ -n $child ]] || continue
          kill -TERM "$child" 2>/dev/null || true
          wait "$child" 2>/dev/null || true
        done' EXIT
  endpoint=https://127.0.0.1:8443
  for attempt in {1..100}; do
    kill -0 "$pid"
    if grep -F '"message":"listening"' "$prefix.server.log" >/dev/null; then break; fi
    sleep 0.05
  done
  grep -F '"message":"listening"' "$prefix.server.log" >/dev/null ||
    { printf 'Server did not become ready. See %s.server.log\n' "$prefix" >&2; exit 1; }
  kill -0 "$pid"
  if [[ $store == warm ]]; then
    curl --max-time 10 --fail --silent --show-error --cacert "$GRANARY_TLS_CERT" \
      --upload-file "$bench/bin" "$endpoint/bin/$digest"
  fi
  offer_s=30 drain_s=15
  if [[ $mode == active || $mode == stalled ]]; then
    scrape_flags=()
    scrape_s=42
    if [[ $mode == stalled ]]; then
      scrape_flags=(--stalled)
      # Allow for scraper readiness, the sweep probe, a fresh hold and scheduling.
      scrape_s=$((8 + 5 + offer_s + drain_s + 6 + 6))
    fi
    python3 -B "$generator" scrape-load --credentials-dir "$bench/metrics" \
      --duration-s "$scrape_s" "${scrape_flags[@]}" >"$prefix.scrapes.jsonl" &
    sampler=$!
    for attempt in {1..160}; do
      kill -0 "$sampler"
      if grep -Fx '{"scrape_load": "ready"}' "$prefix.scrapes.jsonl" >/dev/null; then break; fi
      sleep 0.05
    done
    grep -Fx '{"scrape_load": "ready"}' "$prefix.scrapes.jsonl" >/dev/null ||
      { printf 'Scraper did not become ready. See %s.scrapes.jsonl\n' "$prefix" >&2; exit 1; }
  fi
  cp "/proc/$pid/stat" "$prefix.cpu-start"
  # Runs one ranged-read sweep in its background process.
  sweep() {
    exec python3 -B "$generator" sweep --endpoint "$endpoint" --cacert "$GRANARY_TLS_CERT" \
      --digest "$digest" --bin-bytes "$1" --first-byte "$2" --range-bytes "$3" \
      --rate "$4" --duration-s "$offer_s" --drain-s "$drain_s" \
      --venue "$store-$mode" --backend-delay-s "$5" \
      --json "$prefix-$6.json" --records "$prefix-$6.csv" >"$prefix-$6.log"
  }
  if [[ $store == warm ]]; then
    half="$(awk -v rate="$rate" 'BEGIN {print rate / 2}')"
    sweep "$size" 0 "$frame_len" "$half" 0 full &
    full=$!
    sweep "$size" 0 4096 "$half" 0 small &
    small=$!
    if [[ $tag == fixed-* && $mode == stalled ]]; then
      sleep 2
      for protocol in --http1.1 --http2; do
        curl "$protocol" --max-time 5 --fail --silent --show-error --cacert "$GRANARY_TLS_CERT" \
          --range 0-4095 --output /dev/null --write-out '%{http_version} %{time_total}\n' \
          "$endpoint/bin/$digest"
      done >"$prefix.sentinels"
      awk 'NR == 1 && $1 != "1.1" {bad=1} NR == 2 && $1 != "2" {bad=1}
           $2 > 0.05 {bad=1} END {exit bad || NR != 2}' "$prefix.sentinels"
    fi
  else
    sweep "$((frame_start + frame_len))" "$frame_start" "$frame_len" "$rate" 0.025 exact &
    full=$!
  fi
  wait "$full"
  full=
  if [[ -n $small ]]; then wait "$small"; small=; fi
  cp "/proc/$pid/stat" "$prefix.cpu-end"
  awk '/^Vm(RSS|HWM):/' "/proc/$pid/status" >"$prefix.rss"
  if [[ $mode == active ]]; then wait "$sampler"; sampler=; fi
  if [[ $mode == stalled ]]; then
    # Counts the sampler's records of entering a hold.
    held_count() { awk '/^\{"scrape_load": "holding"\}$/ {n++} END {print n+0}' "$prefix.scrapes.jsonl"; }
    before="$(held_count)"
    for attempt in {1..120}; do
      kill -0 "$sampler"
      if (( $(held_count) > before )); then break; fi
      sleep 0.05
    done
    (( $(held_count) > before ))
  fi
  signal_start="$(date +%s%N)"
  if [[ $mode == stalled ]]; then kill -0 "$sampler"; fi
  kill -TERM "$pid"
  signal_end="$(date +%s%N)"
  wait "$pid"
  pid=
  exit_seen="$(date +%s%N)"
  printf '%s %s %s\n' "$signal_start" "$signal_end" "$exit_seen" >"$prefix.shutdown-ns"
  if [[ -n $sampler ]]; then wait "$sampler"; sampler=; fi
  trap - EXIT
)
```

Establish baseline saturation for each workload before fixing the offered
rate. For example the following warm pilot offers increasingly more work in
requests per second. Stop after the first sustained throughput plateau
with on-time arrivals, or adjust the rate range if there is no plateau.
Repeat the pilot for `delay-off`, `delay-collapse` and `delay-retain`
independently. Sender-limited cells or incomplete paired measurements are
invalid.

```bash
(set -e; for rate in 100 300 900 2700; do run_cell warm off "$rate" "pilot-$rate"; done)
```

For each store write the chosen plateau-producing offer rate to
`target/tmp/metrics-bench/<store>.rate`. This value comes from the pilot's
raw records. The fixed offer is half that workload's observed baseline
saturation throughput, which may be lower than its plateau-producing offer.
Write the fixed offer to `<store>.fixed-rate`. The following commands execute
the four conditions in alternating order at both rates.

```bash
(
set -euo pipefail
for store in warm delay-off delay-collapse delay-retain; do
  read -r saturated < "$bench/$store.rate"
  read -r fixed < "$bench/$store.fixed-rate"
  for round in 1 2 3; do
    modes=(off unscraped active stalled)
    if [[ $round == 2 ]]; then modes=(stalled active unscraped off); fi
    for mode in "${modes[@]}"; do
      run_cell "$store" "$mode" "$fixed" "fixed-$round"
      run_cell "$store" "$mode" "$saturated" "saturated-$round"
    done
  done
done
sha256sum --check "$bench/read-binary.sha256"
)
```

For allocation counts, repeat the cells separately with Linux heaptrack
attached to the emitted PID while the timed workload runs. Use
`heaptrack --pid "$pid" --output "$prefix.heaptrack"` and
`heaptrack_print "$prefix.heaptrack.gz"` (or the output path heaptrack
reports). Keep allocation profiles separate from latency acceptance.
Compare CPU ticks from fields 14 and 15 of the paired `/proc/PID/stat` files,
RSS and high-water RSS, allocation calls, raw p50/p95/p99, fractions of failed
exchanges, origin requests in the origin's raw log, and shutdown time.
Use origin instrumentation in every delayed cell, including metrics off.
Publish raw capture and the Linux machine, filesystem and binary identity.

Compare enabled without scrapes against off to isolate recording, then
compare each scrape condition against enabled without scrapes to isolate
collection. Each enabled cell also has to stay within **2% saturated
successful-throughput loss** and **1 ms fixed-offer p99 increase** relative to
off, using paired runs' median differences. The stalled driver caps churn at
10 attempts per second and stops consuming TLS replies after sending three
authorized requests at a time. Kernel buffering can absorb a response. The
controlled-I/O listener tests require a write to reach `Pending` and drive
a fifth handshake after a slot opens. The shipped isolation test runs HTTP/1.1
and HTTP/2 data requests while holding four metrics peers.
On the warm venue at the fixed offer, record data sentinel latencies and
require each to finish within 50 ms, with an HTTP/2-enabled curl.
Use `ss -lnt 'sport = :9843'` while the shipped test's peers are held to
inspect the kernel's pending queue and backlog limit. Record signal delivery and exit
observation separately. The process shutdown budget remains ten seconds.
