#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
#
# HTTP/1.1 versus pooled HTTP/2 bin range reads, clean and loss-only (#157).
#
# Runs crates/granary-server/examples/range_transport.rs once per loss
# rate and writes one JSON object per run, then a summary table.
#
#   sudo scripts/bench/range-transport.sh [OUT_DIR]
#
# Environment: LOSSES (percent, space-separated; default "0 0.1 1"),
# REPS (default 5), PASSES (default 4), PROTOS (default "h1,h1-idle1,h2"),
# PORT (default 18443), BIN_MIB (default 64), WINDOW (default 32),
# COLD=1 to start each timed burst from an empty connection pool.
#
# NEEDS ROOT on a disposable Linux host or container: it changes the
# loopback device for the duration of the run and restores it on exit.
#
# Loss is a random DROP in iptables (`-m statistic --mode random`) on
# every loopback packet to or from PORT, in both directions, and nothing
# else: no delay, no reordering, no rate limit. netem would be the usual
# tool, but it is not available on every kernel (the Firecracker kernel
# this was first run on has no sch_netem), and a DROP rule is all a
# loss-only condition needs.
#
# Loopback is set to MTU 1500 with TSO, GSO and GRO off while the script
# runs, and the rule sits in INPUT, not OUTPUT. Both are needed for "1%"
# to mean 1% of wire-sized packets. The OUTPUT hook runs BEFORE software
# segmentation, so even with GSO off it sees ~64 KiB TCP super-packets
# (measured: 268 packets for 16 MiB); INPUT runs after loopback has
# segmented them to the 1448-byte MSS (11 636 packets for the same 16 MiB).
#
# Receive packet steering is turned on for loopback (rps_cpus = all CPUs)
# for the same reason. Loopback queues each packet on the backlog of the
# CPU that sent it, so a sending thread that migrates mid-burst delivers
# a flow OUT OF ORDER. With MTU 1500 that made the "clean" h2 run show
# hundreds of spurious fast retransmits (DSACKs received, no drops); RPS
# hashes each flow to one CPU's backlog, which keeps every flow in order,
# and a clean run then retransmits nothing.
#
# What loopback does NOT model: real RTT. Loopback RTT is tens of
# microseconds, so a loss repaired by fast retransmit costs almost
# nothing, while a loss repaired by the retransmission timer costs the
# kernel's 200 ms RTO floor. That is the right stress for head-of-line
# blocking on one h2 connection, but absolute latencies are not WAN
# latencies.

set -euo pipefail

out_dir=${1:-target/range-transport/$(date -u +%Y%m%dT%H%M%SZ)}
losses=${LOSSES:-"0 0.1 1"}
reps=${REPS:-5}
passes=${PASSES:-4}
protos=${PROTOS:-h1,h1-idle1,h2}
port=${PORT:-18443}
bin_mib=${BIN_MIB:-64}
window=${WINDOW:-32}
cold=()
[[ ${COLD:-0} == 1 ]] && cold=(--cold)

if [[ $(id -u) -ne 0 ]]; then
    echo "range-transport: needs root (loopback MTU, offloads, iptables)" >&2
    exit 2
fi
for tool in ip ethtool iptables python3 cargo; do
    command -v "$tool" >/dev/null || {
        echo "range-transport: missing $tool" >&2
        exit 2
    }
done

cargo build --release -p granary-server --example range_transport
bench=target/release/examples/range_transport
mkdir -p "$out_dir"
results=$out_dir/runs.jsonl
: >"$results"

rps=/sys/class/net/lo/queues/rx-0/rps_cpus
saved_mtu=$(cat /sys/class/net/lo/mtu)
saved_rps=$(cat "$rps")
saved_offloads=$(ethtool -k lo | awk -F': ' '
    /^tcp-segmentation-offload:/ {print "tso", $2}
    /^generic-segmentation-offload:/ {print "gso", $2}
    /^generic-receive-offload:/ {print "gro", $2}' | awk '{print $1, $2}' | tr '\n' ' ')

drop_rules() {
    local p=$1 verb=$2
    iptables "$verb" INPUT -i lo -p tcp --sport "$port" \
        -m statistic --mode random --probability "$p" -j DROP
    iptables "$verb" INPUT -i lo -p tcp --dport "$port" \
        -m statistic --mode random --probability "$p" -j DROP
}

active_p=""
restore() {
    if [[ -n $active_p ]]; then
        drop_rules "$active_p" -D || true
    fi
    ip link set lo mtu "$saved_mtu" || true
    echo "$saved_rps" >"$rps" || true
    # shellcheck disable=SC2086 # word splitting is the point: "tso on gso on ..."
    ethtool -K lo $saved_offloads 2>/dev/null || true
}
trap restore EXIT

ip link set lo mtu 1500
ethtool -K lo tso off gso off gro off
printf '%x\n' $(((1 << $(nproc)) - 1)) >"$rps"

{
    echo "commit $(git rev-parse HEAD)"
    echo "kernel $(uname -r)"
    echo "cpus $(nproc)"
    echo "lo mtu 1500, tso/gso/gro off, rps_cpus $(cat "$rps")"
    echo "losses(%) $losses reps $reps passes $passes window $window bin ${bin_mib}MiB protos $protos cold ${COLD:-0}"
} >"$out_dir/host.txt"

for loss in $losses; do
    label="loss-$loss"
    [[ $loss == 0 ]] && label="clean"
    if [[ $loss != 0 ]]; then
        active_p=$(python3 -c "print($loss / 100)")
        drop_rules "$active_p" -I
    fi
    echo "range-transport: $label" >&2
    "$bench" --label "$label" --port "$port" --protos "$protos" --reps "$reps" \
        --passes "$passes" --window "$window" --bin-mib "$bin_mib" "${cold[@]}" | tee -a "$results"
    if [[ -n $active_p ]]; then
        # The rules' own packet counters: how many packets were dropped.
        iptables -L INPUT -v -n -x >"$out_dir/iptables-$label.txt" 2>&1 || true
        drop_rules "$active_p" -D
        active_p=""
    fi
done

python3 "$(dirname "$0")/range-transport-summary.py" "$results" | tee "$out_dir/summary.md"
