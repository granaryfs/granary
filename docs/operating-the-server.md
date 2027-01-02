<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Operating the GranaryFS server

Run `gran server serve` to serve in the foreground. For local administration use
[`enrollment`](operating-enrollment.md) to manage client credentials,
[`debug-grant`](operating-debug-grants.md) to manage diagnostic grants,
[`support-export`](operating-support-export.md) to collect a support archive,
or [`initialise` and `unfence`](operating-the-authority-lifecycle.md) to
manage the authority log. Unknown commands exit with a usage error.

The server reads named environment variables at startup. Restart it to apply
configuration changes.

Exit codes: **0** drained cleanly, or a signal canceled startup before readiness: shielded startup, or an authority server still opening its enrollment directory · **1** serving failed · **2** startup refused
(nothing was served; every refusal, including a host refusal, carries
`startup failed: <reason>` on stderr naming what is at fault; the write waits
at most 250 ms, so a wedged stderr, or a machine too loaded to run the writer
within that, loses the line but not the exit code) · **3** the drain or authority-stop deadline expired · **4** the publication
authority fenced. An observed fence takes precedence over deadline expiry and clean drain.
Shield startup cancellation skips the connection drain and wire snapshot.

## Install the server package

Use the DEB or RPM built for the machine's processor. The packaged service
requires systemd 235 or later. The server RPM is for RHEL 8 or later and
compatible RPM-based systems.

| System | Install both packages | Install only the local server package |
| --- | --- | --- |
| Debian or Ubuntu | `sudo apt install ./granary-client.deb ./granary-server.deb` | `sudo apt install --no-install-recommends ./granary-server.deb` |
| RHEL 8 or later, Fedora or Amazon Linux 2023 | `sudo dnf install ./granary-client.rpm ./granary-server.rpm` | `sudo dnf install --setopt=install_weak_deps=False ./granary-server.rpm` |
| openSUSE Leap | `sudo zypper install ./granary-client.rpm ./granary-server.rpm` | `sudo zypper install --no-recommends ./granary-server.rpm` |

The server package recommends the client package. When installing only
the server from a repository, run the command for your system:

| System | Install only the server from a repository |
| --- | --- |
| Debian or Ubuntu | `sudo apt install --no-install-recommends granary-server` |
| RHEL 8 or later, Fedora or Amazon Linux 2023 | `sudo dnf install --setopt=install_weak_deps=False granary-server` |
| openSUSE Leap | `sudo zypper install --no-recommends granary-server` |

This is useful on hosts that restrict FUSE. The client package recommends
`fuse3`, which brings the privileged helper `fusermount3`.

The server package includes `/usr/bin/granary-server`, the service and the
guides under `/usr/share/doc/granary-server`. For other guides linked from
this copy, see the [GranaryFS documentation](https://github.com/granaryfs/granary/tree/main/docs).
Run `gran server --version` to check the installed server version and
`gran server` to list the server commands. On a machine with only the server
package, run `granary-server --version` to check the version and
`granary-server --help` to list the server commands. Running `granary-server`
without arguments starts serving. Every other `gran server <command>` in these
guides works there as `granary-server <command>`.

### Replace the old Debian package

If this machine needs both programs, install both in one transaction.

```sh
sudo apt install ./granary-client.deb ./granary-server.deb
```

This replaces the old `granary` package below `0.1.0~`. The published
trial installed the two binaries and licence texts. The older local
builder also installed `gran-boot@.service` and its maintainer scripts.
The replacement keeps mount cards, enabled instances, drop-ins, caches
and server data. An existing client process keeps running with the binary
it opened. Follow [the service setup](#a-systemd-unit) to carry the server's
settings forward and switch to the packaged unit.

### Upgrade or remove the server package

The recommendation has no version constraint. If both packages are installed,
upgrade both so that `gran server` and the installed server are current. Use
the install commands above with the new packages.

| System | Remove |
| --- | --- |
| Debian or Ubuntu | `sudo apt remove granary-server` |
| RHEL 8 or later, Fedora or Amazon Linux 2023 | `sudo dnf remove granary-server` |
| openSUSE Leap | `sudo zypper remove granary-server` |

After an upgrade, stop the server and read its exit status.

```sh
sudo systemctl stop granary-server
systemctl show granary-server -p ExecMainStatus --value
```

Status `4` means the server is fenced: go to
[Recover the service after a fence](#recover-the-service-after-a-fence). With
any other status, start it. After status `3`, an authority server can refuse
to start until the host reboots: follow the
[authority lifecycle guide](operating-the-authority-lifecycle.md).

```sh
sudo systemctl start granary-server
```

The server gives accepted HTTP/2 streams up to ten seconds to finish and may
end unfinished streams at the deadline. Read-only mounts can stay mounted.
New requests may fail or retry while the listener is down. A publisher
that loses the answer can send the same publication again. See
[the authority shutdown rules](#the-publication-authority) for an
interrupted publication.

To retire a running server, run `sudo systemctl disable --now granary-server`
before removing the package. Removal and Debian purge keep the service account,
server configuration, authority state and client cards. To purge the Debian
package record, run `sudo apt purge granary-server`.

If the client was installed as a recommendation, `sudo apt autoremove` can
remove it after the server is removed, and `sudo dnf remove granary-server`
can remove it in the same transaction. To keep the client, run
`sudo apt-mark manual granary-client` or `sudo dnf mark install granary-client`,
respectively, before removing the server.

## The boot variables

| variable | required | what it holds |
|---|---|---|
| `GRANARY_LISTEN` | yes | `host:port` to bind; port `0` picks one, and the readiness line reports the bound address |
| `GRANARY_TLS_CERT` | yes | PEM file holding the certificate chain |
| `GRANARY_TLS_KEY` | yes | PEM file holding the private key |
| `GRANARY_METRICS_LISTEN` | no | Unset, empty or `off` disables metrics. `on` binds `127.0.0.1:9843`. An exact `127.0.0.1:PORT` or `[::1]:PORT` with a nonzero port overrides the address. |
| `GRANARY_METRICS_CREDENTIALS_DIR` | no | Protected directory on ext2/3/4, XFS or Btrfs, defaulting to `metrics` beside `GRANARY_TLS_KEY`. Contains `tls.crt` with the metrics IP SAN, a matching owner-only single-link `tls.key`, and an owner-only single-link `token` of 64 lowercase hexadecimal digits with an optional final newline. Used only when metrics are enabled. |
| `GRANARY_STORE` | yes | `memory:` (nothing durable) or `s3:` |
| `GRANARY_STORE_BUCKET` | with `s3:` | the bucket, which must already exist: the server never creates it |
| `GRANARY_STORE_ENDPOINT` | with `s3:` | the endpoint URL; its scheme (`http://` or `https://`, any case) decides plaintext |
| `GRANARY_STORE_REGION` | with `s3:` | the region |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | no | store credentials; absent, only EC2 instance metadata is used. Web identity, ECS task and EKS pod credentials are not supported. No other `AWS_*` variable is read |
| `GRANARY_ALLOW_UNAUTHENTICATED_WRITES` | no | In unshielded standalone serving, `true` admits storage writes (`PUT` of bins, meta, roots and hints) from every TLS peer without authentication. `false` or absent keeps standalone serving read-only. Startup refuses `true` with an origin shield, any value other than `true` or `false`, and any setting of this variable in authority mode. |
| `RUST_LOG` | no | log filter, defaulting to `info` when unset or empty. Malformed values refuse startup. Runtime logs are JSON lines on stderr |

**Without an authority, nothing authenticates a writer.** The server asks for no
client certificate, so when an unshielded standalone server sets
`GRANARY_ALLOW_UNAUTHENTICATED_WRITES=true`, anyone who can reach the listener
can write any volume. Root writes are create-only,
and a volume's head is the root at the highest usable sequence number (1 to
2^64 − 2). A junk root written there becomes the head and blocks ordinary
publishing until a root at a higher sequence number replaces it; no later
publish can replace a junk root at the top of that range. Set the variable only
on a loopback or otherwise trusted network, for
`--publish-mode legacy-server` publishing; use the publication authority
anywhere else.

`GRANARY_WIRE_SNAPSHOT`, `GRANARY_WIRE_RUN_ID` and `GRANARY_WIRE_ROLE` are test
harness instrumentation, all three or none outside authority mode; setting any
of them in authority mode refuses startup because wire snapshots are not
available there. A deployment sets none of them.

## Bin uploads

The limit on concurrent bin verifications is the worker thread count
minus one, with a minimum of 1 and a maximum of 4. After receiving a bin,
the server waits up to 5 seconds for a verification permit before answering
`503 unavailable`.

With `s3:`, verification and the store write share a single 30-second
deadline that starts after the permit wait. The server releases the permit
after verification, before writing to the store. Uploads waiting on storage
still count against the server's 2 GiB budget for in-flight write bodies.

An upload may take as long as it makes progress. Each further 7.5 MiB, or the
end of the body, must arrive within 30 seconds of the last such step. Otherwise
the server answers `503 unavailable`. A connection ends after 5 minutes at the
latest, and all uploads on it share that time. On a fresh connection, 300 KiB/s
is enough for bins up to about 64 MiB, the usual size: that takes 218 seconds. A
second upload on the same connection has less time. For the largest bin, 256 MiB,
give a client about 1 MiB/s, because verification and the store need time too.

A slow upload keeps its buffer in memory until it ends. The budget counts
retained capacity in steps of up to 64 KiB and reserves room for both buffers
before the allocator can move one. An S3 PUT can keep its buffer charged after
the gateway stops waiting, until the connection releases the payload.
A growing 256 MiB upload can need 384 MiB of budget at once when its buffer
doubles from 128 MiB. With the default of four writes in flight for each identity,
two machines can fill the 2 GiB budget for write bodies. Other writers that need
more capacity then get `503 unavailable`. To lower this on a server with the publication
authority, reduce the in-flight cap in `GRANARY_AUTHORITY_CONTROLS`. A
standalone server refuses to start with that variable and has no limit for each
identity. One machine can hold the whole budget there, so limit who can reach
the listener.

## Memory for read answers

Read answers in the server's own memory count against a limit of 1 GiB while the
server keeps their buffers. Bin ranges that the origin shield serves from shared
memory without a copy do not count, and answers to publications do not either. Bin
ranges, metadata and intent readbacks may use 15/16 of the limit. The last 64 MiB
are for roots, hints, highest version numbers and volume status, so running
writable mounts can still discover new versions while slow downloads hold the
rest. A request over its limit gets `503 unavailable`. The small answers can get
it too, because they share the reserve without a limit for each client. A mount
that starts, a writable mount that takes up a new version and file reads need
metadata or bin ranges, so they can fail until some downloads end.

## Origin shield

The origin shield is opt-in for standalone, read-only `s3:` serving. Leave
all shield variables unset for ordinary serving. A shield variable without
`GRANARY_SHIELD` refuses startup. Authority mode, writable serving, and
`memory:` cannot enable the shield.

| variable | required | what it holds |
|---|---|---|
| `GRANARY_SHIELD` | to enable | `collapse` shares overlapping requests for the same eligible frame. `retain` also keeps verified frames in a bounded least-recently-used cache |
| `GRANARY_SHIELD_VOLUME` | when enabled | name of the published volume |
| `GRANARY_SHIELD_SEQ` | when enabled | decimal release sequence from 1 to 2^64 − 2 |
| `GRANARY_SHIELD_PUBLISHER_KEYS` | when enabled | comma-separated list of 1 to 8 distinct public keys, each `ed25519:` followed by 64 lowercase hex digits. Startup refuses an all-zero public key. The raw value, including whitespace, is limited to 8 KiB |
| `GRANARY_SHIELD_EXPECT_ROOT` | when enabled | expected signed root object hash, `blake3:` followed by 64 lowercase hex digits |
| `GRANARY_SHIELD_CEILING_BYTES` | when enabled | positive decimal byte ceiling for shared payloads and verification scratch |
| `GRANARY_SHIELD_RETAIN_BYTES` | in `retain` only | positive decimal retained-byte limit at or below the ceiling. In `collapse` mode, leave this variable unset. An empty setting also prevents startup |
| `GRANARY_SHIELD_MAX_WORK` | when enabled | decimal eligibility-walk budget from 1 to 2^64 − 2. The walk charges binmap reads and entries, manifest traversal, and related validation |
| `GRANARY_SHIELD_DELIVERY_PIN_CAP_BYTES` | optional | positive decimal byte limit at or below the ceiling for shared frames that responses hold instead of copying. When it is unset, the limit is zero and every shared frame is copied. Responses that share one fill or one retained copy count it once; a later fill of the same frame counts again. When a frame does not fit under the limit, its response is copied. A held frame stays charged to the ceiling until every response holding it is sent or abandoned, and eviction cannot free it sooner. With a limit close to the ceiling, slow clients can therefore leave no room for new fills, and those reads go to the origin unshared. Leave room below the ceiling. An empty setting also prevents startup |

Startup verifies the release signature and walks its binmap and manifest
before binding. A missing or untrusted release, an unexpected signed root,
or a failed eligibility walk refuses startup with exit code 2, as does
exhausting the walk budget or the 30-second verification deadline. The walk
checks the decoded hash of every required manifest node, so two required
nodes with different hashes claiming the same extent can cause a startup
refusal. After a successful walk, conflicting decoded lengths or duplicate
extent claims exclude the affected frames from sharing. Verification
establishes signed release identity. Freshness depends on how the operator
obtains the expected root. A SIGTERM or SIGINT observed during verification
or at the final readiness check exits cleanly without announcing readiness.

The pin selects which release supplies the proof for sharing. Root, hint and
maximum-sequence reads still go to the origin, so clients can discover a newer
head while the server is running. Restart with a new sequence and expected root
to change the pin.

Only exact frame ranges proved by that release can be shared. Among reads
that reach the shield, ineligible ranges and reads that cannot share under
load go to the origin. The HTTP adapter can refuse over-wide ranges or shed
requests waiting for a read permit before dispatching them to the shield.
If a fill fails frame verification, the shield makes zero verification
retries. The request that initiated the fill can receive the unverified
origin bytes, waiting requests read independently from the origin, and
subsequent requests can try a fresh fill. Clients must still verify received
bytes. With delivery pins disabled, the shield copies shared frames and
transfers the origin buffers directly for bypasses and rejected fills. The
shield's internal limits are one maximum encoded frame per extent (8,421,385
bytes), 64 concurrent fills, 64 waiters per fill and 4,096 retained entries.
The HTTP adapter admits at most eight concurrent range and metadata reads
combined. HTTP traffic can therefore drive at most eight fills, or seven
waiters behind one fill. The byte ceiling excludes the startup walk and
eligibility metadata, codec state, allocator overhead, spare capacity in
origin buffers, direct origin reads, owned responses, and transport
allocations.

Before readiness, the server emits `origin shield enabled` at INFO with the
effective configuration. While serving, it emits `origin shield stats` at
INFO on a 10-second interval that skips missed ticks. Both events are best
effort because the log filter can suppress them and the lossy stderr sink can
drop them from the JSON logs.

Each `origin shield stats` event carries the fields below. Counters are
cumulative since startup and wrap at 2^64. Current values are sampled when the
event is built, and peaks are the largest value since startup. The fields are
read one at a time, so one event can mix values from slightly different
moments.

| field | kind | what it reports and when it moves |
|---|---|---|
| `requests` | counter | Range reads that reached the shield, counted when each read starts, including reads later cancelled |
| `origin_reads` | counter | Range reads the shield sent to the origin, counted before the response arrives. Includes bypasses, ineligible ranges, verification retries, waiters that read the origin themselves, and cancelled reads |
| `hits` | counter | Reads answered from retained frames. Moves only in `retain` mode |
| `collapsed` | counter | Reads that waited on another read's fill and received its frame |
| `fills` | counter | Shared fills started, once per fill across verification retries, including fills that are cancelled, fail, or end with a direct origin response |
| `verified_fills` | counter | Fill responses that passed frame verification |
| `rejected_fills` | counter | Exact-length fill responses that failed frame verification, once per attempt, including fills later cancelled |
| `evictions` | counter | Retained frames removed to stay within `GRANARY_SHIELD_RETAIN_BYTES`, the 4,096-entry limit, or the ceiling |
| `release_removals` | counter | Retained frames removed because a new release does not prove them. Zero for the server's fixed release |
| `no_proof_bypasses` | counter | Reads sent to the origin because the shield has no proof for the requested range |
| `waiter_limit_bypasses` | counter | Reads sent to the origin because the fill has no waiter slot available |
| `fill_limit_bypasses` | counter | Reads sent to the origin because the shield has no fill slot available |
| `bypass_budget_full` | counter | `fill_reservation_denied` plus `decode_scratch_denied`, as a wrapping sum of the two values in the same event |
| `fill_reservation_denied` | counter | Fills refused before reading the origin because the frame and any verification scratch could not fit under the ceiling, even if unused retained frames were evicted. The request reads the origin directly. Counted even if that read is later cancelled |
| `decode_scratch_denied` | counter | Admitted fills that received an exact-length response but could not reserve verification scratch under the ceiling. The initiating request gets the unverified origin bytes and waiting requests read the origin themselves. Counted once per fill |
| `active_fills` | current | Fills in progress |
| `active_waiters` | current | Requests waiting on those fills |
| `resident_bytes` | current | Payload bytes of retained frames |
| `resident_entries` | current | Retained frames |
| `charged_bytes` | current | Bytes charged to the ceiling by fill reservations, verification scratch and shared frames. A shared frame stays charged after eviction until its last reader releases it |
| `peak_charged_bytes` | peak | Largest simultaneous charge against the ceiling |
| `copied_out_bytes` | counter | Bytes copied from shared frames into responses |
| `delivery_cap_fallback_copies` | counter | Shared responses copied because pinning them would exceed the delivery pin cap. Zero while delivery pins are disabled |
| `delivery_pinned_bytes` | current | Ceiling bytes held by live delivery pins, counted once per shared frame. Zero while delivery pins are disabled |
| `peak_delivery_pinned_bytes` | peak | Largest simultaneous charge against the delivery pin cap. Zero while delivery pins are disabled |
| `native_bytes` | counter | Bytes returned straight from origin responses: bypasses, ineligible ranges, fills that did not share their frame, such as rejected ones, and waiting requests that read the origin themselves. A piecewise bypass stopped by the read budget adds zero bytes |

Origin reads count calls from the shield, not storage HTTP attempts, which may
differ because the S3 client has its own retry policy.

## Server metrics

On a supported Linux filesystem, set `GRANARY_METRICS_LISTEN=on` and restart
the service to serve HTTPS at `127.0.0.1:9843/metrics`. Use an exact
`127.0.0.1:PORT` or `[::1]:PORT` for another listener. The certificate must
identify that IP. The directory defaults to `metrics` beside the configured
data TLS key. A deployment that provisions it elsewhere can set
`GRANARY_METRICS_CREDENTIALS_DIR`.

Provision the three files once per service identity with the deployment role.
The following first-install example assumes a `granary` service user and the
data key at `/etc/granary/tls/tls.key`. The directory is mode 0700, with the
token and key mode 0600 and the certificate mode 0644. Use the same protected
filesystem as the data TLS directory. The certificate in this example is the
dedicated trust anchor for this endpoint. For IPv6 use `IP:::1` in the SAN and
`[::1]:9843` in the collector target.

```sh
sudo install -d -m 0700 -o granary -g granary /etc/granary/tls/metrics
sudo -u granary sh -ec '
  cd /etc/granary/tls/metrics
  umask 077
  test ! -e tls.crt && test ! -e tls.key && test ! -e token || exit 1
  openssl req -x509 -sha384 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
    -days 90 -subj /CN=granary-metrics -addext subjectAltName=IP:127.0.0.1 \
    -addext basicConstraints=critical,CA:FALSE -addext extendedKeyUsage=serverAuth \
    -keyout tls.key -out tls.crt
  chmod 0644 tls.crt
  openssl rand -hex 32 > token
'
```

The certificate in this example is valid for 90 days. The server does not check
the dates when it starts, and Prometheus refuses the endpoint once the
certificate has expired. Replace it before that. Use configuration management to
rotate the token and TLS pair and update the collector's copies, then restart
the server to load the new files. Install only
the certificate and token for collection, as in this example with a local
`prometheus` service user.

```sh
sudo install -d -m 0750 -o root -g prometheus /etc/prometheus/granary
sudo install -m 0644 -o root -g prometheus /etc/granary/tls/metrics/tls.crt /etc/prometheus/granary/tls.crt
sudo install -m 0600 -o prometheus -g prometheus /etc/granary/tls/metrics/token /etc/prometheus/granary/token
```

Set `GRANARY_METRICS_LISTEN=on` in the unit's existing environment file (or
`Environment=GRANARY_METRICS_LISTEN=on` in a systemd drop-in). Run
`sudo systemctl daemon-reload` after editing the unit or a drop-in, then run
`sudo systemctl restart granary-server`. Verify the endpoint from the collector
host with curl 8.3 or later. GranaryFS accepts only the X25519MLKEM768 key
exchange, so curl and the collector need a TLS library that has it, such as
OpenSSL 3.5 or later. The bearer comes from a file.

```sh
sudo -u prometheus curl --fail --silent --show-error --cacert /etc/prometheus/granary/tls.crt --variable bearer@/etc/prometheus/granary/token --expand-header 'Authorization: Bearer {{bearer:trim}}' https://127.0.0.1:9843/metrics
```

In Prometheus, add this job to `scrape_configs`. Set `granary_mode` from the
deployment role to `standalone`, `authority` or `shield`. Include a machine
identity in the `granary_host` label when forwarding data from several
host-local collectors. The deployment role supplies that label.

```yaml
- job_name: granary-server
  scrape_interval: 15s
  scrape_timeout: 5s
  scheme: https
  metrics_path: /metrics
  tls_config:
    ca_file: /etc/prometheus/granary/tls.crt
  authorization:
    type: Bearer
    credentials_file: /etc/prometheus/granary/token
  static_configs:
    - targets: ['127.0.0.1:9843']
      labels:
        granary_mode: standalone
```

The listener keeps at most four active connections, including handshakes, and
admits up to 20 sockets per second with a burst of four. It stops accepting
while full or paced. Excess connections wait in the kernel backlog or fail
there. Each accepted connection has five seconds for TLS, request and
response. A local flood can starve legitimate scrapes even when the sender
cannot authenticate. Ordinary data connections use their own listener and
limits. CPU and kernel resources are still shared.

A response contains at most 512 samples and 65,536 bytes. A render failure
refuses the response with HTTP 503. Counters are process-local. Use
`granary_server_metrics_schema_version` and all four
`granary_server_metrics_incarnation` words to check compatibility and continuity.
The rate alerts below suppress a target when any word changes within five
minutes. Request durations end at reply selection or cancellation, before
draining response bodies. The classic histogram exports `_bucket` (with
`le`), `_sum` and `_count`, with finite bounds of 0.001, 0.005, 0.01,
0.025, 0.05, 0.1, 0.25, 0.5, 1, 5, 10, 30 and 60 seconds.

| Series | Kind | Unit | Labels | Meaning |
|---|---|---|---|---|
| `granary_server_metrics_schema_version` | gauge | unitless | — | Server metrics catalogue version. |
| `granary_server_metrics_incarnation` | gauge | 32-bit word | `word` | Process incarnation as four unsigned 32-bit words. |
| `granary_server_metrics_listener_up` | gauge | unitless | — | Whether the metrics listener is ready and usable. |
| `granary_server_metrics_scrapes_total` | counter | count | `result` | TLS-admitted metrics scrapes by terminal result. |
| `granary_server_requests_total` | counter | count | `operation`, `result` | Data adapter requests by operation and terminal result. |
| `granary_server_request_duration_seconds` | histogram | seconds | `le`, `operation` | Data adapter time to reply selection or cancellation, in seconds. |
| `granary_server_transport_body_bytes_total` | counter | bytes | `direction` | Request DATA consumed or response body bytes produced, by direction. |
| `granary_server_storage_calls_total` | counter | count | `operation`, `result` | Logical storage calls by operation and result. |
| `granary_server_limit_refusals_total` | counter | count | `limit` | Adapter refusals by the limit that selected the reply. |
| `granary_server_connections` | gauge | count | — | Resident data connection tasks, including handshakes. |
| `granary_server_connection_limit` | gauge | count | — | Effective data listener connection cap. |
| `granary_server_connection_limit_ends_total` | counter | count | `limit` | Data connections ended by a confirmed timeout, by limit. |
| `granary_server_metrics_overflow` | gauge | unitless | `group` | Whether observations in this group became invalid. |
| `granary_server_publication_submissions_total` | counter | count | `result` | Authority submission exchanges by observed result. |
| `granary_server_publication_decisions_total` | counter | count | `result` | New durable terminal publication decisions by result. |
| `granary_server_shield_configured_bytes` | gauge | bytes | `budget` | Effective shield byte caps by budget, zero for an unused cap. |
| `granary_server_shield_requests_total` | counter | count | — | Read requests received by the origin shield. |
| `granary_server_shield_origin_reads_total` | counter | count | — | Origin reads issued by the shield, including bypasses and verification retries. |
| `granary_server_shield_hits_total` | counter | count | — | Shield read requests served from retained frames. |
| `granary_server_shield_collapsed_total` | counter | count | — | Shield waiters answered by another request's completed fill. |
| `granary_server_shield_fills_total` | counter | count | — | Shield fills started. |
| `granary_server_shield_evictions_total` | counter | count | — | Retained frames evicted by the shield. |
| `granary_server_shield_delivery_cap_fallback_copies_total` | counter | count | — | Copies made because the shield delivery pin cap would be exceeded. |
| `granary_server_shield_fill_verifications_total` | counter | count | `result` | Shield fill verifications by result. |
| `granary_server_shield_budget_bypasses_total` | counter | count | `reason` | Shield budget bypasses by denied reservation. |
| `granary_server_shield_copied_out_bytes_total` | counter | bytes | — | Bytes copied out of shared shield frames. |
| `granary_server_shield_native_bytes_total` | counter | bytes | — | Bytes delivered directly from the origin by the shield. |
| `granary_server_shield_active_fills` | gauge | count | — | Fills currently registered in the shield. |
| `granary_server_shield_active_waiters` | gauge | count | — | Waiter slots registered on active or settling shield fills. |
| `granary_server_shield_resident_entries` | gauge | count | — | Exact ranges currently retained in the shield. |
| `granary_server_shield_resident_bytes` | gauge | bytes | — | Payload bytes currently retained in the shield. |
| `granary_server_shield_charged_bytes` | gauge | bytes | — | Bytes currently charged against the shield memory ceiling. |
| `granary_server_shield_delivery_pinned_bytes` | gauge | bytes | — | Shield bytes currently charged to the delivery pin cap. |

In `granary_server_storage_calls_total`, a piecewise origin range stopped by
the read budget counts as `get_bin_range` with result `cancelled`.

In builds with `measure-bodies`, `granary_server_counted_upload_bytes` reports
reserved upload buffer capacity, including spare space and room for both
allocations during a possible move. Transport buffers, verification scratch
space, and allocator overhead are outside this gauge.
`granary_server_transport_body_bytes_total` still counts the DATA bytes consumed
or produced.

Authority mode adds the publication families and the principal, intent and
publish limit cells. The `pending` counter counts submission replies that
reported acceptance or an open publication. An unconfigured volume has its
own result. The decision counter advances at the durable decision boundary. Shield mode adds the
shield budget and the current shield counters and gauges, sampled directly
at scrape time. A settling fill can still have registered waiter slots after
it leaves the active fill table. Standalone without a shield has neither
mode-specific group. A mode with no producer also omits that group's overflow signal.

The maximum clean scrapes are 417 series and 41,689 bytes in standalone,
435 and 43,509 in authority, and 440 and 45,985 in shield. Idle counters in
applicable groups are zero. A missing cell in an applicable group can
indicate overflow. Check `granary_server_metrics_overflow` and the incarnation
before treating a missing value as zero. Consult authenticated diagnostics or local
support for individual volumes or principals.

Set `GRANARY_METRICS_LISTEN=off` in the service environment and run
`sudo systemctl restart granary-server` to disable the exporter. Remove the
scrape target and its alert expectations through the same deployment role.
Unset and empty values also disable it.

### Operator commands

Foreground examples use a shell with the existing data configuration exported.
The option counts exclude the shell's environment assignment syntax.
For curl, the counts describe curl itself.

| Task | Before (options / typed values) | After (options / typed values) |
|---|---|---|
| Start with the default | `granary-server` (0 / 0) | `gran server serve` (0 / 0) |
| Enable with provisioned files | No exporter | `GRANARY_METRICS_LISTEN=on gran server serve` (0 / 1) |
| Start a second exporter on its own port | No exporter | `GRANARY_METRICS_LISTEN=127.0.0.1:9844 gran server serve` (0 / 1) |
| Select a separately provisioned directory | No exporter | `GRANARY_METRICS_LISTEN=on GRANARY_METRICS_CREDENTIALS_DIR=/etc/granary-metrics gran server serve` (0 / 2) |
| Check a scrape | No scrape target | `sudo -u prometheus curl --fail --silent --show-error --cacert /etc/prometheus/granary/tls.crt --variable bearer@/etc/prometheus/granary/token --expand-header 'Authorization: Bearer {{bearer:trim}}' https://127.0.0.1:9843/metrics` (6 / 4) |
| Disable for a foreground start | `granary-server` (0 / 0) | `GRANARY_METRICS_LISTEN=off gran server serve` (0 / 1) |
| Apply a service settings change | `sudo systemctl restart granary-server` (0 / 1) | `sudo systemctl restart granary-server` (0 / 1) |

The fleet role provisions the same three files and renders the scrape job
from the existing service identity and chosen listener, with zero options
or values typed on each machine.

### Prometheus alerts

Save the following block as `granary-server.rules.yml`, run
`promtool check rules granary-server.rules.yml`, then include it in
Prometheus `rule_files`. Adapt the p99 latency limit (0.25 seconds), the
failed-request share limit (0.05), and the shield origin ratio limit (0.8) to
the deployment. Request alerts use the last five minutes per operation. An
idle operation has no latency quantile or failure share. The target-down
expression must remain true for 30 seconds. The catalogue rule includes
`granary_host` in its aggregation and matching keys so forwarded targets
with the same loopback instance stay distinct.

<!-- granary-server alert rules -->
```yaml
groups:
  - name: granary-server
    interval: 15s
    rules:
      - alert: GranaryServerTargetDown
        expr: up{job="granary-server"} == 0
        for: 30s
        annotations:
          summary: Prometheus has been unable to scrape the exporter for 30 seconds
      - alert: GranaryServerCatalogueIncomplete
        expr: |
          (up{job="granary-server"} == 1)
          unless on (job, instance, granary_mode, granary_host)
          (
            ((count by (job, instance, granary_mode, granary_host)
                ({__name__=~"granary_server_.+",granary_mode="standalone"}) == 417)
            or
            (count by (job, instance, granary_mode, granary_host)
                ({__name__=~"granary_server_.+",granary_mode="authority"}) == 435)
            or
            (count by (job, instance, granary_mode, granary_host)
                ({__name__=~"granary_server_.+",granary_mode="shield"}) == 440))
            and on (job, instance, granary_mode, granary_host) (granary_server_metrics_schema_version == 1)
          )
        for: 1m
        annotations:
          summary: The exporter is reachable but its v1 census differs from the selected mode
      - alert: GranaryServerMetricsOverflow
        expr: granary_server_metrics_overflow > 0
        for: 30s
        annotations:
          summary: A group has one or more invalid observations
      - alert: GranaryServerSlowRequests
        expr: |
          histogram_quantile(0.99, rate(granary_server_request_duration_seconds_bucket[5m])) > 0.25
          and ignoring (operation)
            (max without (word) (changes(granary_server_metrics_incarnation[5m])) == 0)
        for: 5m
        annotations:
          summary: An operation exceeds the p99 latency limit
      - alert: GranaryServerFailedRequests
        expr: |
          sum without (result) (rate(granary_server_requests_total{result="failed"}[5m]))
          / sum without (result) (rate(granary_server_requests_total[5m])) > 0.05
          and ignoring (operation)
            (max without (word) (changes(granary_server_metrics_incarnation[5m])) == 0)
        for: 5m
        annotations:
          summary: An operation exceeds the failed-request share limit
      - alert: GranaryServerDataSlotsFull
        expr: granary_server_connections > 0.90 * granary_server_connection_limit
        for: 5m
        annotations:
          summary: Resident data connections are above 90 percent of the cap
      - alert: GranaryServerLimitRefusals
        expr: |
          rate(granary_server_limit_refusals_total[5m]) > 0
          and ignoring (limit)
            (max without (word) (changes(granary_server_metrics_incarnation[5m])) == 0)
        for: 5m
        annotations:
          summary: A data or authority limit is repeatedly refusing work
      - alert: GranaryServerPublicationStuck
        expr: |
          rate(granary_server_publication_submissions_total{result="indeterminate"}[5m]) > 0
          and ignoring (result)
            (sum without (result) (rate(granary_server_publication_decisions_total[5m])) == 0)
          and ignoring (result)
            (max without (word) (changes(granary_server_metrics_incarnation[5m])) == 0)
        for: 5m
        annotations:
          summary: Authority submissions become indeterminate while durable decisions are flat
      - alert: GranaryServerShieldOriginPressure
        expr: |
          (rate(granary_server_shield_origin_reads_total[5m])
            > 0.8 * rate(granary_server_shield_requests_total[5m]))
          and (rate(granary_server_shield_requests_total[5m]) > 0)
          and (sum without (reason) (rate(granary_server_shield_budget_bypasses_total[5m]))
            + rate(granary_server_shield_evictions_total[5m]) > 0)
          and
            (max without (word) (changes(granary_server_metrics_incarnation[5m])) == 0)
        for: 5m
        annotations:
          summary: Shield origin demand is high during bypasses or evictions
```

| Alert | First operator step |
|---|---|
| Target down | Run `curl --fail --silent --show-error http://127.0.0.1:9090/api/v1/targets` on the collector and inspect the target's last error for bind or reachability, TLS trust or expiry, or bearer failure. |
| Catalogue incomplete or overflow | Run `promtool query instant http://127.0.0.1:9090 '{__name__=~"granary_server_metrics_.+"}'` and compare schema, incarnation and mode with deployment inventory. Inspect the indicated producer. |
| Slow and failing | Run `promtool query instant http://127.0.0.1:9090 'rate(granary_server_storage_calls_total{result="error"}[5m])'` on the collector. Check storage and the limit alert before changing limits. The request `failed` cell is the catalogue's terminal failure classification. |
| Data slots full | Run `sudo ss -ntp` on the server and check established sessions against `promtool query instant http://127.0.0.1:9090 'rate(granary_server_connection_limit_ends_total[5m])'` on the collector. If removing a host from rotation, close its existing client sessions too. |
| Limit refusals | Run `promtool query instant http://127.0.0.1:9090 'rate(granary_server_limit_refusals_total[5m])'`. Use the `limit` label to check buffer pressure, permit waits or authenticated support data. |
| Publication stuck | Run `sudo journalctl -u granary-server --since '10 minutes ago'` to check for a fence or replay. Confirm eligible publish traffic and inspect authority status and the open entry with the existing [authority diagnostics](operating-debug-grants.md). Reconcile the candidate before retrying. |
| Shield origin pressure | Run `promtool query instant http://127.0.0.1:9090 '{__name__=~"granary_server_shield_.*bytes"}'` and compare charged and delivery-pinned bytes against the configured caps and the working set. Verification retries can make the ratio exceed one. |

## Request logging

Baseline request spans record `wire_request_id`, bounded to at most 64 ASCII
letters, digits, dots, underscores or hyphens; malformed values are omitted, and
the field is never a counter key. The value comes from the client's
`Granary-Request-Id` header, is not authenticated, and can collide with another
client's id, so it joins logs but proves nothing about who sent them.

## Scoped diagnostic capture

The host installs one immutable `RUST_LOG` ceiling above all observers. Its
in-process `CaptureHandle` starts empty and supports only authenticated writes
and intent readback at DEBUG. In authority mode,
[`gran server debug-grant`](operating-debug-grants.md) issues a grant, and
capture starts when the running server reads and accepts it. For that, the
server's `RUST_LOG` must enable DEBUG for `granary_server::scoped_capture`, for
example `RUST_LOG=info,granary_server::scoped_capture=debug`; changing the
setting needs a restart. The command does not check it: a grant can be issued to
a server that then captures nothing. That setting alone activates nothing. A
standalone server has no activation path. Default INFO and a more-specific
INFO/OFF
directive refuse scoped activation. Span/field directives retain their
baseline behavior but make scoped activation unsupported. The host layer returns
`None` for its maximum-level hint; changing entries never changes cached level
hints or requires rebuilding callsite interest. Compile-time exclusion of DEBUG
or absence of the producer also makes activation unsupported.

Entries select exact typed principal or volume event fields, with at most 64
entries. Reads of published content do not resolve principals and are outside
this producer. The event uses the resolved enrollment principal and the admitted operation's volume
and closed operation name. Its JSON line adds DEBUG level, fixed target/event,
slot and revision. It contains no URI, headers, certificate digest, tenant,
token, body, keys, error detail or inherited span fields. The host owns the
baseline JSON/CLOSE fmt layer, forwards its lifecycle callbacks and excludes
this event from generic fmt; every accepted capture has one bounded line.

Replacement validates the whole set under a private write guard and checks the
expected typed revision. New slot IDs increase monotonically. Replacement refuses
newly introduced IDs at or below the highest retired ID; live retained IDs remain
valid below that watermark. Retained budgets become the minimum of current and
requested allowances, including when scope changes.
Replacement emits no audit event. The grant file, its command and its ownership
rules are described in [Operating local debug grants](operating-debug-grants.md).
A slot past its grant's expiry captures nothing.

Each slot allows at most 1,024 lines and 1 MiB, reserving one line and 1,024
bytes per matching attempt without refund after queue loss. The lowest-ID
matching slot with available budget pays for the single record. Encoded lines
are capped at 896 bytes and use the existing 1,024-slot lossy queue and writer
thread. Extra queued DEBUG bytes therefore stay below 1 MiB; baseline output
has no byte bound. DEBUG receives no loss annotation and its drops are counted
only by capture. The sink reports baseline loss on the next baseline line. There
is no output priority or delivery guarantee.

Capture uses `try_read` and `try_send`, with no destination I/O, await or wait
for queue space on the request path. Captures share read guards through the final
current-scope check, atomic reservation of both budgets, bounded encoding and
enqueue. They do not exclude one another; lock contention is against replacement,
which takes the write guard. Once replacement returns, no old scope can enqueue,
although previously queued lines can drain. A poisoned write guard disables
capture until restart. Scope snapshots are coherent; each slot's budget and each counter
are sampled separately. Saturating counters expose admission, suppression, contention, malformed fields,
oversize records, queued DEBUG lines and DEBUG sink drops. Queued means local
queue acceptance, not destination delivery. With no entries the producer checks
one atomic flag and constructs no diagnostic fields or output buffer. Baseline
events retain their callbacks and incur one fixed metadata-routing branch.

## Connection cards for readers

A connection card gives a reader the server address, its TLS pins, the
publisher key and the volume name in one line. `gran card new` prints one for
an existing server:

```sh
gran card new example.com/tools --endpoint https://granary.example.com:8443 \
  --pin "$PIN" --pin "$SPARE_PIN" --root-key "$PUBLISHER_KEY" > tools.card
```

The command makes no network connection. For the first card, use these sources.

- **Name.** The organization is a domain that your organization controls. The
  volume is the name used with `gran publish`. The guide for mounts lists the
  [rules for both](operating-a-mount.md#mount-by-name).
- **Endpoint.** The `https://` address that readers use. Behind a balancer,
  this is the address of the balancer.
- **Pins.** If you have a trusted card, `gran profile import tools.card`
  saves a profile and prints the pins in its mount command. Use `--from` to
  reuse the card's settings directly.
  For the first card of a deployment, take the pin from the server's local
  certificate. A pin taken from a network connection would trust whoever
  answers.

  ```sh
  printf 'sha256/%s\n' "$(openssl x509 -in /etc/granary/tls/chain.pem -noout -pubkey |
    openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64)"
  ```

  Give the pin of every server behind the address, up to 8 pins. Their order
  does not matter.
- **Spare pin.** Prepare a spare key and certificate from the start, keep the
  key offline and put the pin from its certificate in the card too.

  ```sh
  printf 'sha256/%s\n' "$(openssl x509 -in spare-cert.pem -noout -pubkey |
    openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64)"
  ```

  A reader's cache is bound to the set of pins. After a pin is added or
  removed, `gran` refuses the old cache, and a new cache does not know the
  lowest publication that the old one accepted. With the spare pin already in
  the card, you can change the server key and leave the card as it is.
- **Publisher key.** When the first publication generates the signing key,
  `gran publish` prints the public half on the `generated publishing key`
  line. Use that value, which starts with `ed25519:`, for `--root-key`.

  ```sh
  gran publish ./publisher-store ./tree tools --endpoint https://granary.example.com:8443 \
    --pin "$PIN" --key-seed ./publisher.seed
  ```

  Keep `publisher.seed` private. If you already have a trusted card, use
  `--from` to reuse its publisher key.

`gran` prints the instance ID, endpoint, organization, volume, and fingerprints
of the pins and the key to standard error, as `gran profile import` does when
a reader imports the card. The first card gets a random instance ID unless you
give one with `--instance-id`. To make another card for the same deployment,
reuse the first card's settings.

```sh
gran card new example.com/docs --from tools.card > docs.card
```

`--from` also takes an imported profile name such as `tools` or a configured
volume name such as `example.com/tools`. Explicit options replace settings
from the source. If you change the endpoint, give its full set of pins. The
card gets a random instance ID for the different endpoint unless you give one
with `--instance-id`. Changing only the publisher key keeps the source instance
ID. Volumes in the same deployment can use different publisher keys.
The source card cannot name another organization. `--name` changes the
profile name suggested by the new card. It defaults to the new volume name.

A card holds no secret, but it is not signed. Whoever can replace it chooses
the server and the publisher key that a reader trusts. Hand it out over a
channel that readers already trust, such as your configuration management, or
let readers compare the fingerprints with a second source. To mount by name,
install it on each machine:

```sh
sudo install -d -m 0755 /etc/granary/volumes/example.com
sudo install -m 0644 tools.card /etc/granary/volumes/example.com/tools.card
sudo gran mount example.com/tools
```

## Read failover behind a balancer

Several read servers can serve the same publications when each reads a store
that holds them. To let readers move between them, put the servers behind one
balancer address and give clients that address as `--endpoint`. Run the
balancer in TCP mode so that TLS reaches each server unchanged, and give the
client the TLS pin of every server behind it by repeating `--pin`, up to 8
pins. The client then accepts, at that address, any server whose key matches one of those pins.
Before you send readers to a server, check that its store holds the complete
publication they read.

A server whose store stops answering keeps its client connections open. It
holds each store request for up to 30 seconds before it answers
`503 unavailable`. Eight read permits cover metadata and bin range reads. When all
eight are in use, further such requests wait up to 5 seconds for a permit, and
the server answers `503 unavailable` if none becomes available. A writable
mount also reads back its registered roots (`GET /volume/<volume>/intent`). That
request uses a read permit only while the server looks up the client's
enrollment. It then takes one of eight places of its volume and keeps it until
the size of the worker's answer is counted against the server's read memory, or
the answer is dropped, so a volume that is busy with a publication does not use
up the read permits. A slow enrollment lookup can still do so. The 5
seconds cover the two waits together. The time of the lookup counts too, but the
lookup has its own limit of 2 seconds and is not cut off. Once the 5 seconds are
over, the request takes only a place that is free at once. Otherwise the answer is
`503 unavailable`. A queued request whose client went away keeps its place until
the worker reaches it. A client keeps using its open connection, so an established
reader such as a `gran mount` keeps sending reads to that server.

To move readers off a server, take it out of rotation **and close its client
sessions** in the same step. If you only drain it, established readers can keep
using their connections to it. Each request that reaches the stalled store can
wait up to 30 seconds; a client deadline can cut that wait short, and a retry
can extend it. With HAProxy, define both servers in a TCP backend, the standby
disabled:

```text
backend gran
    mode tcp
    server a 192.0.2.10:8443 weight 100
    server b 192.0.2.20:8443 weight 100 disabled
```

To move readers from `a` to `b`, send these runtime API commands:

```text
set weight gran/a 0
set server gran/a state drain
set server gran/b state ready
set weight gran/b 100
shutdown sessions server gran/a
```

Set absolute weights as shown. A percentage is relative to the server's
configured weight, so on a server configured with weight 0, `100%` sets the
runtime weight to 0.
Readers whose sessions were closed can reconnect through the balancer on their
next request, and a running `gran mount` can continue without a remount.
A read that was receiving its response when the session closed can still fail,
so confirm the switch with a read of uncached content through the balancer
address. Move readers back the same way once the old server's store answers
again.

## The publication authority

**Authority activation is Linux-only. Its formats are frozen v1 (2026-10-06).**
A complete authority configuration activates the authority in a default build.
Startup reads the real kernel boot ID before any state-changing work. There is
no fallback boot identity on other platforms.
Partial or malformed configurations refuse before ordinary serving setup.

Use the local `initialise` and `unfence` commands described in
[Operating the authority lifecycle](operating-the-authority-lifecycle.md) for
provisioning and fenced-marker recovery. Initialise uses the startup marker
table, makes running durable before changing the log, and writes clean on success
or an unfenced refusal. A successfully initialised fresh directory therefore
admits a server start; uncertain publishing I/O requires a reboot, and unfence if
the start then still refuses.
The client retained-submission journal is a pre-release format. Its records
are disposable until the format is frozen.

The server opens the enrollment directory before it starts the engine. If that
directory's filesystem stalls, startup waits. On SIGTERM or SIGINT during this
wait the server requests exit with code 0 without waiting for the directory.
Uninterruptible kernel I/O can still delay process termination.

Every configured volume finishes classification and recovery before the listener
binds or emits `listening`. A missing log remains `no-log`; startup never
initialises it. The engine and synchronous log operations run on a dedicated
thread.

After binding, the server waits up to two seconds for the first pass over
enrollment cursors and released intent rows. If the wait expires, the server
logs `intent_maintenance_timeout` once and starts serving while the same pass
continues. A stalled pass delays later volumes and the next minute's pass.
Shutdown during the wait skips the `listening` announcement.

On the first shutdown cause, HTTP drain and engine stop share one
budget: `granary-net`'s `SHUTDOWN_DEADLINE` (ten seconds). The accept loop has the
same deadline; later causes do not restart the host budget. Every cause cancels
writes before forwarding transport shutdown. The process exits with the host's
code without joining the engine or destroying the runtime.

For HTTP/2, the server announces the stop with GOAWAY. A peer that answers
the shutdown PING can finish draining immediately. After one second, the
server can advance the drain without that answer once it has received the
initial SETTINGS and reached a frame boundary outside a header block. It
then finishes accepted streams, including their response bodies. An idle
read-only mount can therefore stay mounted while the server stops cleanly.
Code 3 still applies if a connection or the authority has work left when the
ten-second budget expires.

A stop also ends a publication that is still being checked, including one that
waits for a validation slot. Without a stop, these steps can take more than a
minute: the read of the current root, the wait and the check each have a limit
of their own. Nothing has been written at that point, so the server still
writes its clean marker, unless it is fenced. The process exits with code 0 if
the open HTTP connections also drain within the budget. The publisher
sees `503 stopped`, `503 unavailable` or a lost connection. Each of these means
that the result is unknown, and the same publication can be sent again. Once
the checks are complete, the stop no longer interrupts the decision.
If the decision is saved and the server stops cleanly, the next start
continues the publication, even if the publisher never got the answer.

Some work can still outlast the budget if the store or the disk hangs: writing
a root after its decision, the reads that check whether it landed, the head
read for a second submission during an open publication, and log writes. The
process then exits with code 3 and leaves no clean marker, and a start before
the next host reboot is refused. The one exception is the write of the clean
marker itself: if only its last disk sync hangs, the marker can already read
clean, and a start in the same boot is then admitted.

The held state and enrollment directories must have distinct `(st_dev, st_ino)`
identities. Equality refuses before engine startup, naming both configuration
variables, including when different accepted paths name the same directory.
Distinct parent/child directories and directories on one filesystem are allowed.
The filesystem acknowledgement waives only filesystem-type refusals, never
protection, exclusive ownership, directory separation or Linux boot identity.
A missing enrollment directory refuses; a missing or invalid enrollment file
allows startup with unavailable write-principal lookups.

| variable | required | what it holds |
|---|---|---|
| `GRANARY_AUTHORITY` | — | the predicate: exactly `single-process`. Absent, the server hosts no authority; any other value refuses |
| `GRANARY_AUTHORITY_STATE_DIR` | yes | absolute path of the authority's state directory, which must already exist, owned by the server's uid with no group or other access (`0700` or stricter): the server never creates it, and one server at a time holds it |
| `GRANARY_AUTHORITY_ENROLLMENT_DIR` | yes | absolute path of the enrollment directory |
| `GRANARY_AUTHORITY_CLIENT_CA` | yes | absolute path of the PEM file of the CA that client certificates chain to |
| `GRANARY_AUTHORITY_VOLUMES` | yes | the served volumes: a comma-separated list of 1 to 64 distinct volume names; spaces around a name are ignored |
| `GRANARY_AUTHORITY_VOLUME_<NAME>_PUBLISHER_KEYS` | one per listed volume | that volume's publisher keys: a comma-separated list of 1 to 8 distinct `ed25519:<64 lowercase hex>` keys |
| `GRANARY_AUTHORITY_CONTROLS` | no | complete tuple: publish submission refill, publish submission burst, byte refill, byte burst, in-flight cap; default `46,5,33554432,268435456,4` |
| `GRANARY_AUTHORITY_ACCEPT_UNSUPPORTED_FILESYSTEM` | no | `true` lifts the filesystem-type refusals on the authority's directories; `false` or absent leaves them in force |

`gran publish` waits and retries bin and metadata uploads refused by the
authority's write limits, with a five-minute limit on time without upload
progress.

**All or nothing.** With the predicate, every required variable must be set and
non-empty, and a configuration missing any refuses to start, naming each
required variable as set or unset. Without the predicate, every fixed variable
above must be unset, and one that is set refuses to start, naming it.

**`<NAME>` is the volume name uppercased, with `-` written `_`.** Volume
`my-vol-2` reads `GRANARY_AUTHORITY_VOLUME_MY_VOL_2_PUBLISHER_KEYS`. A volume
name holds only `a-z`, `0-9` and `-`, so no two volumes share a variable. A
per-volume variable for a volume that is not listed is never read, with or
without the predicate: the list is the inventory, and a key for an unlisted
volume configures nothing. A reserved volume name (one starting `gran-` or
`xn--`) may be listed; the reservation governs creating a volume, not serving
one.

**Every value is bounded.** No value may exceed 8 KiB. The three path variables
may hold any bytes; every other variable must be UTF-8, and one that is not
refuses naming it. A misspelled variable name is not detected as a misspelling:
it is simply absent, and since every fixed name but the filesystem acknowledgement and controls is
required, the absence refuses.

### Publishing through the client

The default pinned `gran publish` route uses the publication recovery coordinator
for served volumes. Supply the enrolled certificate/key pair, exact credential
context, TLS pins and signing seed. A server without an authority now defaults to
read-only. When upgrading a trusted legacy deployment that publishes, set
`GRANARY_ALLOW_UNAUTHENTICATED_WRITES=true` on the server and continue to use
`--publish-mode legacy-server` on the client. Leave the variable unset on an
authority server. Unserved fallback prints its exact 404 evidence and
`route=server-seam`. Served root PUTs remain refused, even if status
or inventory changes between preflight and publication. Publication's retained
state, recovery, local abandonment, JSON and verb-specific exit codes are defined
in [client publication configuration](client-publication-configuration.md).
Abandonment stops one client's recovery and cannot repair an authority wedge.
In `auto`, a fresh publication can use the seam only when both preflight and
coordinator bootstrap answer `404 unknown-volume` before any POST. An observed
preflight followed by bootstrap `unknown-volume` refuses without a root PUT.

### Client certificates

In authority mode, a client may present a certificate, and a
write needs one whose key is enrolled. The server checks a presented
certificate's chain to the CA in `GRANARY_AUTHORITY_CLIENT_CA`, its validity
at the server's clock, the extended key usage of every certificate in the
chain (where present it must include `clientAuth`, so an intermediate restricted
to other uses refuses every leaf beneath it), and the client's proof that it
holds the key. A certificate
that fails any of these refuses the connection; none is ever served as
anonymous. **The server does not examine the KeyUsage extension:** a leaf your
CA marks without `digitalSignature`, or an intermediate marked without
`keyCertSign`, is accepted if it chains. Issue client certificates with
KeyUsage `digitalSignature` and extended key usage `clientAuth`. The
enrollment set, not the certificate's extensions, decides who may write.

### A systemd unit

The package installs `granary-server.service` in
`/usr/lib/systemd/system`. Run `systemctl cat granary-server` to see the
unit and any local overrides. The install script creates the `granary`
system user and group when absent. It uses any existing account as it is.

On a fresh host, make the configuration directory and copy the example.

```sh
sudo install -d -o root -g root -m 0755 /etc/granary
sudo install -o root -g root -m 0600 /usr/share/doc/granary-server/server.env.example /etc/granary/server.env
sudoedit /etc/granary/server.env
```

Reuse an existing `server.env`. Keep `/etc/granary` owned by root with mode
`0755` so the client can read its guarded volume cards on the same host.
Keep the environment file root-only, especially if it contains store
credentials. Set the listen address, existing storage bucket and endpoint,
and the TLS paths. The unit runs as `granary` and uses the example's
unprivileged port. Grant that account access to the certificate chain and
private key, and search access to their parent directories. If you run an
authority, grant it access to the client CA and enrollment files as well.
Keep secrets private and use the ownership and modes required by each
credential reader.

Authority settings are optional. Set the state directory to
`/var/lib/granary/authority` to use the directory managed by the unit.
To initialise a volume before the first service start, provision the
directories and follow [the authority lifecycle guide](operating-the-authority-lifecycle.md).

At service start, systemd creates a missing `/var/lib/granary` as root with
mode `0755`. An existing parent keeps its ownership and mode, and client
stores alongside `authority` keep theirs. Systemd manages only
`/var/lib/granary/authority`, setting mode `0700` and owner and group
`granary`. If its ownership differs, systemd changes it recursively,
including when taking over a root-owned authority directory. It can skip
the recursive change if the directory already has the correct ownership.
Check the owner and group of the state directory, its contents and any
separately configured paths. Coordinate
ownership changes with the lifecycle guide before attempting to unfence.
Changing ownership or mode can invalidate the timestamp checks until the
next host reboot.

When moving from a manually installed server, stop it using your normal stop
procedure and note its exit status. Then run `systemctl cat granary-server`
to see which unit systemd loads. If it shows a full unit at
`/etc/systemd/system/granary-server.service`, that unit takes precedence over
the package's unit. Move it aside and reload systemd.

```sh
sudo mv -i /etc/systemd/system/granary-server.service /etc/systemd/system/granary-server.service.manual
sudo systemctl daemon-reload
systemctl cat granary-server
```

Confirm the full unit now comes from `/usr/lib/systemd/system`. The local
`granary-server.service.d` drop-in directory can stay. Check that its overrides
still apply to the packaged service. If the exit status of the old server was
`4`, it is fenced: go to
[Recover the service after a fence](#recover-the-service-after-a-fence), whose
last step starts the packaged service.

Start the service after configuring it.

```sh
sudo systemctl enable --now granary-server
sudo journalctl -u granary-server "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value granary-server)" --no-pager
```

Look for the `listening` event. systemd can report the process as started
while the server is checking its settings and storage, so repeat the second
command until the event is there. A `RUST_LOG` of `warn` or `error` hides it.
Missing configuration
or a refused start is retried every 30 seconds until you correct the cause.
The unit has no start-rate cutoff. With `s3:` storage and no origin shield,
the server starts without checking the bucket, so `listening` does not show
that the storage can be reached.

`sudo systemctl stop granary-server` sends SIGTERM. The unit gives the server
15 seconds to stop, including the server's ten-second drain budget.
A deadline exit with code 3 can trigger a restart. If authority shutdown left the run marker
in this boot, the new process refuses to start until a host reboot. Follow
[the authority lifecycle guide](operating-the-authority-lifecycle.md) before
trying again.

### Recover the service after a fence

A fenced server exits with code 4 and the unit does not restart it. Recovery
needs a reboot with the server stopped, so turn off its start at boot first.

```sh
sudo systemctl disable --now granary-server
```

Reboot the host and unfence the state directory as the
[authority lifecycle guide](operating-the-authority-lifecycle.md) describes.
Use the packaged executable so the command reaches the installed server.

```sh
sudo -u granary /usr/bin/gran server unfence --state-dir /var/lib/granary/authority
```

On a machine with only the server package, run:

```sh
sudo -u granary /usr/bin/granary-server unfence --state-dir /var/lib/granary/authority
```

Then turn the service on again.

```sh
sudo systemctl enable --now granary-server
```
