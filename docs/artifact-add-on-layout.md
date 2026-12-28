<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Artifact add-on repository layout

The local pilot implements the Rust crate and optional package. The
[artifact distribution plan](artifact-add-on-plan.md) tracks compatibility
and release lifecycle qualification.

## Placement

```text
addons/artifact-distribution/
  README.md
  systemd.md         Installation and lab of the systemd deployment
  contract/          Receipt format and capability semantics
  adapters/
    nix/             Cache publication, verification and consumer setup
    apt/             Signed repository staging and stock APT setup
crates/granary-artifact-distribution/
  Cargo.toml
  src/
    lib.rs           Shared code of the add-on's programs
    access_token.rs  Digest of an access token
    artifact_path.rs  Check of a relative artifact path
    receipt.rs       Receipt parsing and required capability checks
    catalog.rs       Read-only catalog lookup
    mount.rs         Pinned mount report checks, mount table lookup, stop and detach
    managed_view.rs  Checks of the published state of a systemd-managed view
    service_manager.rs  Readiness notification to systemd
    nix_release.rs   Optional Nix binary cache adapter
    nix_release/     Narinfo checks, preparation, release validation, publishing and pinned mount verification
    bin/
      granary-artifact-gateway/
        main.rs      Serving process and startup
        policy.rs    Per-request scope checks
      granary-artifact-admin/
        main.rs      Local operator commands
        selector.rs  Receipt registration and revision-checked selector writes
      granary-artifact-view/
        main.rs      Linux view supervisor entry point
        service.rs   Per-receipt mount supervision
        runtime.rs   Mount ownership and readiness records
        verify.rs    Volume name and probe path checks
      granary-artifact-nix-release/
        main.rs      Publish and verify a Nix release
        interrupts.rs  Stop requests, signal escape, and receipt completion
        run_folder.rs  The output directory and the saved state of a run
        receipt.rs   Reading the receipt of a finished run again
      granary-artifact-nix-check/
        main.rs      Run the publisher's closure planning and cache checks without publishing
  tests/             Receipt, catalog lock, credential digest and native Nix closure integration tests
scripts/
  artifact-gateway-lab.py
  artifact-native-clients-lab.py
  artifact-deployment-lab.py
  artifact-systemd-lab.py
packaging/
  artifact-distribution/  Optional package builder, Caddy snippets and systemd units
docs/
  artifact-add-on-plan.md
  artifact-add-on-layout.md
```

The pilot uses the existing publishing CLI and verified read path. The
shared release receipt description lives outside the gateway crate so an
independent adapter can use it without linking to the gateway. The
`adapters/nix/` and `adapters/apt/` directories describe the native endpoints
and credential configuration.

## Executable names

- `granary-artifact-distribution` is the Cargo package for five executables.
  The bundle includes the gateway and admin on all supported platforms
  and adds the view supervisor on Linux.
- `granary-artifact-gateway` is the serving executable. Its project prefix
  follows the convention of `granary-server`.
- `granary-artifact-admin` runs under the catalog operator's identity.
  Use `register CATALOG RECEIPT` to add a release receipt and
  `status CATALOG SCOPE ADAPTER NAME` to read the current selection.
  Both promotion and rollback use
  `select CATALOG SCOPE ADAPTER NAME EXPECTED_REVISION RECEIPT_ID`.
  Choose the new release receipt for promotion or a previous valid one for
  rollback. Use revision zero for the first selection. The
  `credential-digest` command reads from standard input.
  Only this executable includes the selector writer. The core CLI presents it as
  `gran addon artifact` by forwarding to the separately installed executable
  beside `gran`. The top-level CLI lists the generic add-on group. The
  group lists separately installed tools and provides help and completion.
- `granary-artifact-view` supervises a pinned read-only mount for one
  release receipt under systemd. It verifies the mount and probe before
  publishing the serving bind and reporting readiness.
- [`granary-artifact-nix-release`](../addons/artifact-distribution/adapters/nix/README.md)
  runs on the Linux publishing host. The server bundle omits it.
- [`granary-artifact-nix-check`](../addons/artifact-distribution/adapters/nix/README.md#check-a-staged-cache-without-publishing)
  runs the publisher's closure planning and cache checks on a staged cache
  without publishing. The native-client lab uses it. The server bundle
  omits it.
- Adapter directories use the native ecosystem names `nix` and `apt`.
  Keep those names at the integration layer. The gateway and shared
  release receipt format serve more than one ecosystem.

The workspace discovers packages under `crates/*`. Declare inherited
package settings in the new manifest. `granary-artifact-distribution`
repeats the workspace lint table instead of inheriting it, because the
publisher's one licensed `unsafe` site needs `unsafe_code = "deny"`
rather than `forbid`. The member shares the toolchain, lockfile and
dependency inventory. Whole-workspace builds and tests include the new
package. The server bundle builds the serving and
operator binaries with the default features using
`cargo build --locked --release -p granary-artifact-distribution --bins`.
On the Linux publishing host, enable the optional `nix-release` feature
to build the publisher and the checker separately. The publisher's signal handler records the first stop
request while the active publishing step finishes. Preflight attempts to
remove every GC root before returning and reports any that remain, and the publisher withholds the receipt if the stop
wins the completion claim. A second stop signal can skip cleanup.

```sh
cargo build --locked --release -p granary-artifact-distribution --features nix-release --bin granary-artifact-nix-release
cargo build --locked --release -p granary-artifact-distribution --features nix-release --bin granary-artifact-nix-check
```

The standard Containerfile and Debian packaging select the CLI and server
packages by name. Build the optional bundle using the
[add-on instructions](../addons/artifact-distribution/README.md).
[Cargo workspaces](https://doc.rust-lang.org/cargo/reference/workspaces.html)

## Process and dependency boundaries

- **Publication and package signing.** Publisher jobs stage and validate
  artifacts, then publish through `gran`. The serving service has access to
  verified read-only roots and a read-only catalog. Only the operator
  executable compiles the selector writer. Run it with a separate
  identity so CI or an authorized operator can update a selector with
  an expected-revision check. Keep signing keys, publisher seeds and
  object-store credentials with the publishing and storage processes
  that need them.
- **Serving.** Start with an existing HTTP server for TLS, streaming and
  byte ranges. Authorize a request against its immutable release before
  handing it to the data path. Bind the decision to the immutable route
  and canonical requested file and method. Keep any separate data listener
  private to the serving process. Mount under a dedicated scope identity
  and restrict the worker to its pinned publication in an isolated
  namespace. The first static adapters admit regular files and directories
  after inspecting the pinned snapshot. Test that links cannot reach
  other releases or host paths. Keep transport, package trust and publisher
  root verification separate.
  [HTTP range semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-14)
  · [Caddy file root behavior](https://caddyserver.com/docs/caddyfile/directives/file_server)
- **Composition.** The add-on exposes a narrow release receipt and
  selection boundary. An adapter can stage and validate a new format
  out of process and use an existing file server or its own native
  protocol server. Add-on upgrades must handle an old receipt and refuse
  new required capabilities they cannot enforce. Use separate credentials
  and keep rollout, versioning and service restarts independent.
- **Existing product gates.** Keep the dependency direction from add-on
  to existing interfaces. Check the resolved CLI and server dependency
  and feature graphs in the actual package builds. Run the existing
  purity, licensing, unsafe, dependency-inventory, and CI change classifier
  gates when adding the crate. Check the resolved add-on graph, including
  dev dependencies, for server-library edges. The repository's existing
  licence gate enforces that boundary. Use the project's existing dependency
  choices and exact pins if the service needs new dependencies.
  [Dependency policy](dependency-policy.md) · [Repository licensing](../LICENSING.md)

## Before a supported release

The Linux arm64 [deployment lab](../addons/artifact-distribution/README.md#reproduce-the-verified-mount-handoff)
passed 15 cases with the packaged 0.3 add-on and Granary `5930f462`.
It checks the signed root and a bounded file read before the serving bind,
exercises a failed pin, and demonstrates that reusing the original path
after a FUSE crash leaves the old route unavailable until its original
signed root is mounted and checked again. The healthy second release
remains available during the FUSE crash. Both routes refuse delivery while
the authorization gateway is down and recover after restart.

The packaged 0.4 [systemd deployment](../addons/artifact-distribution/systemd.md)
passed 23 cases each under systemd 255 on Ubuntu 24.04 and systemd 257
on Debian 13. Both environments used Linux arm64 and the same package.
Managed routes use the serving path issued by the supervisor for that
start. The lab verified refusal of a wrong signed root, a wrong probe
digest, an untrusted publisher key, symlinks and unsafe readiness records.
It also verified that a failed verification leaves no mounts in the slot of
the failed view, that a foreign mount stays in place across a failed start,
and separate recovery from mount, supervisor, and gateway loss.


Build the serving target independently and check its compiled source
inputs for the operator writer. Run it under the scope identity with the
catalog mounted read-only. Verify that the serving identity can look up a
release and is refused a selector write. Use the operator executable
under its separate identity to confirm a matching revision can be
updated and a stale revision is refused.

Test an old and new add-on build against the supported GranaryFS pairs.
Reproduce stock Nix and APT behavior on a representative deployment. Verify
bounded streaming, valid and unsatisfiable ranges, compatible HEAD
responses, scope isolation, credential revocation before response
admission, and cancellation and timeouts. Keep a pinned response routed
to one release through promotion. Test independent stop and upgrade
with work in flight in another adapter.

Document service readiness and shutdown, issuer and consumer trust
settings, release retention, and upgrade and rollback. Confirm which
requests reach the gateway, GranaryFS and the object store. Stabilize
only interfaces needed by independently deployed adapters.
