<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Nix binary cache adapter

Stage a standard signed binary cache with the installer output paths and
their closures. For example, export signed outputs with
`nix copy --to file:///path/to/staged-cache STORE_PATH`, then validate
the staged cache in a fresh root with your trusted cache public key. Publish
the verified tree to GranaryFS and mount it at its pinned sequence. Register
a receipt with adapter `nix` and a scope reserved for its intended readers.

## Verify a native release before registering its receipt

Build `granary-artifact-nix-release` from the add-on crate on the Linux
publishing host. The server bundle does not include this tool.

```sh
cargo build --locked --release -p granary-artifact-distribution --features nix-release --bin granary-artifact-nix-release
```

Pass `--nix-bin` the `bin` directory of the qualified Nix inside the Nix
store, for example `/nix/store/HASH-nix-2.34.6/bin`. The tool resolves
`nix` and `nix-store` once and refuses executables outside the store, so a
profile switch or an in-place upgrade cannot change the client during a run.

`granary-artifact-nix-release` checks the cache against the closure plan.
The seed path must name an existing regular file. Immediately before running
`gran publish`, the adapter opens the seed's `.pub` sidecar and compares its
32 raw public-key bytes with the expected `--publisher-key`. If the seed and
sidecar are replaced after that check, publication can bind a fresh volume
to another key. The pinned mount uses the expected `--root-key`, so the
adapter issues no receipt for that publication. Use one public key per Nix
signer name.

After publication lands, the verifier starts one foreground mount at the
landed sequence with the expected publisher key, endpoint and TLS pins, in
private mount and cache directories. It requires the mount's startup report
to match the landed volume, sequence, signed root and manifest root. The
verifier checks the opened root's mount identity and walks relative to its
directory descriptor, refusing symlinks, special files and mount crossings.
The mounted tree must have exactly the checked directories and regular files.
The verifier checks file lengths and SHA-256 hashes and compares the descriptor
byte for byte. A stalled walk or premature closure of the mount's report pipe
fails verification. The verifier stops and reaps the mount child before
writing `report.json`. Keep `publish.stdout` if verification fails after landing.

The threat model includes an untrusted or equivocating server, racing or
crashed writers, accidental concurrent changes to the release directory or
seed files, and hung or crashed child processes. A hostile process running
as the publisher's own UID is outside the threat model because it can ptrace
or replace the verifier.

## Consume a registered release

Use the immutable HTTPS base URL as a standard binary cache. Give the
process doing the fetch a private netrc file and configure Nix's
`netrc-file` setting with its absolute path.

```text
machine cache.example.org login granary password TOKEN
```

Use a high-entropy hexadecimal gateway token scoped to the release. Install
the server CA and configure the independently trusted package signing key
through normal Nix settings. Keep signature verification enabled.

```sh
nix copy --from https://cache.example.org/releases/RECEIPT_ID STORE_PATH
```

Nix netrc credentials are configured by host. Use distinct hostnames for
caches that need different credentials on the same Nix client.

[Nix HTTP binary cache](https://nix.dev/manual/nix/2.36/store/types/http-binary-cache-store)
· [Nix netrc configuration](https://nix.dev/manual/nix/2.36/command-ref/conf-file.html#conf-netrc-file)
