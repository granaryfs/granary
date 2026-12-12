<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Nix binary cache adapter

Stage a standard signed binary cache with the installer output paths and
their closures. For example, export signed outputs with
`nix copy --to file:///path/to/staged-cache STORE_PATH`, then validate
the staged cache in a fresh root with your trusted cache public key. Publish
the verified tree to Granary and mount it at its pinned sequence. Register
a receipt with adapter `nix` and a scope reserved for its intended readers.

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
