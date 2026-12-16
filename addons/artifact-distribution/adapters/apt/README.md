<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# APT archive adapter

Stage a standard APT repository with signed `InRelease` metadata,
package indexes and the referenced archives. Validate its contents with the
trusted repository key before publication. Publish the validated tree to
GranaryFS, verify the pinned mount, and register an `apt` receipt under the
scope for the intended package readers.

Point a normal deb822 sources file at the immutable HTTPS base. Use the
repository signing key as the value of `Signed-By`.

```text
Types: deb
URIs: https://cache.example.org/releases/RECEIPT_ID
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/example.gpg
```

Keep the scoped gateway token in a mode `0600` APT authentication file under
`/etc/apt/auth.conf.d/`. Include the complete immutable release prefix.

```text
machine https://cache.example.org/releases/RECEIPT_ID/ login granary password TOKEN
```

Use the site's trusted TLS CA. APT checks the repository signature and the
archive hash. The gateway checks scope, receipt and current policy on each
request.

[APT authentication files](https://manpages.debian.org/bookworm/apt/apt_auth.conf.5.en.html)
