<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Pilot release receipt v1

A receipt records an operator's verification of a staged release. Its
publication coordinates and evidence refer to work performed by the adapter
and GranaryFS before registration. The gateway relies on the local operator
catalog as a trust input.

| Fields | Value |
| --- | --- |
| `version`, `required` | Envelope version `1` and required rule names |
| `id`, `scope`, `adapter`, `adapter_version` | Immutable receipt ID, authorization scope and adapter identity |
| `origin`, `volume`, `sequence`, `publisher`, `root` | Pinned GranaryFS publication, with a positive integer sequence and the signed root digest |
| `evidence` | Digest binding the verification evidence to the staged artifact set |
| `expires_at` | Exclusive expiration in whole Unix seconds |
| `audience` | Required audience ID when `required` contains the `audience` rule |

IDs, scopes, adapter names and audiences start with a lowercase ASCII letter
or digit and contain at most 64 lowercase ASCII letters, digits or hyphens.
Digests use `blake3:` followed by 64 lowercase hexadecimal digits. Readers
refuse receipts at expiration. Other optional metadata fields may be ignored
by any reader and have no policy effect.

Version 0.1.0 accepts envelope 1 with `"required":[]`. Version 0.2.0 adds
`"required":["audience"]` with an `audience` field. It accepts old receipts
and checks that one grant for the current token authorizes both scope and
audience. Version 0.1.0 refuses the new required rule. Both readers refuse
unsupported envelope versions and rules before admission.

Receipts are local JSON files registered once per ID. The admin executable
rejects conflicting roots at the same origin, volume, publisher and sequence.
A selector is a separate, atomically replaced file keyed by scope, adapter and
name. Its generation increments on each successful compare-and-swap. Use
unique scopes for separate access policies and distinct receipt IDs for
every pinned release. This format is provisional.
