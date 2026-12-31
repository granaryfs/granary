<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# P-384 and SHA-384 conformance fixtures

GranaryFS converted the selected test cases to binary on 2026-12-30. Multi-byte lengths and case IDs are unsigned big-endian. Points have the SEC 1 uncompressed tag and big-endian coordinates. For NIST cases, each coordinate and signature scalar is padded to 48 bytes, with an oversized invalid coordinate retained at its original width.

- National Institute of Standards and Technology (NIST), ACVP-Server commit `3adf0837732eab0f801b387692b2db2166687208`. The source files are `gen-val/json-files/ECDSA-*-FIPS186-5/internalProjection.json`. [NIST-Software notice](../../../../../LICENSES/NIST-Software.txt) · [Upstream vectors](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files)
- C2SP Wycheproof, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`, `testvectors_v1/ecdsa_secp384r1_sha384_p1363_test.json`. Apache-2.0, Project Wycheproof contributors. [Upstream vectors](https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ecdsa_secp384r1_sha384_p1363_test.json)

Each verification row holds a two-byte case ID, one-byte result (0 invalid, 1 valid), two-byte message length and message, and two-byte signature length and signature. The expected result is the upstream ECDSA result. For each upstream-valid high-s signature, the tests check rejection in its original form and acceptance after replacing s with n − s.

- `wycheproof-verify.bin` includes all 280 cases, 193 valid (88 high-s) and 87 invalid. For each group, the file gives two-byte key length, raw key, two-byte case count and the verification rows for that key.
- `nist-keygen.bin` includes all six P-384 cases, IDs 13–18. Each row has a two-byte case ID, 48-byte private scalar and 97-byte public key. The remaining 66 cases use other curves.
- `nist-keyver.bin` includes all three P-384 cases, IDs 7–9, one valid and two invalid. Each row has a two-byte case ID, one-byte result, two-byte key length and the raw key. The remaining 33 cases use other curves.
- `nist-siggen.bin` includes the ten P-384/SHA2-384 cases in group 27, IDs 261–270. Each row has a 48-byte private scalar and a 97-byte public key followed by its verification row. The tests check the recorded signature and a fresh signature over the same message. Group 171 uses SP 800-106 randomized hashing, which is outside this signing form. The other 2,860 cases use different curve or hash choices.
- The pinned NIST SigVer file has 196 cases. Its P-384 groups use other hashes, so Wycheproof and NIST SigGen provide the P-384/SHA-384 signature verification cases.
