# ML-DSA-87 conformance fixtures

The binary fixtures retain the fields exercised by the tests. The case IDs, messages, keys, signatures and expected verification outcomes are copied from upstream. Multibyte lengths are unsigned big-endian.

- National Institute of Standards and Technology (NIST), ACVP-Server commit `3adf0837732eab0f801b387692b2db2166687208`. GranaryFS converted selected test cases to binary form on 2026-12-30. [NIST-Software notice](../../../../../LICENSES/NIST-Software.txt) · [Upstream vectors](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files)
- C2SP Wycheproof, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`. Apache-2.0, Project Wycheproof contributors. [Upstream vectors](https://github.com/C2SP/wycheproof/tree/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1)

`nist-keygen.bin` projects ML-DSA-87 group 3 from `ML-DSA-keyGen-FIPS204/internalProjection.json`. Each row holds the one-byte case ID, 32-byte seed, 2,592-byte public key and 4,896-byte expanded private key. The other two parameter sets account for 50 excluded tests.

`nist-verify.bin` projects the one external, pure ML-DSA-87 case with an empty context (case 72) from `ML-DSA-sigVer-FIPS204/internalProjection.json`. The 59 remaining ML-DSA-87 cases use nonempty context (14), prehash (15), external message representative (15) or internal message input (15). Other parameter sets account for 120 cases.

`wycheproof-verify.bin` projects the 234 empty-context cases from `mldsa_87_verify_test.json`, including invalid keys and signatures. Cases 3–5 and 166–169 pass a nonempty context and are outside the interface.

Both verification fixtures encode a two-byte public key length, the raw key, and a one-byte case count, followed by the cases for that key. Each case holds its one-byte ID, one-byte result (0 invalid, 1 valid), two-byte message length and message, then two-byte signature length and signature.

`wycheproof-seeds.bin` projects the 39 seed/public key pairs from `mldsa_87_sign_seed_test.json`. Each row holds the first case ID of the group, the seed and the public key. Three groups with invalid seed lengths are outside the fixed-size seed API. The signing vectors' exact signature bytes depend on randomness and context inputs that the signing API does not take.
