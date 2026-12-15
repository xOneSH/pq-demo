# Upstream known answer

`known_answer.hex` (public key, signature) and `known_answer_rejects.hex` (11 reject cases) are copied unchanged from
the `lean_xmss` crate tests of leanEthereum/leanVM at 54f18e6c (PR 1182), `crates/lean_xmss/tests/lean_xmss/`,
which is MIT or Apache-2.0 licensed. Seed `S[i] = 37 i + 11`, message `m[i] = 7 i + 3`, leaf index `0xA5C37E19`.
The public key's root is over a made-up level of the tree (see `test/leanxmss160.test.ts`).
