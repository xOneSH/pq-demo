# xone pq-demo

> **Live demo: [xonesh.github.io/pq-demo](https://xonesh.github.io/pq-demo/)**. Generate a real ML-DSA-65 or SLH-DSA-SHA2-128s key, build and sign ERC-4337 v0.8 user operations, and verify them, all in your browser.

[![One bit changed. Can the account tell? Watch the 24-second xOne demo](media/one-bit.jpg)](media/one-bit.mp4)

**[Watch One bit changed (MP4, 24 seconds)](media/one-bit.mp4)** · See why the offline verifier accepts two original signatures and rejects both copies after a single bit changes in each.

A post-quantum ERC-4337 smart-account wallet for the xOneRS devnet. The account owner is an
ML-DSA-65 or an SLH-DSA-SHA2-128s key, and every user operation is verified on chain by an
xOneRS verify precompile (`0x0113` or `0x0115`) instead of ECDSA.

The repository holds three Solidity contracts, a TypeScript client (key generation, signing,
user-operation building, a bundler client), a CLI demo with an offline and a live mode, and an
automated test set that runs the compiled contracts in an in-memory EVM.

> **Devnet and unaudited.** The precompiles exist only in xOneRS builds with the `pq-devnet`
> feature, and their gas figures are devnet placeholders until a benchmark on producer-class
> hardware. This code has had no audit. Do not use it with real funds.

## Supported Post-Quantum Signature Schemes

### 1. Smart-account schemes (called from contracts by this demo)

| Scheme | Standard | Precompile | Public key | Signature | Gas per verify | Contract id | Native tx algorithm id |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **ML-DSA-65** | FIPS 204, category 3 | `0x0000000000000000000000000000000000000113` | 1,952 bytes | 3,309 bytes | 16,000 + 6 per 32-byte message word | `1` | `0x0002` |
| **SLH-DSA-SHA2-128s** | FIPS 205, category 1 | `0x0000000000000000000000000000000000000115` | 32 bytes | 7,856 bytes | 60,000 + 6 per 32-byte message word | `2` | `0x0004` |

Precompile ABI (the same for the two schemes):

- **Input:** `publicKey ++ signature ++ message`. No length prefixes. The key and signature have
  the exact sizes above; the message has any length. Pure signing mode with an empty context, over
  the message itself (not a digest of it).
- **Output:** always 32 bytes. Big-endian `1` for a valid signature, `0` for anything else (bad
  signature, wrong key, truncated input, undecodable key). It never reverts.
- **Gas:** `base + 6 * ceil(messageLength / 32)`, charged before the check. A call with less gas
  halts, so a `STATICCALL` returns `false`. This demo signs the 32-byte `userOpHash`, so one verify
  costs 16,006 gas (ML-DSA-65) or 60,006 gas (SLH-DSA-SHA2-128s).

`XOnePQVerifierLib` treats every failure the same way: a wrong size, an absent precompile, a halt,
a short or non-boolean answer all mean "not valid".

### 2. Every xOneRS `pq-devnet` scheme (native type `0x50` transactions and multi-scheme aggregates)

xOneRS reserves 18 PQ signature scheme ids. 17 have a devnet verifier; the 18th is stateful and
has none. Native type `0x50` PQ transactions and aggregate bundles can use all 17 verifiers.
**Only the two schemes in table 1 are callable from a smart contract today**, at `0x0113` and
`0x0115`. Reserved is not active: a shipping build activates none of these ids.

| Id | Scheme | Standard / category | Public key | Signature | Base verify gas (devnet) | Contract-callable |
| --- | --- | --- | --- | --- | --- | --- |
| `0x0002` | ML-DSA-65 | FIPS 204, cat. 3 | 1,952 | 3,309 | 16,000 | **yes, `0x0113`** |
| `0x0003` | ML-DSA-87 | FIPS 204, cat. 5 | 2,592 | 4,627 | 24,000 | no |
| `0x0004` | SLH-DSA-SHA2-128s | FIPS 205, cat. 1 | 32 | 7,856 | 60,000 | **yes, `0x0115`** |
| `0x0006` | leanXMSS-Keccak256-2L16 (stateful) | validator keys only | 32 | 2,404 | none (no verifier) | no |
| `0x0008` | ML-DSA-44 | FIPS 204, cat. 2 | 1,312 | 2,420 | 12,000 | no |
| `0x0009` | Falcon-512 | NIST round 3, cat. 1 | 897 | 666 | 16,000 | no |
| `0x000a` | Falcon-1024 | NIST round 3, cat. 5 | 1,793 | 1,280 | 64,000 | no |
| `0x000b` | SLH-DSA-SHA2-128f | FIPS 205, cat. 1 | 32 | 17,088 | 170,000 | no |
| `0x000c` | SLH-DSA-SHA2-192s | FIPS 205, cat. 3 | 48 | 16,224 | 85,000 | no |
| `0x000d` | SLH-DSA-SHA2-192f | FIPS 205, cat. 3 | 48 | 35,664 | 250,000 | no |
| `0x000e` | SLH-DSA-SHA2-256s | FIPS 205, cat. 5 | 64 | 29,792 | 125,000 | no |
| `0x000f` | SLH-DSA-SHA2-256f | FIPS 205, cat. 5 | 64 | 49,856 | 255,000 | no |
| `0x0010` | SLH-DSA-SHAKE-128s | FIPS 205, cat. 1 | 32 | 7,856 | 60,000 | no |
| `0x0011` | SLH-DSA-SHAKE-128f | FIPS 205, cat. 1 | 32 | 17,088 | 170,000 | no |
| `0x0012` | SLH-DSA-SHAKE-192s | FIPS 205, cat. 3 | 48 | 16,224 | 85,000 | no |
| `0x0013` | SLH-DSA-SHAKE-192f | FIPS 205, cat. 3 | 48 | 35,664 | 250,000 | no |
| `0x0014` | SLH-DSA-SHAKE-256s | FIPS 205, cat. 5 | 64 | 29,792 | 125,000 | no |
| `0x0015` | SLH-DSA-SHAKE-256f | FIPS 205, cat. 5 | 64 | 49,856 | 255,000 | no |

That is 3 ML-DSA sets, 2 Falcon sets, 12 SLH-DSA sets (6 SHA2, 6 SHAKE) and 1 stateful scheme.
Sizes are in bytes. Base verify gas is the fixed part of `base + 6 * ceil(messageLength / 32)` and
is a devnet placeholder for every row except the two precompiles in table 1.

## Browser demo

The page at <https://xonesh.github.io/pq-demo/> runs the same TypeScript as the CLI. It is bundled
by `esbuild` from `web/main.ts`, which imports `src/schemes.ts`, `src/precompile.ts`,
`src/userop.ts` and `src/account.ts`, along with `@noble/post-quantum` and `viem`.

1. **Generate PQ Keypair & Counterfactual Account** makes a real FIPS 204 or FIPS 205 key pair,
   shows the key generation time, a public key preview, `keccak256(publicKey)` and the
   deterministic `CREATE2` address of `XOnePQAccount`.
2. **Build & Sign ERC-4337 v0.8 UserOps** builds the deploy operation (nonce 0, `initCode`) and the
   transfer operation (nonce 1, `execute`), computes each v0.8 `userOpHash`, signs it, and shows the
   `PackedUserOperation`, the signature size, the `pk ++ sig ++ msg` precompile payload and its gas.
3. **Verify & Tamper-Test** verifies both signatures (answer `0x00..01`, `validationData = 0`), flips one
   signature byte, and verifies rejection (answer `0x00..00`, `validationData = 1`).

The page uses a model of the precompile and an offline address. It sends nothing to a network.
GitHub Pages serves the `docs/` folder of `main`. Rebuild it with `npm run build:web` and commit `docs/`.

## Architecture

```mermaid
flowchart LR
    W["Wallet / CLI<br/>(src/demo.ts)"] -->|"eth_sendUserOperation"| B["Bundler"]
    B -->|"handleOps"| E["EntryPoint v0.8"]
    E -->|"validateUserOp(userOp, userOpHash, missingFunds)"| A["XOnePQAccount"]
    A -->|"STATICCALL pk ++ sig ++ msg"| P1["xOneRS precompile 0x0113<br/>ML-DSA-65"]
    A -->|"STATICCALL pk ++ sig ++ msg"| P2["xOneRS precompile 0x0115<br/>SLH-DSA-SHA2-128s"]
    E -->|"execute / executeBatch"| A
    E -.->|"initCode (first operation)"| F["XOnePQAccountFactory<br/>CREATE2"]
    F -.->|"deploys"| A
```

### Contracts

| File | Role |
| --- | --- |
| `contracts/interfaces/IEntryPoint.sol` | ERC-4337 v0.8 `PackedUserOperation` and the EntryPoint functions the demo uses |
| `contracts/interfaces/IAccount.sol` | `IAccount.validateUserOp` |
| `contracts/XOnePQVerifierLib.sol` | Builds `abi.encodePacked(publicKey, signature, message)`, `STATICCALL`s the precompile, accepts only a 32-byte answer equal to 1 |
| `contracts/XOnePQAccount.sol` | The account: immutable `entryPoint`, `scheme`, `ownerPubKeyHash = keccak256(publicKey)`; `validateUserOp`, `execute`, `executeBatch`, `receive` |
| `contracts/XOnePQAccountFactory.sol` | `createAccount(scheme, ownerPubKeyHash, salt)` and `getAddress(...)`, deterministic `CREATE2` |

How validation works:

1. `userOp.signature` is `abi.encode(bytes publicKey, bytes signature)`.
2. The account checks `keccak256(publicKey) == ownerPubKeyHash`. The chain stores only the 32-byte
   hash, so the full key travels in each operation.
3. The library calls the precompile for the account's scheme with the `userOpHash` as message.
4. `validateUserOp` returns `0` for a valid signature and `1` (`SIG_VALIDATION_FAILED`) for any
   failure, then pays `missingAccountFunds` to the EntryPoint.

`userOpHash` is the ERC-4337 v0.8 EIP-712 digest (domain `ERC4337`, version `1`, chain id and
EntryPoint), so a signature is bound to one chain, one EntryPoint, one account and one nonce.

Scheme ids in the contracts are `1` (ML-DSA-65) and `2` (SLH-DSA-SHA2-128s). Id `0` is unused on
purpose, and the account constructor refuses any other value.

## Quickstart

Requires Node.js 24 or newer.

```sh
npm install
npm run build          # compile the contracts (zero warnings allowed) and type-check/emit the TypeScript
npm test               # compile, then run all tests
npm run build:web      # bundle the browser demo into docs/app.js (GitHub Pages source)
npm run demo:offline                 # ML-DSA-65, no network
node src/demo.ts --scheme slh-dsa-sha2-128s --mode offline
npm run demo:live      # needs RPC_URL, BUNDLER_URL, FACTORY_ADDRESS, FUNDER_PRIVATE_KEY
```

### Offline mode (default when `RPC_URL` is unset)

`node src/demo.ts --scheme ml-dsa-65|slh-dsa-sha2-128s --mode offline`

1. Generates a real FIPS 204 or FIPS 205 key pair.
2. Deploys the factory into an in-memory EVM and computes the counterfactual account address
   (checked against `factory.getAddress`).
3. Builds two `PackedUserOperation`s: #1 deploys the account through `initCode`, #2 transfers 1 wei
   through `execute`.
4. Signs each with the real PQ scheme, encodes the exact `0x0113` / `0x0115` precompile input,
   and verifies each signature three ways: the signing library, a TypeScript model of the
   precompile, and `XOnePQAccount.validateUserOp` running in the in-memory EVM against that model.
5. Flips one signature byte and checks that every layer rejects it.

The in-memory EVM uses a TypeScript model of the precompile, not xOneRS itself. It proves the
contract logic and the byte layout; run live mode against an xOneRS devnet to test the real thing.

### Live mode

Copy `.env.example` to `.env` and fill it in:

| Variable | Meaning |
| --- | --- |
| `RPC_URL` | JSON-RPC endpoint of the xOneRS devnet |
| `BUNDLER_URL` | ERC-4337 bundler endpoint for the same chain |
| `ENTRY_POINT` | EntryPoint v0.8 (default `0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108`) |
| `FACTORY_ADDRESS` | A deployed `XOnePQAccountFactory` constructed with that EntryPoint |
| `FUNDER_PRIVATE_KEY` | Funded key that sends the first deposit to the counterfactual account |
| `PQ_SEED_FILE` | Optional. File to write the seed of a new key to (created with mode 0600, never overwritten). Without it the seed is not saved |
| `FUND_WEI` | Optional. Extra funding on top of the prefund each operation needs (default 0) |
| `SCHEME`, `PQ_SEED`, `TRANSFER_TO`, `TRANSFER_WEI`, `SALT` | Optional |

`npm run demo:live` then funds the counterfactual account, sends user operation #1 (deploys the
account), and sends user operation #2 (a native transfer). It reads gas limits from
`eth_estimateUserOperationGas`, adds a 20% margin, signs, and waits for
`eth_getUserOperationReceipt`. Before each operation it tops the account up to the EntryPoint prefund, `(verificationGasLimit +
callGasLimit + preVerificationGas) * maxFeePerGas`, minus its deposit. The seed of a new key is never
printed (it is the private key): set `PQ_SEED_FILE` to keep it, then `PQ_SEED` to reuse the account.

## Bundler sizing notes

| | ML-DSA-65 | SLH-DSA-SHA2-128s |
| --- | --- | --- |
| `userOp.signature` | 5,408 bytes | 8,032 bytes |
| Precompile input with a 32-byte hash | 5,293 bytes | 7,920 bytes |
| Verify gas | 16,006 | 60,006 |
| Calldata gas of the signature alone (about 16 gas per non-zero byte) | about 86,000 | about 129,000 |

- **Operation size.** The packed signature is about 80 to 120 times the size of an ECDSA one (65
  bytes). Bundlers cap the size of an operation; check the limit of yours and raise it if the
  operation, with `callData` and `initCode`, does not fit.
- **`verificationGasLimit`.** Cover the precompile gas above plus the `keccak256` of the key and
  the ABI decode. The first operation also pays for the account creation, so give it more.
- **`preVerificationGas`.** It has to cover the calldata of the whole operation, which is large
  here. Use the bundler's estimate (live mode does) and not a value copied from an ECDSA account.
- **Validation rules.** Bundlers apply ERC-7562 rules during validation. Make sure yours permits a
  `STATICCALL` to `0x0113` and `0x0115`, which are not part of the standard list.
- **Dummy signature for estimation.** Use the real key with a zero signature of the right length
  (`packUserOpSignature(publicKey, new Uint8Array(signatureBytes))`), as live mode does, so the
  size and the verify gas match the final operation.

## Tests

`npm test` compiles the contracts and runs 83 checks with `node --test`:

- `test/schemes.test.ts`: real key generation, signing and verification for the two schemes; exact
  key and signature sizes; the scheme registry against the table above.
- `test/precompile.test.ts`: the `pk ++ sig ++ msg` layout, round trips, the 32-byte answer, gas
  formula and out-of-gas halt, and the negative cases (flipped signature byte, wrong key, changed
  message, truncated input, wrong sizes, unknown precompile address).
- `test/userop.test.ts`: `PackedUserOperation` packing, `initCode`, `execute` / `executeBatch`
  calldata, the v0.8 `userOpHash` against an independent EIP-712 computation, the RPC encoding,
  and the bundler client against a stub server.
- `test/contracts.test.ts`: the compiled contracts in an in-memory EVM: factory address and
  idempotence, `validateUserOp` for valid and tampered operations with the two schemes, the
  EntryPoint-only checks, prefund payment, `execute`, `executeBatch`, and `receive`.
- `test/offline.test.ts`: the offline demo for the two schemes.
- `test/web.test.ts`: the browser demo core (keygen, sign, verify, tamper) against the offline demo, the
  18-row scheme matrix, and the built page paths.

`npm run compile` fails on any compiler warning or error.

## Layout

```
contracts/   Solidity sources (solc 0.8.39, evm version cancun)
scripts/     compile.ts: solc build into out/; build-web.ts: esbuild bundle into docs/
web/         browser demo source: main.ts, core.ts, matrix.ts, index.html, styles.css
docs/        built GitHub Pages site (index.html, app.js, styles.css, .nojekyll)
src/         schemes.ts, precompile.ts, userop.ts, account.ts, abi.ts, localevm.ts, offline.ts, live.ts, demo.ts
test/        node:test files
```

## Not included

Key rotation, paymasters, session keys, hybrid (classical plus PQ) signatures, and an EntryPoint
deployment script. The EntryPoint is the standard v0.8 contract and is not part of this repository.

## License

MIT, Copyright (c) 2026 xOneSH.
