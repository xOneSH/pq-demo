// leanXMSS at 160 bits (leanVM PR 1182, crate lean_xmss at 54f18e6c) in TypeScript: key derivation,
// the tree, signing and verification, byte for byte with the pinned Rust crate.
//
//   n = 20 bytes, w = 2 bits (chain length 4), v = 80 chains, target sum T = 160, tree height 32 (2^32 leaves),
//   message 40 bytes, public key 40 bytes (root | public parameter), signature 2,264 bytes
//   (leaf index LE | randomizer | 80 chain values | 32 path nodes).
//   Th(P, A, x) = Keccak-256(P | A | x) truncated to 20 bytes, A a 22-byte compressed address.
//
// A key over a PRUNED range of leaf indices is not the specification's key: its public key differs from the
// 2^32-leaf key of the same seed. Only the range 0..=2^32-1 gives the specification's key.
// Pure functions, no Node APIs: the worker-thread builder is in leanxmss160-build.ts.
import { keccakP } from "@noble/hashes/sha3.js";

export const N = 20;
export const W = 2;
export const CHAIN_LEN = 4;
export const V = 80;
export const TARGET_SUM = 160;
export const LOG_LIFETIME = 32;
export const MESSAGE_LEN = 40;
export const PUB_KEY_SIZE = 40;
export const SIG_SIZE = 4 + N + V * N + LOG_LIFETIME * N; // 2,264
export const SEED_LEN = 32;
/** Tree level whose nodes a key caches: each has 2^10 leaves under it. */
export const CACHED_LEVEL = 10;
export const MAX_LEAF = 0xffff_ffff;
export const CONTEXT = "leanXMSS:h32w4T160";

const ADRS_CHAIN = 0;
const ADRS_WOTS_PK = 1;
const ADRS_TREE = 2;
const ADRS_WOTS_PRF = 5;
const ADRS_SURROGATE = 8;
const ADRS_KEYS = 9;
const RATE = 136;

export type Digest = Uint8Array; // 20 bytes

/** FIPS 205's pure framing of the context: 0 | len | context. */
const FRAME = (() => {
  const c = new TextEncoder().encode(CONTEXT);
  const out = new Uint8Array(c.length + 2);
  out[1] = c.length;
  out.set(c, 2);
  return out;
})();
const DIGEST_INPUT_LEN = N + N + N + FRAME.length + MESSAGE_LEN + 4; // 124

// One Keccak-f state per thread. Lane layout is little endian, as @noble/hashes uses it.
const st = new Uint32Array(50);
const st8 = new Uint8Array(st.buffer);
const perm = () => keccakP(st, 24);

function be32(buf: Uint8Array, at: number, v: number): void {
  buf[at] = v >>> 24;
  buf[at + 1] = (v >>> 16) & 0xff;
  buf[at + 2] = (v >>> 8) & 0xff;
  buf[at + 3] = v & 0xff;
}

/** Writes the 22-byte compressed address layer(1) | tree(8) | type(1) | keypair(4) | word2(4) | word3(4), layer and tree 0. */
function putAdrs(buf: Uint8Array, at: number, typ: number, keypair: number, word2: number, word3: number): void {
  buf.fill(0, at, at + 22);
  buf[at + 9] = typ;
  be32(buf, at + 10, keypair);
  be32(buf, at + 14, word2);
  be32(buf, at + 18, word3);
}

/** Keccak-256 of the concatenated parts, the first N bytes. */
function th(parts: readonly Uint8Array[], out: Uint8Array, outAt = 0): void {
  st.fill(0);
  let pos = 0;
  for (const part of parts) {
    for (let i = 0; i < part.length; i++) {
      st8[pos++]! ^= part[i]!;
      if (pos === RATE) {
        perm();
        pos = 0;
      }
    }
  }
  st8[pos]! ^= 0x01;
  st8[RATE - 1]! ^= 0x80;
  perm();
  out.set(st8.subarray(0, N), outAt);
}

/** SHAKE256 of the concatenated parts, read to out.length bytes. */
function shake256(parts: readonly Uint8Array[], out: Uint8Array): void {
  st.fill(0);
  let pos = 0;
  for (const part of parts) {
    for (let i = 0; i < part.length; i++) {
      st8[pos++]! ^= part[i]!;
      if (pos === RATE) {
        perm();
        pos = 0;
      }
    }
  }
  st8[pos]! ^= 0x1f;
  st8[RATE - 1]! ^= 0x80;
  perm();
  for (let at = 0; ; ) {
    const n = Math.min(RATE, out.length - at);
    out.set(st8.subarray(0, n), at);
    at += n;
    if (at >= out.length) break;
    perm();
  }
}

const adrsBuf = new Uint8Array(22);
const nodeIn = new Uint8Array(2 * N);

/** The key's public parameter P and SK.prf: SHAKE256("leanXMSS" | 0^4 | BE32(first) | BE32(last) | ADRSc(KEYS) | seed), 20 + 32 bytes. */
export function keyValues(seed: Uint8Array, first: number, last: number): { pp: Uint8Array; skPrf: Uint8Array } {
  checkSeed(seed);
  const prefix = new Uint8Array(N);
  prefix.set(new TextEncoder().encode("leanXMSS"), 0);
  be32(prefix, 12, first);
  be32(prefix, 16, last);
  putAdrs(adrsBuf, 0, ADRS_KEYS, 0, 0, 0);
  const out = new Uint8Array(N + 32);
  shake256([prefix, adrsBuf, seed], out);
  return { pp: out.slice(0, N), skPrf: out.slice(N) };
}

function checkSeed(seed: Uint8Array): void {
  if (seed.length !== SEED_LEN) throw new Error("the seed must be " + SEED_LEN + " bytes");
}

/** Chain-start secrets of key e: SHAKE256(P | ADRSc(WOTS_PRF, e) | seed) read to 80 * 20 bytes. */
function wotsSecrets(pp: Uint8Array, seed: Uint8Array, e: number, out: Uint8Array): void {
  putAdrs(adrsBuf, 0, ADRS_WOTS_PRF, e, 0, 0);
  shake256([pp, adrsBuf, seed], out);
}

const chainBuf = new Uint8Array(N);
/** Steps of chain i of key e from position from to position to, over value (in place, 20 bytes at at). */
function chainSteps(pp: Uint8Array, e: number, i: number, from: number, to: number, values: Uint8Array, at: number): void {
  for (let j = from; j < to; j++) {
    st.fill(0);
    st8.set(pp, 0);
    // address: layer 0, tree 0, type CHAIN (0), keypair e, word2 i, word3 j
    be32(st8, 30, e);
    be32(st8, 34, i);
    be32(st8, 38, j);
    st8.set(values.subarray(at, at + N), 42);
    st8[62]! ^= 0x01;
    st8[RATE - 1]! ^= 0x80;
    perm();
    values.set(st8.subarray(0, N), at);
  }
}
void ADRS_CHAIN;

/** The Merkle leaf of key e: Th over the 80 chain ends of its one-time public key. */
function wotsLeaf(pp: Uint8Array, seed: Uint8Array, e: number, secrets: Uint8Array, out: Uint8Array, outAt: number): void {
  wotsSecrets(pp, seed, e, secrets);
  for (let i = 0; i < V; i++) chainSteps(pp, e, i, 0, CHAIN_LEN - 1, secrets, i * N);
  putAdrs(adrsBuf, 0, ADRS_WOTS_PK, e, 0, 0);
  th([pp, adrsBuf, secrets], out, outAt);
}

/** Leaves count keys from first on: count * 20 bytes. */
export function wotsPublicLeaves(pp: Uint8Array, seed: Uint8Array, first: number, count: number): Uint8Array {
  const out = new Uint8Array(count * N);
  const secrets = new Uint8Array(V * N);
  for (let k = 0; k < count; k++) wotsLeaf(pp, seed, first + k, secrets, out, k * N);
  secrets.fill(0);
  return out;
}

function treeNode(pp: Uint8Array, level: number, j: number, left: Uint8Array, right: Uint8Array, out: Uint8Array, outAt: number): void {
  putAdrs(adrsBuf, 0, ADRS_TREE, 0, level, j);
  nodeIn.set(left, 0);
  nodeIn.set(right, N);
  th([pp, adrsBuf, nodeIn], out, outAt);
}

/** The index of the node of level above leaf. */
export const above = (leaf: number, level: number): number => (level >= 32 ? 0 : leaf >>> level);

/** A pruned key's surrogate node j of level: SHAKE256(P | ADRSc(SURROGATE, 0, level, j) | seed), first 20 bytes. */
function surrogate(pp: Uint8Array, seed: Uint8Array, level: number, j: number): Uint8Array {
  putAdrs(adrsBuf, 0, ADRS_SURROGATE, 0, level, j);
  const out = new Uint8Array(N);
  shake256([pp, adrsBuf, seed], out);
  return out;
}

/** Node j of level: from nodes (the real nodes, the first above leaf first), or a surrogate. */
function nodeOrSurrogate(pp: Uint8Array, seed: Uint8Array, nodes: Uint8Array, first: number, level: number, j: number): Uint8Array {
  const k = j - above(first, level);
  if (k >= 0 && (k + 1) * N <= nodes.length) return nodes.subarray(k * N, (k + 1) * N);
  return surrogate(pp, seed, level, j);
}

/** The real nodes of levels from..=to above the leaves first..=last, over base (those of level from). */
function levels(pp: Uint8Array, seed: Uint8Array, first: number, last: number, from: number, to: number, base: Uint8Array): Uint8Array[] {
  const out = [base];
  for (let level = from + 1; level <= to; level++) {
    const below = out[out.length - 1]!;
    const lo = above(first, level);
    const hi = above(last, level);
    const nodes = new Uint8Array((hi - lo + 1) * N);
    for (let j = lo; j <= hi; j++) {
      const left = nodeOrSurrogate(pp, seed, below, first, level - 1, 2 * j);
      const right = nodeOrSurrogate(pp, seed, below, first, level - 1, 2 * j + 1);
      treeNode(pp, level, j, left, right, nodes, (j - lo) * N);
    }
    out.push(nodes);
  }
  return out;
}

/** The leaves of first..=last under the node of CACHED_LEVEL above leaf. */
export function subtreeLeaves(first: number, last: number, leaf: number): [number, number] {
  const mask = (1 << CACHED_LEVEL) - 1;
  return [Math.max((leaf & ~mask) >>> 0, first), Math.min((leaf | mask) >>> 0, last)];
}

/** Levels 0..=CACHED_LEVEL above first..=last, which lie under one node of CACHED_LEVEL. */
export function subtree(pp: Uint8Array, seed: Uint8Array, first: number, last: number): Uint8Array[] {
  const base = wotsPublicLeaves(pp, seed, first, last - first + 1);
  return levels(pp, seed, first, last, 0, CACHED_LEVEL, base);
}

/** The node of CACHED_LEVEL above leaf, for the key over first..=last. */
export function subtreeTop(pp: Uint8Array, seed: Uint8Array, first: number, last: number, leaf: number): Uint8Array {
  const [a, b] = subtreeLeaves(first, last, leaf);
  return subtree(pp, seed, a, b)[CACHED_LEVEL]!.slice(0, N);
}

/** Number of nodes of CACHED_LEVEL that a key over first..=last caches. */
export const cachedCount = (first: number, last: number): number => above(last, CACHED_LEVEL) - above(first, CACHED_LEVEL) + 1;

export interface LeanXmss160Key {
  readonly seed: Uint8Array;
  readonly first: number;
  readonly last: number;
  readonly pp: Uint8Array;
  readonly skPrf: Uint8Array;
  /** root (20) | public parameter (20) */
  readonly publicKey: Uint8Array;
  /** The real nodes of CACHED_LEVEL, then each level above. */
  readonly upper: Uint8Array[];
}

/** The key over first..=last from the nodes of CACHED_LEVEL (cached, count = cachedCount). */
export function keyOverCached(seed: Uint8Array, first: number, last: number, cached: Uint8Array): LeanXmss160Key {
  checkSeed(seed);
  if (!(Number.isInteger(first) && Number.isInteger(last) && first >= 0 && last <= MAX_LEAF && first <= last)) {
    throw new Error("the leaf range must be 0 <= first <= last <= 2^32 - 1");
  }
  if (cached.length !== cachedCount(first, last) * N) throw new Error("the cache does not hold one node per subtree of the range");
  const { pp, skPrf } = keyValues(seed, first, last);
  const upper = levels(pp, seed, first, last, CACHED_LEVEL, LOG_LIFETIME, cached);
  const publicKey = new Uint8Array(PUB_KEY_SIZE);
  publicKey.set(upper[LOG_LIFETIME - CACHED_LEVEL]!.subarray(0, N), 0);
  publicKey.set(pp, N);
  return { seed, first, last, pp, skPrf, publicKey, upper };
}

/** The key over first..=last, built in this thread. Hashes every one-time key of the range. */
export function buildKey(seed: Uint8Array, first: number, last: number): LeanXmss160Key {
  const { pp } = keyValues(seed, first, last);
  const count = cachedCount(first, last);
  const cached = new Uint8Array(count * N);
  const j0 = above(first, CACHED_LEVEL);
  for (let k = 0; k < count; k++) cached.set(subtreeTop(pp, seed, first, last, ((j0 + k) * 1024) >>> 0), k * N);
  return keyOverCached(seed, first, last, cached);
}

/** first (LE u32) | last (LE u32) | the nodes of CACHED_LEVEL. Holds no secret. */
export function cacheToBytes(key: LeanXmss160Key): Uint8Array {
  const out = new Uint8Array(8 + key.upper[0]!.length);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, key.first, true);
  dv.setUint32(4, key.last, true);
  out.set(key.upper[0]!, 8);
  return out;
}

/** Loads a key from its seed, its public key and cacheToBytes: null on a mismatch. The public key must be authentic. */
export function keyFromCache(seed: Uint8Array, publicKey: Uint8Array, bytes: Uint8Array): LeanXmss160Key | null {
  if (bytes.length < 8 || publicKey.length !== PUB_KEY_SIZE) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const first = dv.getUint32(0, true);
  const last = dv.getUint32(4, true);
  if (first > last) return null;
  const { pp } = keyValues(seed, first, last);
  if (!equal(publicKey.subarray(N), pp)) return null;
  if (bytes.length - 8 !== cachedCount(first, last) * N) return null;
  const key = keyOverCached(seed, first, last, bytes.slice(8));
  return equal(key.publicKey, publicKey) ? key : null;
}

/** The sibling of each node on the path of leaf, from the leaf up. Recomputes the 2^10 leaves of its subtree. */
function path(key: LeanXmss160Key, leaf: number): Uint8Array {
  const [a, b] = subtreeLeaves(key.first, key.last, leaf);
  const lower = subtree(key.pp, key.seed, a, b);
  const out = new Uint8Array(LOG_LIFETIME * N);
  for (let level = 0; level < LOG_LIFETIME; level++) {
    const [nodes, first] = level < CACHED_LEVEL ? [lower[level]!, a] : [key.upper[level - CACHED_LEVEL]!, key.first];
    out.set(nodeOrSurrogate(key.pp, key.seed, nodes, first, level, (above(leaf, level) ^ 1) >>> 0), level * N);
  }
  return out;
}

const SUM4 = Uint8Array.from({ length: 256 }, (_, b) => (b >> 6) + ((b >> 4) & 3) + ((b >> 2) & 3) + (b & 3));

/** The 80 digits of the first 20 digest bytes: digit 4 b + k is (byte_b >> (6 - 2 k)) & 3. */
function digits(digest: Uint8Array): Uint8Array {
  return Uint8Array.from({ length: V }, (_, i) => (digest[i >> 2]! >> (6 - 2 * (i & 3))) & 3);
}

function digestInput(randomizer: Uint8Array, pp: Uint8Array, root: Uint8Array, e: number, message: Uint8Array): Uint8Array {
  const out = new Uint8Array(DIGEST_INPUT_LEN);
  out.set(randomizer, 0);
  out.set(pp, N);
  out.set(root, 2 * N);
  out.set(FRAME, 3 * N);
  out.set(message, 3 * N + FRAME.length);
  be32(out, 3 * N + FRAME.length + MESSAGE_LEN, e);
  return out;
}

/** Keccak-256 of up to one block (the digest input is 124 bytes), all 32 bytes into st8[0..32]; returns a copy. */
function keccak256OneBlock(data: Uint8Array): Uint8Array {
  st.fill(0);
  st8.set(data, 0);
  st8[data.length]! ^= 0x01;
  st8[RATE - 1]! ^= 0x80;
  perm();
  return st8.slice(0, 32);
}

/** First randomizer: Trunc_20(Keccak-256(SK.prf | P | FRAME | M | BE32(e))), 116 bytes. */
function firstRandomizer(skPrf: Uint8Array, pp: Uint8Array, e: number, message: Uint8Array): Uint8Array {
  const input = new Uint8Array(32 + N + FRAME.length + MESSAGE_LEN + 4);
  input.set(skPrf, 0);
  input.set(pp, 32);
  input.set(FRAME, 32 + N);
  input.set(message, 32 + N + FRAME.length);
  be32(input, 32 + N + FRAME.length + MESSAGE_LEN, e);
  return keccak256OneBlock(input).slice(0, N);
}

/** The least c whose randomizer base + c (160-bit big endian, wrapping) makes the digest's digits sum to T. Returns that randomizer. */
function grind(base: Uint8Array, pp: Uint8Array, root: Uint8Array, e: number, message: Uint8Array): { randomizer: Uint8Array; digest: Uint8Array } {
  const tpl = new Uint8Array(200);
  tpl.set(digestInput(new Uint8Array(N), pp, root, e, message), 0);
  tpl[DIGEST_INPUT_LEN] = 0x01;
  tpl[RATE - 1] = 0x80;
  const r = base.slice();
  for (let c = 0; c < 2 ** 32; c++) {
    st8.set(tpl);
    st8.set(r, 0);
    perm();
    let sum = 0;
    for (let b = 0; b < N; b++) sum += SUM4[st8[b]!]!;
    if (sum === TARGET_SUM) return { randomizer: r, digest: st8.slice(0, 32) };
    for (let k = N - 1; k >= 0; k--) {
      r[k] = (r[k]! + 1) & 0xff;
      if (r[k] !== 0) break;
    }
  }
  throw new Error("no randomizer gave a codeword");
}

/**
 * Signs a 40-byte message at leaf index leaf, which must be in the key's range. Deterministic.
 * Never sign two different messages with the same key and leaf index.
 */
export function sign(key: LeanXmss160Key, message: Uint8Array, leaf: number): Uint8Array {
  if (message.length !== MESSAGE_LEN) throw new Error("the message must be " + MESSAGE_LEN + " bytes");
  if (!(Number.isInteger(leaf) && leaf >= key.first && leaf <= key.last)) throw new Error("leaf index " + leaf + " is outside the key's range");
  const root = key.publicKey.subarray(0, N);
  const { randomizer, digest } = grind(firstRandomizer(key.skPrf, key.pp, leaf, message), key.pp, root, leaf, message);
  const x = digits(digest);
  const secrets = new Uint8Array(V * N);
  wotsSecrets(key.pp, key.seed, leaf, secrets);
  for (let i = 0; i < V; i++) chainSteps(key.pp, leaf, i, 0, x[i]!, secrets, i * N);
  const sig = new Uint8Array(SIG_SIZE);
  new DataView(sig.buffer).setUint32(0, leaf, true);
  sig.set(randomizer, 4);
  sig.set(secrets, 4 + N);
  sig.set(path(key, leaf), 4 + N + V * N);
  secrets.fill(0);
  return sig;
}

/** Verifies a 2,264-byte signature of a 40-byte message under a 40-byte public key, at the signature's leaf index. */
export function verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== PUB_KEY_SIZE || message.length !== MESSAGE_LEN || signature.length !== SIG_SIZE) return false;
  const root = publicKey.subarray(0, N);
  const pp = publicKey.subarray(N);
  const e = new DataView(signature.buffer, signature.byteOffset, signature.byteLength).getUint32(0, true);
  const randomizer = signature.subarray(4, 4 + N);
  const digest = keccak256OneBlock(digestInput(randomizer, pp, root, e, message));
  let sum = 0;
  for (let b = 0; b < N; b++) sum += SUM4[digest[b]!]!;
  if (sum !== TARGET_SUM) return false;
  const x = digits(digest);
  const ends = signature.slice(4 + N, 4 + N + V * N);
  for (let i = 0; i < V; i++) chainSteps(pp, e, i, x[i]!, CHAIN_LEN - 1, ends, i * N);
  putAdrs(adrsBuf, 0, ADRS_WOTS_PK, e, 0, 0);
  let cur = new Uint8Array(N);
  th([pp, adrsBuf, ends], cur, 0);
  const sigPath = signature.subarray(4 + N + V * N);
  for (let z = 0; z < LOG_LIFETIME; z++) {
    const sib = sigPath.subarray(z * N, (z + 1) * N);
    const next = new Uint8Array(N);
    // bit z of e says whether the node is a right child
    const right = ((e >>> z) & 1) === 1;
    treeNode(pp, z + 1, (e >>> z) >>> 1, right ? sib : cur, right ? cur : sib, next, 0);
    cur = next;
  }
  return equal(cur, root);
}

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

export function toHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function fromHex(h: string): Uint8Array {
  const s = h.replace(/\s+/g, "");
  if (s.length % 2 !== 0 || /[^0-9a-fA-F]/.test(s)) throw new Error("not hex");
  return Uint8Array.from({ length: s.length / 2 }, (_, i) => parseInt(s.slice(2 * i, 2 * i + 2), 16));
}
