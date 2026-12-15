// leanXMSS-160 panel core: no DOM and no Node APIs, so the page, its worker and the tests share it.
// Demo only: a pruned range of a 2^32-leaf tree, a fixed public demo seed, a demo message mapping.
import { keccak_256 } from "@noble/hashes/sha3.js";
import {
  CACHED_LEVEL,
  MAX_LEAF,
  MESSAGE_LEN,
  N,
  PUB_KEY_SIZE,
  SIG_SIZE,
  above,
  cachedCount,
  keyOverCached,
  keyValues,
  subtreeTop,
  sign,
  verify,
  type LeanXmss160Key as LxKey,
} from "../src/leanxmss160.ts";

export { MAX_LEAF, MESSAGE_LEN, N, PUB_KEY_SIZE, SIG_SIZE, verify };

/** Public DEMO seed, 32 bytes of 0x5a. Not a key. */
export const LX_SEED = new Uint8Array(32).fill(0x5a);

/** Pruned range sizes the page offers, as log2 of the number of leaves. */
export const LX_SIZES = [10, 12, 14] as const;

/** Demo message mapping: Keccak-256 of the text, then 8 zero bytes (the scheme signs 40 bytes). */
export function lxMessage(text: string): Uint8Array {
  const out = new Uint8Array(MESSAGE_LEN);
  out.set(keccak_256(new TextEncoder().encode(text)), 0);
  return out;
}

export interface LxRange {
  first: number;
  last: number;
  /** subtrees of 2^10 leaves that the key hashes */
  subtrees: number;
}

/** The pruned range of 2^log2 leaves: from leaf 0, or the last leaves of the tree when top is set. */
export function lxRange(log2: number, top: boolean): LxRange {
  if (!(LX_SIZES as readonly number[]).includes(log2)) throw new Error("the demo builds 2^10, 2^12 or 2^14 leaves");
  const size = 2 ** log2;
  const first = top ? 2 ** 32 - size : 0;
  const last = first + size - 1;
  return { first, last, subtrees: cachedCount(first, last) };
}

/** Every leaf of the tree: the specification's key, 2^22 subtrees of 2^10 leaves. */
export const LX_FULL: LxRange = { first: 0, last: MAX_LEAF, subtrees: 2 ** 22 };

/** Where the demo signs by default: the first leaf, or the top leaf 2^32 - 1 of a top range. */
export const lxDefaultLeaf = (r: LxRange, top: boolean): number => (top ? r.last : r.first);

export type LxTask =
  | { kind: "top"; first: number; last: number; from: number; count: number }
  | { kind: "sign"; first: number; last: number; cached: Uint8Array; message: Uint8Array; leaf: number }
  /** Keeps the key of first..=last in the worker (a full key is 84 MB of nodes), so that signing does not resend it. */
  | { kind: "load"; first: number; last: number; cached: Uint8Array }
  | { kind: "signLoaded"; message: Uint8Array; leaf: number };

export type LxReply =
  | { kind: "nodes"; from: number; nodes: Uint8Array }
  | { kind: "signed"; signature: Uint8Array; publicKey: Uint8Array; ms: number }
  | { kind: "loaded"; publicKey: Uint8Array; ms: number };

/** Runs one task: hashes some 2^10-leaf subtrees, or signs. The page runs it in a worker, or inline as a fallback. */
export function handleLxTask(task: LxTask, now: () => number = () => Date.now()): LxReply {
  if (task.kind === "load" || task.kind === "signLoaded") throw new Error("load and signLoaded need a handler with state: createLxHandler");
  if (task.kind === "top") {
    const { pp } = keyValues(LX_SEED, task.first, task.last);
    const j0 = above(task.first, CACHED_LEVEL);
    const nodes = new Uint8Array(task.count * N);
    for (let k = 0; k < task.count; k++) nodes.set(subtreeTop(pp, LX_SEED, task.first, task.last, ((j0 + task.from + k) * 1024) >>> 0), k * N);
    return { kind: "nodes", from: task.from, nodes };
  }
  const key = keyOverCached(LX_SEED, task.first, task.last, task.cached);
  const t0 = now();
  const signature = sign(key, task.message, task.leaf);
  return { kind: "signed", signature, publicKey: key.publicKey, ms: now() - t0 };
}

/** The public key of the range from its cached nodes. */
export function lxPublicKey(first: number, last: number, cached: Uint8Array): Uint8Array {
  return keyOverCached(LX_SEED, first, last, cached).publicKey;
}

export const LX_TAMPER_PARTS = ["leaf index", "randomizer", "chain value", "path node", "message", "public key root", "public parameter"] as const;
export type LxTamperPart = (typeof LX_TAMPER_PARTS)[number];

/** Flips one bit in the named part and says whether the verifier still accepts. */
export function lxTamper(part: LxTamperPart, publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): { accepted: boolean; changedByte: number; where: string } {
  let pk = publicKey;
  let m = message;
  let sig = signature;
  const flip = (b: Uint8Array, at: number) => {
    const c = b.slice();
    c[at] = c[at]! ^ 1;
    return c;
  };
  let at = 0;
  switch (part) {
    case "leaf index":
      sig = flip(signature, (at = 0));
      break;
    case "randomizer":
      sig = flip(signature, (at = 4));
      break;
    case "chain value":
      sig = flip(signature, (at = 4 + N + 7));
      break;
    case "path node":
      sig = flip(signature, (at = SIG_SIZE - 1));
      break;
    case "message":
      m = flip(message, (at = 0));
      break;
    case "public key root":
      pk = flip(publicKey, (at = 0));
      break;
    case "public parameter":
      pk = flip(publicKey, (at = N));
      break;
  }
  const where = part === "message" ? "message" : part.startsWith("public") ? "public key" : "signature";
  return { accepted: verify(pk, m, sig), changedByte: at, where };
}

/** A handler that also keeps a loaded key between tasks: the worker of the page uses one. */
export function createLxHandler(now: () => number = () => Date.now()): (task: LxTask) => LxReply {
  let loaded: LxKey | undefined;
  return (task) => {
    if (task.kind === "load") {
      const t0 = now();
      loaded = keyOverCached(LX_SEED, task.first, task.last, task.cached);
      return { kind: "loaded", publicKey: loaded.publicKey, ms: now() - t0 };
    }
    if (task.kind === "signLoaded") {
      if (!loaded) throw new Error("no key is loaded");
      const t0 = now();
      const signature = sign(loaded, task.message, task.leaf);
      return { kind: "signed", signature, publicKey: loaded.publicKey, ms: now() - t0 };
    }
    return handleLxTask(task, now);
  };
}
