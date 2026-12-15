// CLI demo: leanXMSS at 160 bits with a 2^32-leaf tree.
//   node src/leanxmss160-demo.ts [--log2 16] [--first 0 | --top] [--threads N]
//   node src/leanxmss160-demo.ts --full --checkpoint FILE [--cache FILE] [--threads N]
// --threads defaults to all the cores of the machine.
// Default: a pruned active range of 2^16 leaves inside the 2^32 index space, built on worker threads. A pruned
// key is NOT the specification's key. --full hashes all 2^32 one-time keys (hours to days, see the printed estimate)
// with progress and a resumable checkpoint file. The seed is a fixed DEMO value unless --seed-hex is given.
import { availableParallelism } from "node:os";
import { writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { keccak_256 } from "@noble/hashes/sha3.js";
import {
  CACHED_LEVEL,
  CONTEXT,
  MAX_LEAF,
  MESSAGE_LEN,
  N,
  PUB_KEY_SIZE,
  SIG_SIZE,
  above,
  cacheToBytes,
  fromHex,
  keyValues,
  sign,
  subtreeTop,
  toHex,
  verify,
  type LeanXmss160Key,
} from "./leanxmss160.ts";
import { appendCheckpoint, buildKeyParallel, openCheckpoint } from "./leanxmss160-build.ts";

/** All the cores of the machine: the default of --threads, for the pruned and the --full build. */
export const defaultThreads = (): number => Math.max(1, availableParallelism());

/** Public DEMO seed. Never use it for a real key. */
export const DEMO_SEED = new Uint8Array(32).fill(0x5a);

/** Demo message mapping: Keccak-256 of the text, then 8 zero bytes (the scheme signs 40 bytes). */
export function message40(text: string): Uint8Array {
  const out = new Uint8Array(MESSAGE_LEN);
  out.set(keccak_256(new TextEncoder().encode(text)), 0);
  return out;
}

const fmt = (n: number) => n.toLocaleString("en-US");
const dur = (s: number) => (s < 120 ? s.toFixed(1) + " s" : s < 7200 ? (s / 60).toFixed(1) + " min" : s < 172800 ? (s / 3600).toFixed(1) + " h" : (s / 86400).toFixed(1) + " days");

export interface DemoReport {
  first: number;
  last: number;
  publicKey: string;
  buildSeconds: number;
  signed: { leaf: number; signMs: number; verifyMs: number; ok: boolean }[];
  tamperRejected: { name: string; rejected: boolean }[];
  ok: boolean;
}

export async function runDemo(argv: string[], log: (line: string) => void = console.log): Promise<DemoReport> {
  const { values } = parseArgs({
    args: argv,
    options: {
      log2: { type: "string", default: "16" },
      first: { type: "string", default: "0" },
      top: { type: "boolean", default: false },
      full: { type: "boolean", default: false },
      threads: { type: "string" },
      checkpoint: { type: "string" },
      cache: { type: "string" },
      "seed-hex": { type: "string" },
    },
  });
  const seed = values["seed-hex"] ? fromHex(values["seed-hex"]) : DEMO_SEED;
  const threads = values.threads === undefined ? defaultThreads() : Number(values.threads);
  if (!Number.isInteger(threads) || threads < 1) throw new Error("--threads must be a whole number of at least 1");
  let first: number;
  let last: number;
  if (values.full) {
    first = 0;
    last = MAX_LEAF;
    if (!values.checkpoint) throw new Error("--full needs --checkpoint FILE, so that a stopped build resumes");
  } else {
    const log2 = Number(values.log2);
    if (!Number.isInteger(log2) || log2 < 0 || log2 > 26) throw new Error("--log2 must be an integer from 0 to 26");
    const size = 2 ** log2;
    first = values.top ? 2 ** 32 - size : Number(values.first);
    last = first + size - 1;
    if (!Number.isInteger(first) || first < 0 || last > MAX_LEAF) throw new Error("the range must lie inside 0..2^32-1");
  }
  const leaves = last - first + 1;
  log("leanXMSS-160, context " + CONTEXT + ", 2^32-leaf tree (height 32), n = 20, v = 80, target sum 160");
  log("sizes: public key " + PUB_KEY_SIZE + " B, signature " + fmt(SIG_SIZE) + " B, message " + MESSAGE_LEN + " B");
  log("seed: " + (seed === DEMO_SEED ? "fixed public DEMO seed 0x5a x 32, not a key" : "from --seed-hex (keep it secret)"));
  log("range: leaves " + fmt(first) + ".." + fmt(last) + " (" + fmt(leaves) + " leaves)");
  log("threads: " + threads + (values.threads === undefined ? " (default: all " + defaultThreads() + " cores; --threads N lowers it)" : " (--threads)"));
  if (!values.full) log("PRUNED key: its public key is not the specification's 2^32-leaf key of this seed");

  // Estimate from one measured subtree of 2^10 leaves.
  const { pp } = keyValues(seed, first, last);
  const t0 = performance.now();
  subtreeTop(pp, seed, first, last, first);
  const subtreeMs = performance.now() - t0;
  const subtrees = above(last, CACHED_LEVEL) - above(first, CACHED_LEVEL) + 1;
  const estimate = (subtrees * subtreeMs) / 1000 / Math.max(1, threads);
  log("estimate: one measured 2^10-leaf subtree took " + subtreeMs.toFixed(0) + " ms; " + fmt(subtrees) + " subtrees on " + threads + " threads is about " + dur(estimate) + " (ARITHMETIC)");

  let resume: Uint8Array | undefined;
  if (values.checkpoint) {
    resume = openCheckpoint(values.checkpoint, seed, first, last);
    log("checkpoint " + values.checkpoint + ": " + fmt(resume.length / N) + " of " + fmt(subtrees) + " subtrees already done");
  }
  const t1 = performance.now();
  let lastLine = 0;
  const key: LeanXmss160Key = await buildKeyParallel(seed, first, last, {
    threads,
    resume,
    onProgress: (done, total, fresh) => {
      if (values.checkpoint) appendCheckpoint(values.checkpoint, fresh);
      const now = performance.now();
      if (done === total || now - lastLine > (values.full ? 30_000 : 2_000)) {
        lastLine = now;
        const s = (now - t1) / 1000;
        log("  progress " + ((done / total) * 100).toFixed(values.full ? 3 : 1) + "% (" + fmt(done) + "/" + fmt(total) + " subtrees) " + s.toFixed(1) + " s");
      }
    },
  });
  const buildSeconds = (performance.now() - t1) / 1000;
  log("built in " + buildSeconds.toFixed(1) + " s (" + fmt(Math.round(leaves / buildSeconds)) + " leaves/s MEASURED this run)");
  log("public key (" + key.publicKey.length + " B) = root | public parameter: " + toHex(key.publicKey));
  if (values.cache) {
    writeFileSync(values.cache, cacheToBytes(key));
    log("cache written to " + values.cache + " (holds no secret)");
  }

  // Sign and verify at the first leaf, around the first subtree boundary, the middle and the end, the top leaf included.
  const boundary = (Math.floor(first / 1024) + 1) * 1024;
  const picks = new Set([first, first + 1, boundary - 1, boundary, Math.floor((first + last) / 2), last - 1, last]);
  const leavesToSign = [...picks].filter((l) => l >= first && l <= last).sort((a, b) => a - b);
  const signed: DemoReport["signed"] = [];
  let lastSig: Uint8Array | undefined;
  let lastMsg: Uint8Array | undefined;
  let lastLeaf = first;
  for (const leaf of leavesToSign) {
    const m = message40("pq-demo leanxmss160 leaf " + leaf);
    const ts = performance.now();
    const sig = sign(key, m, leaf);
    const tv = performance.now();
    const ok = verify(key.publicKey, m, sig) && sig.length === SIG_SIZE;
    const te = performance.now();
    signed.push({ leaf, signMs: tv - ts, verifyMs: te - tv, ok });
    log("leaf " + fmt(leaf) + ": signature " + fmt(sig.length) + " B, sign " + (tv - ts).toFixed(0) + " ms, verify " + (te - tv).toFixed(2) + " ms, " + (ok ? "verified" : "FAILED"));
    lastSig = sig;
    lastMsg = m;
    lastLeaf = leaf;
  }
  void lastLeaf;
  const tamperRejected: DemoReport["tamperRejected"] = [];
  if (lastSig && lastMsg) {
    const flip = (b: Uint8Array, at: number) => {
      const c = b.slice();
      c[at] = c[at]! ^ 1;
      return c;
    };
    const cases: [string, Uint8Array, Uint8Array, Uint8Array][] = [
      ["leaf index byte", key.publicKey, lastMsg, flip(lastSig, 0)],
      ["randomizer byte", key.publicKey, lastMsg, flip(lastSig, 4)],
      ["chain value byte", key.publicKey, lastMsg, flip(lastSig, 4 + N + 7)],
      ["path node byte", key.publicKey, lastMsg, flip(lastSig, SIG_SIZE - 1)],
      ["message byte", key.publicKey, flip(lastMsg, 0), lastSig],
      ["public key root byte", flip(key.publicKey, 0), lastMsg, lastSig],
      ["public parameter byte", flip(key.publicKey, N), lastMsg, lastSig],
    ];
    for (const [name, pk, m, s] of cases) {
      const rejected = !verify(pk, m, s);
      tamperRejected.push({ name, rejected });
      log("tamper (" + name + "): " + (rejected ? "rejected" : "ACCEPTED"));
    }
  }
  const ok = signed.every((s) => s.ok) && tamperRejected.every((t) => t.rejected);
  log(ok ? "OK: leanXMSS-160 signatures verified, tampered inputs rejected" : "FAILED: a check did not pass");
  log("Lifetime: 2^32 leaves. At 3 signatures a round and 2 s rounds that is about 90.8 years (ARITHMETIC). Not a post-quantum compliance claim; the 160-bit parameters are a draft upstream (leanVM #1182).");
  return { first, last, publicKey: toHex(key.publicKey), buildSeconds, signed, tamperRejected, ok };
}

if (import.meta.main) {
  runDemo(process.argv.slice(2)).then(
    (r) => process.exit(r.ok ? 0 : 1),
    (e: unknown) => {
      console.error(e instanceof Error ? e.message : e);
      process.exit(2);
    },
  );
}
