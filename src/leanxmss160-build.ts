// Parallel, resumable builder of a leanXMSS-160 key: the 2^10-leaf subtrees are hashed on worker threads and
// the nodes of the cached level are appended to a checkpoint file, in order, as they complete. The key is
// byte-identical to leanxmss160.ts buildKey (and to the pinned Rust crate).
import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { Worker } from "node:worker_threads";
import {
  CACHED_LEVEL,
  N,
  above,
  cachedCount,
  keyOverCached,
  keyValues,
  subtreeTop,
  type LeanXmss160Key,
} from "./leanxmss160.ts";

export interface BuildOptions {
  /** Worker threads. 1 or less builds in this thread. */
  threads: number;
  /** The nodes of the cached level already built, in order (a checkpoint's nodes). */
  resume?: Uint8Array;
  /** Called with the contiguous nodes done so far, the total, and the nodes that are new since the last call. Return false to stop. */
  onProgress?: (done: number, total: number, fresh: Uint8Array) => boolean | void;
}

export class BuildStopped extends Error {
  readonly done: number;
  constructor(done: number) {
    super("build stopped after " + done + " subtrees");
    this.done = done;
  }
}

const workerFile = import.meta.url.endsWith(".ts") ? "./leanxmss160-worker.ts" : "./leanxmss160-worker.js";

/** Builds the key over first..=last on worker threads. */
export async function buildKeyParallel(seed: Uint8Array, first: number, last: number, opts: BuildOptions): Promise<LeanXmss160Key> {
  const total = cachedCount(first, last);
  const cached = new Uint8Array(total * N);
  const doneFlags = new Uint8Array(total);
  let prefix = 0;
  const resumed = opts.resume ? opts.resume.length / N : 0;
  if (!Number.isInteger(resumed) || resumed > total) throw new Error("the resume nodes do not fit the range");
  if (opts.resume) cached.set(opts.resume, 0);
  doneFlags.fill(1, 0, resumed);
  prefix = resumed;
  let reported = resumed;
  const report = (): boolean => {
    const fresh = cached.slice(reported * N, prefix * N);
    reported = prefix;
    return opts.onProgress?.(prefix, total, fresh) !== false;
  };
  if (!report() && prefix < total) throw new BuildStopped(prefix);
  if (prefix === total) return keyOverCached(seed, first, last, cached);

  const remaining = total - resumed;
  const threads = Math.max(1, Math.min(opts.threads, remaining));
  const chunk = Math.max(1, Math.min(16, Math.ceil(remaining / (threads * 16))));
  let next = resumed;

  if (opts.threads <= 1) {
    const { pp } = keyValues(seed, first, last);
    const j0 = above(first, CACHED_LEVEL);
    while (next < total) {
      const count = Math.min(chunk, total - next);
      for (let k = 0; k < count; k++) cached.set(subtreeTop(pp, seed, first, last, ((j0 + next + k) * 1024) >>> 0), (next + k) * N);
      for (let k = 0; k < count; k++) doneFlags[next + k] = 1;
      next += count;
      while (prefix < total && doneFlags[prefix]) prefix++;
      if (!report() && prefix < total) throw new BuildStopped(prefix);
    }
    return keyOverCached(seed, first, last, cached);
  }

  const workers: Worker[] = [];
  const stop = () => workers.forEach((w) => void w.terminate());
  try {
    await new Promise<void>((resolve, reject) => {
      const assign = (w: Worker) => {
        if (next >= total) return;
        const count = Math.min(chunk, total - next);
        w.postMessage({ from: next, count });
        next += count;
      };
      let finished = 0;
      for (let t = 0; t < threads; t++) {
        const w = new Worker(new URL(workerFile, import.meta.url), { workerData: { seed, first, last } });
        workers.push(w);
        w.on("error", reject);
        w.on("message", (msg: "ready" | { from: number; nodes: Uint8Array }) => {
          if (msg === "ready") return assign(w);
          const count = msg.nodes.length / N;
          cached.set(msg.nodes, msg.from * N);
          for (let k = 0; k < count; k++) doneFlags[msg.from + k] = 1;
          finished += count;
          while (prefix < total && doneFlags[prefix]) prefix++;
          if (!report() && prefix < total) return reject(new BuildStopped(prefix));
          if (finished === remaining) return resolve();
          assign(w);
        });
      }
    });
  } finally {
    stop();
  }
  return keyOverCached(seed, first, last, cached);
}

/** Checkpoint file: first (LE u32) | last (LE u32) | nodes of the cached level in order. Holds no secret. */
export function openCheckpoint(path: string, seed: Uint8Array, first: number, last: number): Uint8Array {
  const total = cachedCount(first, last);
  if (!existsSync(path)) {
    const header = new Uint8Array(8);
    new DataView(header.buffer).setUint32(0, first, true);
    new DataView(header.buffer).setUint32(4, last, true);
    writeFileSync(path, header);
    return new Uint8Array(0);
  }
  const bytes = readFileSync(path);
  if (bytes.length < 8) throw new Error("checkpoint " + path + " is shorter than its header");
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (dv.getUint32(0, true) !== first || dv.getUint32(4, true) !== last) throw new Error("checkpoint " + path + " is for another leaf range");
  const body = bytes.length - 8;
  if (body % N !== 0) throw new Error("checkpoint " + path + " ends inside a node (a stopped write); delete the partial last node or use another file");
  const count = body / N;
  if (count > total) throw new Error("checkpoint " + path + " has more nodes than the range");
  const nodes = new Uint8Array(bytes.buffer.slice(bytes.byteOffset + 8, bytes.byteOffset + bytes.length));
  if (count > 0) {
    // Recompute the last node from the seed: a checkpoint of another seed is refused here.
    const { pp } = keyValues(seed, first, last);
    const k = count - 1;
    const again = subtreeTop(pp, seed, first, last, ((above(first, CACHED_LEVEL) + k) * 1024) >>> 0);
    if (!again.every((b, i) => b === nodes[k * N + i])) throw new Error("checkpoint " + path + " does not match this seed and range (last node differs)");
  }
  return nodes;
}

export function appendCheckpoint(path: string, fresh: Uint8Array): void {
  if (fresh.length > 0) appendFileSync(path, fresh);
}
