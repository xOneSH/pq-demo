// Worker pool of the leanXMSS-160 panel: hashes the 2^10-leaf subtrees of a range on N workers, in order of
// completion, and reports the contiguous finished prefix so that a checkpoint can be written as it grows.
// No DOM: the page passes real Web Workers, the tests pass in-process stand-ins.
import { N } from "../src/leanxmss160.ts";
import type { LxReply, LxTask } from "./lx.ts";

export interface PoolWorker {
  postMessage(task: LxTask): void;
  onmessage: ((e: { data: LxReply }) => void) | null;
  onerror: ((e: unknown) => void) | null;
  terminate(): void;
}

export class BuildPaused extends Error {
  readonly done: number;
  constructor(done: number) {
    super("build paused after " + done + " subtrees");
    this.done = done;
  }
}

export interface BuildControl {
  /** Stops the workers now. runBuild then rejects with BuildPaused; the nodes already reported are kept by the caller. */
  pause(): void;
}
export const buildControl = (): BuildControl & { hook?: () => void } => {
  const c: BuildControl & { hook?: () => void } = {
    pause() {
      c.hook?.();
    },
  };
  return c;
};

export interface BuildPlan {
  first: number;
  last: number;
  threads: number;
  /** subtrees per task */
  chunk?: number;
  /** the nodes of the cached level already built, in order */
  resume?: Uint8Array;
  spawn: () => PoolWorker | undefined;
  /** the contiguous subtrees done, the total, and the nodes that are new since the last call */
  onProgress?: (done: number, total: number, fresh: Uint8Array) => void;
  control?: BuildControl & { hook?: () => void };
}

/** The chunk size that keeps every worker busy and a pause cheap: up to 8 subtrees (about 3 s of work) for a big range. */
export const defaultChunk = (remaining: number, threads: number): number => Math.max(1, Math.min(2, Math.ceil(remaining / (threads * 4))));

export async function runBuild(plan: BuildPlan): Promise<{ cached: Uint8Array; threads: number }> {
  const total = (plan.last >>> 10) - (plan.first >>> 10) + 1;
  const cached = new Uint8Array(total * N);
  const flags = new Uint8Array(total);
  const resumed = plan.resume ? plan.resume.length / N : 0;
  if (!Number.isInteger(resumed) || resumed > total) throw new Error("the resume nodes do not fit the range");
  if (plan.resume) cached.set(plan.resume, 0);
  flags.fill(1, 0, resumed);
  let prefix = resumed;
  let reported = resumed;
  const report = () => {
    const fresh = cached.slice(reported * N, prefix * N);
    reported = prefix;
    plan.onProgress?.(prefix, total, fresh);
  };
  if (prefix === total) return { cached, threads: 0 };
  const remaining = total - resumed;
  const threads = Math.max(1, Math.min(plan.threads, remaining));
  const chunk = plan.chunk ?? defaultChunk(remaining, threads);
  let next = resumed;
  const workers: PoolWorker[] = [];
  const stop = () => workers.forEach((w) => w.terminate());
  try {
    await new Promise<void>((resolve, reject) => {
      if (plan.control) plan.control.hook = () => reject(new BuildPaused(prefix));
      let finished = 0;
      for (let t = 0; t < threads; t++) {
        const w = plan.spawn();
        if (!w) return reject(new Error("workers are not available"));
        workers.push(w);
      }
      const assign = (w: PoolWorker) => {
        if (next >= total) return;
        const count = Math.min(chunk, total - next);
        w.postMessage({ kind: "top", first: plan.first, last: plan.last, from: next, count });
        next += count;
      };
      for (const w of workers) {
        w.onerror = () => reject(new Error("a worker failed"));
        w.onmessage = (e) => {
          if (e.data.kind !== "nodes") return;
          const count = e.data.nodes.length / N;
          cached.set(e.data.nodes, e.data.from * N);
          flags.fill(1, e.data.from, e.data.from + count);
          finished += count;
          while (prefix < total && flags[prefix]) prefix++;
          report();
          if (finished === remaining) return resolve();
          assign(w);
        };
        assign(w);
      }
    });
  } finally {
    stop();
    if (plan.control) plan.control.hook = undefined;
  }
  return { cached, threads };
}

