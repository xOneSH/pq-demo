import assert from "node:assert/strict";
import { availableParallelism } from "node:os";
import { test } from "node:test";
import { N } from "../src/leanxmss160.ts";
import { defaultThreads, runDemo } from "../src/leanxmss160-demo.ts";
import { LX_FULL, LX_SEED, MAX_LEAF, createLxHandler, handleLxTask, lxMessage, lxRange, verify, type LxTask } from "../web/lx.ts";
import { CheckpointWriter, loadCheckpoint, memoryStore, seedTag } from "../web/lxfull.ts";
import { BuildPaused, buildControl, defaultChunk, runBuild, type PoolWorker } from "../web/lxpool.ts";

/** In-process stand-ins for Web Workers: each task is answered on a later turn, by the page's own task handler. */
function fakePool(silent = false) {
  const made: PoolWorker[] = [];
  let terminated = 0;
  const spawn = (): PoolWorker => {
    let dead = false;
    const w: PoolWorker = {
      onmessage: null,
      onerror: null,
      postMessage(task: LxTask) {
        if (silent) return;
        setTimeout(() => {
          if (!dead) w.onmessage?.({ data: handleLxTask(task) });
        }, 0);
      },
      terminate() {
        dead = true;
        terminated++;
      },
    };
    made.push(w);
    return w;
  };
  return { spawn, made, terminated: () => terminated };
}

const single = (first: number, last: number, subtrees: number) => {
  const r = handleLxTask({ kind: "top", first, last, from: 0, count: subtrees });
  if (r.kind !== "nodes") throw new Error("kind");
  return r.nodes;
};

test("pool: any thread count and chunk size builds the same nodes as one task", async () => {
  const r = lxRange(12, true); // 4 subtrees at the top of the tree
  const expected = single(r.first, r.last, r.subtrees);
  for (const [threads, chunk] of [[1, 1], [2, 1], [3, 2], [4, 5], [8, undefined]] as const) {
    const pool = fakePool();
    const seen: number[] = [];
    const built = await runBuild({ first: r.first, last: r.last, threads, chunk, spawn: pool.spawn, onProgress: (done) => seen.push(done) });
    assert.deepEqual(built.cached, expected, threads + " threads, chunk " + chunk);
    assert.equal(pool.made.length, Math.min(threads, r.subtrees), "workers spawned");
    assert.equal(pool.terminated(), pool.made.length, "workers stopped");
    assert.equal(seen[seen.length - 1], r.subtrees);
    assert.deepEqual(seen, [...seen].sort((a, b) => a - b), "progress never goes back");
  }
});

test("pool: the fresh nodes reported add up to the whole build, in order", async () => {
  const r = lxRange(12, false);
  const expected = single(r.first, r.last, r.subtrees);
  const pool = fakePool();
  const parts: Uint8Array[] = [];
  await runBuild({ first: r.first, last: r.last, threads: 3, chunk: 1, spawn: pool.spawn, onProgress: (_d, _t, fresh) => parts.push(fresh) });
  assert.deepEqual(Uint8Array.from(parts.flatMap((p) => [...p])), expected);
});

test("pool: the chunk size keeps a pause cheap and every worker busy", () => {
  assert.equal(defaultChunk(4_194_304, 8), 2);
  assert.equal(defaultChunk(4, 4), 1);
  assert.equal(defaultChunk(10, 2), 2);
});

test("pool: a full-range plan spawns one worker per allowed core and pauses at once", async () => {
  const pool = fakePool(true); // workers that never answer: the pause must still stop all of them
  const control = buildControl();
  const cores = 8;
  const run = runBuild({ first: LX_FULL.first, last: LX_FULL.last, threads: cores, spawn: pool.spawn, control });
  setTimeout(() => control.pause(), 1);
  await assert.rejects(run, (e) => e instanceof BuildPaused && e.done === 0);
  assert.equal(pool.made.length, cores);
  assert.equal(pool.terminated(), cores);
  assert.equal(LX_FULL.subtrees, 2 ** 22);
});

test("pool: refuses nodes that do not fit the range and reports missing workers", async () => {
  const r = lxRange(10, false);
  await assert.rejects(runBuild({ first: r.first, last: r.last, threads: 1, spawn: () => undefined, resume: new Uint8Array(2 * N) }), /do not fit/);
  await assert.rejects(runBuild({ first: r.first, last: r.last, threads: 1, spawn: () => undefined }), /not available/);
});

test("checkpoint: pause, save in chunks, load, resume: same nodes as an uninterrupted build", async () => {
  const r = lxRange(14, false); // 16 subtrees
  const expected = single(r.first, r.last, r.subtrees);
  const store = memoryStore();
  const writer = new CheckpointWriter(store, 0, 3);
  await writer.begin(LX_SEED, r.first, r.last);
  const pool = fakePool();
  const control = buildControl();
  await assert.rejects(
    runBuild({
      first: r.first,
      last: r.last,
      threads: 2,
      chunk: 1,
      spawn: pool.spawn,
      control,
      onProgress: (done, _t, fresh) => {
        writer.add(fresh);
        if (done >= 6) control.pause();
      },
    }),
    BuildPaused,
  );
  await writer.flush();
  const saved = await loadCheckpoint(store, LX_SEED, r.first, r.last);
  assert.ok(saved.count >= 6 && saved.count < 16, "saved " + saved.count);
  assert.deepEqual(saved.nodes, expected.subarray(0, saved.count * N));
  // resume from the stored nodes
  const writer2 = new CheckpointWriter(store, saved.count, 3);
  let first = true;
  const built = await runBuild({
    first: r.first,
    last: r.last,
    threads: 3,
    chunk: 2,
    spawn: fakePool().spawn,
    resume: saved.nodes,
    onProgress: (done, _t, fresh) => {
      if (first) assert.ok(done > saved.count, "resume continues from the saved count");
      first = false;
      writer2.add(fresh);
    },
  });
  await writer2.flush();
  assert.deepEqual(built.cached, expected);
  const all = await loadCheckpoint(store, LX_SEED, r.first, r.last);
  assert.equal(all.count, 16);
  assert.deepEqual(all.nodes, expected);
});

test("checkpoint: refuses another seed, another range, a gap, a cut chunk, too many nodes and a wrong last node", async () => {
  const r = lxRange(12, false);
  const expected = single(r.first, r.last, r.subtrees);
  const fill = async (meta: { seedTag: string; first: number; last: number }, chunks: [number, Uint8Array][]) => {
    const s = memoryStore();
    await s.setMeta(meta);
    for (const [at, nodes] of chunks) await s.putChunk(at, nodes);
    return s;
  };
  const mine = { seedTag: seedTag(LX_SEED), first: r.first, last: r.last };
  // a good one loads
  assert.equal((await loadCheckpoint(await fill(mine, [[0, expected.subarray(0, 2 * N)]]), LX_SEED, r.first, r.last)).count, 2);
  // nothing stored: empty, not an error
  assert.equal((await loadCheckpoint(memoryStore(), LX_SEED, r.first, r.last)).count, 0);
  // another seed
  await assert.rejects(loadCheckpoint(await fill({ ...mine, seedTag: seedTag(new Uint8Array(32).fill(1)) }, [[0, expected.subarray(0, N)]]), LX_SEED, r.first, r.last), /another seed or range/);
  // another range
  await assert.rejects(loadCheckpoint(await fill({ ...mine, last: r.last + 1024 }, [[0, expected.subarray(0, N)]]), LX_SEED, r.first, r.last), /another seed or range/);
  await assert.rejects(loadCheckpoint(await fill(mine, [[0, expected.subarray(0, N)]]), LX_SEED, 1024, r.last), /another seed or range/);
  // a gap
  await assert.rejects(loadCheckpoint(await fill(mine, [[0, expected.subarray(0, N)], [2, expected.subarray(2 * N, 3 * N)]]), LX_SEED, r.first, r.last), /gap/);
  // a cut chunk
  await assert.rejects(loadCheckpoint(await fill(mine, [[0, expected.subarray(0, N + 7)]]), LX_SEED, r.first, r.last), /cut chunk/);
  // more nodes than the range
  await assert.rejects(loadCheckpoint(await fill(mine, [[0, new Uint8Array(5 * N)]]), LX_SEED, r.first, r.last), /more nodes/);
  // the last stored node is not the seed's: caught by re-verifying it
  const bad = expected.slice(0, 3 * N);
  bad[2 * N + 4] = (bad[2 * N + 4] ?? 0) ^ 1;
  await assert.rejects(loadCheckpoint(await fill(mine, [[0, bad]]), LX_SEED, r.first, r.last), /last node differs/);
  // a bad node that is not the last one is not rechecked: the first nodes are trusted as the CLI does
  const earlier = expected.slice(0, 3 * N);
  earlier[1] = (earlier[1] ?? 0) ^ 1;
  assert.equal((await loadCheckpoint(await fill(mine, [[0, earlier]]), LX_SEED, r.first, r.last)).count, 3);
});

test("worker handler keeps a loaded key: sign at the first and the top leaf, verify, same bytes as the one-shot sign", () => {
  const r = lxRange(10, true);
  const nodes = single(r.first, r.last, r.subtrees);
  const handle = createLxHandler();
  assert.throws(() => handle({ kind: "signLoaded", message: lxMessage("x"), leaf: 0 }), /no key is loaded/);
  const loaded = handle({ kind: "load", first: r.first, last: r.last, cached: nodes });
  assert.equal(loaded.kind, "loaded");
  const message = lxMessage("full key demo");
  const a = handle({ kind: "signLoaded", message, leaf: MAX_LEAF });
  const b = handleLxTask({ kind: "sign", first: r.first, last: r.last, cached: nodes, message, leaf: MAX_LEAF });
  if (a.kind !== "signed" || b.kind !== "signed") throw new Error("kind");
  assert.deepEqual(a.signature, b.signature);
  assert.equal(verify(a.publicKey, message, a.signature), true);
  assert.throws(() => handleLxTask({ kind: "load", first: 0, last: 1, cached: nodes }), /handler with state/);
});

test("CLI: --threads defaults to all the cores and the run prints the thread count", async () => {
  assert.equal(defaultThreads(), availableParallelism());
  assert.ok(defaultThreads() >= 1);
  const lines: string[] = [];
  const report = await runDemo(["--log2", "10"], (l) => lines.push(l));
  assert.equal(report.ok, true);
  assert.ok(lines.some((l) => l === "threads: " + defaultThreads() + " (default: all " + defaultThreads() + " cores; --threads N lowers it)"), lines.filter((l) => l.startsWith("threads")).join("|"));
  const lowered: string[] = [];
  await runDemo(["--log2", "10", "--threads", "2"], (l) => lowered.push(l));
  assert.ok(lowered.includes("threads: 2 (--threads)"));
  await assert.rejects(runDemo(["--log2", "10", "--threads", "0"], () => {}), /--threads/);
});
