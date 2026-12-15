// Worker thread of the parallel leanXMSS-160 builder: hashes the 2^10-leaf subtrees it is given.
import { parentPort, workerData } from "node:worker_threads";
import { N, above, keyValues, subtreeTop } from "./leanxmss160.ts";

const { seed, first, last } = workerData as { seed: Uint8Array; first: number; last: number };
const { pp } = keyValues(seed, first, last);
const j0 = above(first, 10);

parentPort!.on("message", (task: { from: number; count: number } | "exit") => {
  if (task === "exit") process.exit(0);
  const nodes = new Uint8Array(task.count * N);
  for (let k = 0; k < task.count; k++) nodes.set(subtreeTop(pp, seed, first, last, ((j0 + task.from + k) * 1024) >>> 0), k * N);
  parentPort!.postMessage({ from: task.from, nodes }, [nodes.buffer]);
});
parentPort!.postMessage("ready");
