// Checkpoint of the full 2^32-leaf build: the nodes of the cached level (20 bytes per 2^10-leaf subtree, 84 MB at the
// end) in order, kept in chunks in a store. The store is IndexedDB on the page (lxstore.ts) and memory in the tests.
// A checkpoint holds no secret. It belongs to one seed and one range; anything else is refused, and the last stored
// node is recomputed from the seed before a resume, as the command-line demo does.
import { keccak_256 } from "@noble/hashes/sha3.js";
import { N, above, keyValues, subtreeTop, toHex } from "../src/leanxmss160.ts";

export interface CheckpointMeta {
  /** first 8 bytes of Keccak-256 of the seed, hex: names the seed without holding it */
  seedTag: string;
  first: number;
  last: number;
}

export interface ChunkStore {
  getMeta(): Promise<CheckpointMeta | undefined>;
  setMeta(meta: CheckpointMeta): Promise<void>;
  putChunk(start: number, nodes: Uint8Array): Promise<void>;
  /** the chunks, in order of their first node */
  readChunks(): Promise<{ start: number; nodes: Uint8Array }[]>;
  clear(): Promise<void>;
}

export const seedTag = (seed: Uint8Array): string => toHex(keccak_256(seed).subarray(0, 8));

/** A store in memory: for the tests, and the contract the IndexedDB store follows. */
export function memoryStore(): ChunkStore {
  let meta: CheckpointMeta | undefined;
  let chunks = new Map<number, Uint8Array>();
  return {
    getMeta: async () => (meta ? { ...meta } : undefined),
    setMeta: async (m) => void (meta = { ...m }),
    putChunk: async (start, nodes) => void chunks.set(start, nodes.slice()),
    readChunks: async () => [...chunks.entries()].sort((a, b) => a[0] - b[0]).map(([start, nodes]) => ({ start, nodes: nodes.slice() })),
    clear: async () => {
      meta = undefined;
      chunks = new Map();
    },
  };
}

export interface LoadedCheckpoint {
  /** the contiguous nodes from the first subtree */
  nodes: Uint8Array;
  /** the number of subtrees: nodes.length / 20 */
  count: number;
}

/**
 * The stored nodes of this seed and range, or none. Throws when the checkpoint belongs to another seed or range, has a gap
 * or a cut chunk, has more nodes than the range, or when its last node is not the one the seed gives.
 */
export async function loadCheckpoint(store: ChunkStore, seed: Uint8Array, first: number, last: number): Promise<LoadedCheckpoint> {
  const meta = await store.getMeta();
  if (!meta) return { nodes: new Uint8Array(0), count: 0 };
  if (meta.seedTag !== seedTag(seed) || meta.first !== first || meta.last !== last) {
    throw new Error("the stored checkpoint belongs to another seed or range; discard it to start this build");
  }
  const total = above(last, 10) - above(first, 10) + 1;
  const chunks = await store.readChunks();
  let count = 0;
  for (const c of chunks) {
    if (c.nodes.length % N !== 0) throw new Error("the stored checkpoint has a cut chunk; discard it");
    if (c.start > count) throw new Error("the stored checkpoint has a gap before subtree " + c.start + "; discard it");
    // a chunk written again after an interrupted save may overlap what is stored: only the new tail counts
    count = Math.max(count, c.start + c.nodes.length / N);
  }
  if (count > total) throw new Error("the stored checkpoint has more nodes than the range; discard it");
  const nodes = new Uint8Array(count * N);
  for (const c of chunks) nodes.set(c.nodes, c.start * N);
  if (count > 0) {
    const { pp } = keyValues(seed, first, last);
    const k = count - 1;
    const again = subtreeTop(pp, seed, first, last, ((above(first, 10) + k) * 1024) >>> 0);
    for (let i = 0; i < N; i++) if (again[i] !== nodes[k * N + i]) throw new Error("the stored checkpoint does not match this seed and range (its last node differs); discard it");
  }
  return { nodes, count };
}

/** Writes new nodes in chunks of at least minNodes (or on flush), in order, one write at a time. */
export class CheckpointWriter {
  private pending: Uint8Array[] = [];
  private pendingNodes = 0;
  private next: number;
  private chain: Promise<void> = Promise.resolve();
  private readonly store: ChunkStore;
  private readonly minNodes: number;
  constructor(store: ChunkStore, startAt: number, minNodes = 256) {
    this.store = store;
    this.minNodes = minNodes;
    this.next = startAt;
  }

  /** The meta record must exist before the first chunk, so that a checkpoint is never anonymous. */
  async begin(seed: Uint8Array, first: number, last: number): Promise<void> {
    const meta = await this.store.getMeta();
    if (!meta) await this.store.setMeta({ seedTag: seedTag(seed), first, last });
  }

  add(fresh: Uint8Array): void {
    if (fresh.length === 0) return;
    this.pending.push(fresh);
    this.pendingNodes += fresh.length / N;
    if (this.pendingNodes >= this.minNodes) void this.flush();
  }

  /** Writes what is pending; resolves when every write so far is stored. */
  flush(): Promise<void> {
    if (this.pendingNodes > 0) {
      const all = new Uint8Array(this.pendingNodes * N);
      let at = 0;
      for (const p of this.pending) {
        all.set(p, at);
        at += p.length;
      }
      const start = this.next;
      this.next += this.pendingNodes;
      this.pending = [];
      this.pendingNodes = 0;
      this.chain = this.chain.then(() => this.store.putChunk(start, all));
    }
    return this.chain;
  }
}
