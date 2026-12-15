// IndexedDB store of the full-build checkpoint (see lxfull.ts). One database, one checkpoint: the meta record
// and the chunks of nodes. Chunks are keyed by the index of their first subtree.
import type { CheckpointMeta, ChunkStore } from "./lxfull.ts";

const DB = "pq-demo-leanxmss160";
const META = "meta";
const CHUNKS = "chunks";
const KEY = "full";

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => {
      req.result.createObjectStore(META);
      req.result.createObjectStore(CHUNKS);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB is not available"));
  });
}

const done = <T>(req: IDBRequest<T>): Promise<T> =>
  new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB request failed"));
  });

const finished = (tx: IDBTransaction): Promise<void> =>
  new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("IndexedDB transaction failed"));
    tx.onabort = () => reject(tx.error ?? new Error("IndexedDB transaction aborted"));
  });

export function indexedDbStore(): ChunkStore {
  let db: Promise<IDBDatabase> | undefined;
  const get = () => (db ??= open());
  return {
    async getMeta() {
      const d = await get();
      return (await done(d.transaction(META).objectStore(META).get(KEY))) as CheckpointMeta | undefined;
    },
    async setMeta(meta) {
      const d = await get();
      const tx = d.transaction(META, "readwrite");
      tx.objectStore(META).put(meta, KEY);
      await finished(tx);
    },
    async putChunk(start, nodes) {
      const d = await get();
      const tx = d.transaction(CHUNKS, "readwrite");
      tx.objectStore(CHUNKS).put(nodes, start);
      await finished(tx);
    },
    async readChunks() {
      const d = await get();
      const store = d.transaction(CHUNKS).objectStore(CHUNKS);
      const [keys, values] = await Promise.all([done(store.getAllKeys()), done(store.getAll())]);
      return keys.map((k, i) => ({ start: Number(k), nodes: values[i] as Uint8Array })).sort((a, b) => a.start - b.start);
    },
    async clear() {
      const d = await get();
      const tx = d.transaction([META, CHUNKS], "readwrite");
      tx.objectStore(META).clear();
      tx.objectStore(CHUNKS).clear();
      await finished(tx);
    },
  };
}
