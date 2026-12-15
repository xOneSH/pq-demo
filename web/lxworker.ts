// Web Worker of the leanXMSS-160 panel: hashing and signing run off the page thread.
import { createLxHandler, type LxReply, type LxTask } from "./lx.ts";

const scope = self as unknown as { onmessage: ((e: { data: LxTask }) => void) | null; postMessage(m: LxReply, transfer?: Transferable[]): void };
const handle = createLxHandler(() => performance.now());
scope.onmessage = (e) => {
  const reply = handle(e.data);
  scope.postMessage(reply, reply.kind === "nodes" ? [reply.nodes.buffer] : reply.kind === "signed" ? [reply.signature.buffer] : []);
};
