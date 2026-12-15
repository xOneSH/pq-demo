// Web Worker of the leanXMSS-160 panel: hashing and signing run off the page thread.
import { handleLxTask, type LxReply, type LxTask } from "./lx.ts";

const scope = self as unknown as { onmessage: ((e: { data: LxTask }) => void) | null; postMessage(m: LxReply, transfer?: Transferable[]): void };
scope.onmessage = (e) => {
  const reply = handleLxTask(e.data, () => performance.now());
  scope.postMessage(reply, reply.kind === "nodes" ? [reply.nodes.buffer] : [reply.signature.buffer]);
};
