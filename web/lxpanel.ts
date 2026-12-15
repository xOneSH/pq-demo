// leanXMSS-160 panel controller: builds a pruned range of the 2^32-leaf tree in Web Workers, signs, verifies, tampers.
import { bytesToHex } from "viem";
import { LX_TAMPER_PARTS, handleLxTask, lxDefaultLeaf, lxMessage, lxPublicKey, lxRange, lxTamper, type LxRange, type LxReply, type LxTamperPart, type LxTask } from "./lx.ts";
import { N, verify } from "./lx.ts";

const $ = <T extends HTMLElement>(id: string): T => {
  const e = document.getElementById(id);
  if (!e) throw new Error("missing element #" + id);
  return e as T;
};
const fmt = (n: number | bigint): string => n.toLocaleString("en-US");
const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 20));

interface State {
  range: LxRange;
  cached: Uint8Array;
  publicKey: Uint8Array;
  buildMs: number;
  threads: number;
  inline: boolean;
  message?: Uint8Array;
  text?: string;
  leaf?: number;
  signature?: Uint8Array;
  signMs?: number;
}
let state: State | undefined;
let busy = false;

function row(dl: HTMLElement, k: string, v: string, cls?: string): void {
  const dd = document.createElement("dd");
  dd.textContent = v;
  if (cls) dd.className = cls;
  const dt = document.createElement("dt");
  dt.textContent = k;
  dl.append(dt, dd);
}

function spawn(): Worker | undefined {
  try {
    return new Worker(new URL("lxworker.js", document.baseURI));
  } catch {
    return undefined;
  }
}

/** Hashes the 2^10-leaf subtrees of the range on up to 4 workers. Falls back to this thread, in small steps, when workers are unavailable. */
async function buildNodes(r: LxRange, onProgress: (done: number, total: number) => void): Promise<{ cached: Uint8Array; threads: number; inline: boolean }> {
  const cached = new Uint8Array(r.subtrees * N);
  const want = Math.max(1, Math.min(4, navigator.hardwareConcurrency || 2, r.subtrees));
  const workers: Worker[] = [];
  for (let i = 0; i < want; i++) {
    const w = spawn();
    if (!w) break;
    workers.push(w);
  }
  if (workers.length === want) {
    const chunk = Math.max(1, Math.ceil(r.subtrees / (want * 4)));
    let next = 0;
    let done = 0;
    try {
      await Promise.all(
        workers.map(
          (w) =>
            new Promise<void>((resolve, reject) => {
              const go = () => {
                if (next >= r.subtrees) return resolve();
                const count = Math.min(chunk, r.subtrees - next);
                const task: LxTask = { kind: "top", first: r.first, last: r.last, from: next, count };
                next += count;
                w.postMessage(task);
              };
              w.onmessage = (e: MessageEvent<LxReply>) => {
                if (e.data.kind !== "nodes") return;
                cached.set(e.data.nodes, e.data.from * N);
                done += e.data.nodes.length / N;
                onProgress(done, r.subtrees);
                go();
              };
              w.onerror = () => reject(new Error("worker failed"));
              go();
            }),
        ),
      );
      return { cached, threads: want, inline: false };
    } catch {
      // fall through to the inline path
    } finally {
      workers.forEach((w) => w.terminate());
    }
  } else {
    workers.forEach((w) => w.terminate());
  }
  for (let k = 0; k < r.subtrees; k++) {
    const reply = handleLxTask({ kind: "top", first: r.first, last: r.last, from: k, count: 1 });
    if (reply.kind === "nodes") cached.set(reply.nodes, k * N);
    onProgress(k + 1, r.subtrees);
    await tick();
  }
  return { cached, threads: 1, inline: true };
}

function signTask(task: LxTask): Promise<LxReply> {
  const w = spawn();
  if (!w) return tick().then(() => handleLxTask(task, () => performance.now()));
  return new Promise<LxReply>((resolve) => {
    w.onmessage = (e: MessageEvent<LxReply>) => {
      w.terminate();
      resolve(e.data);
    };
    w.onerror = () => {
      w.terminate();
      resolve(handleLxTask(task, () => performance.now()));
    };
    w.postMessage(task);
  });
}

const status = (t: string) => ($("lx-status").textContent = t);
const showError = (t: string) => {
  const e = $("lx-error");
  e.textContent = t;
  e.hidden = !t;
};

function selection(): { log2: number; top: boolean; range: LxRange } {
  const log2 = Number($<HTMLSelectElement>("lx-size").value);
  const top = $<HTMLInputElement>("lx-top").checked;
  return { log2, top, range: lxRange(log2, top) };
}

function refreshButtons(): void {
  const built = !!state;
  const signed = !!state?.signature;
  $<HTMLButtonElement>("lx-build").disabled = busy;
  $<HTMLButtonElement>("lx-sign").disabled = busy || !built;
  $<HTMLButtonElement>("lx-verify").disabled = busy || !signed;
  $<HTMLButtonElement>("lx-tamper").disabled = busy || !signed;
  $<HTMLSelectElement>("lx-part").disabled = busy || !signed;
}

function render(): void {
  const out = $("lx-out");
  out.replaceChildren();
  if (!state) return;
  const s = state;
  row(out, "Range", "leaves " + fmt(s.range.first) + " to " + fmt(s.range.last) + " (" + fmt(s.range.last - s.range.first + 1) + " leaves) of the 2^32 = 4,294,967,296 index space. Pruned key: not the specification's full key.");
  row(out, "Key build", (s.buildMs / 1000).toFixed(2) + " s on " + s.threads + (s.threads === 1 ? " thread" : " threads") + (s.inline ? " (workers unavailable, this thread)" : "") + ", " + fmt(Math.round((s.range.last - s.range.first + 1) / (s.buildMs / 1000))) + " leaves/s");
  row(out, "Public key", fmt(s.publicKey.length) + " bytes, root then public parameter: " + bytesToHex(s.publicKey).slice(2));
  if (s.signature && s.message && s.leaf !== undefined) {
    row(out, "Message", JSON.stringify(s.text) + " mapped to 40 bytes (demo mapping): " + bytesToHex(s.message).slice(2, 34) + "...");
    row(out, "Signature", fmt(s.signature.length) + " bytes at leaf " + fmt(s.leaf) + ", signed in " + (s.signMs ?? 0).toFixed(0) + " ms");
    const reps = 20;
    const t0 = performance.now();
    let ok = true;
    for (let i = 0; i < reps; i++) ok = verify(s.publicKey, s.message, s.signature) && ok;
    row(out, "Verify", (ok ? "valid" : "INVALID") + ", " + ((performance.now() - t0) / reps).toFixed(2) + " ms per verification (mean of " + reps + ")", ok ? "ok" : "bad");
  }
}

async function onBuild(): Promise<void> {
  if (busy) return;
  busy = true;
  showError("");
  state = undefined;
  render();
  refreshButtons();
  try {
    const { top, range } = selection();
    status("Hashing " + fmt(range.last - range.first + 1) + " one-time keys in " + fmt(range.subtrees) + " subtrees (about " + (range.subtrees * 0.4).toFixed(1) + " s of work)...");
    await tick();
    const t0 = performance.now();
    const built = await buildNodes(range, (d, t) => status("Building key: " + d + " of " + t + " subtrees done"));
    const publicKey = lxPublicKey(range.first, range.last, built.cached);
    state = { range, cached: built.cached, publicKey, buildMs: performance.now() - t0, threads: built.threads, inline: built.inline };
    $<HTMLInputElement>("lx-leaf").value = String(lxDefaultLeaf(range, top));
    status("Key ready. Enter a message and sign.");
  } catch (e) {
    showError(e instanceof Error ? e.message : String(e));
    status("Stopped.");
  } finally {
    busy = false;
    render();
    refreshButtons();
  }
}

async function onSign(): Promise<void> {
  if (busy || !state) return;
  busy = true;
  showError("");
  refreshButtons();
  try {
    const leaf = Number($<HTMLInputElement>("lx-leaf").value.trim().replace(/,/g, ""));
    if (!Number.isInteger(leaf) || leaf < state.range.first || leaf > state.range.last) {
      throw new Error("Enter a whole leaf index from " + fmt(state.range.first) + " to " + fmt(state.range.last) + ".");
    }
    const text = $<HTMLInputElement>("lx-msg").value;
    const message = lxMessage(text);
    status("Signing at leaf " + fmt(leaf) + "...");
    const reply = await signTask({ kind: "sign", first: state.range.first, last: state.range.last, cached: state.cached, message, leaf });
    if (reply.kind !== "signed") throw new Error("unexpected worker reply");
    state = { ...state, message, text, leaf, signature: reply.signature, signMs: reply.ms };
    status("Signed and verified. Try the tamper test.");
    $("lx-verdict").textContent = "";
  } catch (e) {
    showError(e instanceof Error ? e.message : String(e));
    status("Stopped.");
  } finally {
    busy = false;
    render();
    refreshButtons();
  }
}

function onVerify(): void {
  if (!state?.signature || !state.message) return;
  const ok = verify(state.publicKey, state.message, state.signature);
  const v = $("lx-verdict");
  v.className = ok ? "ok" : "bad";
  v.textContent = ok ? "Original signature: valid." : "Original signature: INVALID.";
}

function onTamper(): void {
  if (!state?.signature || !state.message) return;
  const part = $<HTMLSelectElement>("lx-part").value as LxTamperPart;
  const r = lxTamper(part, state.publicKey, state.message, state.signature);
  const v = $("lx-verdict");
  v.className = r.accepted ? "bad" : "ok";
  v.textContent = "One bit flipped in the " + r.where + " (" + part + ", byte " + r.changedByte + "): " + (r.accepted ? "ACCEPTED (this should not happen)" : "rejected") + ".";
}

function dirtyKey(): void {
  if (busy) return;
  state = undefined;
  $("lx-verdict").textContent = "";
  const { top, range } = selection();
  $<HTMLInputElement>("lx-leaf").value = String(lxDefaultLeaf(range, top));
  status("Pick a size and build the key.");
  render();
  refreshButtons();
}

function dirtySignature(): void {
  if (busy || !state?.signature) return;
  state = { ...state, signature: undefined, message: undefined, text: undefined, leaf: undefined, signMs: undefined };
  $("lx-verdict").textContent = "";
  status("Message or leaf changed. Sign again.");
  render();
  refreshButtons();
}

export function initLxPanel(): void {
  if (!document.getElementById("leanxmss")) return;
  const part = $<HTMLSelectElement>("lx-part");
  for (const p of LX_TAMPER_PARTS) {
    const o = document.createElement("option");
    o.value = p;
    o.textContent = p;
    part.append(o);
  }
  $("lx-build").addEventListener("click", () => void onBuild());
  $("lx-sign").addEventListener("click", () => void onSign());
  $("lx-verify").addEventListener("click", onVerify);
  $("lx-tamper").addEventListener("click", onTamper);
  $("lx-size").addEventListener("change", dirtyKey);
  $("lx-top").addEventListener("change", dirtyKey);
  $("lx-msg").addEventListener("input", dirtySignature);
  $("lx-leaf").addEventListener("input", dirtySignature);
  dirtyKey();
}
