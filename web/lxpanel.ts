// leanXMSS-160 panel controller: builds a pruned range of the 2^32-leaf tree in Web Workers, signs, verifies, tampers.
// The "Full 2^32 key" mode hashes every leaf on all allowed cores, keeps a checkpoint in IndexedDB, and can pause and resume.
import { bytesToHex } from "viem";
import { LX_FULL, LX_SEED, LX_TAMPER_PARTS, MAX_LEAF, handleLxTask, lxDefaultLeaf, lxMessage, lxPublicKey, lxRange, lxTamper, type LxRange, type LxReply, type LxTamperPart, type LxTask } from "./lx.ts";
import { N, verify } from "./lx.ts";
import { CheckpointWriter, loadCheckpoint } from "./lxfull.ts";
import { BuildPaused, buildControl, runBuild, type PoolWorker } from "./lxpool.ts";
import { indexedDbStore } from "./lxstore.ts";

const $ = <T extends HTMLElement>(id: string): T => {
  const e = document.getElementById(id);
  if (!e) throw new Error("missing element #" + id);
  return e as T;
};
const fmt = (n: number | bigint): string => n.toLocaleString("en-US");
const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 20));
const cores = (): number => Math.max(1, navigator.hardwareConcurrency || 2);
const dur = (s: number): string =>
  !Number.isFinite(s) ? "unknown" : s < 120 ? s.toFixed(0) + " s" : s < 7200 ? (s / 60).toFixed(1) + " min" : s < 172800 ? (s / 3600).toFixed(1) + " h" : (s / 86400).toFixed(1) + " days";

interface State {
  range: LxRange;
  full: boolean;
  /** pruned keys: the cached nodes, sent with every sign task. Full keys live in the signer worker. */
  cached?: Uint8Array;
  signer?: Worker;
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
/** the full build is running: its pause button works */
let running: ReturnType<typeof buildControl> | undefined;
let fullCount = 0;
let fullNote = "";
const store = indexedDbStore();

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

const poolSpawn = (): PoolWorker | undefined => spawn() as unknown as PoolWorker | undefined;

/** Pruned range: up to 4 workers; this thread, in small steps, when workers are unavailable. */
async function buildPruned(r: LxRange, onProgress: (done: number, total: number) => void): Promise<{ cached: Uint8Array; threads: number; inline: boolean }> {
  const want = Math.max(1, Math.min(4, cores(), r.subtrees));
  try {
    const built = await runBuild({ first: r.first, last: r.last, threads: want, chunk: Math.max(1, Math.ceil(r.subtrees / (want * 4))), spawn: poolSpawn, onProgress: (d, t) => onProgress(d, t) });
    return { cached: built.cached, threads: built.threads, inline: false };
  } catch {
    // workers unavailable or failed: fall through to the inline path
  }
  const cached = new Uint8Array(r.subtrees * N);
  for (let k = 0; k < r.subtrees; k++) {
    const reply = handleLxTask({ kind: "top", first: r.first, last: r.last, from: k, count: 1 });
    if (reply.kind === "nodes") cached.set(reply.nodes, k * N);
    onProgress(k + 1, r.subtrees);
    await tick();
  }
  return { cached, threads: 1, inline: true };
}

function oneShot(task: LxTask): Promise<LxReply> {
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

function askSigner(w: Worker, task: LxTask, transfer: Transferable[] = []): Promise<LxReply> {
  return new Promise<LxReply>((resolve, reject) => {
    w.onmessage = (e: MessageEvent<LxReply>) => resolve(e.data);
    w.onerror = () => reject(new Error("the signer worker failed"));
    w.postMessage(task, transfer);
  });
}

const status = (t: string) => ($("lx-status").textContent = t);
const showError = (t: string) => {
  const e = $("lx-error");
  e.textContent = t;
  e.hidden = !t;
};

const isFull = (): boolean => $<HTMLSelectElement>("lx-size").value === "full";

function selection(): { top: boolean; range: LxRange } {
  if (isFull()) return { top: false, range: LX_FULL };
  const log2 = Number($<HTMLSelectElement>("lx-size").value);
  const top = $<HTMLInputElement>("lx-top").checked;
  return { top, range: lxRange(log2, top) };
}

function refreshButtons(): void {
  const full = isFull();
  const built = !!state;
  const signed = !!state?.signature;
  $<HTMLButtonElement>("lx-build").disabled = busy || (full && (!$<HTMLInputElement>("lx-ack").checked || built));
  $<HTMLButtonElement>("lx-sign").disabled = busy || !built;
  $<HTMLButtonElement>("lx-verify").disabled = busy || !signed;
  $<HTMLButtonElement>("lx-tamper").disabled = busy || !signed;
  $<HTMLSelectElement>("lx-part").disabled = busy || !signed;
  $<HTMLButtonElement>("lx-pause").disabled = !running;
  $<HTMLButtonElement>("lx-discard").disabled = busy || built;
  $<HTMLSelectElement>("lx-size").disabled = busy;
  $<HTMLInputElement>("lx-top").disabled = busy || full;
  $<HTMLInputElement>("lx-threads").disabled = busy;
  $<HTMLInputElement>("lx-ack").disabled = busy;
  $<HTMLButtonElement>("lx-build").textContent = full ? (fullCount >= LX_FULL.subtrees ? "Load finished key" : fullCount > 0 ? "Resume full build" : "Start full build") : "Build key";
}

function render(): void {
  const out = $("lx-out");
  out.replaceChildren();
  if (!state) return;
  const s = state;
  const leaves = s.range.last - s.range.first + 1;
  row(out, "Range", s.full ? "all 4,294,967,296 leaves: a full key over the whole tree (the demo seed's key; no complete run has been cross-checked against the Rust crate yet)." : "leaves " + fmt(s.range.first) + " to " + fmt(s.range.last) + " (" + fmt(leaves) + " leaves) of the 2^32 = 4,294,967,296 index space. Pruned key: not the specification's full key.");
  row(out, s.full ? "Key finish" : "Key build", s.full ? "upper 22 levels hashed in " + (s.buildMs / 1000).toFixed(1) + " s (a finished or resumed key loads from the saved nodes)" : (s.buildMs / 1000).toFixed(2) + " s on " + s.threads + (s.threads === 1 ? " thread" : " threads") + (s.inline ? " (workers unavailable, this thread)" : "") + ", " + fmt(Math.round(leaves / (s.buildMs / 1000))) + " leaves/s");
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

// ---- pruned build ----

async function onBuildPruned(): Promise<void> {
  const { top, range } = selection();
  status("Hashing " + fmt(range.last - range.first + 1) + " one-time keys in " + fmt(range.subtrees) + " subtrees (about " + (range.subtrees * 0.4).toFixed(1) + " s of work)...");
  await tick();
  const t0 = performance.now();
  const built = await buildPruned(range, (d, t) => status("Building key: " + d + " of " + t + " subtrees done"));
  const publicKey = lxPublicKey(range.first, range.last, built.cached);
  state = { range, full: false, cached: built.cached, publicKey, buildMs: performance.now() - t0, threads: built.threads, inline: built.inline };
  $<HTMLInputElement>("lx-leaf").value = String(lxDefaultLeaf(range, top));
  status("Key ready. Enter a message and sign.");
}

// ---- full 2^32 build ----

function setProgress(done: number, sessionStart: number, resumedFrom: number, threads: number, t: number): void {
  const total = LX_FULL.subtrees;
  const bar = $<HTMLProgressElement>("lx-bar");
  bar.max = total;
  bar.value = done;
  const elapsed = (t - sessionStart) / 1000;
  const gained = done - resumedFrom;
  const subtreesPerS = elapsed > 3 && gained > 0 ? gained / elapsed : 0;
  const text =
    fmt(done) + " of " + fmt(total) + " subtrees (" + ((done / total) * 100).toFixed(3) + "%), " + fmt(Math.round(subtreesPerS * 1024)) + " leaves/s on " + threads + (threads === 1 ? " thread" : " threads") +
    ", elapsed " + dur(elapsed) + ", ETA " + (subtreesPerS > 0 ? dur((total - done) / subtreesPerS) : "measuring...");
  $("lx-progtext").textContent = text;
}

async function refreshFullInfo(): Promise<void> {
  fullNote = "";
  try {
    const cp = await loadCheckpoint(store, LX_SEED, LX_FULL.first, LX_FULL.last);
    fullCount = cp.count;
    fullNote = cp.count > 0 ? "Saved checkpoint found in this browser: " + fmt(cp.count) + " of " + fmt(LX_FULL.subtrees) + " subtrees (last node re-verified against the seed)." : "No saved checkpoint in this browser.";
    if (cp.count > 0) {
      $<HTMLProgressElement>("lx-bar").max = LX_FULL.subtrees;
      $<HTMLProgressElement>("lx-bar").value = cp.count;
    }
    showError("");
  } catch (e) {
    fullCount = 0;
    fullNote = "";
    showError(e instanceof Error ? e.message : String(e));
  }
  $("lx-ckpt").textContent = fullNote;
}

async function onBuildFull(): Promise<void> {
  const threads = Math.max(1, Math.min(cores(), Math.floor(Number($<HTMLInputElement>("lx-threads").value) || cores())));
  status("Reading the saved checkpoint and re-verifying its last node...");
  await tick();
  const cp = await loadCheckpoint(store, LX_SEED, LX_FULL.first, LX_FULL.last);
  const writer = new CheckpointWriter(store, cp.count);
  await writer.begin(LX_SEED, LX_FULL.first, LX_FULL.last);
  const control = buildControl();
  running = control;
  const start = performance.now();
  let latest = cp.count;
  const timer = setInterval(() => setProgress(latest, start, cp.count, threads, performance.now()), 500);
  const guard = (e: BeforeUnloadEvent) => e.preventDefault();
  window.addEventListener("beforeunload", guard);
  $("lx-prog").hidden = false;
  refreshButtons();
  status("Full build running on " + threads + " workers. Keep this tab open; pause any time.");
  try {
    const built = await runBuild({
      first: LX_FULL.first,
      last: LX_FULL.last,
      threads,
      resume: cp.nodes,
      spawn: poolSpawn,
      control,
      onProgress: (done, _t, fresh) => {
        latest = done;
        writer.add(fresh);
      },
    });
    await writer.flush();
    clearInterval(timer);
    fullCount = LX_FULL.subtrees;
    setProgress(latest, start, cp.count, threads, performance.now());
    running = undefined;
    status("All " + fmt(LX_FULL.subtrees) + " subtrees hashed. Hashing the upper 22 levels...");
    await tick();
    const signer = spawn();
    if (!signer) throw new Error("workers are not available to hold the full key");
    const t0 = performance.now();
    const loaded = await askSigner(signer, { kind: "load", first: LX_FULL.first, last: LX_FULL.last, cached: built.cached }, [built.cached.buffer]);
    if (loaded.kind !== "loaded") throw new Error("unexpected worker reply");
    state = { range: LX_FULL, full: true, signer, publicKey: loaded.publicKey, buildMs: performance.now() - t0, threads, inline: false };
    $<HTMLInputElement>("lx-leaf").value = "0";
    status("Full key ready. Sign at any leaf from 0 to 4,294,967,295.");
  } catch (e) {
    clearInterval(timer);
    await writer.flush();
    running = undefined;
    if (e instanceof BuildPaused) {
      fullCount = e.done;
      setProgress(latest, start, cp.count, threads, performance.now());
      await refreshFullInfo();
      status("Paused at " + fmt(e.done) + " subtrees. The checkpoint is saved; resume any time.");
    } else {
      throw e;
    }
  } finally {
    clearInterval(timer);
    window.removeEventListener("beforeunload", guard);
  }
}

async function onBuild(): Promise<void> {
  if (busy) return;
  busy = true;
  showError("");
  state?.signer?.terminate();
  state = undefined;
  render();
  refreshButtons();
  try {
    if (isFull()) await onBuildFull();
    else await onBuildPruned();
  } catch (e) {
    showError(e instanceof Error ? e.message : String(e));
    status("Stopped.");
  } finally {
    busy = false;
    running = undefined;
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
    const reply = state.full && state.signer ? await askSigner(state.signer, { kind: "signLoaded", message, leaf }) : await oneShot({ kind: "sign", first: state.range.first, last: state.range.last, cached: state.cached!, message, leaf });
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
  state?.signer?.terminate();
  state = undefined;
  $("lx-verdict").textContent = "";
  const full = isFull();
  $("lx-fullbox").hidden = !full;
  $("lx-prog").hidden = !full;
  $("lx-leafquick").hidden = !full;
  const { top, range } = selection();
  $<HTMLInputElement>("lx-leaf").value = String(lxDefaultLeaf(range, top));
  showError("");
  status(full ? "Full 2^32 key: read the warning, tick the box and start." : "Pick a size and build the key.");
  render();
  if (full) void refreshFullInfo().then(refreshButtons);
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

async function onDiscard(): Promise<void> {
  if (busy || state) return;
  await store.clear();
  fullCount = 0;
  $<HTMLProgressElement>("lx-bar").value = 0;
  $("lx-progtext").textContent = "";
  await refreshFullInfo();
  status("Saved checkpoint discarded.");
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
  const threads = $<HTMLInputElement>("lx-threads");
  threads.max = String(cores());
  threads.value = String(cores());
  $("lx-cores").textContent = String(cores());
  $("lx-build").addEventListener("click", () => void onBuild());
  $("lx-sign").addEventListener("click", () => void onSign());
  $("lx-verify").addEventListener("click", onVerify);
  $("lx-tamper").addEventListener("click", onTamper);
  $("lx-pause").addEventListener("click", () => running?.pause());
  $("lx-discard").addEventListener("click", () => void onDiscard());
  $("lx-size").addEventListener("change", dirtyKey);
  $("lx-top").addEventListener("change", dirtyKey);
  $("lx-ack").addEventListener("change", refreshButtons);
  $("lx-msg").addEventListener("input", dirtySignature);
  $("lx-leaf").addEventListener("input", dirtySignature);
  $("lx-leaf0").addEventListener("click", () => {
    $<HTMLInputElement>("lx-leaf").value = "0";
    dirtySignature();
  });
  $("lx-leafmax").addEventListener("click", () => {
    $<HTMLInputElement>("lx-leaf").value = String(MAX_LEAF);
    dirtySignature();
  });
  dirtyKey();
}
