// Page controller: reads the form, calls the demo core, and renders the results.
import { bytesToHex, isAddress, parseEther, type Address } from "viem";
import { precompileGas } from "../src/precompile.ts";
import { SCHEMES, SCHEME_NAMES, getScheme, type SchemeName } from "../src/schemes.ts";
import { DEMO_FACTORY, buildAndSignOps, createDemoAccount, hexPreview, userOpToJson, verifyAndTamper, type DemoAccount, type SignedOp } from "./core.ts";
import { MATRIX } from "./matrix.ts";
import { initLxPanel } from "./lxpanel.ts";

const $ = <T extends HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`missing element #${id}`);
  return el as T;
};
const fmt = (n: number | bigint): string => n.toLocaleString("en-US");
const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 40));
const ms = (n: number): string => `${n.toFixed(0)} ms`;

let account: DemoAccount | undefined;
let signed: SignedOp[] | undefined;

function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function kv(dl: HTMLElement, rows: [string, string][]): void {
  dl.replaceChildren();
  for (const [k, v] of rows) {
    dl.append(el("dt", undefined, k), el("dd", undefined, v));
  }
}

function setStatus(text: string): void {
  $("status").textContent = text;
}

function showError(e: unknown): void {
  const box = $("error");
  box.textContent = e instanceof Error ? e.message : String(e);
  box.hidden = false;
  setStatus("Stopped.");
}

function clearError(): void {
  $("error").hidden = true;
}

function selectedScheme(): SchemeName {
  const v = $<HTMLSelectElement>("scheme").value;
  if (!(SCHEME_NAMES as string[]).includes(v)) throw new Error("unknown scheme");
  return v as SchemeName;
}

function parseUint(text: string, what: string): bigint {
  const t = text.trim();
  if (!/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(t)) throw new Error(`${what} must be a whole number`);
  return BigInt(t);
}

function resetResults(): void {
  account = undefined;
  signed = undefined;
  for (const id of ["out1", "out2", "out3"]) $(id).hidden = true;
  $<HTMLButtonElement>("b2").disabled = true;
  $<HTMLButtonElement>("b3").disabled = true;
  clearError();
  const s = getScheme(selectedScheme());
  $("schemeInfo").textContent = `${s.label} (${s.standard}): precompile ${s.precompile.replace(/^0x0+/, "0x0")}, ${fmt(s.publicKeyBytes)} B public key, ${fmt(s.signatureBytes)} B signature, ${fmt(s.baseGas)} + ${s.gasPerWord} per 32-byte word gas.`;
  setStatus("Ready.");
}

async function copyText(text: string, btn: HTMLButtonElement): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = "Copied";
  } catch {
    btn.textContent = "Copy failed";
  }
  setTimeout(() => (btn.textContent = "Copy full JSON"), 1500);
}

async function step1(): Promise<void> {
  clearError();
  const schemeName = selectedScheme();
  const salt = parseUint($<HTMLInputElement>("salt").value, "Salt");
  const chainId = Number(parseUint($<HTMLInputElement>("chain").value, "Chain id"));
  const s = getScheme(schemeName);
  setStatus(`Generating a real ${s.label} key pair in your browser...`);
  await tick();
  const t0 = performance.now();
  account = createDemoAccount({ schemeName, salt, chainId, now: () => performance.now() });
  const total = performance.now() - t0;
  signed = undefined;
  $("out2").hidden = true;
  $("out3").hidden = true;
  $<HTMLButtonElement>("b3").disabled = true;
  kv($("kv1"), [
    ["Scheme", `${s.label} (${s.standard}), precompile ${s.precompile}`],
    ["Key generation", `${ms(account.keygenMs)} (step total ${ms(total)})`],
    ["Public key", `${fmt(account.publicKey.length)} bytes: ${hexPreview(bytesToHex(account.publicKey), 98, 16)}`],
    ["Owner hash", `keccak256(publicKey) = ${account.ownerPubKeyHash}`],
    ["Factory (demo)", `${DEMO_FACTORY}  (first contract of deployer 0x...00d0)`],
    ["EntryPoint v0.8", account.entryPoint],
    ["Account (CREATE2)", `${account.sender}  (counterfactual, not deployed)`],
    ["Salt / chain id", `${account.salt} / ${account.chainId}`],
  ]);
  $("out1").hidden = false;
  $<HTMLButtonElement>("b2").disabled = false;
  setStatus(`Key pair ready in ${ms(account.keygenMs)}. Next: build and sign.`);
}

function opCard(a: DemoAccount, s: SignedOp): HTMLElement {
  const card = el("div", "op");
  const head = el("div", "row");
  head.append(el("h4", undefined, s.label));
  const copy = el("button", "btn small", "Copy full JSON");
  copy.addEventListener("click", () => void copyText(userOpToJson(s.op), copy));
  head.append(copy);
  const info = el("dl");
  const payload = bytesToHex(s.precompileInput);
  kv(info, [
    ["userOpHash (v0.8)", s.userOpHash],
    ["Signing time", ms(s.signMs)],
    ["Signature", `${fmt(s.signature.length)} bytes (${a.scheme.label})`],
    ["userOp.signature", `${fmt((s.op.signature.length - 2) / 2)} bytes = abi.encode(bytes publicKey, bytes signature)`],
    ["Precompile call", `${a.scheme.precompile}, payload ${fmt(s.precompileInput.length)} bytes = pk ${fmt(a.publicKey.length)} + sig ${fmt(s.signature.length)} + msg 32`],
    ["Payload preview", `${hexPreview(payload, 98, 32)}`],
    ["Verify gas", `${fmt(s.precompileGas)} = ${fmt(a.scheme.baseGas)} + ${a.scheme.gasPerWord} x ceil(32 / 32)`],
  ]);
  const pre = el("pre", undefined, userOpToJson(s.op, 120));
  const note = el("p", "hint", "PackedUserOperation (long hex fields shortened here; the copy button gives every byte).");
  card.append(head, info, note, pre);
  return card;
}

async function step2(): Promise<void> {
  clearError();
  if (!account) throw new Error("Run step 1 first.");
  const recipient = $<HTMLInputElement>("recipient").value.trim();
  if (!isAddress(recipient, { strict: false })) throw new Error("Recipient is not a valid address.");
  let amount: bigint;
  try {
    amount = parseEther($<HTMLInputElement>("amount").value.trim());
  } catch {
    throw new Error("Amount must be a decimal number such as 0.25.");
  }
  const a = account;
  setStatus(`Signing two user operations with ${a.scheme.label}${a.scheme.name === "slh-dsa-sha2-128s" ? " (hash-based signing can take several seconds)" : ""}...`);
  await tick();
  signed = buildAndSignOps(a, recipient as Address, amount, () => performance.now());
  const box = $("ops");
  box.replaceChildren(...signed.map((s) => opCard(a, s)));
  $("out2").hidden = false;
  $("out3").hidden = true;
  $<HTMLButtonElement>("b3").disabled = false;
  setStatus(`Signed 2 operations (${signed.map((s) => ms(s.signMs)).join(" and ")}). Next: verify.`);
}

function verdict(valid: boolean, text: string): HTMLElement {
  return el("span", `badge ${valid ? "ok" : "fail"}`, text);
}

async function step3(): Promise<void> {
  clearError();
  if (!account || !signed) throw new Error("Run steps 1 and 2 first.");
  setStatus("Verifying with real FIPS signature verification...");
  await tick();
  const t0 = performance.now();
  const report = verifyAndTamper(account, signed);
  const took = performance.now() - t0;
  const box = $("verify");
  box.replaceChildren();
  let allGood = true;
  for (const r of report) {
    const good = r.valid.validationData === 0 && r.tampered.validationData === 1;
    allGood &&= good;
    const card = el("div", "op");
    card.append(el("h4", undefined, r.label));
    const dl = el("dl");
    kv(dl, [
      ["Owner hash check", r.valid.ownerHashOk ? "keccak256(publicKey) matches the account owner hash" : "mismatch"],
      ["Original signature", `precompile returns ${r.valid.output}, validateUserOp returns validationData = ${r.valid.validationData}`],
      ["Flipped 1 byte", `byte ${r.flippedByte} of the signature XOR 0x01`],
      ["Tampered signature", `precompile returns ${r.tampered.output}, validateUserOp returns validationData = ${r.tampered.validationData} (SIG_VALIDATION_FAILED)`],
    ]);
    const badges = el("div");
    badges.append(verdict(r.valid.validationData === 0, "valid signature accepted"), document.createTextNode(" "), verdict(r.tampered.validationData === 1, "tampered signature rejected"));
    card.append(dl, badges);
    box.append(card);
  }
  $("out3").hidden = false;
  setStatus(allGood ? `All checks passed in ${ms(took)}.` : "A check failed; see the results above.");
}

function guarded(fn: () => Promise<void>): () => void {
  return () => {
    const all = ["b1", "b2", "b3"].map((id) => $<HTMLButtonElement>(id));
    all.forEach((b) => (b.disabled = true));
    fn()
      .catch(showError)
      .finally(() => {
        $<HTMLButtonElement>("b1").disabled = false;
        $<HTMLButtonElement>("b2").disabled = !account;
        $<HTMLButtonElement>("b3").disabled = !signed;
      });
  };
}

function th(cells: string[]): HTMLTableRowElement {
  const tr = el("tr");
  for (const c of cells) tr.append(el("th", undefined, c));
  return tr;
}

function td(text: string, cls?: string): HTMLTableCellElement {
  return el("td", cls, text);
}

function renderTables(): void {
  const t1 = $("t1");
  t1.replaceChildren();
  const head = el("thead");
  head.append(th(["Scheme", "Standard", "Precompile", "Public key", "Signature", "Gas per verify", "Contract id", "Tx algorithm id"]));
  const body = el("tbody");
  for (const n of SCHEME_NAMES) {
    const s = SCHEMES[n];
    const tr = el("tr");
    tr.append(
      td(s.label),
      td(s.standard),
      td(s.precompile.replace(/^0x0+/, "0x0"), "mono"),
      td(`${fmt(s.publicKeyBytes)} B`, "num"),
      td(`${fmt(s.signatureBytes)} B`, "num"),
      td(`${fmt(s.baseGas)} + ${s.gasPerWord}/word (${fmt(precompileGas(s, 32))} for 32 B)`, "mono"),
      td(String(s.contractId), "num"),
      td(`0x${s.algorithmId.toString(16).padStart(4, "0")}`, "mono"),
    );
    body.append(tr);
  }
  t1.append(head, body);

  const t2 = $("t2");
  t2.replaceChildren();
  const h2 = el("thead");
  h2.append(th(["Id", "Scheme", "Standard / category", "Public key", "Signature", "Base verify gas", "Contract-callable"]));
  const b2 = el("tbody");
  for (const r of MATRIX) {
    const tr = el("tr", r.precompile ? "callable" : undefined);
    tr.append(
      td(r.id, "mono"),
      td(r.scheme),
      td(r.standard),
      td(fmt(r.publicKey), "num"),
      td(fmt(r.signature), "num"),
      td(r.baseGas === null ? "none (no verifier)" : fmt(r.baseGas), "num"),
      td(r.precompile ? `yes, ${r.precompile}` : "no"),
    );
    b2.append(tr);
  }
  t2.append(h2, b2);
}

function init(): void {
  renderTables();
  resetResults();
  initLxPanel();
  const b1 = $<HTMLButtonElement>("b1");
  const b2 = $<HTMLButtonElement>("b2");
  const b3 = $<HTMLButtonElement>("b3");
  b1.addEventListener("click", guarded(step1));
  b2.addEventListener("click", guarded(step2));
  b3.addEventListener("click", guarded(step3));
  for (const id of ["scheme", "salt", "chain"]) $(id).addEventListener("change", resetResults);
}

init();
