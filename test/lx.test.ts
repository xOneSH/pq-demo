import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { LX_SIZES, LX_TAMPER_PARTS, MAX_LEAF, SIG_SIZE, handleLxTask, lxDefaultLeaf, lxMessage, lxPublicKey, lxRange, lxTamper, verify } from "../web/lx.ts";
import { N } from "../src/leanxmss160.ts";

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

test("lx panel: ranges are the offered sizes, from leaf 0 or at the top of the tree", () => {
  assert.deepEqual([...LX_SIZES], [10, 12, 14]);
  const low = lxRange(10, false);
  assert.deepEqual([low.first, low.last, low.subtrees], [0, 1023, 1]);
  const top = lxRange(12, true);
  assert.deepEqual([top.first, top.last, top.subtrees], [2 ** 32 - 4096, MAX_LEAF, 4]);
  assert.equal(lxDefaultLeaf(top, true), MAX_LEAF);
  assert.equal(lxDefaultLeaf(low, false), 0);
  assert.throws(() => lxRange(11, false), /2\^10, 2\^12 or 2\^14/);
});

test("lx panel: message mapping is Keccak-256 of the text plus 8 zero bytes", () => {
  const m = lxMessage("hello");
  assert.equal(m.length, 40);
  assert.equal(hex(m.subarray(0, 32)), "1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8");
  assert.equal(hex(m.subarray(32)), "0000000000000000");
});

test("lx panel: worker task builds the top 2^10 range, signs leaf 2^32 - 1, verifies, and rejects every tamper", () => {
  const r = lxRange(10, true);
  const nodes = handleLxTask({ kind: "top", first: r.first, last: r.last, from: 0, count: r.subtrees });
  assert.equal(nodes.kind, "nodes");
  if (nodes.kind !== "nodes") return;
  assert.equal(nodes.nodes.length, N);
  const message = lxMessage("pay 0.25 to 0xdead");
  const reply = handleLxTask({ kind: "sign", first: r.first, last: r.last, cached: nodes.nodes, message, leaf: MAX_LEAF });
  assert.equal(reply.kind, "signed");
  if (reply.kind !== "signed") return;
  assert.equal(reply.publicKey.length, 40);
  assert.equal(reply.signature.length, SIG_SIZE);
  assert.equal(new DataView(reply.signature.buffer, reply.signature.byteOffset).getUint32(0, true), MAX_LEAF);
  assert.deepEqual(lxPublicKey(r.first, r.last, nodes.nodes), reply.publicKey);
  assert.equal(verify(reply.publicKey, message, reply.signature), true);
  for (const part of LX_TAMPER_PARTS) {
    assert.equal(lxTamper(part, reply.publicKey, message, reply.signature).accepted, false, part);
  }
});

test("lx panel: a range built from several tasks equals one task, and signing outside the range fails", () => {
  const r = lxRange(12, false);
  const whole = handleLxTask({ kind: "top", first: r.first, last: r.last, from: 0, count: r.subtrees });
  const a = handleLxTask({ kind: "top", first: r.first, last: r.last, from: 0, count: 1 });
  const b = handleLxTask({ kind: "top", first: r.first, last: r.last, from: 1, count: 3 });
  if (whole.kind !== "nodes" || a.kind !== "nodes" || b.kind !== "nodes") throw new Error("kind");
  assert.deepEqual(Uint8Array.from([...a.nodes, ...b.nodes]), whole.nodes);
  assert.throws(() => handleLxTask({ kind: "sign", first: r.first, last: r.last, cached: whole.nodes, message: lxMessage("x"), leaf: 4096 }), /outside the key's range/);
});

test("lx panel: the page text carries the limits and the build ships the worker", { skip: !existsSync("docs/index.html") }, () => {
  const html = readFileSync("web/index.html", "utf8");
  for (const text of [
    'id="leanxmss"',
    "Pruned key, not the specification",
    "5.2 h in Rust on 8 threads",
    "2.3 days in this TypeScript port",
    "(ARITHMETIC)",
    "54f18e6c",
    "No on-chain verifier",
    "not a post-quantum compliance claim",
    "demo mapping",
    "2,264",
    "Full 2^32 = 4,294,967,296 leaves",
    'id="lx-pause"',
    'id="lx-ack"',
    "Keep this tab open",
  ]) {
    assert.ok(html.includes(text), text);
  }
  const built = readFileSync("docs/index.html", "utf8");
  assert.ok(built.includes('id="leanxmss"'));
  assert.ok(existsSync("docs/lxworker.js"));
  assert.doesNotMatch(built, /(src|href)="\//);
});
