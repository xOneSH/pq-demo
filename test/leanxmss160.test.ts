import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, appendFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import {
  CACHED_LEVEL,
  CONTEXT,
  LOG_LIFETIME,
  MAX_LEAF,
  MESSAGE_LEN,
  N,
  PUB_KEY_SIZE,
  SIG_SIZE,
  buildKey,
  cacheToBytes,
  fromHex,
  keyFromCache,
  keyOverCached,
  keyValues,
  sign,
  subtreeTop,
  toHex,
  verify,
} from "../src/leanxmss160.ts";
import { BuildStopped, appendCheckpoint, buildKeyParallel, openCheckpoint } from "../src/leanxmss160-build.ts";
import { message40, runDemo } from "../src/leanxmss160-demo.ts";

// Fixtures written by tools/leanxmss160-fixtures from the pinned leanVM crate (54f18e6c), fixed DEMO seed.
interface Fixture {
  seed: string;
  fullRangePublicParam: string;
  cases: { first: number; last: number; publicKey: string; cache: string; signatures: { leaf: number; signature: string }[] }[];
}
const fx = JSON.parse(readFileSync(new URL("./fixtures/leanxmss160.json", import.meta.url), "utf8")) as Fixture;
const seed = fromHex(fx.seed);
const testMessage = (leaf: number) => Uint8Array.from({ length: MESSAGE_LEN }, (_, i) => (7 * i + leaf) & 0xff);

describe("leanXMSS-160 parameters", () => {
  it("has the sizes of the pinned crate", () => {
    assert.equal(PUB_KEY_SIZE, 40);
    assert.equal(SIG_SIZE, 2264);
    assert.equal(LOG_LIFETIME, 32);
    assert.equal(CONTEXT, "leanXMSS:h32w4T160");
    assert.equal(MAX_LEAF, 2 ** 32 - 1);
  });

  it("derives the public parameter of the full 2^32 range like the pinned crate", () => {
    assert.equal(toHex(keyValues(seed, 0, MAX_LEAF).pp), fx.fullRangePublicParam);
  });
});

describe("byte equality with the pinned Rust crate (fixed demo seed, pruned ranges)", () => {
  for (const c of fx.cases) {
    const small = c.last - c.first < 5000;
    it("range " + c.first + ".." + c.last + ": public key, cache and signatures are identical", async () => {
      const key = small ? buildKey(seed, c.first, c.last) : await buildKeyParallel(seed, c.first, c.last, { threads: 4 });
      assert.equal(toHex(key.publicKey), c.publicKey);
      assert.equal(toHex(cacheToBytes(key)), c.cache);
      for (const s of c.signatures) {
        const m = testMessage(s.leaf);
        const sig = sign(key, m, s.leaf);
        assert.equal(toHex(sig), s.signature, "leaf " + s.leaf);
        assert.equal(sig.length, SIG_SIZE);
        assert.equal(verify(key.publicKey, m, sig), true);
        // the signature of the Rust crate verifies in this verifier
        assert.equal(verify(key.publicKey, m, fromHex(s.signature)), true);
      }
    });
  }

  it("covers the first leaf, subtree boundaries and the top leaf 2^32 - 1", () => {
    const leaves = fx.cases.flatMap((c) => c.signatures.map((s) => s.leaf));
    for (const l of [0, 1023, 1024, 2047, 2048, MAX_LEAF]) assert.ok(leaves.includes(l), "leaf " + l);
  });

  it("loads a key from its cache and signs the same bytes", () => {
    const c = fx.cases[2]!;
    const key = keyFromCache(seed, fromHex(c.publicKey), fromHex(c.cache));
    assert.ok(key);
    const s = c.signatures[3]!;
    assert.equal(toHex(sign(key, testMessage(s.leaf), s.leaf)), s.signature);
    assert.equal(keyFromCache(new Uint8Array(32).fill(1), fromHex(c.publicKey), fromHex(c.cache)), null);
    const bad = fromHex(c.cache);
    bad[8] = bad[8]! ^ 1;
    assert.equal(keyFromCache(seed, fromHex(c.publicKey), bad), null);
  });
});

describe("tamper and malformed input", () => {
  const c = fx.cases[5]!;
  const pk = fromHex(c.publicKey);
  const top = c.signatures[c.signatures.length - 1]!;
  const m = testMessage(top.leaf);
  const sig = fromHex(top.signature);

  it("verifies the top leaf and rejects a changed byte anywhere in the signature, message or key", () => {
    assert.equal(top.leaf, MAX_LEAF);
    assert.equal(verify(pk, m, sig), true);
    for (const at of [0, 3, 4, 23, 24, 500, SIG_SIZE - 641, SIG_SIZE - 640, SIG_SIZE - 1]) {
      const bad = sig.slice();
      bad[at] = bad[at]! ^ 1;
      assert.equal(verify(pk, m, bad), false, "signature byte " + at);
    }
    for (const at of [0, 19, 20, 39]) {
      const bad = pk.slice();
      bad[at] = bad[at]! ^ 1;
      assert.equal(verify(bad, m, sig), false, "public key byte " + at);
    }
    const badMessage = m.slice();
    badMessage[39] = badMessage[39]! ^ 1;
    assert.equal(verify(pk, badMessage, sig), false);
  });

  it("rejects wrong lengths and a signature moved to another leaf index", () => {
    assert.equal(verify(pk, m, sig.subarray(0, SIG_SIZE - 1)), false);
    assert.equal(verify(pk, m.subarray(0, 36), sig), false);
    assert.equal(verify(pk.subarray(0, 39), m, sig), false);
    const moved = sig.slice();
    new DataView(moved.buffer).setUint32(0, MAX_LEAF - 1, true);
    assert.equal(verify(pk, m, moved), false);
  });

  it("refuses to sign outside the range or a message of the wrong length", () => {
    const key = buildKey(seed, 5, 9);
    assert.throws(() => sign(key, testMessage(4), 4), /outside the key's range/);
    assert.throws(() => sign(key, testMessage(10), 10), /outside the key's range/);
    assert.throws(() => sign(key, new Uint8Array(36), 5), /40 bytes/);
  });
});

describe("upstream known answer (leanVM lean_xmss tests, specification key of seed S[i] = 37 i + 11)", () => {
  const lines = readFileSync(new URL("./fixtures/leanxmss160-upstream/known_answer.hex", import.meta.url), "utf8").trim().split("\n");
  const pk = fromHex(lines[0]!);
  const sig = fromHex(lines[1]!);
  const kseed = Uint8Array.from({ length: 32 }, (_, i) => (37 * i + 11) & 0xff);
  const kmessage = Uint8Array.from({ length: 40 }, (_, i) => (7 * i + 3) & 0xff);
  const KNOWN_LEAF = 0xa5c3_7e19;

  it("verifies at leaf 0xA5C37E19 and the public parameter is the seed's over all 2^32 leaves", () => {
    assert.equal(pk.length, 40);
    assert.equal(sig.length, SIG_SIZE);
    assert.equal(new DataView(sig.buffer, sig.byteOffset).getUint32(0, true), KNOWN_LEAF);
    assert.equal(verify(pk, kmessage, sig), true);
    assert.equal(toHex(keyValues(kseed, 0, MAX_LEAF).pp), toHex(pk.subarray(N)));
  });

  it("rejects every known-answer reject case", () => {
    const cases = readFileSync(new URL("./fixtures/leanxmss160-upstream/known_answer_rejects.hex", import.meta.url), "utf8").trim().split("\n");
    assert.equal(cases.length, 11);
    for (const line of cases) {
      const [name, ...hex] = line.split(" ");
      const bytes = fromHex(hex.join(""));
      assert.equal(verify(bytes.subarray(0, 40), bytes.subarray(40, 80), bytes.subarray(80)), false, name);
    }
  });

  it("builds the specification's full 2^32 tree over the upstream made-up level and signs the known answer byte for byte", () => {
    // The upstream fixture's root is over a made-up level of the tree at level 10: node j holds j (LE), except the
    // node above the known leaf, which is the seed's. No test hashes all 2^32 one-time keys.
    const total = 2 ** (LOG_LIFETIME - CACHED_LEVEL);
    const level = new Uint8Array(total * N);
    const dv = new DataView(level.buffer);
    for (let j = 0; j < total; j++) dv.setUint32(j * N, j, true);
    const { pp } = keyValues(kseed, 0, MAX_LEAF);
    level.set(subtreeTop(pp, kseed, 0, MAX_LEAF, KNOWN_LEAF), (KNOWN_LEAF >>> CACHED_LEVEL) * N);
    const key = keyOverCached(kseed, 0, MAX_LEAF, level);
    assert.equal(toHex(key.publicKey), toHex(pk));
    assert.equal(toHex(sign(key, kmessage, KNOWN_LEAF)), toHex(sig));
  });
});

describe("parallel and resumable build", () => {
  it("builds the same key with any thread count", async () => {
    const c = fx.cases[3]!;
    for (const threads of [1, 2, 3]) {
      const key = await buildKeyParallel(seed, c.first, c.last, { threads });
      assert.equal(toHex(key.publicKey), c.publicKey, threads + " threads");
      assert.equal(toHex(cacheToBytes(key)), c.cache);
    }
  });

  it("stops, resumes from the checkpoint file and gets the same key", async () => {
    const c = fx.cases[4]!; // 2^16 leaves, 64 subtrees
    const dir = mkdtempSync(join(tmpdir(), "pq-demo-ckpt-"));
    try {
      const file = join(dir, "ckpt.bin");
      assert.equal(openCheckpoint(file, seed, c.first, c.last).length, 0);
      await assert.rejects(
        buildKeyParallel(seed, c.first, c.last, {
          threads: 4,
          onProgress: (done, _total, fresh) => {
            appendCheckpoint(file, fresh);
            return done < 20 ? true : false;
          },
        }),
        BuildStopped,
      );
      const saved = openCheckpoint(file, seed, c.first, c.last);
      assert.ok(saved.length / N >= 20 && saved.length / N < 64, "checkpointed " + saved.length / N);
      let first = true;
      const key = await buildKeyParallel(seed, c.first, c.last, {
        threads: 4,
        resume: saved,
        onProgress: (done, _t, fresh) => {
          if (first) assert.equal(done, saved.length / N, "resume starts from the checkpoint");
          first = false;
          appendCheckpoint(file, fresh);
        },
      });
      assert.equal(toHex(key.publicKey), c.publicKey);
      assert.equal(toHex(cacheToBytes(key)), c.cache);
      // a complete checkpoint resumes to the same key at once
      const all = openCheckpoint(file, seed, c.first, c.last);
      assert.equal(all.length / N, 64);
      const again = await buildKeyParallel(seed, c.first, c.last, { threads: 4, resume: all });
      assert.equal(toHex(again.publicKey), c.publicKey);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a checkpoint of another seed, another range or a cut write", () => {
    const c = fx.cases[2]!;
    const dir = mkdtempSync(join(tmpdir(), "pq-demo-ckpt-"));
    try {
      const file = join(dir, "ckpt.bin");
      openCheckpoint(file, seed, c.first, c.last);
      const key = buildKey(seed, c.first, c.last);
      appendCheckpoint(file, key.upper[0]!);
      assert.equal(openCheckpoint(file, seed, c.first, c.last).length, 2 * N);
      assert.throws(() => openCheckpoint(file, new Uint8Array(32).fill(9), c.first, c.last), /does not match this seed/);
      assert.throws(() => openCheckpoint(file, seed, c.first, c.last + 1024), /another leaf range/);
      appendFileSync(file, new Uint8Array(7));
      assert.throws(() => openCheckpoint(file, seed, c.first, c.last), /ends inside a node/);
      const bad = join(dir, "short.bin");
      writeFileSync(bad, new Uint8Array(3));
      assert.throws(() => openCheckpoint(bad, seed, c.first, c.last), /shorter than its header/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("CLI demo", () => {
  it("builds a 2^10-leaf pruned range at the top of the tree, signs the top leaf and rejects tampering", async () => {
    const lines: string[] = [];
    const report = await runDemo(["--log2", "10", "--top", "--threads", "2"], (l) => lines.push(l));
    assert.equal(report.ok, true);
    assert.equal(report.last, MAX_LEAF);
    assert.ok(report.signed.some((s) => s.leaf === MAX_LEAF));
    assert.equal(report.tamperRejected.length, 7);
    assert.ok(lines.some((l) => l.includes("PRUNED key")));
  });

  it("needs a checkpoint file for the full 2^32 build and a range inside the tree", async () => {
    await assert.rejects(runDemo(["--full"], () => {}), /--checkpoint/);
    await assert.rejects(runDemo(["--log2", "27"], () => {}), /--log2/);
    await assert.rejects(runDemo(["--first", "4294967000", "--log2", "10"], () => {}), /inside 0..2\^32-1/);
  });

  it("maps a text to the 40-byte message as Keccak-256 plus 8 zero bytes", () => {
    const m = message40("hello");
    assert.equal(m.length, 40);
    assert.equal(toHex(m.subarray(0, 32)), "1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8");
    assert.equal(toHex(m.subarray(32)), "0000000000000000");
  });
});
