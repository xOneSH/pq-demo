import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { parseEther, type Address } from "viem";
import { runOfflineDemo } from "../src/offline.ts";
import { SCHEMES, SCHEME_NAMES } from "../src/schemes.ts";
import { MATRIX } from "../web/matrix.ts";
import { DEMO_FACTORY, buildAndSignOps, createDemoAccount, userOpToJson, verifyAndTamper } from "../web/core.ts";

const RECIPIENT: Address = "0x000000000000000000000000000000000000dEaD";

test("matrix has 18 reserved rows and 17 verifiers", () => {
  assert.equal(MATRIX.length, 18);
  assert.equal(MATRIX.filter((r) => r.baseGas !== null).length, 17);
  assert.equal(new Set(MATRIX.map((r) => r.id)).size, 18);
  assert.equal(MATRIX.filter((r) => r.scheme.startsWith("SLH-DSA")).length, 12);
  assert.equal(MATRIX.filter((r) => r.scheme.startsWith("ML-DSA")).length, 3);
  assert.equal(MATRIX.filter((r) => r.scheme.startsWith("Falcon")).length, 2);
});

test("matrix rows for the contract-callable schemes agree with the scheme registry", () => {
  for (const s of Object.values(SCHEMES)) {
    const row = MATRIX.find((r) => r.scheme === s.label);
    assert.ok(row, s.label);
    assert.equal(row.publicKey, s.publicKeyBytes);
    assert.equal(row.signature, s.signatureBytes);
    assert.equal(row.baseGas, Number(s.baseGas));
    assert.equal(BigInt(row.id), BigInt(s.algorithmId));
    assert.equal(BigInt(row.precompile ?? "-1"), BigInt(s.precompile));
  }
});

for (const name of SCHEME_NAMES) {
  test(`browser core, ${name}: keygen, sign, verify and tamper`, () => {
    const a = createDemoAccount({ schemeName: name, salt: 7n, chainId: 31337 });
    assert.equal(a.publicKey.length, a.scheme.publicKeyBytes);
    const ops = buildAndSignOps(a, RECIPIENT, parseEther("0.25"));
    assert.equal(ops.length, 2);
    assert.equal(ops[0]?.op.nonce, 0n);
    assert.equal(ops[1]?.op.nonce, 1n);
    assert.notEqual(ops[0]?.op.initCode, "0x");
    for (const s of ops) {
      assert.equal(s.signature.length, a.scheme.signatureBytes);
      assert.equal(s.precompileInput.length, a.scheme.publicKeyBytes + a.scheme.signatureBytes + 32);
      assert.equal(s.precompileGas, a.scheme.baseGas + a.scheme.gasPerWord);
      assert.ok(userOpToJson(s.op, 200).includes(a.sender));
    }
    const report = verifyAndTamper(a, ops);
    for (const r of report) {
      assert.equal(r.valid.validationData, 0);
      assert.equal(r.valid.output, `0x${"00".repeat(31)}01`);
      assert.equal(r.valid.ownerHashOk, true);
      assert.equal(r.tampered.validationData, 1);
      assert.equal(r.tampered.output, `0x${"00".repeat(32)}`);
    }
  });

  test(`browser core, ${name}: same account and hashes as the offline demo`, async () => {
    const seed = new Uint8Array(a_seedBytes(name)).fill(9);
    const a = createDemoAccount({ schemeName: name, salt: 0n, chainId: 31337, seed });
    const report = await runOfflineDemo(name, () => {}, { seed, salt: 0n, chainId: 31337 });
    assert.equal(a.sender, report.sender);
    assert.equal(a.factory.toLowerCase(), report.factory.toLowerCase());
    assert.equal(DEMO_FACTORY.toLowerCase(), report.factory.toLowerCase());
    assert.equal(a.ownerPubKeyHash, report.ownerPubKeyHash);
    const ops = buildAndSignOps(a, RECIPIENT, 1n);
    assert.deepEqual(ops.map((o) => o.userOpHash), report.ops.map((o) => o.userOpHash));
  });
}

function a_seedBytes(name: (typeof SCHEME_NAMES)[number]): number {
  return SCHEMES[name].seedBytes;
}

test("built page works under the /pq-demo/ subpath", { skip: !existsSync("docs/index.html") }, () => {
  const html = readFileSync("docs/index.html", "utf8");
  assert.match(html, /<script src="(\.\/)?app\.js"><\/script>/); // the page loads the bundle as a classic script since the UX refresh
  assert.match(html, /<link rel="stylesheet" href="\.\/styles\.css"/);
  assert.doesNotMatch(html, /(src|href)="\//);
  assert.ok(existsSync("docs/.nojekyll"));
});
