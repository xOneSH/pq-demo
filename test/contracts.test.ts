// Runs the compiled contracts in an in-memory EVM that has the xOneRS verify precompiles installed.
import assert from "node:assert/strict";
import { before, describe, it } from "node:test";
import { bytesToHex, concatHex, encodeAbiParameters, encodeFunctionData, hexToBytes, keccak256, pad, toFunctionSelector, toHex, type Address, type Hex } from "viem";
import { accountAbi, factoryAbi } from "../src/abi.ts";
import { predictAccountAddress } from "../src/account.ts";
import { loadArtifact } from "../src/artifacts.ts";
import { LocalChain } from "../src/localevm.ts";
import { packUserOpSignature } from "../src/precompile.ts";
import { SCHEMES, type Scheme } from "../src/schemes.ts";
import { ENTRY_POINT_V08, buildUserOp, encodeExecute, encodeExecuteBatch, encodeInitCode, getUserOpHash, type PackedUserOperation } from "../src/userop.ts";

const entryPoint = ENTRY_POINT_V08;
const deployer: Address = "0x00000000000000000000000000000000000000d0";
const stranger: Address = "0x00000000000000000000000000000000000000a1";
const alice: Address = "0x00000000000000000000000000000000000000b1";
const bob: Address = "0x00000000000000000000000000000000000000b2";
const SIG_FAILED = 1n;

const word = (hex: Hex) => BigInt(hex);
const sel = (sig: string) => toFunctionSelector(sig);

let chain: LocalChain;
let factory: Address;

before(async () => {
  chain = await LocalChain.create();
  const art = loadArtifact("XOnePQAccountFactory");
  factory = (await chain.deploy(concatHex([art.bytecode, encodeAbiParameters([{ type: "address" }], [entryPoint])]), deployer)) as Address;
});

function createData(scheme: number, hash: Hex, salt: bigint): Hex {
  return encodeFunctionData({ abi: factoryAbi, functionName: "createAccount", args: [scheme, hash, salt] });
}

interface Fixture {
  scheme: Scheme;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  hash: Hex;
  account: Address;
}

let saltCounter = 100n;
async function newAccount(scheme: Scheme): Promise<Fixture> {
  const { publicKey, secretKey } = scheme.keygen();
  const hash = keccak256(bytesToHex(publicKey));
  const salt = saltCounter++;
  const r = await chain.call({ from: entryPoint, to: factory, data: createData(scheme.contractId, hash, salt) });
  assert.equal(r.ok, true, r.error);
  const account = predictAccountAddress({ factory, entryPoint, scheme: scheme.contractId, ownerPubKeyHash: hash, salt });
  await chain.setBalance(account, 10n ** 18n);
  return { scheme, publicKey, secretKey, hash, account };
}

function signedOp(f: Fixture, nonce = 0n): { op: PackedUserOperation; userOpHash: Hex } {
  const unsigned = buildUserOp({
    sender: f.account,
    nonce,
    callData: encodeExecute(alice, 1n),
    verificationGasLimit: 600_000n,
    callGasLimit: 100_000n,
    preVerificationGas: 100_000n,
    maxFeePerGas: 1n,
    maxPriorityFeePerGas: 1n,
  });
  const userOpHash = getUserOpHash(unsigned, entryPoint, 31337);
  const signature = f.scheme.sign(hexToBytes(userOpHash), f.secretKey);
  return { op: { ...unsigned, signature: packUserOpSignature(f.publicKey, signature) }, userOpHash };
}

async function validate(f: Fixture, op: PackedUserOperation, userOpHash: Hex, missing = 0n, from: string = entryPoint) {
  return chain.call({
    from,
    to: f.account,
    data: encodeFunctionData({ abi: accountAbi, functionName: "validateUserOp", args: [op, userOpHash, missing] }),
  });
}

describe("XOnePQAccountFactory", () => {
  it("returns the CREATE2 address that the TypeScript model predicts", async () => {
    const hash = keccak256("0x01");
    const onChain = await chain.call({
      from: stranger,
      to: factory,
      isStatic: true,
      data: encodeFunctionData({ abi: factoryAbi, functionName: "getAddress", args: [1, hash, 42n] }),
    });
    assert.equal(`0x${onChain.returnData.slice(-40)}`, predictAccountAddress({ factory, entryPoint, scheme: 1, ownerPubKeyHash: hash, salt: 42n }).toLowerCase());
  });

  it("deploys once, and a second createAccount returns the same account", async () => {
    const hash = keccak256("0x02");
    const predicted = predictAccountAddress({ factory, entryPoint, scheme: 2, ownerPubKeyHash: hash, salt: 7n });
    assert.equal(await chain.codeOf(predicted), "0x");
    const first = await chain.call({ from: stranger, to: factory, data: createData(2, hash, 7n) });
    assert.equal(first.ok, true, first.error);
    assert.equal(`0x${first.returnData.slice(-40)}`, predicted.toLowerCase());
    assert.notEqual(await chain.codeOf(predicted), "0x");
    const second = await chain.call({ from: stranger, to: factory, data: createData(2, hash, 7n) });
    assert.equal(second.ok, true, second.error);
    assert.equal(`0x${second.returnData.slice(-40)}`, predicted.toLowerCase());
  });

  it("gives different accounts for different salts, schemes and owners", () => {
    const h = keccak256("0x03");
    const base = predictAccountAddress({ factory, entryPoint, scheme: 1, ownerPubKeyHash: h, salt: 0n });
    assert.notEqual(base, predictAccountAddress({ factory, entryPoint, scheme: 1, ownerPubKeyHash: h, salt: 1n }));
    assert.notEqual(base, predictAccountAddress({ factory, entryPoint, scheme: 2, ownerPubKeyHash: h, salt: 0n }));
    assert.notEqual(base, predictAccountAddress({ factory, entryPoint, scheme: 1, ownerPubKeyHash: keccak256("0x04"), salt: 0n }));
  });

  it("refuses a scheme that has no verifier", async () => {
    for (const bad of [0, 3, 255]) {
      const r = await chain.call({ from: stranger, to: factory, data: createData(bad, keccak256("0x05"), 1n) });
      assert.equal(r.ok, false, `scheme ${bad} should revert`);
      assert.ok(r.returnData.startsWith(sel("UnsupportedScheme(uint8)")));
    }
  });

  it("builds initCode that the factory can execute", async () => {
    const hash = keccak256("0x06");
    const initCode = encodeInitCode(factory, 1, hash, 11n);
    const r = await chain.call({ from: entryPoint, to: initCode.slice(0, 42), data: `0x${initCode.slice(42)}` });
    assert.equal(r.ok, true, r.error);
  });
});

for (const scheme of Object.values(SCHEMES)) {
  describe(`XOnePQAccount with ${scheme.label}`, () => {
    let f: Fixture;
    before(async () => {
      f = await newAccount(scheme);
    });

    it("exposes entryPoint, scheme and ownerPubKeyHash", async () => {
      const read = async (name: "entryPoint" | "scheme" | "ownerPubKeyHash") =>
        (await chain.call({ from: stranger, to: f.account, isStatic: true, data: encodeFunctionData({ abi: accountAbi, functionName: name }) })).returnData;
      assert.equal(`0x${(await read("entryPoint")).slice(-40)}`, entryPoint.toLowerCase());
      assert.equal(word(await read("scheme")), BigInt(scheme.contractId));
      assert.equal(await read("ownerPubKeyHash"), f.hash);
    });

    it("returns 0 for a valid signature", async () => {
      const { op, userOpHash } = signedOp(f);
      const r = await validate(f, op, userOpHash);
      assert.equal(r.ok, true, r.error);
      assert.equal(word(r.returnData), 0n);
      // the verify precompile ran: its gas is part of the call
      assert.ok(r.gasUsed > scheme.baseGas, `gas used ${r.gasUsed}`);
    });

    it("returns 1 for a flipped signature byte", async () => {
      const { op, userOpHash } = signedOp(f);
      const sig = hexToBytes(op.signature);
      const last = sig.length - 100;
      sig[last] = (sig[last] ?? 0) ^ 0x01;
      const r = await validate(f, { ...op, signature: bytesToHex(sig) }, userOpHash);
      assert.equal(r.ok, true, r.error);
      assert.equal(word(r.returnData), SIG_FAILED);
    });

    it("returns 1 when the operation hash differs from the signed one", async () => {
      const { op } = signedOp(f);
      const r = await validate(f, op, keccak256("0x99"));
      assert.equal(word(r.returnData), SIG_FAILED);
    });

    it("returns 1 for a key that does not match ownerPubKeyHash, even with a valid signature", async () => {
      const other = scheme.keygen();
      const { userOpHash, op } = signedOp(f);
      const sig = scheme.sign(hexToBytes(userOpHash), other.secretKey);
      const r = await validate(f, { ...op, signature: packUserOpSignature(other.publicKey, sig) }, userOpHash);
      assert.equal(word(r.returnData), SIG_FAILED);
    });

    it("returns 1 for a key or signature of the wrong size and for a short blob", async () => {
      const { op, userOpHash } = signedOp(f);
      const good = hexToBytes(op.signature);
      assert.equal(word((await validate(f, { ...op, signature: "0x" }, userOpHash)).returnData), SIG_FAILED);
      assert.equal(word((await validate(f, { ...op, signature: "0x1234" }, userOpHash)).returnData), SIG_FAILED);
      const unpackedSig = packUserOpSignature(f.publicKey, new Uint8Array(scheme.signatureBytes - 1).fill(1));
      assert.equal(word((await validate(f, { ...op, signature: unpackedSig }, userOpHash)).returnData), SIG_FAILED);
      assert.ok(good.length > 128);
    });

    it("returns 1, never reverts, for a malformed signature encoding", async () => {
      const { op, userOpHash } = signedOp(f);
      const word32 = (v: bigint) => pad(toHex(v), { size: 32 }).slice(2);
      const malformed: Hex[] = [
        // first offset points past the end
        `0x${word32(10_000n)}${word32(64n)}${"00".repeat(64)}`,
        // offset at 2^255: offset + 32 would overflow
        `0x${word32(1n << 255n)}${word32(64n)}${"00".repeat(64)}`,
        // length reaches past the end
        `0x${word32(64n)}${word32(96n)}${word32(10_000n)}${"00".repeat(32)}`,
        // a valid encoding with its second length enlarged past the end
        (() => {
          const b = hexToBytes(op.signature);
          const off2 = Number(BigInt(bytesToHex(b.slice(32, 64))));
          b.set(hexToBytes(`0x${word32(BigInt(b.length))}`), off2);
          return bytesToHex(b);
        })(),
      ];
      for (const signature of malformed) {
        const r = await validate(f, { ...op, signature }, userOpHash);
        assert.equal(r.ok, true, `reverted instead of returning SIG_VALIDATION_FAILED: ${r.error}`);
        assert.equal(word(r.returnData), SIG_FAILED);
      }
    });

    it("pays missingAccountFunds to the EntryPoint", async () => {
      const { op, userOpHash } = signedOp(f);
      const before = await chain.balanceOf(entryPoint);
      const r = await validate(f, op, userOpHash, 12_345n);
      assert.equal(word(r.returnData), 0n);
      assert.equal((await chain.balanceOf(entryPoint)) - before, 12_345n);
    });

    it("rejects validateUserOp, execute and executeBatch from anyone but the EntryPoint", async () => {
      const { op, userOpHash } = signedOp(f);
      const notEp = sel("NotEntryPoint()");
      const v = await validate(f, op, userOpHash, 0n, stranger);
      assert.equal(v.ok, false);
      assert.ok(v.returnData.startsWith(notEp));
      const e = await chain.call({ from: stranger, to: f.account, data: encodeExecute(alice, 1n) });
      assert.equal(e.ok, false);
      assert.ok(e.returnData.startsWith(notEp));
      const b = await chain.call({ from: stranger, to: f.account, data: encodeExecuteBatch([{ target: alice, value: 1n, data: "0x" }]) });
      assert.equal(b.ok, false);
      assert.ok(b.returnData.startsWith(notEp));
    });

    it("execute sends value", async () => {
      const before = await chain.balanceOf(bob);
      const r = await chain.call({ from: entryPoint, to: f.account, data: encodeExecute(bob, 500n) });
      assert.equal(r.ok, true, r.error);
      assert.equal((await chain.balanceOf(bob)) - before, 500n);
    });

    it("executeBatch runs every call in order", async () => {
      const a0 = await chain.balanceOf(alice);
      const b0 = await chain.balanceOf(bob);
      const r = await chain.call({
        from: entryPoint,
        to: f.account,
        data: encodeExecuteBatch([
          { target: alice, value: 3n, data: "0x" },
          { target: bob, value: 4n, data: "0x" },
        ]),
      });
      assert.equal(r.ok, true, r.error);
      assert.equal((await chain.balanceOf(alice)) - a0, 3n);
      assert.equal((await chain.balanceOf(bob)) - b0, 4n);
    });

    it("executeBatch reverts with CallFailed when one call fails", async () => {
      const r = await chain.call({
        from: entryPoint,
        to: f.account,
        data: encodeExecuteBatch([
          { target: alice, value: 1n, data: "0x" },
          { target: bob, value: 10n ** 30n, data: "0x" },
        ]),
      });
      assert.equal(r.ok, false);
      assert.ok(r.returnData.startsWith(sel("CallFailed(uint256,bytes)")));
    });

    it("accepts plain value transfers through receive()", async () => {
      const before = await chain.balanceOf(f.account);
      const r = await chain.call({ from: stranger, to: f.account, data: "0x", value: 77n });
      assert.equal(r.ok, true, r.error);
      assert.equal((await chain.balanceOf(f.account)) - before, 77n);
    });
  });
}
