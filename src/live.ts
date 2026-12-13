// The live demo: deploy a PQ smart account with one user operation and send a transfer with another.
import {
  bytesToHex,
  createPublicClient,
  createWalletClient,
  defineChain,
  getAddress,
  hexToBytes,
  http,
  isAddress,
  keccak256,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { entryPointAbi, factoryAbi } from "./abi.ts";
import { packUserOpSignature } from "./precompile.ts";
import { getScheme, type SchemeName } from "./schemes.ts";
import {
  BundlerClient,
  ENTRY_POINT_V08,
  buildUserOp,
  encodeExecute,
  encodeInitCode,
  getUserOpHash,
  type PackedUserOperation,
  unpackUint128Pair,
} from "./userop.ts";
import { writeFileSync } from "node:fs";

export interface LiveConfig {
  rpcUrl: string;
  bundlerUrl: string;
  entryPoint: Address;
  factory: Address;
  funderPrivateKey: Hex;
  transferTo: Address;
  transferWei: bigint;
  salt: bigint;
  /** Extra funding on top of what each operation's prefund needs (FUND_WEI, default 0). */
  fundWei: bigint;
  seedHex?: Hex;
  /** Where to write the seed of a new key (PQ_SEED_FILE). The seed is never printed. */
  seedFile?: string;
}

function need(env: Record<string, string | undefined>, key: string): string {
  const v = env[key];
  if (!v) throw new Error(`${key} is required in live mode (see .env.example)`);
  return v;
}

export function readLiveConfig(env: Record<string, string | undefined>): LiveConfig {
  const factory = need(env, "FACTORY_ADDRESS");
  const entryPoint = env.ENTRY_POINT || ENTRY_POINT_V08;
  const transferTo = env.TRANSFER_TO || "0x000000000000000000000000000000000000dEaD";
  for (const [k, v] of [["FACTORY_ADDRESS", factory], ["ENTRY_POINT", entryPoint], ["TRANSFER_TO", transferTo]] as const) {
    if (!isAddress(v)) throw new Error(`${k} is not an address`);
  }
  const pk = need(env, "FUNDER_PRIVATE_KEY");
  if (!/^0x[0-9a-fA-F]{64}$/.test(pk)) throw new Error("FUNDER_PRIVATE_KEY must be 0x followed by 64 hex digits");
  return {
    rpcUrl: need(env, "RPC_URL"),
    bundlerUrl: need(env, "BUNDLER_URL"),
    entryPoint: getAddress(entryPoint),
    factory: getAddress(factory),
    funderPrivateKey: pk as Hex,
    transferTo: getAddress(transferTo),
    transferWei: BigInt(env.TRANSFER_WEI || "1"),
    salt: BigInt(env.SALT || "0"),
    fundWei: env.FUND_WEI ? BigInt(env.FUND_WEI) : 0n,
    seedHex: env.PQ_SEED ? (env.PQ_SEED as Hex) : undefined,
    seedFile: env.PQ_SEED_FILE || undefined,
  };
}

const withMargin = (n: bigint): bigint => (n * 12n) / 10n;

export async function runLiveDemo(schemeName: SchemeName, cfg: LiveConfig, log: (line: string) => void): Promise<void> {
  const scheme = getScheme(schemeName);
  const transport = http(cfg.rpcUrl);
  const probe = createPublicClient({ transport });
  const chainId = await probe.getChainId();
  const chain = defineChain({
    id: chainId,
    name: "xone-devnet",
    nativeCurrency: { name: "Native", symbol: "NATIVE", decimals: 18 },
    rpcUrls: { default: { http: [cfg.rpcUrl] } },
  });
  const publicClient = createPublicClient({ chain, transport });
  const funder = privateKeyToAccount(cfg.funderPrivateKey);
  const wallet = createWalletClient({ account: funder, chain, transport });
  const bundler = new BundlerClient(cfg.bundlerUrl);

  for (const [what, addr] of [["EntryPoint", cfg.entryPoint], ["factory", cfg.factory]] as const) {
    const code = await publicClient.getCode({ address: addr });
    if (!code || code === "0x") throw new Error(`no contract code for the ${what} at ${addr}`);
  }

  const seed = cfg.seedHex ? hexToBytes(cfg.seedHex) : crypto.getRandomValues(new Uint8Array(scheme.seedBytes));
  if (seed.length !== scheme.seedBytes) throw new Error(`PQ_SEED must be ${scheme.seedBytes} bytes for ${scheme.label}`);
  const { publicKey, secretKey } = scheme.keygen(seed);
  const ownerPubKeyHash = keccak256(bytesToHex(publicKey));
  if (!cfg.seedHex) {
    // The seed is the private key: never print it. Save it only where the user asked.
    if (cfg.seedFile) {
      writeFileSync(cfg.seedFile, bytesToHex(seed) + "\n", { mode: 0o600, flag: "wx" });
      log(`new key; seed written to ${cfg.seedFile} (set PQ_SEED from it to reuse this account)`);
    } else {
      log("new key; not saved (set PQ_SEED_FILE to keep it), so this account cannot be reused");
    }
  }

  const factoryArgs = [scheme.contractId, ownerPubKeyHash, cfg.salt] as const;
  const sender = await publicClient.readContract({ address: cfg.factory, abi: factoryAbi, functionName: "getAddress", args: factoryArgs });
  log(`${scheme.label} account (counterfactual) ${sender}`);

  // Top up the account so it can pay the EntryPoint prefund of the next operation:
  // (verificationGasLimit + callGasLimit + preVerificationGas) * maxFeePerGas, minus what it
  // already holds in the EntryPoint deposit. A fixed amount is too small for PQ operations: a
  // deploy op with a 5-8 KB signature costs about 0.02 at 25 gwei.
  const ensurePrefund = async (op: PackedUserOperation): Promise<void> => {
    const [verificationGasLimit, callGasLimit] = unpackUint128Pair(op.accountGasLimits);
    const [, maxFee] = unpackUint128Pair(op.gasFees);
    const required = (verificationGasLimit + callGasLimit + op.preVerificationGas) * maxFee + cfg.fundWei;
    const [balance, deposit] = await Promise.all([
      publicClient.getBalance({ address: sender }),
      publicClient.readContract({ address: cfg.entryPoint, abi: entryPointAbi, functionName: "balanceOf", args: [sender] }),
    ]);
    if (balance + deposit >= required) return;
    const value = required - balance - deposit;
    const hash = await wallet.sendTransaction({ to: sender, value });
    await publicClient.waitForTransactionReceipt({ hash });
    log(`funded ${sender} with ${value} wei for the prefund (tx ${hash})`);
  };

  const fees = await publicClient.estimateFeesPerGas();
  const maxFeePerGas = fees.maxFeePerGas ?? (await publicClient.getGasPrice());
  const maxPriorityFeePerGas = fees.maxPriorityFeePerGas ?? 0n;
  const dummySignature = packUserOpSignature(publicKey, new Uint8Array(scheme.signatureBytes));

  const send = async (label: string, initCode: Hex, callData: Hex): Promise<void> => {
    const nonce = await publicClient.readContract({ address: cfg.entryPoint, abi: entryPointAbi, functionName: "getNonce", args: [sender, 0n] });
    const draft = buildUserOp({
      sender,
      nonce,
      initCode,
      callData,
      verificationGasLimit: 1_000_000n,
      callGasLimit: 200_000n,
      preVerificationGas: 200_000n,
      maxFeePerGas,
      maxPriorityFeePerGas,
      signature: dummySignature,
    });
    // The bundler simulates the draft during estimation, and EntryPoint makes the account pay the
    // prefund there too (AA21 otherwise) unless the bundler can override balances on this RPC.
    await ensurePrefund(draft);
    const est = await bundler.estimateUserOperationGas(draft, cfg.entryPoint);
    const sized: PackedUserOperation = buildUserOp({
      sender,
      nonce,
      initCode,
      callData,
      verificationGasLimit: withMargin(est.verificationGasLimit),
      callGasLimit: withMargin(est.callGasLimit),
      preVerificationGas: withMargin(est.preVerificationGas),
      maxFeePerGas,
      maxPriorityFeePerGas,
    });
    await ensurePrefund(sized);
    const userOpHash = getUserOpHash(sized, cfg.entryPoint, chainId);
    const signature = scheme.sign(hexToBytes(userOpHash), secretKey);
    const signed = { ...sized, signature: packUserOpSignature(publicKey, signature) };
    const sent = await bundler.sendUserOperation(signed, cfg.entryPoint);
    log(`${label}: sent ${sent}`);
    const receipt = await bundler.waitForReceipt(sent);
    log(`${label}: ${receipt.success ? "success" : "reverted"} in tx ${receipt.receipt.transactionHash}`);
    if (!receipt.success) throw new Error(`${label} did not succeed`);
  };

  const code = await publicClient.getCode({ address: sender });
  if (!code || code === "0x") {
    await send("userop #1 (deploy)", encodeInitCode(cfg.factory, scheme.contractId, ownerPubKeyHash, cfg.salt), "0x");
  } else {
    log("account already deployed; skipping userop #1");
  }
  await send("userop #2 (transfer)", "0x", encodeExecute(cfg.transferTo, cfg.transferWei));
  const after = await publicClient.getBalance({ address: cfg.transferTo });
  log(`recipient ${cfg.transferTo} balance: ${after} wei`);
}
