import { decodeFunctionData, formatUnits, parseAbi, type Address, type Hex } from "viem";
import { z } from "zod";
import type { SignedRegistry } from "./registry.js";

export const walletRiskLevelSchema = z.enum(["low", "attention", "danger"]);

export const walletTransactionInputSchema = z.strictObject({
  mode: z.literal("transaction"),
  scenarioId: z.string().max(64).optional(),
  from: z.string().regex(/^0x[a-fA-F0-9]{40}$/),
  to: z.string().regex(/^0x[a-fA-F0-9]{40}$/),
  valueWei: z.string().regex(/^\d+$/).default("0"),
  data: z.string().regex(/^0x([a-fA-F0-9]{2})*$/),
  chainId: z.number().int().positive().default(31337),
});

export const walletTypedDataInputSchema = z.strictObject({
  mode: z.literal("typed_data"),
  scenarioId: z.string().max(64).optional(),
  from: z.string().regex(/^0x[a-fA-F0-9]{40}$/),
  domainName: z.string().min(1).max(120),
  verifyingContract: z.string().regex(/^0x[a-fA-F0-9]{40}$/),
  primaryType: z.enum(["Permit", "PermitSingle", "TransferAuthorization", "UnknownTypedData"]),
  message: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])),
  chainId: z.number().int().positive().default(31337),
});

export const walletInspectRequestSchema = z.discriminatedUnion("mode", [
  walletTransactionInputSchema,
  walletTypedDataInputSchema,
]);

export const balanceDiffItemSchema = z.strictObject({
  asset: z.string(),
  before: z.string(),
  after: z.string(),
  delta: z.string(),
});

export const permissionDiffItemSchema = z.strictObject({
  asset: z.string(),
  spender: z.string(),
  before: z.string(),
  after: z.string(),
  unlimited: z.boolean(),
});

export const decodedSubCallSchema = z.strictObject({
  decodedFunction: z.string(),
  spender: z.string().nullable(),
  unlimited: z.boolean(),
});

export const walletInspectResponseSchema = z.strictObject({
  riskLevel: walletRiskLevelSchema,
  decodedFunction: z.string(),
  targetContract: z.string(),
  targetRecognized: z.boolean(),
  spender: z.string().nullable(),
  spenderRecognized: z.boolean().nullable(),
  simulationSource: z.enum(["evm_local", "static_fallback"]),
  rawHexView: z.string(),
  humanSummary: z.string(),
  linaSummary: z.string(),
  reasons: z.array(z.string()).min(1),
  balancesBeforeAfter: z.array(balanceDiffItemSchema),
  permissionsBeforeAfter: z.array(permissionDiffItemSchema),
  decodedSubCalls: z.array(decodedSubCallSchema).optional(),
  postSignAttackSimulation: z.array(z.string()).optional(),
  checkedAt: z.iso.datetime(),
});

export const walletScenarioSchema = z.strictObject({
  id: z.string(),
  title: z.string(),
  category: z.enum(["legitimo", "malicioso"]),
  expectedRisk: walletRiskLevelSchema,
  description: z.string(),
  request: walletInspectRequestSchema,
});

export type WalletRiskLevel = z.infer<typeof walletRiskLevelSchema>;
export type WalletInspectRequest = z.infer<typeof walletInspectRequestSchema>;
export type WalletInspectResponse = z.infer<typeof walletInspectResponseSchema>;
export type WalletScenario = z.infer<typeof walletScenarioSchema>;

export const ERC20_AND_NFT_ABI = parseAbi([
  "function transfer(address to, uint256 amount) returns (bool)",
  "function approve(address spender, uint256 amount) returns (bool)",
  "function increaseAllowance(address spender, uint256 addedValue) returns (bool)",
  "function transferFrom(address from, address to, uint256 amount) returns (bool)",
  "function setApprovalForAll(address operator, bool approved)",
  "function deposit(uint256 amount)",
  "function withdraw(uint256 amount)",
  "function claimReward(address recipient)",
  "function multicall(bytes[] data) returns (bytes[] results)",
]);

export const MAX_UINT256 = (1n << 256n) - 1n;
export const UNLIMITED_THRESHOLD = 1n << 200n;

export const DEMO_INVESTOR_WALLET: Address = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
export const DEMO_GLINA_TOKEN: Address = "0x3333333333333333333333333333333333333333";
export const DEMO_GLINA_VAULT: Address = "0x4444444444444444444444444444444444444444";
export const DEMO_NFT_COLLECTION: Address = "0x5555555555555555555555555555555555555555";
export const DEMO_DRAINER_CONTRACT: Address = "0x9999999999999999999999999999999999999999";

export function isWalletInOfficialRegistry(address: string, registry: SignedRegistry): boolean {
  const normalized = address.toLowerCase();
  return registry.entries.some(
    (entry) =>
      entry.type === "wallet" &&
      entry.status === "active" &&
      entry.value.toLowerCase() === normalized,
  );
}

export function formatTokenAmount(raw: bigint, decimals = 6): string {
  if (raw >= UNLIMITED_THRESHOLD) {
    return "ILIMITADO (MaxUint256)";
  }
  return formatUnits(raw, decimals);
}

export interface DecodedSubCall {
  decodedFunction: string;
  spender: string | null;
  unlimited: boolean;
  approvedFlag: boolean | null;
}

export interface StaticDecodeResult {
  decodedFunction: string;
  targetContract: string;
  spender: string | null;
  recipient: string | null;
  amount: bigint | null;
  unlimited: boolean;
  approvedFlag: boolean | null;
  unknownCalldata: boolean;
  deadlineSeconds: number | null;
  subCalls: DecodedSubCall[];
}

export function decodeWalletInput(input: WalletInspectRequest): StaticDecodeResult {
  if (input.mode === "typed_data") {
    const spenderRaw = String(input.message["spender"] ?? input.message["to"] ?? "");
    const spender = /^0x[a-fA-F0-9]{40}$/.test(spenderRaw) ? spenderRaw : null;
    const rawValue = input.message["value"] ?? input.message["amount"] ?? "0";
    let amount: bigint | null;
    try {
      amount = BigInt(String(rawValue));
    } catch {
      amount = null;
    }
    const unlimited = amount !== null && amount >= UNLIMITED_THRESHOLD;
    const deadlineRaw = input.message["deadline"] ?? input.message["expiration"];
    const deadlineSeconds =
      typeof deadlineRaw === "number"
        ? deadlineRaw
        : typeof deadlineRaw === "string" && /^\d+$/.test(deadlineRaw)
          ? Number(deadlineRaw)
          : null;

    return {
      decodedFunction: `EIP-712 ${input.primaryType}`,
      targetContract: input.verifyingContract,
      spender,
      recipient: spender,
      amount,
      unlimited,
      approvedFlag: true,
      unknownCalldata: input.primaryType === "UnknownTypedData",
      deadlineSeconds,
      subCalls: [],
    };
  }

  if (input.data === "0x") {
    return {
      decodedFunction: "ETH Native Transfer",
      targetContract: input.to,
      spender: null,
      recipient: input.to,
      amount: BigInt(input.valueWei),
      unlimited: false,
      approvedFlag: null,
      unknownCalldata: false,
      deadlineSeconds: null,
      subCalls: [],
    };
  }

  return decodeCalldataBytes(input.data as Hex, input.to, 0);
}

function decodeCalldataBytes(data: Hex, targetContract: string, depth: number): StaticDecodeResult {
  try {
    const decoded = decodeFunctionData({ abi: ERC20_AND_NFT_ABI, data });

    if (decoded.functionName === "multicall" && depth < 3) {
      const [calls] = decoded.args;
      const children = calls.map((innerHex) => decodeCalldataBytes(innerHex, targetContract, depth + 1));
      const flattened: DecodedSubCall[] = children.flatMap((c) =>
        c.subCalls.length > 0
          ? c.subCalls
          : [
              {
                decodedFunction: c.decodedFunction,
                spender: c.spender,
                unlimited: c.unlimited,
                approvedFlag: c.approvedFlag,
              },
            ],
      );
      const riskiest =
        children.find((c) => c.unlimited && c.spender) ??
        children.find((c) => c.spender !== null) ??
        children[0];
      const names = flattened.map((s) => s.decodedFunction.split("(")[0]).join(", ");

      return {
        decodedFunction: `multicall(${flattened.length} chamadas: ${names})`,
        targetContract,
        spender: riskiest?.spender ?? null,
        recipient: riskiest?.recipient ?? null,
        amount: riskiest?.amount ?? null,
        unlimited: children.some((c) => c.unlimited),
        approvedFlag: children.some((c) => c.approvedFlag === true) ? true : null,
        unknownCalldata: children.some((c) => c.unknownCalldata),
        deadlineSeconds: null,
        subCalls: flattened,
      };
    }

    if (decoded.functionName === "approve" || decoded.functionName === "increaseAllowance") {
      const [spender, amount] = decoded.args;
      return {
        decodedFunction: `${decoded.functionName}(address,uint256)`,
        targetContract,
        spender,
        recipient: null,
        amount,
        unlimited: amount >= UNLIMITED_THRESHOLD,
        approvedFlag: amount > 0n,
        unknownCalldata: false,
        deadlineSeconds: null,
        subCalls: [],
      };
    }
    if (decoded.functionName === "transfer") {
      const [recipient, amount] = decoded.args;
      return {
        decodedFunction: "transfer(address,uint256)",
        targetContract,
        spender: null,
        recipient,
        amount,
        unlimited: false,
        approvedFlag: null,
        unknownCalldata: false,
        deadlineSeconds: null,
        subCalls: [],
      };
    }
    if (decoded.functionName === "transferFrom") {
      const [, recipient, amount] = decoded.args;
      return {
        decodedFunction: "transferFrom(address,address,uint256)",
        targetContract,
        spender: recipient,
        recipient,
        amount,
        unlimited: false,
        approvedFlag: null,
        unknownCalldata: false,
        deadlineSeconds: null,
        subCalls: [],
      };
    }
    if (decoded.functionName === "setApprovalForAll") {
      const [operator, approved] = decoded.args;
      return {
        decodedFunction: "setApprovalForAll(address,bool)",
        targetContract,
        spender: operator,
        recipient: null,
        amount: null,
        unlimited: approved,
        approvedFlag: approved,
        unknownCalldata: false,
        deadlineSeconds: null,
        subCalls: [],
      };
    }
    if (decoded.functionName === "deposit" || decoded.functionName === "withdraw") {
      const [amount] = decoded.args;
      return {
        decodedFunction: `${decoded.functionName}(uint256)`,
        targetContract,
        spender: null,
        recipient: targetContract,
        amount,
        unlimited: false,
        approvedFlag: null,
        unknownCalldata: false,
        deadlineSeconds: null,
        subCalls: [],
      };
    }
    if (decoded.functionName === "claimReward") {
      const [recipient] = decoded.args;
      return {
        decodedFunction: "claimReward(address)",
        targetContract,
        spender: null,
        recipient,
        amount: 0n,
        unlimited: false,
        approvedFlag: null,
        unknownCalldata: false,
        deadlineSeconds: null,
        subCalls: [],
      };
    }
  } catch {
    // Calldata não reconhecida na ABI padrão
  }

  return {
    decodedFunction: `Seleção desconhecida (${data.slice(0, 10)})`,
    targetContract,
    spender: null,
    recipient: null,
    amount: null,
    unlimited: false,
    approvedFlag: null,
    unknownCalldata: true,
    deadlineSeconds: null,
    subCalls: [],
  };
}
