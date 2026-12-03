import { Inject, Injectable } from "@nestjs/common";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  DEMO_GLINA_TOKEN,
  DEMO_GLINA_VAULT,
  SIGNER_ROLE,
  type OnChainVersion,
} from "@verity/shared";
import {
  createPublicClient,
  createWalletClient,
  http,
  parseAbi,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { APP_OPTIONS, type AppOptions } from "../config/tokens.js";

// Hardhat Account #0 placeholder used solely as local publisher tx sender in demos
const LOCAL_PUBLISHER_KEY: Hex =
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

const REGISTRY_ABI = parseAbi([
  "function latest() view returns ((uint64 version, bytes32 registryHash, uint64 validUntil, address signer, bool exists, bool revoked, string revokeReason))",
  "function get(uint64 version) view returns ((uint64 version, bytes32 registryHash, uint64 validUntil, address signer, bool exists, bool revoked, string revokeReason))",
  "function publish(uint64 version, bytes32 registryHash, uint64 validUntil, address signer)",
  "function revoke(uint64 version, string reason)",
  "function hasRole(bytes32 role, address account) view returns (bool)",
  "function grantRole(bytes32 role, address account)",
]);

export interface LocalDeploymentAddresses {
  registroOficial?: Address;
  mockGlinaUSD?: Address;
  mockGlinaVault?: Address;
  mockDrainer?: Address;
}

export interface OnChainVersionRecord extends OnChainVersion {
  chainId: number;
  contractAddress: Address;
  revokeReason: string;
}

@Injectable()
export class ChainGatewayService {
  private readonly rpcUrl: string | null;
  private readonly contractAddress: Address | null;
  private readonly localDeployment: LocalDeploymentAddresses;

  constructor(@Inject(APP_OPTIONS) private readonly options: AppOptions) {
    this.localDeployment = this.loadLocalDeployment();
    const configuredRpc = this.options.chainRpcUrl ?? process.env.CHAIN_RPC_URL ?? null;
    const configuredContract =
      (this.options.registryContractAddress as Address | undefined) ??
      (process.env.REGISTRY_CONTRACT_ADDRESS as Address | undefined) ??
      this.localDeployment.registroOficial ??
      null;

    this.contractAddress = configuredContract;
    this.rpcUrl =
      configuredRpc ?? (this.localDeployment.registroOficial ? "http://127.0.0.1:8545" : null);
  }

  isConfigured(): boolean {
    return Boolean(this.rpcUrl && this.contractAddress);
  }

  getContractAddress(): Address | null {
    return this.contractAddress;
  }

  async readLatestRegistryVersion(): Promise<OnChainVersionRecord | null> {
    if (!this.rpcUrl || !this.contractAddress) return null;
    try {
      const client = createPublicClient({
        transport: http(this.rpcUrl, { timeout: 1_200, retryCount: 0 }),
      });
      const [chainId, record] = await Promise.all([
        client.getChainId(),
        client.readContract({
          address: this.contractAddress,
          abi: REGISTRY_ABI,
          functionName: "latest",
        }),
      ]);
      return {
        chainId,
        contractAddress: this.contractAddress,
        version: Number(record.version),
        registryHash: record.registryHash,
        validUntil: record.validUntil,
        signer: record.signer,
        exists: record.exists,
        revoked: record.revoked,
        revokeReason: record.revokeReason,
      };
    } catch {
      return null;
    }
  }

  async readRegistryVersion(version: number): Promise<OnChainVersionRecord | null> {
    if (!this.rpcUrl || !this.contractAddress) return null;
    try {
      const client = createPublicClient({
        transport: http(this.rpcUrl, { timeout: 1_200, retryCount: 0 }),
      });
      const [chainId, record] = await Promise.all([
        client.getChainId(),
        client.readContract({
          address: this.contractAddress,
          abi: REGISTRY_ABI,
          functionName: "get",
          args: [BigInt(version)],
        }),
      ]);
      return {
        chainId,
        contractAddress: this.contractAddress,
        version: Number(record.version),
        registryHash: record.registryHash,
        validUntil: record.validUntil,
        signer: record.signer,
        exists: record.exists,
        revoked: record.revoked,
        revokeReason: record.revokeReason,
      };
    } catch {
      return null;
    }
  }

  async publishRegistryVersion(input: {
    version: bigint;
    registryHash: Hex;
    validUntil: bigint;
    signer: Address;
  }): Promise<Hex | null> {
    if (!this.rpcUrl || !this.contractAddress) return null;
    try {
      const account = privateKeyToAccount(LOCAL_PUBLISHER_KEY);
      const transport = http(this.rpcUrl, { timeout: 1_500, retryCount: 0 });
      const publicClient = createPublicClient({ transport });
      const walletClient = createWalletClient({ account, transport });

      const hasSignerRole = await publicClient.readContract({
        address: this.contractAddress,
        abi: REGISTRY_ABI,
        functionName: "hasRole",
        args: [SIGNER_ROLE, input.signer],
      });
      if (!hasSignerRole) {
        const grantTx = await walletClient.writeContract({
          chain: null,
          address: this.contractAddress,
          abi: REGISTRY_ABI,
          functionName: "grantRole",
          args: [SIGNER_ROLE, input.signer],
        });
        await publicClient.waitForTransactionReceipt({ hash: grantTx });
      }

      const publishTx = await walletClient.writeContract({
        chain: null,
        address: this.contractAddress,
        abi: REGISTRY_ABI,
        functionName: "publish",
        args: [input.version, input.registryHash, input.validUntil, input.signer],
      });
      await publicClient.waitForTransactionReceipt({ hash: publishTx });
      return publishTx;
    } catch {
      return null;
    }
  }

  async revokeRegistryVersion(version: number, reason: string): Promise<string | null> {
    if (!this.rpcUrl || !this.contractAddress) return null;
    try {
      const account = privateKeyToAccount(LOCAL_PUBLISHER_KEY);
      const walletClient = createWalletClient({
        account,
        transport: http(this.rpcUrl, { timeout: 1_500, retryCount: 0 }),
      });
      return await walletClient.writeContract({
        chain: null,
        address: this.contractAddress,
        abi: REGISTRY_ABI,
        functionName: "revoke",
        args: [BigInt(version), reason.slice(0, 280)],
      });
    } catch {
      return null;
    }
  }

  async simulateCall(params: {
    from: Address;
    to: Address;
    valueWei: bigint;
    data: Hex;
  }): Promise<boolean> {
    if (!this.rpcUrl) return false;
    try {
      const client = createPublicClient({
        transport: http(this.rpcUrl, { timeout: 900, retryCount: 0 }),
      });
      const target = this.mapDemoAddress(params.to);
      await client.call({
        account: params.from,
        to: target,
        value: params.valueWei,
        data: params.data,
      });
      return true;
    } catch {
      return false;
    }
  }

  private mapDemoAddress(to: Address): Address {
    const lower = to.toLowerCase();
    if (lower === DEMO_GLINA_TOKEN.toLowerCase() && this.localDeployment.mockGlinaUSD) {
      return this.localDeployment.mockGlinaUSD;
    }
    if (lower === DEMO_GLINA_VAULT.toLowerCase() && this.localDeployment.mockGlinaVault) {
      return this.localDeployment.mockGlinaVault;
    }
    return to;
  }

  private loadLocalDeployment(): LocalDeploymentAddresses {
    const candidates = [
      resolve(import.meta.dirname, "../../../../contracts/.local-deployment.json"),
      resolve(process.cwd(), "../../contracts/.local-deployment.json"),
      resolve(process.cwd(), "contracts/.local-deployment.json"),
    ];
    const localFile = candidates.find((p) => existsSync(p));
    if (!localFile) return {};
    try {
      const parsed = JSON.parse(readFileSync(localFile, "utf8")) as Record<string, unknown>;
      const validAddr = (v: unknown): Address | undefined =>
        typeof v === "string" && /^0x[a-fA-F0-9]{40}$/.test(v) ? (v as Address) : undefined;
      return {
        registroOficial: validAddr(parsed.registroOficial),
        mockGlinaUSD: validAddr(parsed.mockGlinaUSD),
        mockGlinaVault: validAddr(parsed.mockGlinaVault),
        mockDrainer: validAddr(parsed.mockDrainer),
      };
    } catch {
      return {};
    }
  }
}
