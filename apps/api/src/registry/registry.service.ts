import { Inject, Injectable, type OnModuleInit } from "@nestjs/common";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import type Database from "better-sqlite3";
import {
  FICTIONAL_DEMO_SIGNER_KEY,
  hashRegistry,
  signedRegistrySchema,
  verifyRegistryEip712,
  type OnChainProof,
  type SignedRegistry,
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
import { APP_LOGGER, APP_OPTIONS, DATABASE_CONN, type AppOptions } from "../config/tokens.js";
import type { Logger } from "../logger.js";
import { SiemService } from "../siem/siem.service.js";

const REGISTRY_ABI = parseAbi([
  "function get(uint64 version) view returns ((uint64 version, bytes32 registryHash, uint64 validUntil, bool exists, bool revoked, string revokeReason))",
  "function latest() view returns ((uint64 version, bytes32 registryHash, uint64 validUntil, bool exists, bool revoked, string revokeReason))",
  "function revoke(uint64 version, string reason)",
]);

export interface RegistrySnapshot {
  registry: SignedRegistry | null;
  registryHash: Hex | null;
  signatureValid: boolean;
  onChainProof: OnChainProof;
}

@Injectable()
export class RegistryService implements OnModuleInit {
  private registry: SignedRegistry | null = null;
  private registryHash: Hex | null = null;
  private signatureValid = false;
  private localRevoked = false;
  private localRevokeReason: string | null = null;

  constructor(
    @Inject(APP_OPTIONS) private readonly options: AppOptions,
    @Inject(DATABASE_CONN) private readonly db: Database.Database,
    @Inject(APP_LOGGER) private readonly logger: Logger,
    @Inject(SiemService) private readonly siem: SiemService,
  ) {}

  async onModuleInit(): Promise<void> {
    await this.reloadRegistry();
  }

  async reloadRegistry(): Promise<void> {
    try {
      const raw: unknown = JSON.parse(readFileSync(this.options.sampleRegistryPath, "utf8"));
      const parsed = signedRegistrySchema.parse(raw);
      const check = await verifyRegistryEip712(parsed);
      this.registry = parsed;
      this.registryHash = check.registryHash;
      this.signatureValid = check.valid;

      if (!check.valid) {
        this.siem.recordEvent({
          type: "invalid_registry_signature",
          severity: "critical",
          source: "registry-loader",
          summary: "Assinatura EIP-712 do registro ativo não confere com o assinante.",
        });
      }

      const existing = this.db
        .prepare(`SELECT revoked, revoke_reason AS revokeReason FROM registry_snapshots WHERE version = ?`)
        .get(parsed.version) as { revoked: number; revokeReason: string | null } | undefined;

      if (existing) {
        this.localRevoked = existing.revoked === 1;
        this.localRevokeReason = existing.revokeReason;
      } else {
        this.db
          .prepare(
            `INSERT INTO registry_snapshots (version, canonical_hash, valid_until, payload, revoked, revoke_reason, stored_at)
             VALUES (?, ?, ?, ?, 0, NULL, ?)`,
          )
          .run(
            parsed.version,
            check.registryHash,
            parsed.validUntil,
            JSON.stringify(parsed),
            (this.options.now ?? (() => new Date()))().toISOString(),
          );
      }
    } catch {
      this.logger.log("error", "sample_registry_invalid");
      this.registry = null;
      this.registryHash = null;
      this.signatureValid = false;
    }
  }

  private resolveContractConfig(): { rpcUrl: string | null; contractAddress: Address | null } {
    let rpcUrl = this.options.chainRpcUrl ?? process.env.CHAIN_RPC_URL ?? null;
    let contractAddress =
      (this.options.registryContractAddress as Address | undefined) ??
      (process.env.REGISTRY_CONTRACT_ADDRESS as Address | undefined) ??
      null;

    if (!contractAddress) {
      const localFile = resolve(import.meta.dirname, "../../../contracts/.local-deployment.json");
      if (existsSync(localFile)) {
        try {
          const deployment = JSON.parse(readFileSync(localFile, "utf8")) as {
            registroOficial?: string;
          };
          if (deployment.registroOficial && /^0x[a-fA-F0-9]{40}$/.test(deployment.registroOficial)) {
            contractAddress = deployment.registroOficial as Address;
            rpcUrl = rpcUrl ?? "http://127.0.0.1:8545";
          }
        } catch {
          // ignore malformed local deployment file
        }
      }
    }

    return { rpcUrl, contractAddress };
  }

  async getSnapshot(): Promise<RegistrySnapshot> {
    if (!this.registry) {
      return {
        registry: null,
        registryHash: null,
        signatureValid: false,
        onChainProof: {
          verified: false,
          chainId: null,
          contractAddress: null,
          version: null,
          hashMatchesOnChain: null,
          revokedOnChain: null,
          source: "local_registry",
        },
      };
    }

    if (this.localRevoked) {
      return {
        registry: this.registry,
        registryHash: this.registryHash,
        signatureValid: this.signatureValid,
        onChainProof: {
          verified: true,
          chainId: 31337,
          contractAddress: this.resolveContractConfig().contractAddress,
          version: this.registry.version,
          hashMatchesOnChain: true,
          revokedOnChain: true,
          revokeReason: this.localRevokeReason ?? "Revogado em resposta a incidente",
          source: "local_registry",
        },
      };
    }

    const { rpcUrl, contractAddress } = this.resolveContractConfig();
    if (rpcUrl && contractAddress) {
      try {
        const client = createPublicClient({
          transport: http(rpcUrl, { timeout: 1_200, retryCount: 0 }),
        });
        const [chainId, record] = await Promise.all([
          client.getChainId(),
          client.readContract({
            address: contractAddress,
            abi: REGISTRY_ABI,
            functionName: "get",
            args: [BigInt(this.registry.version)],
          }),
        ]);
        const expectedHash = hashRegistry(this.registry);
        const hashMatchesOnChain =
          record.exists && record.registryHash.toLowerCase() === expectedHash.toLowerCase();

        return {
          registry: this.registry,
          registryHash: this.registryHash,
          signatureValid: this.signatureValid,
          onChainProof: {
            verified: record.exists && hashMatchesOnChain && !record.revoked,
            chainId,
            contractAddress,
            version: Number(record.version),
            hashMatchesOnChain,
            revokedOnChain: record.revoked,
            revokeReason: record.revoked ? record.revokeReason : null,
            source: "onchain",
          },
        };
      } catch {
        // Fallback determinístico quando o nó local/testnet estiver desligado
      }
    }

    return {
      registry: this.registry,
      registryHash: this.registryHash,
      signatureValid: this.signatureValid,
      onChainProof: {
        verified: this.signatureValid,
        chainId: null,
        contractAddress,
        version: this.registry.version,
        hashMatchesOnChain: null,
        revokedOnChain: false,
        revokeReason: null,
        source: "local_registry",
      },
    };
  }

  async revokeActiveVersion(reason: string): Promise<{
    revokedVersion: number;
    onChainTxHash: string | null;
  }> {
    const version = this.registry?.version ?? 1;
    this.localRevoked = true;
    this.localRevokeReason = reason;
    this.db
      .prepare(`UPDATE registry_snapshots SET revoked = 1, revoke_reason = ? WHERE version = ?`)
      .run(reason, version);

    let onChainTxHash: string | null = null;
    const { rpcUrl, contractAddress } = this.resolveContractConfig();
    if (rpcUrl && contractAddress) {
      try {
        const account = privateKeyToAccount(this.options.demoSignerKey ?? FICTIONAL_DEMO_SIGNER_KEY);
        const walletClient = createWalletClient({
          account,
          transport: http(rpcUrl, { timeout: 1_500, retryCount: 0 }),
        });
        onChainTxHash = await walletClient.writeContract({
          chain: null,
          address: contractAddress,
          abi: REGISTRY_ABI,
          functionName: "revoke",
          args: [BigInt(version), reason.slice(0, 280)],
        });
      } catch {
        onChainTxHash = null;
      }
    }

    this.siem.recordEvent({
      type: "emergency_revoke_triggered",
      severity: "critical",
      source: "admin-kill-switch",
      summary: `Versão ${version} revogada: ${reason.slice(0, 120)}`,
    });

    return { revokedVersion: version, onChainTxHash };
  }

  restoreDemoState(): void {
    this.localRevoked = false;
    this.localRevokeReason = null;
    if (this.registry) {
      this.db
        .prepare(`UPDATE registry_snapshots SET revoked = 0, revoke_reason = NULL WHERE version = ?`)
        .run(this.registry.version);
    }
  }
}
