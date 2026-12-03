import { Inject, Injectable, type OnModuleInit } from "@nestjs/common";
import { readFileSync } from "node:fs";
import type Database from "better-sqlite3";
import {
  assessCommitment,
  buildRegistryIndex,
  FICTIONAL_DEMO_SIGNER_KEY,
  hashRegistry,
  recoverRegistrySigner,
  signedRegistrySchema,
  verifyRegistryEip712,
  type OnChainProof,
  type RegistryIndex,
  type RegistryPayload,
  type SignedRegistry,
} from "@verity/shared";
import { getAddress, type Hex } from "viem";
import { ChainGatewayService } from "../chain/chain-gateway.service.js";
import { APP_LOGGER, APP_OPTIONS, DATABASE_CONN, type AppOptions } from "../config/tokens.js";
import type { Logger } from "../logger.js";
import { commitRegistry, type CommitResult } from "../publisher.js";
import { SiemService } from "../siem/siem.service.js";
import { findLatestSnapshot } from "../snapshots.js";

export interface RegistrySnapshot {
  registry: SignedRegistry | null;
  index: RegistryIndex | undefined;
  registryHash: Hex | null;
  signatureValid: boolean;
  onChainProof: OnChainProof;
}

export interface PublishRegistryResult extends CommitResult {
  onChainTxHash: Hex | null;
}

@Injectable()
export class RegistryService implements OnModuleInit {
  private registry: SignedRegistry | null = null;
  private index: RegistryIndex | undefined;
  private registryHash: Hex | null = null;
  private signatureValid = false;
  private localRevoked = false;
  private localRevokeReason: string | null = null;

  constructor(
    @Inject(APP_OPTIONS) private readonly options: AppOptions,
    @Inject(DATABASE_CONN) private readonly db: Database.Database,
    @Inject(APP_LOGGER) private readonly logger: Logger,
    @Inject(SiemService) private readonly siem: SiemService,
    @Inject(ChainGatewayService) private readonly chain: ChainGatewayService,
  ) {}

  async onModuleInit(): Promise<void> {
    await this.reloadRegistry();
  }

  private async verifyRegistrySignature(parsed: SignedRegistry): Promise<boolean> {
    try {
      const recovered = await recoverRegistrySigner(parsed);
      if (getAddress(recovered) === getAddress(parsed.signer)) {
        return true;
      }
    } catch {
      // fall through to EIP-712 check
    }
    const eip712 = await verifyRegistryEip712(parsed);
    return eip712.valid;
  }

  private async applyParsedRegistry(
    parsed: SignedRegistry,
    revoked: boolean,
    revokeReason: string | null,
  ): Promise<void> {
    const canonicalHash = hashRegistry(parsed);
    const valid = await this.verifyRegistrySignature(parsed);

    this.registry = parsed;
    this.index = buildRegistryIndex(parsed);
    this.registryHash = canonicalHash;
    this.signatureValid = valid;
    this.localRevoked = revoked;
    this.localRevokeReason = revokeReason;

    if (!valid) {
      this.siem.recordEvent({
        type: "invalid_registry_signature",
        severity: "critical",
        source: "registry-loader",
        summary: "Assinatura criptográfica do registro ativo não confere com o assinante.",
      });
    }
  }

  async reloadRegistry(): Promise<void> {
    try {
      const latestDb = findLatestSnapshot(this.db);
      if (latestDb) {
        const parsed = signedRegistrySchema.parse(JSON.parse(latestDb.payload));
        await this.applyParsedRegistry(parsed, latestDb.revoked, latestDb.revokeReason);
        return;
      }

      const raw: unknown = JSON.parse(readFileSync(this.options.sampleRegistryPath, "utf8"));
      const parsed = signedRegistrySchema.parse(raw);
      const canonicalHash = hashRegistry(parsed);
      await this.applyParsedRegistry(parsed, false, null);

      this.db
        .prepare(
          `INSERT INTO registry_snapshots (version, canonical_hash, valid_until, payload, revoked, revoke_reason, stored_at)
           VALUES (?, ?, ?, ?, 0, NULL, ?)`,
        )
        .run(
          parsed.version,
          canonicalHash,
          parsed.validUntil,
          JSON.stringify(parsed),
          (this.options.now ?? (() => new Date()))().toISOString(),
        );
    } catch (err) {
      this.logger.log("error", "sample_registry_invalid", {
        reason: err instanceof Error ? err.name : "unknown",
      });
      this.registry = null;
      this.index = undefined;
      this.registryHash = null;
      this.signatureValid = false;
    }
  }

  async publishRegistry(payload: RegistryPayload): Promise<PublishRegistryResult> {
    const signerKey = this.options.demoSignerKey ?? FICTIONAL_DEMO_SIGNER_KEY;
    const now = (this.options.now ?? (() => new Date()))();
    let onChainTxHash: Hex | null = null;

    const committed = await commitRegistry({
      payload,
      privateKey: signerKey,
      db: this.db,
      now,
      chain: {
        publish: async (input) => {
          onChainTxHash = await this.chain.publishRegistryVersion(input);
        },
      },
    });

    const latestDb = findLatestSnapshot(this.db);
    if (latestDb) {
      const parsed = signedRegistrySchema.parse(JSON.parse(latestDb.payload));
      await this.applyParsedRegistry(parsed, latestDb.revoked, latestDb.revokeReason);
    }

    this.siem.recordEvent({
      type: "admin_action",
      severity: "info",
      source: "admin-publisher",
      summary: `Versão ${committed.version} publicada com hash ${committed.registryHash.slice(0, 14)}….`,
    });

    return {
      ...committed,
      onChainTxHash,
    };
  }

  async getSnapshot(): Promise<RegistrySnapshot> {
    const contractAddress = this.chain.getContractAddress();
    const now = (this.options.now ?? (() => new Date()))();
    if (!this.registry) {
      return {
        registry: null,
        index: undefined,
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
        index: this.index,
        registryHash: this.registryHash,
        signatureValid: this.signatureValid,
        onChainProof: {
          verified: true,
          chainId: 31337,
          contractAddress,
          version: this.registry.version,
          hashMatchesOnChain: true,
          revokedOnChain: true,
          revokeReason: this.localRevokeReason ?? "Revogado em resposta a incidente",
          source: "local_registry",
        },
      };
    }

    const onChain =
      (await this.chain.readLatestRegistryVersion()) ??
      (await this.chain.readRegistryVersion(this.registry.version));
    if (onChain) {
      const verdict = await assessCommitment(this.registry, onChain, now);
      const hashMatchesOnChain =
        onChain.exists &&
        verdict !== "version_mismatch" &&
        verdict !== "signer_mismatch" &&
        verdict !== "validity_mismatch" &&
        onChain.registryHash.toLowerCase() === hashRegistry(this.registry).toLowerCase();

      return {
        registry: this.registry,
        index: this.index,
        registryHash: this.registryHash,
        signatureValid: this.signatureValid && verdict !== "signature_invalid",
        onChainProof: {
          verified: verdict === "usable",
          chainId: onChain.chainId,
          contractAddress: onChain.contractAddress,
          version: onChain.exists ? onChain.version : this.registry.version,
          hashMatchesOnChain,
          revokedOnChain: onChain.revoked,
          revokeReason: onChain.revoked ? onChain.revokeReason : null,
          source: "onchain",
        },
      };
    }

    return {
      registry: this.registry,
      index: this.index,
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

    const onChainTxHash = await this.chain.revokeRegistryVersion(version, reason);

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
