import {
  Body,
  ConflictException,
  Controller,
  Get,
  HttpCode,
  Inject,
  Post,
  Req,
  UseGuards,
} from "@nestjs/common";
import { registryPayloadSchema } from "@verity/shared";
import { z } from "zod";
import { ZodValidationPipe } from "../common/zod-validation.pipe.js";
import { APP_LOGGER } from "../config/tokens.js";
import { IncidentService } from "../incident/incident.service.js";
import type { Logger } from "../logger.js";
import { SnapshotConflict } from "../publisher.js";
import { RegistryService } from "../registry/registry.service.js";
import { CommuniqueService } from "../seals/communique.service.js";
import { AdminAuthService } from "./admin-auth.service.js";
import { AdminGuard, RequiredAdminRole, type AdminRequest } from "./admin.guard.js";

const revokeRequestSchema = z.strictObject({
  reason: z.string().trim().min(5).max(280),
});

const issueCommuniqueSchema = z.strictObject({
  code: z.string().trim().regex(/^[A-Z0-9-]{4,40}$/i),
  title: z.string().trim().min(3).max(160),
  body: z.string().trim().min(10).max(2000),
  validHours: z.number().int().min(1).max(8760).optional(),
});

@Controller("admin")
@UseGuards(AdminGuard)
export class AdminController {
  constructor(
    @Inject(RegistryService) private readonly registryService: RegistryService,
    @Inject(IncidentService) private readonly incidentService: IncidentService,
    @Inject(CommuniqueService) private readonly communiqueService: CommuniqueService,
    @Inject(AdminAuthService) private readonly authService: AdminAuthService,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {}

  @Get()
  async getRoot(@Req() req: AdminRequest) {
    const snapshot = await this.registryService.getSnapshot();
    this.logger.log("info", "admin_status", {
      version: snapshot.registry?.version ?? null,
      actor: req.adminActor?.actor ?? "unknown",
    });
    return {
      status: "ok",
      actor: req.adminActor?.actor ?? null,
      role: req.adminActor?.role ?? null,
      version: snapshot.registry?.version ?? null,
      revoked: snapshot.onChainProof.revokedOnChain ?? false,
    };
  }

  @Get("audit")
  listAudit() {
    return {
      entries: this.authService.listAuditLogs(),
    };
  }

  @Post("registry/publish")
  @HttpCode(201)
  @RequiredAdminRole("PUBLISHER_ROLE")
  async publishRegistry(
    @Body(new ZodValidationPipe(registryPayloadSchema)) payload: z.infer<typeof registryPayloadSchema>,
    @Req() req: AdminRequest,
  ) {
    try {
      const committed = await this.registryService.publishRegistry(payload);
      const actor = req.adminActor;
      this.authService.recordAudit({
        actor: actor?.actor ?? "unknown",
        role: actor?.role ?? "PUBLISHER_ROLE",
        action: "registry_publish",
        targetVersion: committed.version,
        registryHash: committed.registryHash,
        onChainTx: committed.onChainTxHash,
        summary: `Publicada versão ${committed.version} (${payload.entries.length} entradas).`,
      });
      this.logger.log("info", "admin_publish", {
        version: committed.version,
        storage: committed.storage,
        hasTx: Boolean(committed.onChainTxHash),
      });
      return committed;
    } catch (err) {
      if (err instanceof SnapshotConflict) {
        throw new ConflictException({ error: "snapshot_conflict", version: err.version });
      }
      throw err;
    }
  }

  @Post("registry/revoke")
  @HttpCode(200)
  @RequiredAdminRole("PUBLISHER_ROLE")
  async revokeActive(
    @Body(new ZodValidationPipe(revokeRequestSchema)) body: z.infer<typeof revokeRequestSchema>,
    @Req() req: AdminRequest,
  ) {
    const result = await this.registryService.revokeActiveVersion(body.reason);
    this.incidentService.markRevoked(result.revokedVersion, body.reason);
    const actor = req.adminActor;
    this.authService.recordAudit({
      actor: actor?.actor ?? "unknown",
      role: actor?.role ?? "PUBLISHER_ROLE",
      action: "registry_revoke",
      targetVersion: result.revokedVersion,
      onChainTx: result.onChainTxHash,
      summary: `Versão ${result.revokedVersion} revogada: ${body.reason.slice(0, 120)}`,
    });
    this.logger.log("warn", "admin_revoke", {
      version: result.revokedVersion,
      hasTx: Boolean(result.onChainTxHash),
    });
    return result;
  }

  @Post("registry/restore")
  @HttpCode(200)
  @RequiredAdminRole("PUBLISHER_ROLE")
  restoreDemo(@Req() req: AdminRequest) {
    this.registryService.restoreDemoState();
    this.incidentService.resetDrill();
    const actor = req.adminActor;
    this.authService.recordAudit({
      actor: actor?.actor ?? "unknown",
      role: actor?.role ?? "PUBLISHER_ROLE",
      action: "registry_restore",
      summary: "Estado de demonstração restaurado para versão vigente.",
    });
    this.logger.log("info", "admin_restore");
    return { ok: true };
  }

  @Post("communiques")
  @HttpCode(201)
  @RequiredAdminRole("PUBLISHER_ROLE")
  async issueCommunique(
    @Body(new ZodValidationPipe(issueCommuniqueSchema)) body: z.infer<typeof issueCommuniqueSchema>,
    @Req() req: AdminRequest,
  ) {
    const created = await this.communiqueService.issue(body);
    const actor = req.adminActor;
    this.authService.recordAudit({
      actor: actor?.actor ?? "unknown",
      role: actor?.role ?? "PUBLISHER_ROLE",
      action: "communique_issue",
      targetVersion: created.registryVersion,
      summary: `Comunicado ${created.code} assinado em EIP-712.`,
    });
    this.logger.log("info", "admin_communique_issued", { code: created.code });
    return created;
  }
}
