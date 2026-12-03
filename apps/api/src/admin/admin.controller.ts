import { Body, Controller, Get, HttpCode, Inject, Post, UseGuards } from "@nestjs/common";
import { z } from "zod";
import { ZodValidationPipe } from "../common/zod-validation.pipe.js";
import { APP_LOGGER } from "../config/tokens.js";
import { IncidentService } from "../incident/incident.service.js";
import type { Logger } from "../logger.js";
import { RegistryService } from "../registry/registry.service.js";
import { CommuniqueService } from "../seals/communique.service.js";
import { AdminGuard } from "./admin.guard.js";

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
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {}

  @Get()
  async getRoot() {
    const snapshot = await this.registryService.getSnapshot();
    this.logger.log("info", "admin_status", { version: snapshot.registry?.version ?? null });
    return {
      status: "ok",
      version: snapshot.registry?.version ?? null,
      revoked: snapshot.onChainProof.revokedOnChain ?? false,
    };
  }

  @Post("registry/revoke")
  @HttpCode(200)
  async revokeActive(
    @Body(new ZodValidationPipe(revokeRequestSchema)) body: z.infer<typeof revokeRequestSchema>,
  ) {
    const result = await this.registryService.revokeActiveVersion(body.reason);
    this.incidentService.markRevoked(result.revokedVersion, body.reason);
    this.logger.log("warn", "admin_revoke", {
      version: result.revokedVersion,
      hasTx: Boolean(result.onChainTxHash),
    });
    return result;
  }

  @Post("registry/restore")
  @HttpCode(200)
  restoreDemo() {
    this.registryService.restoreDemoState();
    this.incidentService.resetDrill();
    this.logger.log("info", "admin_restore");
    return { ok: true };
  }

  @Post("communiques")
  @HttpCode(201)
  async issueCommunique(
    @Body(new ZodValidationPipe(issueCommuniqueSchema)) body: z.infer<typeof issueCommuniqueSchema>,
  ) {
    const created = await this.communiqueService.issue(body);
    this.logger.log("info", "admin_communique_issued", { code: created.code });
    return created;
  }
}
