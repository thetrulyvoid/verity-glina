import {
  Inject,
  Injectable,
  ServiceUnavailableException,
  UnauthorizedException,
  type CanActivate,
  type ExecutionContext,
} from "@nestjs/common";
import { createHash, timingSafeEqual } from "node:crypto";
import type { Request } from "express";
import { APP_OPTIONS, type AppOptions } from "../config/tokens.js";
import { SiemService } from "../siem/siem.service.js";

@Injectable()
export class AdminGuard implements CanActivate {
  constructor(
    @Inject(APP_OPTIONS) private readonly options: AppOptions,
    @Inject(SiemService) private readonly siem: SiemService,
  ) {}

  canActivate(context: ExecutionContext): boolean {
    if (!this.options.adminToken) {
      throw new ServiceUnavailableException({ error: "admin_disabled" });
    }
    const req = context.switchToHttp().getRequest<Request>();
    const header = req.header("authorization") ?? "";
    const presented = header.startsWith("Bearer ") ? header.slice("Bearer ".length) : "";

    if (!safeEqual(presented, this.options.adminToken)) {
      this.siem.recordEvent({
        type: "auth_failed",
        severity: "high",
        source: req.path,
        summary: "Tentativa sem token válido na rota administrativa.",
      });
      throw new UnauthorizedException({ error: "unauthorized" });
    }
    return true;
  }
}

function safeEqual(left: string, right: string): boolean {
  const leftHash = createHash("sha256").update(left).digest();
  const rightHash = createHash("sha256").update(right).digest();
  return timingSafeEqual(leftHash, rightHash);
}
