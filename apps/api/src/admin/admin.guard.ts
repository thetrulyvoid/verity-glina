import {
  ForbiddenException,
  Inject,
  Injectable,
  ServiceUnavailableException,
  SetMetadata,
  UnauthorizedException,
  type CanActivate,
  type ExecutionContext,
} from "@nestjs/common";
import type { Request } from "express";
import type { AdminRole } from "../config/tokens.js";
import { SiemService } from "../siem/siem.service.js";
import { AdminAuthService, type AuthenticatedActor } from "./admin-auth.service.js";

export const ADMIN_ROLE_KEY = "verity:admin_role";
export const RequiredAdminRole = (role: AdminRole) => SetMetadata(ADMIN_ROLE_KEY, role);

export interface AdminRequest extends Request {
  adminActor?: AuthenticatedActor;
}

@Injectable()
export class AdminGuard implements CanActivate {
  constructor(
    @Inject(AdminAuthService) private readonly authService: AdminAuthService,
    @Inject(SiemService) private readonly siem: SiemService,
  ) {}

  canActivate(context: ExecutionContext): boolean {
    if (!this.authService.hasAuthConfigured()) {
      throw new ServiceUnavailableException({ error: "admin_disabled" });
    }
    const req = context.switchToHttp().getRequest<AdminRequest>();
    const header = req.header("authorization") ?? "";
    const presented = header.startsWith("Bearer ") ? header.slice("Bearer ".length) : "";

    const actor = this.authService.authenticateBearer(presented);
    if (!actor) {
      this.siem.recordEvent({
        type: "auth_failed",
        severity: "high",
        source: req.path,
        summary: "Tentativa sem token ou sessão válida na rota administrativa.",
      });
      throw new UnauthorizedException({ error: "unauthorized" });
    }

    const requiredRole = Reflect.getMetadata(ADMIN_ROLE_KEY, context.getHandler()) as
      | AdminRole
      | undefined;
    if (requiredRole && actor.role !== requiredRole) {
      this.siem.recordEvent({
        type: "auth_failed",
        severity: "high",
        source: req.path,
        summary: `Operador ${actor.actor} sem papel ${requiredRole}.`,
      });
      throw new ForbiddenException({ error: "forbidden_role" });
    }

    req.adminActor = actor;
    return true;
  }
}
