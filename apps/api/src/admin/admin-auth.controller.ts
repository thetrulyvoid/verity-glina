import {
  Body,
  Controller,
  HttpCode,
  Inject,
  Post,
  Req,
  ServiceUnavailableException,
} from "@nestjs/common";
import type { Request } from "express";
import { z } from "zod";
import { ZodValidationPipe } from "../common/zod-validation.pipe.js";
import { AdminAuthService } from "./admin-auth.service.js";

const loginSchema = z.strictObject({
  username: z.string().trim().min(3).max(64),
  password: z.string().min(8).max(128),
});

@Controller("admin/auth")
export class AdminAuthController {
  constructor(@Inject(AdminAuthService) private readonly authService: AdminAuthService) {}

  @Post("login")
  @HttpCode(200)
  async login(@Body(new ZodValidationPipe(loginSchema)) body: z.infer<typeof loginSchema>) {
    if (!this.authService.hasAuthConfigured()) {
      throw new ServiceUnavailableException({ error: "admin_disabled" });
    }
    return this.authService.login(body.username, body.password);
  }

  @Post("logout")
  @HttpCode(200)
  logout(@Req() req: Request) {
    const header = req.header("authorization") ?? "";
    const token = header.startsWith("Bearer ") ? header.slice("Bearer ".length) : "";
    this.authService.logout(token);
    return { ok: true };
  }
}
