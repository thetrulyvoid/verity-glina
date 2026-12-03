import { Module } from "@nestjs/common";
import { SealsModule } from "../seals/seals.module.js";
import { AdminAuthController } from "./admin-auth.controller.js";
import { AdminAuthService } from "./admin-auth.service.js";
import { AdminController } from "./admin.controller.js";
import { AdminGuard } from "./admin.guard.js";

@Module({
  imports: [SealsModule],
  controllers: [AdminController, AdminAuthController],
  providers: [AdminAuthService, AdminGuard],
})
export class AdminModule {}
