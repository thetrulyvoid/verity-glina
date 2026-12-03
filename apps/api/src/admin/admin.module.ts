import { Module } from "@nestjs/common";
import { SealsModule } from "../seals/seals.module.js";
import { AdminController } from "./admin.controller.js";
import { AdminGuard } from "./admin.guard.js";

@Module({
  imports: [SealsModule],
  controllers: [AdminController],
  providers: [AdminGuard],
})
export class AdminModule {}
