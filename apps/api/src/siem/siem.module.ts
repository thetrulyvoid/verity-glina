import { Global, Module } from "@nestjs/common";
import { SiemController } from "./siem.controller.js";
import { SiemService } from "./siem.service.js";

@Global()
@Module({
  controllers: [SiemController],
  providers: [SiemService],
  exports: [SiemService],
})
export class SiemModule {}
