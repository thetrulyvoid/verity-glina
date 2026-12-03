import { Global, Module } from "@nestjs/common";
import { IncidentController } from "./incident.controller.js";
import { IncidentService } from "./incident.service.js";

@Global()
@Module({
  controllers: [IncidentController],
  providers: [IncidentService],
  exports: [IncidentService],
})
export class IncidentModule {}
