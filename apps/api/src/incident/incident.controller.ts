import { Controller, Get, HttpCode, Inject, Param, Post } from "@nestjs/common";
import { IncidentService } from "./incident.service.js";

@Controller("incident")
export class IncidentController {
  constructor(@Inject(IncidentService) private readonly incident: IncidentService) {}

  @Get()
  getIncident() {
    return this.incident.getState();
  }

  @Post("drill/start")
  @HttpCode(200)
  startDrill() {
    return this.incident.startDrill();
  }

  @Post("drill/reset")
  @HttpCode(200)
  resetDrill() {
    return this.incident.resetDrill();
  }

  @Post("steps/:stepId/toggle")
  @HttpCode(200)
  toggleStep(@Param("stepId") stepId: string) {
    return this.incident.toggleStep(stepId);
  }
}
