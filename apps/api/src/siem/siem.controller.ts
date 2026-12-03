import { Body, Controller, Get, Inject, Post } from "@nestjs/common";
import { z } from "zod";
import { ZodValidationPipe } from "../common/zod-validation.pipe.js";
import { SiemService } from "./siem.service.js";

const simulateEventSchema = z.strictObject({
  scenario: z.enum(["dos_burst", "sqli_probe", "phishing_wave", "auth_bruteforce"]),
});

@Controller("siem")
export class SiemController {
  constructor(@Inject(SiemService) private readonly siem: SiemService) {}

  @Get("events")
  getEvents() {
    return { events: this.siem.listEvents(50) };
  }

  @Get("alerts")
  getAlerts() {
    return { alerts: this.siem.listAlerts(25) };
  }

  @Post("simulate")
  simulate(
    @Body(new ZodValidationPipe(simulateEventSchema))
    body: z.infer<typeof simulateEventSchema>,
  ) {
    if (body.scenario === "dos_burst") {
      for (let i = 0; i < 3; i += 1) {
        this.siem.recordEvent({
          type: "rate_limit_exceeded",
          severity: "warning",
          source: "lab-drill",
          summary: "Rajada simulada acima de 60 req/min contida com HTTP 429.",
        });
      }
    } else if (body.scenario === "sqli_probe") {
      this.siem.recordEvent({
        type: "suspicious_payload",
        severity: "high",
        source: "lab-drill",
        summary: "Tentativa simulada de payload malicioso bloqueada pelo ZodValidationPipe.",
      });
    } else if (body.scenario === "auth_bruteforce") {
      for (let i = 0; i < 3; i += 1) {
        this.siem.recordEvent({
          type: "auth_failed",
          severity: "high",
          source: "lab-drill",
          summary: "Tentativa simulada sem token válido em /admin rejeitada com HTTP 401.",
        });
      }
    } else {
      for (let i = 0; i < 2; i += 1) {
        this.siem.recordEvent({
          type: "phishing_cluster_detected",
          severity: "warning",
          source: "lab-drill",
          summary: "Onda simulada de verificações para domínio lookalike detectada.",
        });
      }
    }

    return {
      ok: true,
      events: this.siem.listEvents(15),
      alerts: this.siem.listAlerts(10),
    };
  }
}
