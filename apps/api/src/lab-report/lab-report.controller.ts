import { Controller, Get, Inject } from "@nestjs/common";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { APP_OPTIONS, type AppOptions } from "../config/tokens.js";

@Controller("lab")
export class LabReportController {
  constructor(@Inject(APP_OPTIONS) private readonly options: AppOptions) {}

  @Get("report")
  getLabReport(): unknown {
    const reportPath =
      this.options.labReportPath ?? resolve(import.meta.dirname, "../../data/lab-report.json");
    if (existsSync(reportPath)) {
      try {
        return JSON.parse(readFileSync(reportPath, "utf8"));
      } catch {
        // fallback below
      }
    }
    return {
      executedAt: null,
      mode: "baseline_pending",
      note: "Execute `npm run lab:verify -w @verity/lab` para gerar as evidências ao vivo dos dois containers.",
      findings: [],
      loadTest: null,
    };
  }
}
