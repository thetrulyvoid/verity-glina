import { Controller, Get, Inject, ServiceUnavailableException } from "@nestjs/common";
import type Database from "better-sqlite3";
import { APP_LOGGER, DATABASE_CONN } from "../config/tokens.js";
import type { Logger } from "../logger.js";

@Controller("health")
export class HealthController {
  constructor(
    @Inject(DATABASE_CONN) private readonly db: Database.Database,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {}

  @Get()
  getHealth() {
    try {
      this.db.prepare("SELECT 1 AS ok").get();
      return { status: "ok", service: "verity-api" };
    } catch {
      this.logger.log("error", "health_failed");
      throw new ServiceUnavailableException({ status: "unavailable", service: "verity-api" });
    }
  }
}
