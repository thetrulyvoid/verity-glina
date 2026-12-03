import { Module } from "@nestjs/common";
import { LabReportController } from "./lab-report.controller.js";

@Module({
  controllers: [LabReportController],
})
export class LabReportModule {}
