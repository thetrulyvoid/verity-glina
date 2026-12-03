import { Body, Controller, Get, HttpCode, Inject, Post } from "@nestjs/common";
import { verifyRequestSchema, type VerifyRequest } from "@verity/shared";
import { ZodValidationPipe } from "../common/zod-validation.pipe.js";
import { VerifyService } from "./verify.service.js";

@Controller("verify")
export class VerifyController {
  constructor(@Inject(VerifyService) private readonly verifyService: VerifyService) {}

  @Post()
  @HttpCode(200)
  verify(@Body(new ZodValidationPipe(verifyRequestSchema)) body: VerifyRequest) {
    return this.verifyService.verify(body);
  }

  @Get("benchmark")
  benchmark() {
    return this.verifyService.runBenchmark();
  }
}
