import { Body, Controller, Get, HttpCode, Inject, Post } from "@nestjs/common";
import { walletInspectRequestSchema, type WalletInspectRequest } from "@verity/shared";
import { ZodValidationPipe } from "../common/zod-validation.pipe.js";
import { WalletService } from "./wallet.service.js";

@Controller("wallet")
export class WalletController {
  constructor(@Inject(WalletService) private readonly wallet: WalletService) {}

  @Get("scenarios")
  getScenarios() {
    return { scenarios: this.wallet.getScenarios() };
  }

  @Post("inspect")
  @HttpCode(200)
  inspect(
    @Body(new ZodValidationPipe(walletInspectRequestSchema)) body: WalletInspectRequest,
  ) {
    return this.wallet.inspect(body);
  }
}
