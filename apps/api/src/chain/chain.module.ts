import { Global, Module } from "@nestjs/common";
import { ChainGatewayService } from "./chain-gateway.service.js";

@Global()
@Module({
  providers: [ChainGatewayService],
  exports: [ChainGatewayService],
})
export class ChainModule {}
