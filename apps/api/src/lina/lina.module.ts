import { Global, Module } from "@nestjs/common";
import { LinaService } from "./lina.service.js";

@Global()
@Module({
  providers: [LinaService],
  exports: [LinaService],
})
export class LinaModule {}
