import { Global, Module } from "@nestjs/common";
import { DeterministicLinaNarrator } from "@verity/shared";
import { LINA_NARRATOR, LinaService } from "./lina.service.js";

@Global()
@Module({
  providers: [
    { provide: LINA_NARRATOR, useClass: DeterministicLinaNarrator },
    LinaService,
  ],
  exports: [LinaService],
})
export class LinaModule {}
