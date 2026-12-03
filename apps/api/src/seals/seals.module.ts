import { Module } from "@nestjs/common";
import { ArtifactSealService } from "./artifact-seal.service.js";
import { CommuniqueService } from "./communique.service.js";
import { SealsController } from "./seals.controller.js";
import { SessionHandshakeService } from "./session-handshake.service.js";

@Module({
  controllers: [SealsController],
  providers: [CommuniqueService, SessionHandshakeService, ArtifactSealService],
  exports: [CommuniqueService, SessionHandshakeService, ArtifactSealService],
})
export class SealsModule {}
