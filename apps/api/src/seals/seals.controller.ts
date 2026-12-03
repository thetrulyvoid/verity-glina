import { Body, Controller, Get, HttpCode, Inject, Post } from "@nestjs/common";
import {
  artifactHashVerifyRequestSchema,
  sessionHandshakeChallengeRequestSchema,
  sessionHandshakeVerifyRequestSchema,
  signedCommuniqueSchema,
  type ArtifactHashVerifyRequest,
  type SessionHandshakeChallengeRequest,
  type SessionHandshakeVerifyRequest,
  type SignedCommunique,
} from "@verity/shared";
import { ZodValidationPipe } from "../common/zod-validation.pipe.js";
import { ArtifactSealService } from "./artifact-seal.service.js";
import { CommuniqueService } from "./communique.service.js";
import { SessionHandshakeService } from "./session-handshake.service.js";

@Controller("seals")
export class SealsController {
  constructor(
    @Inject(CommuniqueService) private readonly communiques: CommuniqueService,
    @Inject(SessionHandshakeService) private readonly handshakes: SessionHandshakeService,
    @Inject(ArtifactSealService) private readonly artifacts: ArtifactSealService,
  ) {}

  @Get("communiques")
  listCommuniques() {
    return { communiques: this.communiques.list() };
  }

  @Post("communiques/verify")
  @HttpCode(200)
  verifyCommunique(
    @Body(new ZodValidationPipe(signedCommuniqueSchema)) body: SignedCommunique,
  ) {
    return this.communiques.verify(body);
  }

  @Post("session/challenge")
  @HttpCode(201)
  createSessionChallenge(
    @Body(new ZodValidationPipe(sessionHandshakeChallengeRequestSchema))
    body: SessionHandshakeChallengeRequest,
  ) {
    return this.handshakes.createChallenge(body);
  }

  @Post("session/verify")
  @HttpCode(200)
  verifySession(
    @Body(new ZodValidationPipe(sessionHandshakeVerifyRequestSchema))
    body: SessionHandshakeVerifyRequest,
  ) {
    return this.handshakes.verify(body);
  }

  @Post("artifacts/verify")
  @HttpCode(200)
  verifyArtifact(
    @Body(new ZodValidationPipe(artifactHashVerifyRequestSchema))
    body: ArtifactHashVerifyRequest,
  ) {
    return this.artifacts.verifyHash(body);
  }
}
