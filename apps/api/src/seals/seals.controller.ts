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
import { SealsService } from "./seals.service.js";

@Controller("seals")
export class SealsController {
  constructor(@Inject(SealsService) private readonly seals: SealsService) {}

  @Get("communiques")
  listCommuniques() {
    return { communiques: this.seals.listCommuniques() };
  }

  @Post("communiques/verify")
  @HttpCode(200)
  verifyCommunique(
    @Body(new ZodValidationPipe(signedCommuniqueSchema)) body: SignedCommunique,
  ) {
    return this.seals.verifyCommunique(body);
  }

  @Post("session/challenge")
  @HttpCode(201)
  createSessionChallenge(
    @Body(new ZodValidationPipe(sessionHandshakeChallengeRequestSchema))
    body: SessionHandshakeChallengeRequest,
  ) {
    return this.seals.createSessionChallenge(body);
  }

  @Post("session/verify")
  @HttpCode(200)
  verifySession(
    @Body(new ZodValidationPipe(sessionHandshakeVerifyRequestSchema))
    body: SessionHandshakeVerifyRequest,
  ) {
    return this.seals.verifySessionHandshake(body);
  }

  @Post("artifacts/verify")
  @HttpCode(200)
  verifyArtifact(
    @Body(new ZodValidationPipe(artifactHashVerifyRequestSchema))
    body: ArtifactHashVerifyRequest,
  ) {
    return this.seals.verifyArtifactHash(body);
  }
}
