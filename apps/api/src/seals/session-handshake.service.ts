import { Inject, Injectable } from "@nestjs/common";
import { randomBytes, randomInt } from "node:crypto";
import type Database from "better-sqlite3";
import {
  FICTIONAL_DEMO_SIGNER_KEY,
  signSessionHandshakeEip712,
  signedSessionHandshakeSchema,
  verifySessionHandshakeEip712,
  type SessionHandshakeChallengeRequest,
  type SessionHandshakeResponse,
  type SessionHandshakeVerifyRequest,
  type SignedSessionHandshake,
} from "@verity/shared";
import { APP_OPTIONS, DATABASE_CONN, type AppOptions } from "../config/tokens.js";
import { RegistryService } from "../registry/registry.service.js";

@Injectable()
export class SessionHandshakeService {
  constructor(
    @Inject(APP_OPTIONS) private readonly options: AppOptions,
    @Inject(DATABASE_CONN) private readonly db: Database.Database,
    @Inject(RegistryService) private readonly registryService: RegistryService,
  ) {}

  async createChallenge(
    input: SessionHandshakeChallengeRequest,
  ): Promise<SignedSessionHandshake> {
    const now = (this.options.now ?? (() => new Date()))();
    const expiresAt = new Date(now.getTime() + 120_000);
    const snapshot = await this.registryService.getSnapshot();
    const advisorEntry = snapshot.registry?.entries.find(
      (entry) =>
        entry.type === "advisor" &&
        entry.status === "active" &&
        entry.value.toLowerCase() === input.advisorId.toLowerCase(),
    );

    const sessionCode = `GLINA-${randomInt(1000, 9999)}`;
    const nonce = `0x${randomBytes(16).toString("hex")}`;
    const key = this.options.demoSignerKey ?? FICTIONAL_DEMO_SIGNER_KEY;

    const signed = await signSessionHandshakeEip712(
      {
        sessionCode,
        advisorId: input.advisorId,
        advisorName: advisorEntry?.label ?? "Assessor Fictício (Não Listado)",
        channel: input.channel,
        issuedAt: now.toISOString(),
        expiresAt: expiresAt.toISOString(),
        nonce,
      },
      key,
    );

    this.db
      .prepare(
        `INSERT OR REPLACE INTO session_handshakes (session_code, payload, expires_at, created_at)
         VALUES (?, ?, ?, ?)`,
      )
      .run(signed.sessionCode, JSON.stringify(signed), signed.expiresAt, signed.issuedAt);

    return signed;
  }

  async verify(input: SessionHandshakeVerifyRequest): Promise<SessionHandshakeResponse> {
    const now = (this.options.now ?? (() => new Date()))();
    const checkedAt = now.toISOString();
    const code = input.sessionCode.trim().toUpperCase();

    let claim: SignedSessionHandshake | null = input.claim ?? null;
    if (!claim) {
      const row = this.db
        .prepare(`SELECT payload FROM session_handshakes WHERE session_code = ?`)
        .get(code) as { payload: string } | undefined;
      if (row) {
        claim = signedSessionHandshakeSchema.parse(JSON.parse(row.payload));
      }
    }

    if (!claim || claim.sessionCode.toUpperCase() !== code) {
      return {
        status: "not_recognized",
        sessionCode: code,
        advisorId: null,
        advisorName: null,
        channel: null,
        signatureValid: false,
        withinValidity: false,
        expiresAt: null,
        reasons: ["Código de sessão não encontrado ou incompatível com o desafio ativo."],
        checkedAt,
        linaExplanation:
          "Este código de sessão não existe ou não corresponde a um atendimento oficial ativo. Desconfie de urgência em ligação ou áudio.",
      };
    }

    const signatureValid = await verifySessionHandshakeEip712(claim);
    const withinValidity =
      now.getTime() >= Date.parse(claim.issuedAt) && now.getTime() <= Date.parse(claim.expiresAt);
    const snapshot = await this.registryService.getSnapshot();
    const advisorActive = snapshot.registry?.entries.some(
      (e) =>
        e.type === "advisor" &&
        e.status === "active" &&
        e.value.toLowerCase() === claim.advisorId.toLowerCase(),
    );

    if (signatureValid && withinValidity && advisorActive) {
      return {
        status: "recognized",
        sessionCode: claim.sessionCode,
        advisorId: claim.advisorId,
        advisorName: claim.advisorName,
        channel: claim.channel,
        signatureValid: true,
        withinValidity: true,
        expiresAt: claim.expiresAt,
        reasons: [
          `Sessão assinada em EIP-712 para ${claim.advisorName} dentro da janela de 120 segundos.`,
        ],
        checkedAt,
        linaExplanation: `Código confirmado para ${claim.advisorName}. Ainda assim, lembre-se: nenhum assessor solicita senha, código SMS ou transferência fora do protocolo.`,
      };
    }

    const reasons: string[] = [];
    if (!signatureValid) reasons.push("Assinatura EIP-712 do código de sessão inválida.");
    if (!withinValidity) reasons.push("Código de sessão expirado (janela curta de 120s ultrapassada).");
    if (!advisorActive) reasons.push("O identificador do assessor não está ativo no registro oficial.");

    return {
      status: "not_recognized",
      sessionCode: claim.sessionCode,
      advisorId: claim.advisorId,
      advisorName: claim.advisorName,
      channel: claim.channel,
      signatureValid,
      withinValidity,
      expiresAt: claim.expiresAt,
      reasons,
      checkedAt,
      linaExplanation:
        "Não foi possível validar o atendimento com este código. Encerre a chamada e retorne pelo canal oficial.",
    };
  }
}
