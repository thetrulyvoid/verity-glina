import { Inject, Injectable, type OnModuleInit } from "@nestjs/common";
import { randomBytes, randomInt } from "node:crypto";
import type Database from "better-sqlite3";
import {
  FICTIONAL_DEMO_SIGNER_KEY,
  normalizeArtifactHash,
  signCommuniqueEip712,
  signSessionHandshakeEip712,
  signedCommuniqueSchema,
  signedSessionHandshakeSchema,
  verifyCommuniqueEip712,
  verifySessionHandshakeEip712,
  type ArtifactHashVerifyRequest,
  type ArtifactVerifyResponse,
  type CommuniqueVerifyResponse,
  type SessionHandshakeChallengeRequest,
  type SessionHandshakeResponse,
  type SessionHandshakeVerifyRequest,
  type SignedCommunique,
  type SignedSessionHandshake,
} from "@verity/shared";
import { APP_OPTIONS, DATABASE_CONN, type AppOptions } from "../config/tokens.js";
import { LinaService } from "../lina/lina.service.js";
import { RegistryService } from "../registry/registry.service.js";

@Injectable()
export class SealsService implements OnModuleInit {
  constructor(
    @Inject(APP_OPTIONS) private readonly options: AppOptions,
    @Inject(DATABASE_CONN) private readonly db: Database.Database,
    @Inject(RegistryService) private readonly registryService: RegistryService,
    @Inject(LinaService) private readonly lina: LinaService,
  ) {}

  async onModuleInit(): Promise<void> {
    await this.seedDefaultCommuniques();
  }

  private now(): Date {
    return (this.options.now ?? (() => new Date()))();
  }

  private async seedDefaultCommuniques(): Promise<void> {
    const existing = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM communiques`)
      .get() as { cnt: number };
    if (existing.cnt > 0) return;

    const key = this.options.demoSignerKey ?? FICTIONAL_DEMO_SIGNER_KEY;
    const defaults = [
      {
        id: "com-2026-001",
        code: "COM-2026-001",
        title: "Canais Oficiais e Regra Anti-Golpe",
        body: "Os comunicados oficiais da Glina ficam exclusivamente em glina.example e aviso.glina.example. Nenhum assessor solicita senha ou frase secreta.",
        issuedAt: "2026-01-15T12:00:00.000Z",
        validUntil: "2027-01-15T12:00:00.000Z",
        registryVersion: 1,
      },
      {
        id: "com-2026-002",
        code: "COM-2026-002",
        title: "Boletim Mensal de Transparência",
        body: "Relatório operacional fictício publicado sem cobrança de taxas externas nem links encurtados.",
        issuedAt: "2026-05-01T12:00:00.000Z",
        validUntil: "2027-05-01T12:00:00.000Z",
        registryVersion: 1,
      },
    ];

    for (const item of defaults) {
      const signed = await signCommuniqueEip712(item, key);
      this.db
        .prepare(`INSERT OR IGNORE INTO communiques (id, code, payload, created_at) VALUES (?, ?, ?, ?)`)
        .run(signed.id, signed.code, JSON.stringify(signed), signed.issuedAt);
    }
  }

  listCommuniques(): SignedCommunique[] {
    const rows = this.db
      .prepare(`SELECT payload FROM communiques ORDER BY created_at DESC`)
      .all() as Array<{ payload: string }>;
    return rows.map((row) => signedCommuniqueSchema.parse(JSON.parse(row.payload)));
  }

  async issueCommunique(input: {
    code: string;
    title: string;
    body: string;
    validHours?: number;
  }): Promise<SignedCommunique> {
    const now = this.now();
    const validUntil = new Date(now.getTime() + (input.validHours ?? 720) * 3_600_000);
    const snapshot = await this.registryService.getSnapshot();
    const version = snapshot.registry?.version ?? 1;
    const key = this.options.demoSignerKey ?? FICTIONAL_DEMO_SIGNER_KEY;

    const signed = await signCommuniqueEip712(
      {
        id: `com-${now.getTime()}`,
        code: input.code.toUpperCase(),
        title: input.title,
        body: input.body,
        issuedAt: now.toISOString(),
        validUntil: validUntil.toISOString(),
        registryVersion: version,
      },
      key,
    );

    this.db
      .prepare(`INSERT OR REPLACE INTO communiques (id, code, payload, created_at) VALUES (?, ?, ?, ?)`)
      .run(signed.id, signed.code, JSON.stringify(signed), signed.issuedAt);

    return signed;
  }

  async verifyCommunique(communique: SignedCommunique): Promise<CommuniqueVerifyResponse> {
    const now = this.now();
    const checkedAt = now.toISOString();
    const signatureValid = await verifyCommuniqueEip712(communique);
    const withinValidity =
      now.getTime() >= Date.parse(communique.issuedAt) &&
      now.getTime() < Date.parse(communique.validUntil);
    const snapshot = await this.registryService.getSnapshot();
    const signerAuthorized =
      snapshot.registry?.signer.toLowerCase() === communique.signer.toLowerCase();
    const registryRevoked = snapshot.onChainProof.revokedOnChain === true;

    if (signatureValid && withinValidity && signerAuthorized && !registryRevoked) {
      return {
        status: "recognized",
        code: communique.code,
        title: communique.title,
        signatureValid: true,
        withinValidity: true,
        registryVersion: communique.registryVersion,
        reasons: ["Assinatura EIP-712 confere com a chave oficial da versão vigente."],
        checkedAt,
        linaExplanation:
          "Este comunicado possui assinatura criptográfica válida e está dentro da validade do registro.",
      };
    }

    const reasons: string[] = [];
    if (!signatureValid) reasons.push("Assinatura EIP-712 inválida ou conteúdo adulterado.");
    if (!signerAuthorized) reasons.push("Chave assinante não corresponde à chave do registro vigente.");
    if (!withinValidity) reasons.push("Comunicado fora da janela de validade.");
    if (registryRevoked) reasons.push("A versão do registro vinculada foi revogada.");

    return {
      status: "not_recognized",
      code: communique.code,
      title: communique.title,
      signatureValid,
      withinValidity,
      registryVersion: communique.registryVersion,
      reasons,
      checkedAt,
      linaExplanation:
        "Não foi possível validar a autenticidade deste comunicado. Confira diretamente no portal oficial.",
    };
  }

  async createSessionChallenge(
    input: SessionHandshakeChallengeRequest,
  ): Promise<SignedSessionHandshake> {
    const now = this.now();
    const expiresAt = new Date(now.getTime() + 120_000);
    const snapshot = await this.registryService.getSnapshot();
    const advisorEntry = snapshot.registry?.entries.find(
      (entry) =>
        entry.type === "advisor" &&
        entry.status === "active" &&
        entry.value.toLowerCase() === input.advisorId.toLowerCase(),
    );

    const codeNum = randomInt(1000, 9999);
    const sessionCode = `GLINA-${codeNum}`;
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

  async verifySessionHandshake(
    input: SessionHandshakeVerifyRequest,
  ): Promise<SessionHandshakeResponse> {
    const now = this.now();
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

  async verifyArtifactHash(input: ArtifactHashVerifyRequest): Promise<ArtifactVerifyResponse> {
    const now = this.now();
    const checkedAt = now.toISOString();
    const normalized = normalizeArtifactHash(input.sha256) ?? input.sha256.toLowerCase();
    const snapshot = await this.registryService.getSnapshot();

    if (!snapshot.registry || !snapshot.signatureValid || snapshot.onChainProof.revokedOnChain) {
      return {
        status: "cannot_confirm",
        sha256: normalized,
        label: null,
        reasons: ["Registro oficial indisponível, inválido ou revogado no momento."],
        registryVersion: snapshot.registry?.version ?? null,
        signatureValid: snapshot.signatureValid,
        checkedAt,
        linaExplanation:
          "Não consegui confirmar o hash porque o registro oficial não está válido no momento.",
      };
    }

    const match = snapshot.registry.entries.find(
      (entry) =>
        entry.type === "artifact_hash" &&
        normalizeArtifactHash(entry.value) === normalized,
    );

    if (match?.status === "active") {
      return {
        status: "recognized",
        sha256: normalized,
        label: match.label,
        reasons: [`Hash SHA-256 corresponde ao artefato oficial "${match.label}".`],
        registryVersion: snapshot.registry.version,
        signatureValid: true,
        checkedAt,
        linaExplanation: `Arquivo confirmado no registro oficial (${match.label}) por hash SHA-256 sem envio do documento ao servidor.`,
      };
    }

    if (match?.status === "revoked") {
      return {
        status: "not_recognized",
        sha256: normalized,
        label: match.label,
        reasons: ["Este documento/áudio foi revogado no registro oficial."],
        registryVersion: snapshot.registry.version,
        signatureValid: true,
        checkedAt,
        linaExplanation: "Este arquivo foi substituído ou revogado. Solicite a versão vigente nos canais oficiais.",
      };
    }

    const hasDangerousClientFlag = (input.clientFlags ?? []).some((flag) =>
      ["pdf_active_actions", "audio_synth_metadata_marker"].includes(flag),
    );

    return {
      status: "not_recognized",
      sha256: normalized,
      label: null,
      reasons: [
        hasDangerousClientFlag
          ? "Hash SHA-256 ausente do registro oficial e inspeção local apontou sinais de risco."
          : "Hash SHA-256 não corresponde a nenhum PDF ou áudio oficial publicado pela Glina.",
      ],
      registryVersion: snapshot.registry.version,
      signatureValid: true,
      checkedAt,
      linaExplanation: this.lina.explainForensics(
        {
          fileType: input.fileType === "other" ? "unknown" : input.fileType,
          fileName: "local",
          byteLength: 0,
          sha256: normalized,
          container: "hash-only",
          metadata: {},
          hasEmbeddedScriptsOrActions: (input.clientFlags ?? []).includes("pdf_active_actions"),
          hasDigitalSignatureStructure: false,
          hasC2paManifest: false,
          signals: (input.clientFlags ?? []).map((id) => ({
            id,
            severity: "warning",
            label: id,
            detail: id,
          })),
          summary: "",
        },
        false,
      ),
    };
  }
}
