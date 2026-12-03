import { Inject, Injectable, type OnModuleInit } from "@nestjs/common";
import type Database from "better-sqlite3";
import {
  FICTIONAL_DEMO_SIGNER_KEY,
  signCommuniqueEip712,
  signedCommuniqueSchema,
  verifyCommuniqueEip712,
  type CommuniqueVerifyResponse,
  type SignedCommunique,
} from "@verity/shared";
import { APP_OPTIONS, DATABASE_CONN, type AppOptions } from "../config/tokens.js";
import { RegistryService } from "../registry/registry.service.js";

@Injectable()
export class CommuniqueService implements OnModuleInit {
  constructor(
    @Inject(APP_OPTIONS) private readonly options: AppOptions,
    @Inject(DATABASE_CONN) private readonly db: Database.Database,
    @Inject(RegistryService) private readonly registryService: RegistryService,
  ) {}

  async onModuleInit(): Promise<void> {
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

  list(): SignedCommunique[] {
    const rows = this.db
      .prepare(`SELECT payload FROM communiques ORDER BY created_at DESC`)
      .all() as Array<{ payload: string }>;
    return rows.map((row) => signedCommuniqueSchema.parse(JSON.parse(row.payload)));
  }

  async issue(input: {
    code: string;
    title: string;
    body: string;
    validHours?: number;
  }): Promise<SignedCommunique> {
    const now = (this.options.now ?? (() => new Date()))();
    const validUntil = new Date(now.getTime() + (input.validHours ?? 720) * 3_600_000);
    const snapshot = await this.registryService.getSnapshot();
    const key = this.options.demoSignerKey ?? FICTIONAL_DEMO_SIGNER_KEY;

    const signed = await signCommuniqueEip712(
      {
        id: `com-${now.getTime()}`,
        code: input.code.toUpperCase(),
        title: input.title,
        body: input.body,
        issuedAt: now.toISOString(),
        validUntil: validUntil.toISOString(),
        registryVersion: snapshot.registry?.version ?? 1,
      },
      key,
    );

    this.db
      .prepare(`INSERT OR REPLACE INTO communiques (id, code, payload, created_at) VALUES (?, ?, ?, ?)`)
      .run(signed.id, signed.code, JSON.stringify(signed), signed.issuedAt);

    return signed;
  }

  async verify(communique: SignedCommunique): Promise<CommuniqueVerifyResponse> {
    const now = (this.options.now ?? (() => new Date()))();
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
}
