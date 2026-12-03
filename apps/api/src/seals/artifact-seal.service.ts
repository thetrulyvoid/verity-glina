import { Inject, Injectable } from "@nestjs/common";
import {
  normalizeArtifactHash,
  type ArtifactHashVerifyRequest,
  type ArtifactVerifyResponse,
} from "@verity/shared";
import { APP_OPTIONS, type AppOptions } from "../config/tokens.js";
import { LinaService } from "../lina/lina.service.js";
import { RegistryService } from "../registry/registry.service.js";

@Injectable()
export class ArtifactSealService {
  constructor(
    @Inject(APP_OPTIONS) private readonly options: AppOptions,
    @Inject(RegistryService) private readonly registryService: RegistryService,
    @Inject(LinaService) private readonly lina: LinaService,
  ) {}

  async verifyHash(input: ArtifactHashVerifyRequest): Promise<ArtifactVerifyResponse> {
    const now = (this.options.now ?? (() => new Date()))();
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

    const match = snapshot.index?.byTypeAndValue.get("artifact_hash")?.get(normalized);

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
        linaExplanation:
          "Este arquivo foi substituído ou revogado. Solicite a versão vigente nos canais oficiais.",
      };
    }

    const flags = input.clientFlags ?? [];
    const hasDangerousFlag = flags.some((flag) =>
      ["pdf_active_actions", "audio_synth_metadata_marker"].includes(flag),
    );

    return {
      status: "not_recognized",
      sha256: normalized,
      label: null,
      reasons: [
        hasDangerousFlag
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
          hasEmbeddedScriptsOrActions: flags.includes("pdf_active_actions"),
          hasDigitalSignatureStructure: false,
          hasC2paManifest: false,
          signals: flags.map((id) => ({ id, severity: "warning", label: id, detail: id })),
          summary: "",
        },
        false,
      ),
    };
  }
}
