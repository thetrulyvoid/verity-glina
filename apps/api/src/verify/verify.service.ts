import { Inject, Injectable } from "@nestjs/common";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  benchmarkCaseSchema,
  runAntiPhishingBenchmark,
  verifyAgainstRegistry,
  verifyResponseSchema,
  type BenchmarkReport,
  type VerifyRequest,
  type VerifyResponse,
} from "@verity/shared";
import { z } from "zod";
import { APP_LOGGER, APP_OPTIONS, type AppOptions } from "../config/tokens.js";
import { LinaService } from "../lina/lina.service.js";
import type { Logger } from "../logger.js";
import { RegistryService } from "../registry/registry.service.js";
import { SiemService } from "../siem/siem.service.js";

@Injectable()
export class VerifyService {
  constructor(
    @Inject(APP_OPTIONS) private readonly options: AppOptions,
    @Inject(RegistryService) private readonly registryService: RegistryService,
    @Inject(LinaService) private readonly lina: LinaService,
    @Inject(SiemService) private readonly siem: SiemService,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {}

  async verify(input: VerifyRequest): Promise<VerifyResponse> {
    const now = (this.options.now ?? (() => new Date()))();
    const snapshot = await this.registryService.getSnapshot();

    const baseResponse: VerifyResponse = snapshot.registry
      ? verifyAgainstRegistry(
          input,
          snapshot.registry,
          now,
          {
            signatureValid: snapshot.signatureValid,
            onChainProof: snapshot.onChainProof,
          },
          snapshot.index,
        )
      : {
          status: "cannot_confirm",
          reasons: ["O registro oficial não pôde ser lido."],
          registryVersion: null,
          validUntil: null,
          checkedAt: now.toISOString(),
          heuristics: [],
          signatureValid: false,
          onChainProof: snapshot.onChainProof,
        };

    const linaExplanation = this.lina.explainVerification(baseResponse);
    const enriched = verifyResponseSchema.parse({
      ...baseResponse,
      linaExplanation,
    });

    if (
      enriched.heuristics.some(
        (h) =>
          h.id === "lookalike_domain" ||
          h.id === "homoglyph_or_punycode" ||
          h.id.startsWith("social_engineering"),
      )
    ) {
      this.siem.recordEvent({
        type: "phishing_cluster_detected",
        severity: "warning",
        source: "POST /verify",
        summary: `Verificação identificou padrão de risco (${enriched.heuristics.map((h) => h.id).join(", ")}).`,
      });
    }

    this.logger.log("info", "verify", { kind: input.kind, status: enriched.status });
    return enriched;
  }

  async runBenchmark(): Promise<BenchmarkReport> {
    const now = (this.options.now ?? (() => new Date()))();
    const snapshot = await this.registryService.getSnapshot();
    const datasetPath =
      this.options.benchmarkDatasetPath ??
      resolve(import.meta.dirname, "../../../docs/mensagens-sinteticas.json");
    const raw: unknown = JSON.parse(readFileSync(datasetPath, "utf8"));
    const cases = z.array(benchmarkCaseSchema).parse(raw);

    if (!snapshot.registry) {
      throw new Error("registry_unavailable_for_benchmark");
    }

    return runAntiPhishingBenchmark(cases, snapshot.registry, now, {
      signatureValid: snapshot.signatureValid,
    });
  }
}
