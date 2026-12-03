import { Inject, Injectable } from "@nestjs/common";
import {
  DeterministicLinaNarrator,
  type FileForensicResult,
  type LinaNarratorPort,
  type VerifyResponse,
  type WalletRiskLevel,
} from "@verity/shared";
import { APP_OPTIONS, type AppOptions } from "../config/tokens.js";

@Injectable()
export class LinaService implements LinaNarratorPort {
  private readonly deterministic = new DeterministicLinaNarrator();

  constructor(@Inject(APP_OPTIONS) private readonly options: AppOptions) {}

  isLlmEnabled(): boolean {
    return this.options.linaLlmEnabled === true;
  }

  explainVerification(result: VerifyResponse): string {
    // Modo padrão determinístico e auditável (flag LINA_LLM_ENABLED=false por padrão).
    return this.deterministic.explainVerification(result);
  }

  explainForensics(result: FileForensicResult, registryMatched: boolean): string {
    return this.deterministic.explainForensics(result, registryMatched);
  }

  explainWalletInspection(input: {
    riskLevel: WalletRiskLevel;
    decodedFunction: string;
    targetRecognized: boolean;
    spenderRecognized: boolean | null;
    unlimited: boolean;
  }): string {
    return this.deterministic.explainWalletInspection(input);
  }
}
