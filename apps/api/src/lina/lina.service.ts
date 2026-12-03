import { Inject, Injectable } from "@nestjs/common";
import type {
  FileForensicResult,
  LinaNarratorPort,
  VerifyResponse,
  WalletRiskLevel,
} from "@verity/shared";

export const LINA_NARRATOR = Symbol("LINA_NARRATOR");

@Injectable()
export class LinaService implements LinaNarratorPort {
  constructor(@Inject(LINA_NARRATOR) private readonly narrator: LinaNarratorPort) {}

  explainVerification(result: VerifyResponse): string {
    return this.narrator.explainVerification(result);
  }

  explainForensics(result: FileForensicResult, registryMatched: boolean): string {
    return this.narrator.explainForensics(result, registryMatched);
  }

  explainWalletInspection(input: {
    riskLevel: WalletRiskLevel;
    decodedFunction: string;
    targetRecognized: boolean;
    spenderRecognized: boolean | null;
    unlimited: boolean;
  }): string {
    return this.narrator.explainWalletInspection(input);
  }
}
