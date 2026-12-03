import { Inject, Injectable } from "@nestjs/common";
import {
  decodeWalletInput,
  isWalletInOfficialRegistry,
  walletInspectResponseSchema,
  type WalletInspectRequest,
  type WalletInspectResponse,
  type WalletScenario,
} from "@verity/shared";
import type { Address, Hex } from "viem";
import { ChainGatewayService } from "../chain/chain-gateway.service.js";
import { APP_OPTIONS, type AppOptions } from "../config/tokens.js";
import { LinaService } from "../lina/lina.service.js";
import { RegistryService } from "../registry/registry.service.js";
import {
  buildHumanWalletSummary,
  buildPostSignSimulation,
  buildWalletStateDiff,
  classifyWalletRisk,
} from "./wallet-analyzer.js";
import { DEMO_WALLET_SCENARIOS } from "./wallet-scenarios.js";

@Injectable()
export class WalletService {
  constructor(
    @Inject(APP_OPTIONS) private readonly options: AppOptions,
    @Inject(RegistryService) private readonly registryService: RegistryService,
    @Inject(ChainGatewayService) private readonly chain: ChainGatewayService,
    @Inject(LinaService) private readonly lina: LinaService,
  ) {}

  getScenarios(): readonly WalletScenario[] {
    return DEMO_WALLET_SCENARIOS;
  }

  async inspect(input: WalletInspectRequest): Promise<WalletInspectResponse> {
    const now = (this.options.now ?? (() => new Date()))();
    const snapshot = await this.registryService.getSnapshot();
    const registry = snapshot.registry;

    const decoded = decodeWalletInput(input);
    const targetRecognized = registry
      ? isWalletInOfficialRegistry(decoded.targetContract, registry)
      : false;
    const spenderRecognized =
      decoded.spender === null
        ? null
        : registry
          ? isWalletInOfficialRegistry(decoded.spender, registry)
          : false;

    const simulated =
      input.mode === "transaction"
        ? await this.chain.simulateCall({
            from: input.from as Address,
            to: input.to as Address,
            valueWei: BigInt(input.valueWei),
            data: input.data as Hex,
          })
        : false;

    const { riskLevel, reasons } = classifyWalletRisk({
      input,
      decoded,
      targetRecognized,
      spenderRecognized,
    });
    const { balancesBeforeAfter, permissionsBeforeAfter } = buildWalletStateDiff(input, decoded);

    const rawHexView =
      input.mode === "transaction"
        ? `to=${input.to} value=${input.valueWei} data=${input.data.slice(0, 74)}${input.data.length > 74 ? "..." : ""}`
        : `EIP-712 ${input.primaryType} verifyingContract=${input.verifyingContract}`;

    return walletInspectResponseSchema.parse({
      riskLevel,
      decodedFunction: decoded.decodedFunction,
      targetContract: decoded.targetContract,
      targetRecognized,
      spender: decoded.spender,
      spenderRecognized,
      simulationSource: simulated ? "evm_local" : "static_fallback",
      rawHexView,
      humanSummary: buildHumanWalletSummary(input, decoded, targetRecognized, spenderRecognized),
      linaSummary: this.lina.explainWalletInspection({
        riskLevel,
        decodedFunction: decoded.decodedFunction,
        targetRecognized,
        spenderRecognized,
        unlimited: decoded.unlimited,
      }),
      reasons,
      balancesBeforeAfter,
      permissionsBeforeAfter,
      ...(decoded.subCalls.length > 0
        ? {
            decodedSubCalls: decoded.subCalls.map((c) => ({
              decodedFunction: c.decodedFunction,
              spender: c.spender,
              unlimited: c.unlimited,
            })),
          }
        : {}),
      postSignAttackSimulation: buildPostSignSimulation(decoded, riskLevel),
      checkedAt: now.toISOString(),
    });
  }
}
