import { Inject, Injectable } from "@nestjs/common";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  DEMO_DRAINER_CONTRACT,
  DEMO_GLINA_TOKEN,
  DEMO_GLINA_VAULT,
  DEMO_INVESTOR_WALLET,
  DEMO_NFT_COLLECTION,
  ERC20_AND_NFT_ABI,
  MAX_UINT256,
  decodeWalletInput,
  formatTokenAmount,
  isWalletInOfficialRegistry,
  walletInspectResponseSchema,
  type SignedRegistry,
  type WalletInspectRequest,
  type WalletInspectResponse,
  type WalletRiskLevel,
  type WalletScenario,
} from "@verity/shared";
import { createPublicClient, encodeFunctionData, formatEther, http, type Address, type Hex } from "viem";
import { APP_OPTIONS, type AppOptions } from "../config/tokens.js";
import { LinaService } from "../lina/lina.service.js";
import { RegistryService } from "../registry/registry.service.js";

@Injectable()
export class WalletService {
  constructor(
    @Inject(APP_OPTIONS) private readonly options: AppOptions,
    @Inject(RegistryService) private readonly registryService: RegistryService,
    @Inject(LinaService) private readonly lina: LinaService,
  ) {}

  getScenarios(): WalletScenario[] {
    return [
      {
        id: "legit_transfer_treasury",
        title: "Envio delimitado para tesouraria oficial",
        category: "legitimo",
        expectedRisk: "low",
        description: "Transferência simples de 0,25 ETH para a carteira oficial listada no registro.",
        request: {
          mode: "transaction",
          scenarioId: "legit_transfer_treasury",
          from: DEMO_INVESTOR_WALLET,
          to: "0x1111111111111111111111111111111111111111",
          valueWei: "250000000000000000",
          data: "0x",
          chainId: 31337,
        },
      },
      {
        id: "legit_approve_vault",
        title: "Aprovação limitada de 250 gUSD no Cofre Glina",
        category: "legitimo",
        expectedRisk: "low",
        description: "Autoriza apenas 250 gUSD (valor exato) para o contrato oficial MockGlinaVault.",
        request: {
          mode: "transaction",
          scenarioId: "legit_approve_vault",
          from: DEMO_INVESTOR_WALLET,
          to: DEMO_GLINA_TOKEN,
          valueWei: "0",
          data: encodeFunctionData({
            abi: ERC20_AND_NFT_ABI,
            functionName: "approve",
            args: [DEMO_GLINA_VAULT, 250_000_000n],
          }),
          chainId: 31337,
        },
      },
      {
        id: "legit_deposit_vault",
        title: "Depósito direto no Cofre Oficial Glina",
        category: "legitimo",
        expectedRisk: "low",
        description: "Chama deposit(250 gUSD) no contrato listado no registro.",
        request: {
          mode: "transaction",
          scenarioId: "legit_deposit_vault",
          from: DEMO_INVESTOR_WALLET,
          to: DEMO_GLINA_VAULT,
          valueWei: "0",
          data: encodeFunctionData({
            abi: ERC20_AND_NFT_ABI,
            functionName: "deposit",
            args: [250_000_000n],
          }),
          chainId: 31337,
        },
      },
      {
        id: "scam_unlimited_approve",
        title: "Drainer: aprovação ilimitada (MaxUint256)",
        category: "malicioso",
        expectedRisk: "danger",
        description: "Site falso disfarçado de resgate pede approve ilimitado para contrato fora da lista.",
        request: {
          mode: "transaction",
          scenarioId: "scam_unlimited_approve",
          from: DEMO_INVESTOR_WALLET,
          to: DEMO_GLINA_TOKEN,
          valueWei: "0",
          data: encodeFunctionData({
            abi: ERC20_AND_NFT_ABI,
            functionName: "approve",
            args: [DEMO_DRAINER_CONTRACT, MAX_UINT256],
          }),
          chainId: 31337,
        },
      },
      {
        id: "scam_set_approval_for_all",
        title: "Drainer NFT: setApprovalForAll(true)",
        category: "malicioso",
        expectedRisk: "danger",
        description: "Entrega controle total sobre toda a coleção NFT para operador desconhecido.",
        request: {
          mode: "transaction",
          scenarioId: "scam_set_approval_for_all",
          from: DEMO_INVESTOR_WALLET,
          to: DEMO_NFT_COLLECTION,
          valueWei: "0",
          data: encodeFunctionData({
            abi: ERC20_AND_NFT_ABI,
            functionName: "setApprovalForAll",
            args: [DEMO_DRAINER_CONTRACT, true],
          }),
          chainId: 31337,
        },
      },
      {
        id: "scam_eip712_permit",
        title: "Assinatura off-chain EIP-712 Permit ilimitada",
        category: "malicioso",
        expectedRisk: "danger",
        description: "Assinatura sem gás que autoriza gasto ilimitado de gUSD por contrato malicioso.",
        request: {
          mode: "typed_data",
          scenarioId: "scam_eip712_permit",
          from: DEMO_INVESTOR_WALLET,
          domainName: "Glina USD",
          verifyingContract: DEMO_GLINA_TOKEN,
          primaryType: "Permit",
          message: {
            owner: DEMO_INVESTOR_WALLET,
            spender: DEMO_DRAINER_CONTRACT,
            value: MAX_UINT256.toString(),
            nonce: 0,
            deadline: 1893456000,
          },
          chainId: 31337,
        },
      },
    ];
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

    const simulationSource = await this.tryLocalEvmSimulation(input);

    const { riskLevel, reasons } = this.classifyRisk({
      input,
      decoded,
      targetRecognized,
      spenderRecognized,
      registry,
    });

    const { balancesBeforeAfter, permissionsBeforeAfter } = this.buildStateDiff(input, decoded);

    const rawHexView =
      input.mode === "transaction"
        ? `to=${input.to} value=${input.valueWei} data=${input.data.slice(0, 74)}${input.data.length > 74 ? "..." : ""}`
        : `EIP-712 ${input.primaryType} verifyingContract=${input.verifyingContract}`;

    const humanSummary = this.buildHumanSummary(input, decoded, targetRecognized, spenderRecognized);
    const linaSummary = this.lina.explainWalletInspection({
      riskLevel,
      decodedFunction: decoded.decodedFunction,
      targetRecognized,
      spenderRecognized,
      unlimited: decoded.unlimited,
    });

    return walletInspectResponseSchema.parse({
      riskLevel,
      decodedFunction: decoded.decodedFunction,
      targetContract: decoded.targetContract,
      targetRecognized,
      spender: decoded.spender,
      spenderRecognized,
      simulationSource,
      rawHexView,
      humanSummary,
      linaSummary,
      reasons,
      balancesBeforeAfter,
      permissionsBeforeAfter,
      checkedAt: now.toISOString(),
    });
  }

  private async tryLocalEvmSimulation(
    input: WalletInspectRequest,
  ): Promise<"evm_local" | "static_fallback"> {
    if (input.mode !== "transaction") {
      return "static_fallback";
    }
    const rpcUrl = this.options.chainRpcUrl ?? process.env.CHAIN_RPC_URL;
    const localFile = resolve(import.meta.dirname, "../../../contracts/.local-deployment.json");
    const effectiveRpc = rpcUrl ?? (existsSync(localFile) ? "http://127.0.0.1:8545" : null);
    if (!effectiveRpc) return "static_fallback";

    try {
      const client = createPublicClient({
        transport: http(effectiveRpc, { timeout: 900, retryCount: 0 }),
      });
      let toAddress = input.to as Address;
      if (existsSync(localFile)) {
        const deployed = JSON.parse(readFileSync(localFile, "utf8")) as {
          mockGlinaUSD?: string;
          mockGlinaVault?: string;
          mockDrainer?: string;
        };
        if (input.to.toLowerCase() === DEMO_GLINA_TOKEN.toLowerCase() && deployed.mockGlinaUSD) {
          toAddress = deployed.mockGlinaUSD as Address;
        } else if (
          input.to.toLowerCase() === DEMO_GLINA_VAULT.toLowerCase() &&
          deployed.mockGlinaVault
        ) {
          toAddress = deployed.mockGlinaVault as Address;
        }
      }
      await client.call({
        account: input.from as Address,
        to: toAddress,
        value: BigInt(input.valueWei),
        data: input.data as Hex,
      });
      return "evm_local";
    } catch {
      return "static_fallback";
    }
  }

  private classifyRisk(ctx: {
    input: WalletInspectRequest;
    decoded: ReturnType<typeof decodeWalletInput>;
    targetRecognized: boolean;
    spenderRecognized: boolean | null;
    registry: SignedRegistry | null;
  }): { riskLevel: WalletRiskLevel; reasons: string[] } {
    const { decoded, targetRecognized, spenderRecognized } = ctx;
    const reasons: string[] = [];

    if (decoded.unlimited && spenderRecognized === false) {
      reasons.push(
        "Concede autorização ilimitada (MaxUint256 ou controle total) para um endereço que não consta no Registro Oficial.",
      );
    }
    if (decoded.decodedFunction.startsWith("setApprovalForAll") && decoded.approvedFlag === true) {
      reasons.push(
        "setApprovalForAll(true) entrega poder de transferência sobre todos os NFTs da coleção.",
      );
    }
    if (ctx.input.mode === "typed_data" && spenderRecognized === false) {
      reasons.push(
        "Assinatura EIP-712 off-chain autoriza gasto por um spender não reconhecido sem transação prévia visível.",
      );
    }
    if (decoded.unknownCalldata && !targetRecognized) {
      reasons.push(
        "Os bytes da chamada não correspondem a nenhuma função padrão conhecida e o contrato de destino é desconhecido.",
      );
    }
    if (spenderRecognized === false && !decoded.unlimited) {
      reasons.push("O operador/destinatário autorizado não está listado no Registro Oficial.");
    }
    if (!targetRecognized) {
      reasons.push("O contrato de destino não aparece como entrada ativa do Registro Oficial.");
    }

    if (
      (decoded.unlimited && spenderRecognized === false) ||
      (decoded.decodedFunction.startsWith("setApprovalForAll") &&
        decoded.approvedFlag === true &&
        spenderRecognized === false) ||
      (decoded.unknownCalldata && !targetRecognized) ||
      (ctx.input.mode === "typed_data" &&
        spenderRecognized === false &&
        (decoded.unlimited || (decoded.amount !== null && decoded.amount > 0n)))
    ) {
      return { riskLevel: "danger", reasons };
    }

    if (
      decoded.unlimited ||
      !targetRecognized ||
      spenderRecognized === false ||
      decoded.unknownCalldata
    ) {
      if (decoded.unlimited) {
        reasons.push("Autorização ilimitada aumenta a exposição caso o contrato sofra falha futura.");
      }
      return { riskLevel: "attention", reasons };
    }

    reasons.push("Contrato de destino e parâmetros estão delimitados e alinhados ao Registro Oficial.");
    return { riskLevel: "low", reasons };
  }

  private buildStateDiff(
    input: WalletInspectRequest,
    decoded: ReturnType<typeof decodeWalletInput>,
  ) {
    const balancesBeforeAfter: WalletInspectResponse["balancesBeforeAfter"] = [];
    const permissionsBeforeAfter: WalletInspectResponse["permissionsBeforeAfter"] = [];

    if (input.mode === "transaction" && BigInt(input.valueWei) > 0n) {
      const eth = Number(formatEther(BigInt(input.valueWei)));
      const after = Math.max(0, 10 - eth).toFixed(4);
      balancesBeforeAfter.push({
        asset: "ETH (Rede de Teste)",
        before: "10.0000 ETH",
        after: `${after} ETH`,
        delta: `-${eth.toFixed(4)} ETH`,
      });
    }

    if (
      decoded.decodedFunction.startsWith("deposit") ||
      decoded.decodedFunction.startsWith("transfer")
    ) {
      const amt = decoded.amount ?? 0n;
      const amtFmt = formatTokenAmount(amt, 6);
      const afterNum = Math.max(0, 10000 - Number(amt) / 1e6).toFixed(2);
      balancesBeforeAfter.push({
        asset: "gUSD (Glina USD Mock)",
        before: "10000.00 gUSD",
        after: `${afterNum} gUSD`,
        delta: `-${amtFmt} gUSD`,
      });
    }

    if (decoded.spender) {
      const isNft = decoded.decodedFunction.startsWith("setApprovalForAll");
      const afterPerm = isNft
        ? decoded.approvedFlag
          ? "TODOS os NFTs da coleção"
          : "Revogado (0)"
        : `${formatTokenAmount(decoded.amount ?? 0n, 6)} gUSD`;

      permissionsBeforeAfter.push({
        asset: isNft ? "Coleção NFT Fictícia" : "gUSD (Glina USD Mock)",
        spender: decoded.spender,
        before: "0",
        after: afterPerm,
        unlimited: decoded.unlimited,
      });

      if (decoded.unlimited) {
        balancesBeforeAfter.push({
          asset: isNft ? "Coleção NFT Fictícia" : "gUSD (Exposição Máxima)",
          before: isNft ? "Protegido na carteira" : "10000.00 gUSD",
          after: isNft
            ? "Risco de transferência total pelo operador"
            : "0.00 gUSD (até 100% drenável pelo spender)",
          delta: isNft ? "Exposição total da coleção" : "-100% em risco de saque",
        });
      }
    }

    if (balancesBeforeAfter.length === 0) {
      balancesBeforeAfter.push({
        asset: "gUSD (Glina USD Mock)",
        before: "10000.00 gUSD",
        after: "10000.00 gUSD",
        delta: "0 gUSD (somente alteração de permissão)",
      });
    }

    return { balancesBeforeAfter, permissionsBeforeAfter };
  }

  private buildHumanSummary(
    input: WalletInspectRequest,
    decoded: ReturnType<typeof decodeWalletInput>,
    targetRecognized: boolean,
    spenderRecognized: boolean | null,
  ): string {
    const targetLabel = targetRecognized ? "contrato oficial listado" : "contrato fora da lista oficial";
    if (decoded.spender) {
      const spenderLabel = spenderRecognized
        ? "operador reconhecido no registro"
        : "endereço não reconhecido no registro";
      const scope = decoded.unlimited
        ? "acesso ILIMITADO"
        : `limite de ${formatTokenAmount(decoded.amount ?? 0n, 6)}`;
      return `Solicita ${scope} via ${decoded.decodedFunction} em ${targetLabel}, liberando movimentação para ${spenderLabel} (${decoded.spender}).`;
    }
    if (input.mode === "transaction" && BigInt(input.valueWei) > 0n) {
      return `Envia ${formatEther(BigInt(input.valueWei))} ETH diretamente para ${input.to} (${targetLabel}).`;
    }
    return `Executa ${decoded.decodedFunction} no contrato ${decoded.targetContract} (${targetLabel}).`;
  }
}
