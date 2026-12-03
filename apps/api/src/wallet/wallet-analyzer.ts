import {
  formatTokenAmount,
  type StaticDecodeResult,
  type WalletInspectRequest,
  type WalletInspectResponse,
  type WalletRiskLevel,
} from "@verity/shared";
import { formatEther } from "viem";

export function classifyWalletRisk(ctx: {
  input: WalletInspectRequest;
  decoded: StaticDecodeResult;
  targetRecognized: boolean;
  spenderRecognized: boolean | null;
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

  const isDanger =
    (decoded.unlimited && spenderRecognized === false) ||
    (decoded.decodedFunction.startsWith("setApprovalForAll") &&
      decoded.approvedFlag === true &&
      spenderRecognized === false) ||
    (decoded.unknownCalldata && !targetRecognized) ||
    (ctx.input.mode === "typed_data" &&
      spenderRecognized === false &&
      (decoded.unlimited || (decoded.amount !== null && decoded.amount > 0n)));

  if (isDanger) {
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

export function buildWalletStateDiff(
  input: WalletInspectRequest,
  decoded: StaticDecodeResult,
): {
  balancesBeforeAfter: WalletInspectResponse["balancesBeforeAfter"];
  permissionsBeforeAfter: WalletInspectResponse["permissionsBeforeAfter"];
} {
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

export function buildHumanWalletSummary(
  input: WalletInspectRequest,
  decoded: StaticDecodeResult,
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

export function buildPostSignSimulation(
  decoded: StaticDecodeResult,
  riskLevel: WalletRiskLevel,
): string[] {
  if (riskLevel === "low") {
    return [
      `1. Assinatura executa ${decoded.decodedFunction} apenas no escopo informado.`,
      "2. Nenhuma permissão ilimitada é aberta para terceiros fora do Registro Oficial.",
      "3. Saldo restante permanece sob controle exclusivo da sua carteira.",
    ];
  }
  if (decoded.subCalls.length > 0 && decoded.unlimited) {
    return [
      `1. Transação entra como lote multicall com ${decoded.subCalls.length} sub-chamadas ocultas.`,
      `2. Uma sub-chamada concede permissão ILIMITADA para ${decoded.spender ?? "operador desconhecido"}.`,
      "3. Em seguida, o contrato externo pode chamar transferFrom() e zerar o saldo sem nova confirmação.",
    ];
  }
  if (decoded.unlimited && decoded.spender) {
    return [
      `1. Sua assinatura grava allowance = ILIMITADO para ${decoded.spender}.`,
      "2. Mesmo sem mover tokens nesta transação, o contrato autorizado ganha acesso contínuo.",
      "3. Em segundos, o operador pode transferir 100% do ativo permitido para outra carteira.",
    ];
  }
  return [
    `1. Executa ${decoded.decodedFunction} em endereço fora do Registro Oficial.`,
    "2. Como o contrato ou parâmetros não foram confirmados, o efeito real pode divergir do anunciado pelo site.",
    "3. Recomendado cancelar na carteira e validar o domínio em Verity Glina.",
  ];
}
