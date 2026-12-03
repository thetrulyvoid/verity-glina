import type { FileForensicResult, VerifyResponse } from "./response.js";
import type { WalletRiskLevel } from "./wallet.js";

export interface LinaNarratorPort {
  explainVerification(result: VerifyResponse): string;
  explainForensics(result: FileForensicResult, registryMatched: boolean): string;
  explainWalletInspection(input: {
    riskLevel: WalletRiskLevel;
    decodedFunction: string;
    targetRecognized: boolean;
    spenderRecognized: boolean | null;
    unlimited: boolean;
  }): string;
}

export class DeterministicLinaNarrator implements LinaNarratorPort {
  explainVerification(result: VerifyResponse): string {
    const hasRevoked = result.heuristics.some((h) => h.id === "revoked_match");
    const hasLookalike = result.heuristics.some(
      (h) => h.id === "lookalike_domain" || h.id === "homoglyph_or_punycode",
    );
    const hasSocial = result.heuristics.some((h) => h.id.startsWith("social_engineering"));

    if (result.status === "recognized") {
      return "Este canal aparece como ativo na versão vigente do registro oficial. Mesmo assim, confira cada caractere na barra do navegador antes de prosseguir.";
    }
    if (hasRevoked) {
      return "Este identificador já constou na lista, mas foi revogado pela empresa. Não utilize este endereço e consulte os canais ativos vigentes.";
    }
    if (hasLookalike || hasSocial) {
      return "Identifiquei sinais de imitação ou pressão para ação rápida, e o endereço não está na lista oficial. Recomendo parar, não enviar dados e validar pelo canal principal.";
    }
    if (result.status === "not_recognized") {
      return "Não encontrei este valor entre os canais ativos do registro oficial. Antes de clicar ou transferir, confirme a origem por um canal verificado.";
    }
    return "Com as informações disponíveis agora, não foi possível confirmar a origem deste conteúdo. Ausência de confirmação não torna o canal oficial.";
  }

  explainForensics(result: FileForensicResult, registryMatched: boolean): string {
    if (registryMatched && !result.hasEmbeddedScriptsOrActions) {
      return "A impressão digital SHA-256 deste arquivo bate com um documento publicado no registro oficial da Glina.";
    }
    if (result.hasEmbeddedScriptsOrActions) {
      return "Este PDF possui comandos ou scripts embutidos e o hash não foi confirmado como oficial. Não abra links internos nem habilite execução.";
    }
    if (result.signals.some((s) => s.id === "audio_synth_metadata_marker")) {
      return "Os metadados deste áudio citam ferramentas de síntese de voz. Peça o Código de Sessão Dinâmico para confirmar quem está falando com você.";
    }
    return "Calculei o hash SHA-256 aqui mesmo no seu navegador, sem enviar o arquivo. Ele não bate com nenhum artefato publicado no registro oficial.";
  }

  explainWalletInspection(input: {
    riskLevel: WalletRiskLevel;
    decodedFunction: string;
    targetRecognized: boolean;
    spenderRecognized: boolean | null;
    unlimited: boolean;
  }): string {
    if (input.riskLevel === "low") {
      return `Esta chamada (${input.decodedFunction}) interage com um contrato listado no registro oficial e dentro de limites delimitados. Confira os valores antes de assinar.`;
    }
    if (input.riskLevel === "attention") {
      return `Atenção: a operação (${input.decodedFunction}) envolve um contrato não listado ou prazo amplo. Revise quem receberá permissão antes de confirmar na carteira.`;
    }
    if (input.unlimited && input.spenderRecognized === false) {
      return "Perigo elevado: esta assinatura concede acesso ilimitado dos seus ativos para um endereço fora do registro oficial. Se confirmar, esse contrato poderá mover seu saldo sem pedir nova aprovação.";
    }
    return `Perigo elevado: a chamada (${input.decodedFunction}) concede permissão ampla ou chama função desconhecida em endereço não reconhecido. Pare antes de assinar.`;
  }
}

export const defaultLinaNarrator = new DeterministicLinaNarrator();
