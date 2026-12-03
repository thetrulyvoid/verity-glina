import type { RegistryEntry, SignedRegistry, VerifyRequest } from "./registry.js";
import type {
  BenchmarkCase,
  BenchmarkCaseResult,
  BenchmarkReport,
  ExtractedEntity,
  Heuristic,
  OnChainProof,
  VerifyResponse,
  VerifyStatus,
} from "./response.js";

const CONFUSABLE_MAP: Record<string, string> = {
  // Cirílico
  "\u0430": "a",
  "\u0435": "e",
  "\u0456": "i",
  "\u0458": "j",
  "\u043e": "o",
  "\u0440": "p",
  "\u0441": "c",
  "\u0443": "y",
  "\u0445": "x",
  "\u0455": "s",
  "\u0410": "a",
  "\u0412": "b",
  "\u0415": "e",
  "\u041a": "k",
  "\u041c": "m",
  "\u041d": "h",
  "\u041e": "o",
  "\u0420": "p",
  "\u0421": "c",
  "\u0422": "t",
  "\u0425": "x",
  // Grego
  "\u03b1": "a",
  "\u03b5": "e",
  "\u03b9": "i",
  "\u03bf": "o",
  "\u03c1": "p",
  "\u03c5": "u",
  // Leetspeak
  "0": "o",
  "1": "l",
  "3": "e",
  "4": "a",
  "5": "s",
  "7": "t",
  "@": "a",
  "$": "s",
};

const ZERO_WIDTH_REGEX = /[\u200B-\u200D\uFEFF\u2060]/g;

const SHORTENER_HOSTS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "cutt.ly",
  "is.gd",
  "rb.gy",
  "shorturl.at",
]);

const SUSPICIOUS_TLDS = [".top", ".xyz", ".click", ".zip", ".mov", ".loan", ".gq", ".tk"];

export interface VerifyEngineOptions {
  signatureValid?: boolean;
  onChainProof?: OnChainProof;
  linaExplanation?: string;
}

export function stripZeroWidth(value: string): string {
  return value.replace(ZERO_WIDTH_REGEX, "");
}

export function foldConfusables(value: string): {
  folded: string;
  hadConfusables: boolean;
  hadZeroWidth: boolean;
} {
  const hadZeroWidth = ZERO_WIDTH_REGEX.test(value);
  ZERO_WIDTH_REGEX.lastIndex = 0;
  const nfkc = stripZeroWidth(value).normalize("NFKC").toLowerCase();
  let folded = "";
  let hadNonAscii = false;
  for (const ch of nfkc) {
    if (ch.charCodeAt(0) > 127) {
      hadNonAscii = true;
    }
    folded += CONFUSABLE_MAP[ch] ?? ch;
  }
  return {
    folded,
    hadConfusables: hadNonAscii || folded !== nfkc,
    hadZeroWidth,
  };
}

export function normalizeDomain(input: string): string | null {
  const cleaned = stripZeroWidth(input).trim().toLowerCase();
  if (!cleaned || /\s/.test(cleaned)) {
    return null;
  }
  const candidate = /^[a-z][a-z0-9+.-]*:\/\//.test(cleaned) ? cleaned : `http://${cleaned}`;
  try {
    const host = new URL(candidate).hostname.replace(/\.$/, "");
    if (!host.includes(".") || host.includes("..")) {
      return null;
    }
    return host;
  } catch {
    return null;
  }
}

export function normalizeWallet(input: string): string | null {
  const value = stripZeroWidth(input).trim().toLowerCase();
  return /^0x[a-f0-9]{40}$/.test(value) ? value : null;
}

export function normalizeArtifactHash(input: string): string | null {
  const value = stripZeroWidth(input).trim().toLowerCase().replace(/^0x/, "");
  return /^[a-f0-9]{64}$/.test(value) ? value : null;
}

export function damerauLevenshtein(left: string, right: string): number {
  const a = left;
  const b = right;
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) dp[i]![0] = i;
  for (let j = 0; j <= n; j += 1) dp[0]![j] = j;

  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(dp[i - 1]![j]! + 1, dp[i]![j - 1]! + 1, dp[i - 1]![j - 1]! + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        val = Math.min(val, dp[i - 2]![j - 2]! + cost);
      }
      dp[i]![j] = val;
    }
  }
  return dp[m]![n]!;
}

export function isLookalikeDomain(input: string, official: string): {
  matched: boolean;
  reason?: string;
} {
  const inputHost = stripZeroWidth(input).toLowerCase();
  const officialHost = official.toLowerCase();
  if (inputHost === officialHost) {
    return { matched: false };
  }
  if (inputHost.endsWith(`.${officialHost}`)) {
    // Subdomínio legítimo só se estiver explicitamente cadastrado como entrada ativa
    return { matched: true, reason: `Subdomínio não listado derivado de ${officialHost}.` };
  }
  const { folded } = foldConfusables(inputHost);
  const officialFolded = foldConfusables(officialHost).folded;
  if (folded === officialFolded) {
    return { matched: true, reason: `Troca de caracteres confundíveis imitando ${officialHost}.` };
  }
  const inputStem = inputHost.split(".")[0] ?? inputHost;
  const officialStem = officialHost.split(".")[0] ?? officialHost;
  const distFull = damerauLevenshtein(folded, officialFolded);
  if (distFull <= 1) {
    return { matched: true, reason: `Diferença de 1 caractere em relação a ${officialHost}.` };
  }
  const distStem = damerauLevenshtein(
    foldConfusables(inputStem).folded,
    foldConfusables(officialStem).folded,
  );
  if (officialStem.length >= 4 && distStem <= 1) {
    return { matched: true, reason: `Nome parecido com ${officialHost} (possível typosquatting).` };
  }
  if (officialHost.length >= 8 && inputHost.includes(officialHost)) {
    return {
      matched: true,
      reason: `Contém o domínio ${officialHost} embutido dentro de outro endereço.`,
    };
  }
  if (officialStem.length >= 5 && inputStem.includes(officialStem) && inputStem !== officialStem) {
    return {
      matched: true,
      reason: `Contém o nome "${officialStem}" em domínio paralelo (${inputHost}).`,
    };
  }
  return { matched: false };
}

export function extractTargetsFromMessage(text: string): Array<{
  kind: "domain" | "wallet" | "communique" | "handle" | "phone";
  raw: string;
  normalized: string;
}> {
  const cleaned = stripZeroWidth(text);
  const targets: Array<{
    kind: "domain" | "wallet" | "communique" | "handle" | "phone";
    raw: string;
    normalized: string;
  }> = [];

  const wallets = cleaned.match(/0x[a-fA-F0-9]{40}/g) ?? [];
  for (const wallet of wallets) {
    targets.push({ kind: "wallet", raw: wallet, normalized: wallet.toLowerCase() });
  }

  const urls = cleaned.match(/https?:\/\/[^\s<>"']+/gi) ?? [];
  for (const url of urls) {
    const trimmedUrl = url.replace(/[),.;!?]+$/, "");
    const host = normalizeDomain(trimmedUrl);
    if (host) {
      targets.push({ kind: "domain", raw: trimmedUrl, normalized: host });
    }
  }

  const bareDomains =
    cleaned.match(
      /(?<![@/])\b(?:[\p{L}0-9-]+\.)+(?:example|com|br|org|net|io|app|xyz|top|click|invalid|info|co)\b(?:\.br)?/giu,
    ) ?? [];
  for (const domain of bareDomains) {
    const normalized = normalizeDomain(domain) ?? domain.toLowerCase();
    targets.push({ kind: "domain", raw: domain, normalized });
  }

  const communiques = cleaned.match(/\bCOM-\d{4}-\d{3,6}\b/gi) ?? [];
  for (const code of communiques) {
    targets.push({ kind: "communique", raw: code, normalized: code.toUpperCase() });
  }

  const handles = cleaned.match(/(?:^|\s)(@[a-zA-Z0-9_.]{3,40})\b/g) ?? [];
  for (const rawMatch of handles) {
    const handle = rawMatch.trim();
    targets.push({ kind: "handle", raw: handle, normalized: handle.toLowerCase() });
  }

  const phones =
    cleaned.match(
      /(?<![a-zA-Z0-9x])(?:\+55\s?)?(?:\(\d{2}\)\s?|\d{2}\s)(?:9\d{4}|\d{4})[-\s]\d{4}(?![a-zA-Z0-9])/g,
    ) ?? [];
  for (const phone of phones) {
    const digits = phone.replace(/\D/g, "");
    targets.push({ kind: "phone", raw: phone.trim(), normalized: digits });
  }

  const seen = new Set<string>();
  return targets.filter((target) => {
    const key = `${target.kind}:${target.normalized}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export function detectSocialEngineering(text: string): Heuristic[] {
  const heuristics: Heuristic[] = [];
  const lower = stripZeroWidth(text).toLowerCase();

  // Negation-aware check for credential requests (avoids false positives on "não pede senha")
  const hasNegatedCredentialWarning =
    /\b(?:n[aã]o|nunca|jamais)\s+(?:pede|pedimos|solicita|solicitamos|compartilhe|informe|envie)\b[^.!?]{0,40}\b(?:senha|frase secreta|seed|chave privada|token)\b/i.test(
      lower,
    );

  const asksSecret =
    /\b(?:informe|envie|digite|passe|mande|confirme|valide|compartilhe)\b[^.!?]{0,45}\b(?:frase secreta|seed phrase|seed|12 palavras|24 palavras|chave privada|senha|c[oó]digo sms|token)\b/i.test(
      lower,
    );

  if (asksSecret && !hasNegatedCredentialWarning) {
    heuristics.push({
      id: "social_engineering_secret_request",
      severity: "high",
      explanation:
        "A mensagem pede senha, token ou frase secreta. Canais oficiais nunca solicitam credenciais nem palavras de recuperação.",
    });
  }

  const hasUrgency =
    /\b(?:urgente|bloqueio imediato|ser[aá] suspens[ao]|última chance|expira em \d+|antes das \d+h|imediatamente|risco de perda)\b/i.test(
      lower,
    );
  const asksTransferOrAction =
    /\b(?:transfira|envie o saldo|pague hoje|boleto|pix|regularize|resgate|libere|atualize seu cadastro|clique aqui|assine agora)\b/i.test(
      lower,
    );

  if (hasUrgency && asksTransferOrAction) {
    heuristics.push({
      id: "social_engineering_urgency",
      severity: "high",
      explanation:
        "Combina pressão de urgência com pedido de transferência, pagamento ou clique imediato.",
    });
  }

  const promisesGuaranteedReturn =
    /\b(?:lucro garantido|retorno garantido|dobrar seu saldo|rendimento fixo de \d+%|airdrop exclusivo|b[oô]nus imediato)\b/i.test(
      lower,
    );
  if (promisesGuaranteedReturn) {
    heuristics.push({
      id: "social_engineering_guaranteed_return",
      severity: "warning",
      explanation:
        "Promete retorno financeiro garantido ou benefício imediato, padrão típico de isca.",
    });
  }

  return heuristics;
}

export function verifyAgainstRegistry(
  input: VerifyRequest,
  registry: SignedRegistry,
  now: Date,
  options: VerifyEngineOptions = {},
): VerifyResponse {
  const checkedAt = now.toISOString();
  const baseHeuristics: Heuristic[] = [];

  if (options.signatureValid === false) {
    baseHeuristics.push({
      id: "invalid_registry_signature",
      severity: "high",
      explanation: "A assinatura EIP-712 do registro não confere com a chave autorizada.",
    });
    return {
      status: "cannot_confirm",
      reasons: ["A assinatura criptográfica do registro ativo falhou na verificação."],
      registryVersion: registry.version,
      validUntil: registry.validUntil,
      checkedAt,
      heuristics: baseHeuristics,
      signatureValid: false,
      ...(options.onChainProof ? { onChainProof: options.onChainProof } : {}),
    };
  }

  if (options.onChainProof?.revokedOnChain) {
    baseHeuristics.push({
      id: "registry_revoked_onchain",
      severity: "high",
      explanation: options.onChainProof.revokeReason
        ? `Esta versão foi revogada na blockchain: ${options.onChainProof.revokeReason}.`
        : "Esta versão do registro foi revogada na blockchain.",
    });
    return {
      status: "cannot_confirm",
      reasons: ["A versão consultada do registro foi revogada on-chain."],
      registryVersion: registry.version,
      validUntil: registry.validUntil,
      checkedAt,
      heuristics: baseHeuristics,
      ...(options.signatureValid !== undefined ? { signatureValid: options.signatureValid } : {}),
      onChainProof: options.onChainProof,
    };
  }

  if (options.onChainProof?.hashMatchesOnChain === false) {
    baseHeuristics.push({
      id: "onchain_hash_mismatch",
      severity: "high",
      explanation: "O hash local da lista não bate com o hash publicado no contrato RegistroOficial.",
    });
    return {
      status: "cannot_confirm",
      reasons: ["Divergência entre a lista local e o hash registrado na blockchain."],
      registryVersion: registry.version,
      validUntil: registry.validUntil,
      checkedAt,
      heuristics: baseHeuristics,
      ...(options.signatureValid !== undefined ? { signatureValid: options.signatureValid } : {}),
      onChainProof: options.onChainProof,
    };
  }

  if (options.signatureValid === undefined) {
    baseHeuristics.push({
      id: "signature_not_checked",
      severity: "info",
      explanation:
        "A assinatura ainda não foi conferida na testnet. Esta resposta usa o registro local.",
    });
  } else if (options.signatureValid === true) {
    baseHeuristics.push({
      id: "signature_verified",
      severity: "info",
      explanation: "Assinatura EIP-712 do registro conferida com sucesso.",
    });
  }

  if (
    now.getTime() < Date.parse(registry.issuedAt) ||
    now.getTime() >= Date.parse(registry.validUntil)
  ) {
    return {
      status: "cannot_confirm",
      reasons: ["O registro está fora do prazo de validade."],
      registryVersion: registry.version,
      validUntil: registry.validUntil,
      checkedAt,
      heuristics: baseHeuristics,
      ...(options.signatureValid !== undefined ? { signatureValid: options.signatureValid } : {}),
      ...(options.onChainProof ? { onChainProof: options.onChainProof } : {}),
    };
  }

  if (input.kind === "message") {
    return verifyMessage(input.value, registry, checkedAt, baseHeuristics, options);
  }

  const finding = classifySingle(input.kind, input.value, registry);
  return {
    status: finding.status,
    reasons: finding.reasons,
    registryVersion: registry.version,
    validUntil: registry.validUntil,
    checkedAt,
    heuristics: [...baseHeuristics, ...finding.heuristics],
    ...(options.signatureValid !== undefined ? { signatureValid: options.signatureValid } : {}),
    ...(options.onChainProof ? { onChainProof: options.onChainProof } : {}),
  };
}

function verifyMessage(
  value: string,
  registry: SignedRegistry,
  checkedAt: string,
  baseHeuristics: Heuristic[],
  options: VerifyEngineOptions,
): VerifyResponse {
  const trimmed = value.trim();
  const exact = registry.entries.find(
    (entry) => entry.type === "channel" && entry.value === trimmed,
  );
  if (exact?.status === "active") {
    return {
      status: "recognized",
      reasons: ["O texto é idêntico a um canal ativo do registro oficial."],
      registryVersion: registry.version,
      validUntil: registry.validUntil,
      checkedAt,
      heuristics: baseHeuristics,
      ...(options.signatureValid !== undefined ? { signatureValid: options.signatureValid } : {}),
      ...(options.onChainProof ? { onChainProof: options.onChainProof } : {}),
    };
  }
  if (exact?.status === "revoked") {
    return {
      status: "not_recognized",
      reasons: ["O texto corresponde a um canal revogado."],
      registryVersion: registry.version,
      validUntil: registry.validUntil,
      checkedAt,
      heuristics: [
        ...baseHeuristics,
        {
          id: "revoked_match",
          severity: "high",
          explanation: "Esta entrada já foi revogada no registro oficial.",
        },
      ],
      ...(options.signatureValid !== undefined ? { signatureValid: options.signatureValid } : {}),
      ...(options.onChainProof ? { onChainProof: options.onChainProof } : {}),
    };
  }

  const socialHeuristics = detectSocialEngineering(trimmed);
  const targets = extractTargetsFromMessage(trimmed);

  if (targets.length === 0) {
    if (socialHeuristics.length > 0) {
      return {
        status: "not_recognized",
        reasons: ["A mensagem não traz canal oficial verificável e apresenta sinais de engenharia social."],
        registryVersion: registry.version,
        validUntil: registry.validUntil,
        checkedAt,
        heuristics: [...baseHeuristics, ...socialHeuristics],
        ...(options.signatureValid !== undefined ? { signatureValid: options.signatureValid } : {}),
        ...(options.onChainProof ? { onChainProof: options.onChainProof } : {}),
      };
    }
    return {
      status: "cannot_confirm",
      reasons: ["Não encontrei domínio, canal, carteira ou código para comparar com o registro."],
      registryVersion: registry.version,
      validUntil: registry.validUntil,
      checkedAt,
      heuristics: baseHeuristics,
      ...(options.signatureValid !== undefined ? { signatureValid: options.signatureValid } : {}),
      ...(options.onChainProof ? { onChainProof: options.onChainProof } : {}),
    };
  }

  const extractedEntities: ExtractedEntity[] = [];
  const findings: Finding[] = [];

  for (const target of targets) {
    if (target.kind === "handle" || target.kind === "phone") {
      const finding = classifyHandleOrPhone(target.kind, target.normalized, registry);
      findings.push(finding);
      extractedEntities.push({
        kind: target.kind,
        raw: target.raw,
        normalized: target.normalized,
        status: finding.status,
        note: finding.reasons[0] ?? "Contato não listado no registro ativo.",
      });
      continue;
    }
    const finding = classifySingle(target.kind, target.raw, registry);
    findings.push(finding);
    extractedEntities.push({
      kind: target.kind,
      raw: target.raw,
      normalized: target.normalized,
      status: finding.status,
      note: finding.reasons[0] ?? "Verificado contra o registro.",
    });
  }

  const allFindingsHeuristics = compactHeuristics([
    ...findings.flatMap((f) => f.heuristics),
    ...socialHeuristics,
  ]);

  const hasDangerSignal =
    socialHeuristics.length > 0 ||
    findings.some((f) => f.status === "not_recognized") ||
    allFindingsHeuristics.some((h) => h.severity === "high" || h.severity === "warning");

  if (hasDangerSignal) {
    const reasons = Array.from(
      new Set([
        ...findings
          .filter((f) => f.status !== "recognized")
          .flatMap((f) => f.reasons),
        ...(socialHeuristics.length > 0
          ? ["Foram detectados padrões de pressão ou pedido suspeito na mensagem."]
          : []),
      ]),
    );
    return {
      status: "not_recognized",
      reasons: reasons.length > 0 ? reasons : ["A mensagem cita item fora da lista ativa."],
      registryVersion: registry.version,
      validUntil: registry.validUntil,
      checkedAt,
      heuristics: [...baseHeuristics, ...allFindingsHeuristics],
      extractedEntities,
      ...(options.signatureValid !== undefined ? { signatureValid: options.signatureValid } : {}),
      ...(options.onChainProof ? { onChainProof: options.onChainProof } : {}),
    };
  }

  if (findings.every((f) => f.status === "recognized")) {
    return {
      status: "cannot_confirm",
      reasons: ["A mensagem cita canais conhecidos, mas o texto em si não está no registro."],
      registryVersion: registry.version,
      validUntil: registry.validUntil,
      checkedAt,
      heuristics: [...baseHeuristics, ...allFindingsHeuristics],
      extractedEntities,
      ...(options.signatureValid !== undefined ? { signatureValid: options.signatureValid } : {}),
      ...(options.onChainProof ? { onChainProof: options.onChainProof } : {}),
    };
  }

  return {
    status: "not_recognized",
    reasons: ["A mensagem cita um valor que não está na lista ativa do registro."],
    registryVersion: registry.version,
    validUntil: registry.validUntil,
    checkedAt,
    heuristics: [...baseHeuristics, ...allFindingsHeuristics],
    extractedEntities,
    ...(options.signatureValid !== undefined ? { signatureValid: options.signatureValid } : {}),
    ...(options.onChainProof ? { onChainProof: options.onChainProof } : {}),
  };
}

interface Finding {
  status: VerifyStatus;
  reasons: string[];
  heuristics: Heuristic[];
}

function classifyHandleOrPhone(
  kind: "handle" | "phone",
  normalized: string,
  registry: SignedRegistry,
): Finding {
  const advisorEntries = registry.entries.filter((entry) => entry.type === "advisor");
  const exact = advisorEntries.find((entry) => entry.value.toLowerCase() === normalized);
  if (exact?.status === "active") {
    return {
      status: "recognized",
      reasons: [`Contato oficial listado (${exact.label}).`],
      heuristics: [],
    };
  }
  return {
    status: "not_recognized",
    reasons: [
      kind === "handle"
        ? `O perfil ${normalized} não consta como assessor ativo no registro.`
        : `O telefone informado não consta nos contatos oficiais do registro.`,
    ],
    heuristics: [
      {
        id: "unregistered_contact",
        severity: "warning",
        explanation: "Perfil ou telefone citado na mensagem não aparece na lista oficial.",
      },
    ],
  };
}

function classifySingle(
  kind: "domain" | "wallet" | "channel" | "communique" | "artifact_hash",
  value: string,
  registry: SignedRegistry,
): Finding {
  if (kind === "domain") {
    const extraHeuristics: Heuristic[] = [];
    const { hadConfusables, hadZeroWidth } = foldConfusables(value);
    if (hadZeroWidth) {
      extraHeuristics.push({
        id: "zero_width_characters",
        severity: "high",
        explanation: "Foram detectados caracteres invisíveis no endereço informado.",
      });
    }
    if (hadConfusables || value.toLowerCase().includes("xn--")) {
      extraHeuristics.push({
        id: "homoglyph_or_punycode",
        severity: "high",
        explanation:
          "O domínio contém caracteres não-ASCII, punycode ou símbolos confundíveis usados em imitação.",
      });
    }
    const host = normalizeDomain(value);
    if (!host) {
      return {
        status: "cannot_confirm",
        reasons: ["Não consegui ler um domínio nesse valor."],
        heuristics: extraHeuristics,
      };
    }
    if (SHORTENER_HOSTS.has(host)) {
      extraHeuristics.push({
        id: "url_shortener",
        severity: "warning",
        explanation: "Link usa encurtador, ocultando o destino real antes do clique.",
      });
    }
    if (SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld))) {
      extraHeuristics.push({
        id: "suspicious_tld",
        severity: "warning",
        explanation: "O domínio usa terminação frequentemente explorada em campanhas falsas.",
      });
    }
    const base = classifyValue(
      host,
      registry.entries.filter((entry) => entry.type === "domain"),
      "domain",
    );
    return {
      status: base.status,
      reasons: base.reasons,
      heuristics: [...base.heuristics, ...extraHeuristics],
    };
  }

  if (kind === "wallet") {
    const wallet = normalizeWallet(value);
    if (!wallet) {
      return {
        status: "cannot_confirm",
        reasons: ["O valor não tem o formato de um endereço de carteira."],
        heuristics: [],
      };
    }
    return classifyValue(
      wallet,
      registry.entries.filter((entry) => entry.type === "wallet"),
      "wallet",
    );
  }

  if (kind === "artifact_hash") {
    const digest = normalizeArtifactHash(value);
    if (!digest) {
      return {
        status: "cannot_confirm",
        reasons: ["O hash informado não possui 64 dígitos hexadecimais (SHA-256)."],
        heuristics: [],
      };
    }
    return classifyValue(
      digest,
      registry.entries.filter((entry) => entry.type === "artifact_hash"),
      "artifact_hash",
    );
  }

  if (kind === "communique") {
    return classifyValue(
      value.trim().toUpperCase(),
      registry.entries.filter((entry) => entry.type === "communique"),
      "communique",
    );
  }

  return classifyValue(
    value.trim(),
    registry.entries.filter((entry) => entry.type === "channel"),
    "channel",
  );
}

function classifyValue(
  normalized: string,
  entries: RegistryEntry[],
  kind: "domain" | "wallet" | "channel" | "communique" | "artifact_hash",
): Finding {
  const exact = entries.find((entry) => normalizeEntry(entry) === normalized);
  if (exact?.status === "active") {
    return {
      status: "recognized",
      reasons: [`O valor corresponde a uma entrada ativa do registro (${exact.label}).`],
      heuristics: [],
    };
  }
  if (exact?.status === "revoked") {
    return {
      status: "not_recognized",
      reasons: ["A entrada existe no registro, mas está revogada."],
      heuristics: [
        {
          id: "revoked_match",
          severity: "high",
          explanation: "Uma entrada igual já foi revogada. Não trate este valor como canal atual.",
        },
      ],
    };
  }
  if (kind === "domain") {
    const official = entries.map((entry) => entry.value.toLowerCase());
    for (const domain of official) {
      const lookalike = isLookalikeDomain(normalized, domain);
      if (lookalike.matched) {
        return {
          status: "not_recognized",
          reasons: ["O domínio se parece com um canal do registro, mas não é igual."],
          heuristics: [
            {
              id: "lookalike_domain",
              severity: "warning",
              explanation:
                lookalike.reason ??
                `O domínio informado lembra ${domain}, sem ser o mesmo. Compare caractere por caractere.`,
            },
          ],
        };
      }
    }
  }
  return {
    status: "not_recognized",
    reasons: ["Nenhuma entrada ativa do registro corresponde a este valor."],
    heuristics: [],
  };
}

function normalizeEntry(entry: RegistryEntry): string {
  if (entry.type === "wallet" || entry.type === "domain") {
    return entry.value.toLowerCase();
  }
  if (entry.type === "artifact_hash") {
    return entry.value.toLowerCase().replace(/^0x/, "");
  }
  if (entry.type === "communique") {
    return entry.value.toUpperCase();
  }
  return entry.value;
}

function compactHeuristics(heuristics: Heuristic[]): Heuristic[] {
  const seen = new Set<string>();
  return heuristics.filter((heuristic) => {
    if (seen.has(heuristic.id)) return false;
    seen.add(heuristic.id);
    return true;
  });
}

export function runAntiPhishingBenchmark(
  cases: BenchmarkCase[],
  registry: SignedRegistry,
  now: Date,
  options: VerifyEngineOptions = {},
): BenchmarkReport {
  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;
  const results: BenchmarkCaseResult[] = [];

  for (const item of cases) {
    const response = verifyAgainstRegistry(
      { kind: "message", value: item.text },
      registry,
      now,
      options,
    );
    const hasRiskHeuristic = response.heuristics.some(
      (h) => h.severity === "warning" || h.severity === "high",
    );
    const predictedPositive = response.status === "not_recognized" || hasRiskHeuristic;
    const expectedPositive = item.label === "suspeito";

    if (expectedPositive && predictedPositive) tp += 1;
    else if (!expectedPositive && !predictedPositive) tn += 1;
    else if (!expectedPositive && predictedPositive) fp += 1;
    else fn += 1;

    results.push({
      id: item.id,
      expected: item.label,
      predictedStatus: response.status,
      predictedPositive,
      correct: predictedPositive === expectedPositive,
      channel: item.channel,
      category: item.category ?? "geral",
      heuristics: response.heuristics.map((h) => h.id),
    });
  }

  const total = cases.length;
  const precision = tp + fp === 0 ? 1 : Number((tp / (tp + fp)).toFixed(4));
  const recall = tp + fn === 0 ? 1 : Number((tp / (tp + fn)).toFixed(4));
  const f1Score =
    precision + recall === 0
      ? 0
      : Number(((2 * precision * recall) / (precision + recall)).toFixed(4));
  const falsePositiveRate = fp + tn === 0 ? 0 : Number((fp / (fp + tn)).toFixed(4));
  const accuracy = total === 0 ? 1 : Number(((tp + tn) / total).toFixed(4));
  const passesGate = falsePositiveRate <= 0.05 && recall >= 0.9;

  return {
    total,
    truePositives: tp,
    trueNegatives: tn,
    falsePositives: fp,
    falseNegatives: fn,
    precision,
    recall,
    f1Score,
    falsePositiveRate,
    accuracy,
    passesGate,
    checkedAt: now.toISOString(),
    cases: results,
  };
}
