import type { RegistryEntry, RegistryEntryType, SignedRegistry, VerifyRequest } from "./registry.js";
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

const CONFUSABLE_MAP: Readonly<Record<string, string>> = {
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
  "\u03b1": "a",
  "\u03b5": "e",
  "\u03b9": "i",
  "\u03bf": "o",
  "\u03c1": "p",
  "\u03c5": "u",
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

export interface RegistryIndex {
  byTypeAndValue: Map<RegistryEntryType, Map<string, RegistryEntry>>;
  officialDomains: string[];
}

export function buildRegistryIndex(registry: SignedRegistry): RegistryIndex {
  const byTypeAndValue = new Map<RegistryEntryType, Map<string, RegistryEntry>>();
  const officialDomains: string[] = [];

  for (const entry of registry.entries) {
    let bucket = byTypeAndValue.get(entry.type);
    if (!bucket) {
      bucket = new Map();
      byTypeAndValue.set(entry.type, bucket);
    }
    const key = normalizeEntryValue(entry.type, entry.value);
    bucket.set(key, entry);
    if (entry.type === "domain") {
      officialDomains.push(key);
    }
  }

  return { byTypeAndValue, officialDomains };
}

function normalizeEntryValue(type: RegistryEntryType, value: string): string {
  if (type === "wallet" || type === "domain" || type === "advisor") {
    return value.toLowerCase();
  }
  if (type === "artifact_hash") {
    return value.toLowerCase().replace(/^0x/, "");
  }
  if (type === "communique") {
    return value.toUpperCase();
  }
  return value;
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

/**
 * Bounded Damerau-Levenshtein using O(n) rolling rows and early termination.
 */
export function damerauLevenshtein(left: string, right: string, maxDistance = 1): number {
  const m = left.length;
  const n = right.length;
  if (Math.abs(m - n) > maxDistance) return maxDistance + 1;
  if (m === 0) return n;
  if (n === 0) return m;

  let prevPrev = new Array<number>(n + 1).fill(0);
  let prev = Array.from({ length: n + 1 }, (_, j) => j);
  let curr = new Array<number>(n + 1).fill(0);

  for (let i = 1; i <= m; i += 1) {
    curr[0] = i;
    let rowMin = i;
    for (let j = 1; j <= n; j += 1) {
      const cost = left[i - 1] === right[j - 1] ? 0 : 1;
      let val = Math.min(prev[j]! + 1, curr[j - 1]! + 1, prev[j - 1]! + cost);
      if (i > 1 && j > 1 && left[i - 1] === right[j - 2] && left[i - 2] === right[j - 1]) {
        val = Math.min(val, prevPrev[j - 2]! + cost);
      }
      curr[j] = val;
      if (val < rowMin) rowMin = val;
    }
    if (rowMin > maxDistance) {
      return maxDistance + 1;
    }
    const tmp = prevPrev;
    prevPrev = prev;
    prev = curr;
    curr = tmp;
  }

  return prev[n]!;
}

export function isLookalikeDomain(input: string, official: string): {
  matched: boolean;
  reason?: string;
} {
  const inputHost = stripZeroWidth(input).toLowerCase();
  const officialHost = official.toLowerCase();
  if (inputHost === officialHost) return { matched: false };

  if (inputHost.endsWith(`.${officialHost}`)) {
    return { matched: true, reason: `Subdomínio não listado derivado de ${officialHost}.` };
  }
  const inputFolded = foldConfusables(inputHost).folded;
  const officialFolded = foldConfusables(officialHost).folded;
  if (inputFolded === officialFolded) {
    return { matched: true, reason: `Troca de caracteres confundíveis imitando ${officialHost}.` };
  }
  if (damerauLevenshtein(inputFolded, officialFolded, 1) <= 1) {
    return { matched: true, reason: `Diferença de 1 caractere em relação a ${officialHost}.` };
  }
  const inputStem = inputHost.split(".")[0] ?? inputHost;
  const officialStem = officialHost.split(".")[0] ?? officialHost;
  if (
    officialStem.length >= 4 &&
    damerauLevenshtein(foldConfusables(inputStem).folded, foldConfusables(officialStem).folded, 1) <= 1
  ) {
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

export interface ExtractedTarget {
  kind: "domain" | "wallet" | "communique" | "handle" | "phone";
  raw: string;
  normalized: string;
}

export function extractTargetsFromMessage(text: string): ExtractedTarget[] {
  const cleaned = stripZeroWidth(text);
  const targets: ExtractedTarget[] = [];

  for (const wallet of cleaned.match(/0x[a-fA-F0-9]{40}/g) ?? []) {
    targets.push({ kind: "wallet", raw: wallet, normalized: wallet.toLowerCase() });
  }
  for (const url of cleaned.match(/https?:\/\/[^\s<>"']+/gi) ?? []) {
    const trimmedUrl = url.replace(/[),.;!?]+$/, "");
    const host = normalizeDomain(trimmedUrl);
    if (host) targets.push({ kind: "domain", raw: trimmedUrl, normalized: host });
  }
  const bareDomains =
    cleaned.match(
      /(?<![@/])\b(?:[\p{L}0-9-]+\.)+(?:example|com|br|org|net|io|app|xyz|top|click|invalid|info|co)\b(?:\.br)?/giu,
    ) ?? [];
  for (const domain of bareDomains) {
    const normalized = normalizeDomain(domain) ?? domain.toLowerCase();
    targets.push({ kind: "domain", raw: domain, normalized });
  }
  for (const code of cleaned.match(/\bCOM-\d{4}-\d{3,6}\b/gi) ?? []) {
    targets.push({ kind: "communique", raw: code, normalized: code.toUpperCase() });
  }
  for (const rawMatch of cleaned.match(/(?:^|\s)(@[a-zA-Z0-9_.]{3,40})\b/g) ?? []) {
    const handle = rawMatch.trim();
    targets.push({ kind: "handle", raw: handle, normalized: handle.toLowerCase() });
  }
  const phones =
    cleaned.match(
      /(?<![a-zA-Z0-9x])(?:\+55\s?)?(?:\(\d{2}\)\s?|\d{2}\s)(?:9\d{4}|\d{4})[-\s]\d{4}(?![a-zA-Z0-9])/g,
    ) ?? [];
  for (const phone of phones) {
    targets.push({ kind: "phone", raw: phone.trim(), normalized: phone.replace(/\D/g, "") });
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

function buildVerifyResponse(
  registry: SignedRegistry,
  checkedAt: string,
  status: VerifyStatus,
  reasons: string[],
  heuristics: Heuristic[],
  options: VerifyEngineOptions,
  extractedEntities?: ExtractedEntity[],
): VerifyResponse {
  return {
    status,
    reasons,
    registryVersion: registry.version,
    validUntil: registry.validUntil,
    checkedAt,
    heuristics,
    ...(options.signatureValid !== undefined ? { signatureValid: options.signatureValid } : {}),
    ...(options.onChainProof ? { onChainProof: options.onChainProof } : {}),
    ...(extractedEntities ? { extractedEntities } : {}),
  };
}

function evaluateTrustGate(
  registry: SignedRegistry,
  now: Date,
  checkedAt: string,
  options: VerifyEngineOptions,
): { blocked: VerifyResponse | null; baseHeuristics: Heuristic[] } {
  if (options.signatureValid === false) {
    return {
      blocked: buildVerifyResponse(
        registry,
        checkedAt,
        "cannot_confirm",
        ["A assinatura criptográfica do registro ativo falhou na verificação."],
        [
          {
            id: "invalid_registry_signature",
            severity: "high",
            explanation: "A assinatura EIP-712 do registro não confere com a chave autorizada.",
          },
        ],
        options,
      ),
      baseHeuristics: [],
    };
  }

  if (options.onChainProof?.revokedOnChain) {
    return {
      blocked: buildVerifyResponse(
        registry,
        checkedAt,
        "cannot_confirm",
        ["A versão consultada do registro foi revogada on-chain."],
        [
          {
            id: "registry_revoked_onchain",
            severity: "high",
            explanation: options.onChainProof.revokeReason
              ? `Esta versão foi revogada na blockchain: ${options.onChainProof.revokeReason}.`
              : "Esta versão do registro foi revogada na blockchain.",
          },
        ],
        options,
      ),
      baseHeuristics: [],
    };
  }

  if (options.onChainProof?.hashMatchesOnChain === false) {
    return {
      blocked: buildVerifyResponse(
        registry,
        checkedAt,
        "cannot_confirm",
        ["Divergência entre a lista local e o hash registrado na blockchain."],
        [
          {
            id: "onchain_hash_mismatch",
            severity: "high",
            explanation:
              "O hash local da lista não bate com o hash publicado no contrato RegistroOficial.",
          },
        ],
        options,
      ),
      baseHeuristics: [],
    };
  }

  const baseHeuristics: Heuristic[] = [
    options.signatureValid === true
      ? {
          id: "signature_verified",
          severity: "info",
          explanation: "Assinatura EIP-712 do registro conferida com sucesso.",
        }
      : {
          id: "signature_not_checked",
          severity: "info",
          explanation:
            "A assinatura ainda não foi conferida na testnet. Esta resposta usa o registro local.",
        },
  ];

  if (
    now.getTime() < Date.parse(registry.issuedAt) ||
    now.getTime() >= Date.parse(registry.validUntil)
  ) {
    return {
      blocked: buildVerifyResponse(
        registry,
        checkedAt,
        "cannot_confirm",
        ["O registro está fora do prazo de validade."],
        baseHeuristics,
        options,
      ),
      baseHeuristics,
    };
  }

  return { blocked: null, baseHeuristics };
}

export function verifyAgainstRegistry(
  input: VerifyRequest,
  registry: SignedRegistry,
  now: Date,
  options: VerifyEngineOptions = {},
  precomputedIndex?: RegistryIndex,
): VerifyResponse {
  const checkedAt = now.toISOString();
  const { blocked, baseHeuristics } = evaluateTrustGate(registry, now, checkedAt, options);
  if (blocked) return blocked;

  const index = precomputedIndex ?? buildRegistryIndex(registry);

  if (input.kind === "message") {
    return verifyMessage(input.value, registry, index, checkedAt, baseHeuristics, options);
  }

  const finding = classifySingle(input.kind, input.value, index);
  return buildVerifyResponse(
    registry,
    checkedAt,
    finding.status,
    finding.reasons,
    [...baseHeuristics, ...finding.heuristics],
    options,
  );
}

function verifyMessage(
  value: string,
  registry: SignedRegistry,
  index: RegistryIndex,
  checkedAt: string,
  baseHeuristics: Heuristic[],
  options: VerifyEngineOptions,
): VerifyResponse {
  const trimmed = value.trim();
  const exactChannel = index.byTypeAndValue.get("channel")?.get(trimmed);
  if (exactChannel?.status === "active") {
    return buildVerifyResponse(
      registry,
      checkedAt,
      "recognized",
      ["O texto é idêntico a um canal ativo do registro oficial."],
      baseHeuristics,
      options,
    );
  }
  if (exactChannel?.status === "revoked") {
    return buildVerifyResponse(
      registry,
      checkedAt,
      "not_recognized",
      ["O texto corresponde a um canal revogado."],
      [
        ...baseHeuristics,
        {
          id: "revoked_match",
          severity: "high",
          explanation: "Esta entrada já foi revogada no registro oficial.",
        },
      ],
      options,
    );
  }

  const socialHeuristics = detectSocialEngineering(trimmed);
  const targets = extractTargetsFromMessage(trimmed);

  if (targets.length === 0) {
    if (socialHeuristics.length > 0) {
      return buildVerifyResponse(
        registry,
        checkedAt,
        "not_recognized",
        ["A mensagem não traz canal oficial verificável e apresenta sinais de engenharia social."],
        [...baseHeuristics, ...socialHeuristics],
        options,
      );
    }
    return buildVerifyResponse(
      registry,
      checkedAt,
      "cannot_confirm",
      ["Não encontrei domínio, canal, carteira ou código para comparar com o registro."],
      baseHeuristics,
      options,
    );
  }

  const extractedEntities: ExtractedEntity[] = [];
  const findings: Finding[] = [];

  for (const target of targets) {
    const finding =
      target.kind === "handle" || target.kind === "phone"
        ? classifyHandleOrPhone(target.kind, target.normalized, index)
        : classifySingle(target.kind, target.raw, index);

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
        ...findings.filter((f) => f.status !== "recognized").flatMap((f) => f.reasons),
        ...(socialHeuristics.length > 0
          ? ["Foram detectados padrões de pressão ou pedido suspeito na mensagem."]
          : []),
      ]),
    );
    return buildVerifyResponse(
      registry,
      checkedAt,
      "not_recognized",
      reasons.length > 0 ? reasons : ["A mensagem cita item fora da lista ativa."],
      [...baseHeuristics, ...allFindingsHeuristics],
      options,
      extractedEntities,
    );
  }

  if (findings.every((f) => f.status === "recognized")) {
    return buildVerifyResponse(
      registry,
      checkedAt,
      "cannot_confirm",
      ["A mensagem cita canais conhecidos, mas o texto em si não está no registro."],
      [...baseHeuristics, ...allFindingsHeuristics],
      options,
      extractedEntities,
    );
  }

  return buildVerifyResponse(
    registry,
    checkedAt,
    "not_recognized",
    ["A mensagem cita um valor que não está na lista ativa do registro."],
    [...baseHeuristics, ...allFindingsHeuristics],
    options,
    extractedEntities,
  );
}

interface Finding {
  status: VerifyStatus;
  reasons: string[];
  heuristics: Heuristic[];
}

function classifyHandleOrPhone(
  kind: "handle" | "phone",
  normalized: string,
  index: RegistryIndex,
): Finding {
  const exact = index.byTypeAndValue.get("advisor")?.get(normalized);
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
        : "O telefone informado não consta nos contatos oficiais do registro.",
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
  index: RegistryIndex,
): Finding {
  if (kind === "domain") {
    return classifyDomain(value, index);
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
    return classifyExact("wallet", wallet, index);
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
    return classifyExact("artifact_hash", digest, index);
  }
  if (kind === "communique") {
    return classifyExact("communique", value.trim().toUpperCase(), index);
  }
  return classifyExact("channel", value.trim(), index);
}

function classifyDomain(value: string, index: RegistryIndex): Finding {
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

  const exact = classifyExact("domain", host, index);
  return {
    status: exact.status,
    reasons: exact.reasons,
    heuristics: [...exact.heuristics, ...extraHeuristics],
  };
}

function classifyExact(
  type: RegistryEntryType,
  normalizedKey: string,
  index: RegistryIndex,
): Finding {
  const exact = index.byTypeAndValue.get(type)?.get(normalizedKey);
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
  if (type === "domain") {
    for (const domain of index.officialDomains) {
      const lookalike = isLookalikeDomain(normalizedKey, domain);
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
  const index = buildRegistryIndex(registry);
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
      index,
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
    passesGate: falsePositiveRate <= 0.05 && recall >= 0.9,
    checkedAt: now.toISOString(),
    cases: results,
  };
}
