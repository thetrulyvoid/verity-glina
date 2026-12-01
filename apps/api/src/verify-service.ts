import type { RegistryEntry, SignedRegistry, VerifyRequest, VerifyResponse } from "@verity/shared";

const SIGNATURE_NOTE = {
  id: "signature_not_checked",
  severity: "info" as const,
  explanation:
    "A assinatura ainda não foi conferida na testnet. Esta resposta usa o registro de exemplo local.",
};

export function verifyAgainstRegistry(
  input: VerifyRequest,
  registry: SignedRegistry,
  now: Date,
): VerifyResponse {
  const checkedAt = now.toISOString();
  if (
    now.getTime() < Date.parse(registry.issuedAt) ||
    now.getTime() >= Date.parse(registry.validUntil)
  ) {
    return {
      status: "cannot_confirm",
      reasons: ["O registro de exemplo está fora do prazo de validade."],
      registryVersion: registry.version,
      validUntil: registry.validUntil,
      checkedAt,
      heuristics: [SIGNATURE_NOTE],
    };
  }

  if (input.kind === "message") {
    return verifyMessage(input.value, registry, checkedAt);
  }
  return finish(classify(input.kind, input.value, registry), registry, checkedAt);
}

function verifyMessage(value: string, registry: SignedRegistry, checkedAt: string): VerifyResponse {
  const trimmed = value.trim();
  const exact = registry.entries.find(
    (entry) => entry.type === "channel" && entry.value === trimmed,
  );
  if (exact?.status === "active") {
    return base(registry, checkedAt, "recognized", [
      "O texto é idêntico a um canal ativo do registro de exemplo.",
    ]);
  }
  if (exact?.status === "revoked") {
    return base(
      registry,
      checkedAt,
      "not_recognized",
      ["O texto corresponde a um canal revogado."],
      [
        {
          id: "revoked_match",
          severity: "high",
          explanation: "Esta entrada já foi revogada no registro de exemplo.",
        },
      ],
    );
  }

  const targets = extractTargets(trimmed);
  if (targets.length === 0) {
    return base(registry, checkedAt, "cannot_confirm", [
      "Não encontrei domínio, canal ou carteira para comparar com o registro.",
    ]);
  }

  const findings = targets.map((target) => classify(target.kind, target.value, registry));
  if (
    findings.some(
      (finding) =>
        finding.heuristic?.id === "lookalike_domain" || finding.heuristic?.id === "revoked_match",
    )
  ) {
    const explanations = findings.flatMap((finding) => finding.reasons);
    return base(registry, checkedAt, "not_recognized", explanations, compactHeuristics(findings));
  }
  if (findings.every((finding) => finding.status === "recognized")) {
    return base(registry, checkedAt, "cannot_confirm", [
      "A mensagem cita canais conhecidos, mas o texto em si não está no registro.",
    ]);
  }
  return base(registry, checkedAt, "not_recognized", [
    "A mensagem cita um valor que não está na lista ativa do registro.",
  ]);
}

interface Finding {
  status: VerifyResponse["status"];
  reasons: string[];
  heuristic?: VerifyResponse["heuristics"][number];
}

function finish(finding: Finding, registry: SignedRegistry, checkedAt: string): VerifyResponse {
  return base(
    registry,
    checkedAt,
    finding.status,
    finding.reasons,
    finding.heuristic ? [finding.heuristic] : [],
  );
}

function base(
  registry: SignedRegistry,
  checkedAt: string,
  status: VerifyResponse["status"],
  reasons: string[],
  extra: VerifyResponse["heuristics"] = [],
): VerifyResponse {
  return {
    status,
    reasons,
    registryVersion: registry.version,
    validUntil: registry.validUntil,
    checkedAt,
    heuristics: [SIGNATURE_NOTE, ...extra],
  };
}

function classify(
  kind: "domain" | "wallet" | "channel",
  value: string,
  registry: SignedRegistry,
): Finding {
  if (kind === "domain") {
    const host = normalizeDomain(value);
    if (!host) {
      return {
        status: "cannot_confirm",
        reasons: ["Não consegui ler um domínio nesse valor."],
      };
    }
    return classifyValue(
      host,
      registry.entries.filter((entry) => entry.type === "domain"),
      "domain",
    );
  }
  if (kind === "wallet") {
    const wallet = normalizeWallet(value);
    if (!wallet) {
      return {
        status: "cannot_confirm",
        reasons: ["O valor não tem o formato de um endereço de carteira."],
      };
    }
    return classifyValue(
      wallet,
      registry.entries.filter((entry) => entry.type === "wallet"),
      "wallet",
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
  kind: "domain" | "wallet" | "channel",
): Finding {
  const exact = entries.find((entry) => normalizeEntry(entry) === normalized);
  if (exact?.status === "active") {
    return {
      status: "recognized",
      reasons: ["O valor corresponde a uma entrada ativa do registro de exemplo."],
    };
  }
  if (exact?.status === "revoked") {
    return {
      status: "not_recognized",
      reasons: ["A entrada existe no registro de exemplo, mas está revogada."],
      heuristic: {
        id: "revoked_match",
        severity: "high",
        explanation: "Uma entrada igual já foi revogada. Não trate este valor como canal atual.",
      },
    };
  }
  if (kind === "domain") {
    const official = entries.map((entry) => entry.value.toLowerCase());
    const similar = official.find((domain) => isLookalike(normalized, domain));
    if (similar) {
      return {
        status: "not_recognized",
        reasons: ["O domínio se parece com um canal do registro, mas não é igual."],
        heuristic: {
          id: "lookalike_domain",
          severity: "warning",
          explanation: `O domínio informado lembra ${similar}, sem ser o mesmo. Compare caractere por caractere.`,
        },
      };
    }
  }
  return {
    status: "not_recognized",
    reasons: ["Nenhuma entrada ativa do registro corresponde a este valor."],
  };
}

function normalizeEntry(entry: RegistryEntry): string {
  if (entry.type === "wallet") {
    return entry.value.toLowerCase();
  }
  if (entry.type === "domain") {
    return entry.value.toLowerCase();
  }
  return entry.value;
}

export function normalizeDomain(input: string): string | null {
  const trimmed = input.trim().toLowerCase();
  if (!trimmed || /\s/.test(trimmed)) {
    return null;
  }
  const candidate = /^[a-z][a-z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `http://${trimmed}`;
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

function normalizeWallet(input: string): string | null {
  const value = input.trim().toLowerCase();
  return /^0x[a-f0-9]{40}$/.test(value) ? value : null;
}

function extractTargets(text: string): Array<{ kind: "domain" | "wallet"; value: string }> {
  const targets: Array<{ kind: "domain" | "wallet"; value: string }> = [];
  const wallets = text.match(/0x[a-fA-F0-9]{40}/g) ?? [];
  for (const wallet of wallets) {
    targets.push({ kind: "wallet", value: wallet });
  }
  const urls = text.match(/https?:\/\/[^\s<>"']+/gi) ?? [];
  for (const url of urls) {
    const host = normalizeDomain(url.replace(/[),.;]+$/, ""));
    if (host) {
      targets.push({ kind: "domain", value: host });
    }
  }
  const domains = text.match(/\b(?:[a-z0-9-]+\.)+example\b/gi) ?? [];
  for (const domain of domains) {
    targets.push({ kind: "domain", value: domain });
  }
  const seen = new Set<string>();
  return targets.filter((target) => {
    const key = `${target.kind}:${target.value.toLowerCase()}`;
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
    return true;
  });
}

function compactHeuristics(findings: Finding[]): VerifyResponse["heuristics"] {
  const heuristics = findings.flatMap((finding) => (finding.heuristic ? [finding.heuristic] : []));
  const seen = new Set<string>();
  return heuristics.filter((heuristic) => {
    if (seen.has(heuristic.id)) {
      return false;
    }
    seen.add(heuristic.id);
    return true;
  });
}

function isLookalike(input: string, official: string): boolean {
  if (input === official) {
    return false;
  }
  if (fold(input) === fold(official)) {
    return true;
  }
  if (editDistance(input, official) <= 1) {
    return true;
  }
  return official.length >= 8 && input.includes(official);
}

function fold(value: string): string {
  return value.replaceAll("0", "o").replaceAll("1", "l").replaceAll("3", "e").replaceAll("5", "s");
}

function editDistance(left: string, right: string): number {
  if (Math.abs(left.length - right.length) > 1) {
    return 2;
  }
  const previous = Array.from({ length: right.length + 1 }, (_, index) => index);
  const current = new Array<number>(right.length + 1).fill(0);
  for (let row = 1; row <= left.length; row += 1) {
    current[0] = row;
    let rowMin = current[0] ?? row;
    for (let column = 1; column <= right.length; column += 1) {
      const cost = left.charAt(row - 1) === right.charAt(column - 1) ? 0 : 1;
      const next = Math.min(
        (previous[column] ?? 0) + 1,
        (current[column - 1] ?? 0) + 1,
        (previous[column - 1] ?? 0) + cost,
      );
      current[column] = next;
      if (next < rowMin) {
        rowMin = next;
      }
    }
    if (rowMin > 1) {
      return 2;
    }
    for (let column = 0; column < previous.length; column += 1) {
      previous[column] = current[column] ?? 0;
    }
  }
  return previous[right.length] ?? 2;
}
