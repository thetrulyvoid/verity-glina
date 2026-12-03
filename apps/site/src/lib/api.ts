export function getApiBase(): string {
  const configured = import.meta.env.PUBLIC_API_URL;
  return typeof configured === "string" && configured.length > 0
    ? configured.replace(/\/$/, "")
    : "http://127.0.0.1:3000";
}

export const VERIFY_STATUS_LABELS = {
  recognized: "Reconhecido no registro oficial",
  not_recognized: "Não reconhecido",
  cannot_confirm: "Não foi possível confirmar",
} as const;

export type VerifyStatusLabelKey = keyof typeof VERIFY_STATUS_LABELS;

export const RISK_LEVEL_LABELS = {
  low: "Risco Baixo",
  attention: "Atenção",
  danger: "Perigo Elevado",
} as const;

export async function reportToWarRoom(input: {
  sourcePage: "verify" | "wallet" | "forensics";
  indicatorKind: string;
  indicatorValue: string;
  summary: string;
}): Promise<{ protocol: string } | null> {
  try {
    const res = await fetch(`${getApiBase()}/siem/report`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(input),
    });
    if (!res.ok) return null;
    return (await res.json()) as { protocol: string };
  } catch {
    return null;
  }
}

export function downloadEvidenceDossier(prefix: string, payload: unknown): void {
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${prefix}-${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(url);
}
