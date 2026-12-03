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
