export type LogLevel = "info" | "warn" | "error";

const SENSITIVE_KEY =
  /password|passwd|token|secret|authorization|cookie|document|cpf|privatekey|private_key|mnemonic|seed|signature/i;

export function redact(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => redact(item));
  }
  if (value && typeof value === "object") {
    const redacted: Record<string, unknown> = {};
    for (const [key, inner] of Object.entries(value)) {
      redacted[key] = SENSITIVE_KEY.test(key) ? "[redacted]" : redact(inner);
    }
    return redacted;
  }
  return value;
}

export interface Logger {
  log(level: LogLevel, message: string, fields?: Record<string, unknown>): void;
}

export function createLogger(write: (line: string) => void = (line) => console.log(line)): Logger {
  return {
    log(level, message, fields = {}) {
      const line = JSON.stringify({
        time: new Date().toISOString(),
        level,
        message,
        fields: redact(fields),
      });
      write(line);
    },
  };
}
