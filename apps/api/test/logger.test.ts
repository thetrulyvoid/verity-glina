import { describe, expect, it } from "vitest";
import { createLogger, redact } from "../src/logger.js";

describe("logger", () => {
  it("redacts passwords, tokens and documents", () => {
    const lines: string[] = [];
    const logger = createLogger((line) => lines.push(line));
    logger.log("info", "auth", {
      password: "nao-grave-isto",
      token: "nao-grave-isto",
      document: "00000000000",
      kind: "domain",
    });
    const logged = lines[0] ?? "";
    expect(logged).toContain("[redacted]");
    expect(logged).not.toContain("nao-grave-isto");
    expect(logged).not.toContain("00000000000");
    expect(redact({ nested: { privateKey: "0xabc" } })).toEqual({
      nested: { privateKey: "[redacted]" },
    });
  });
});
