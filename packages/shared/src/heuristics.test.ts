import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  extractTargetsFromMessage,
  foldConfusables,
  isLookalikeDomain,
  runAntiPhishingBenchmark,
  verifyAgainstRegistry,
} from "./heuristics.js";
import type { SignedRegistry } from "./registry.js";
import { benchmarkCaseSchema } from "./response.js";

const registry: SignedRegistry = {
  version: 1,
  issuedAt: "2026-01-15T12:00:00.000Z",
  validUntil: "2027-01-15T12:00:00.000Z",
  entries: [
    { type: "domain", value: "glina.example", label: "Site oficial", status: "active" },
    { type: "domain", value: "aviso.glina.example", label: "Avisos", status: "active" },
    { type: "domain", value: "antigo.glina.example", label: "Antigo", status: "revoked" },
    {
      type: "wallet",
      value: "0x1111111111111111111111111111111111111111",
      label: "Tesouraria",
      status: "active",
    },
    {
      type: "channel",
      value: "https://glina.example/comunicados",
      label: "Comunicados",
      status: "active",
    },
  ],
  signer: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
  signature: `0x${"11".repeat(65)}`,
};

describe("anti-phishing heuristics", () => {
  it("detects homoglyphs, zero-width chars, and lookalike domains", () => {
    const cyrillic = "gl\u0456na.example"; // Cyrillic 'і'
    const folded = foldConfusables(cyrillic);
    expect(folded.hadConfusables).toBe(true);
    expect(folded.folded).toBe("glina.example");
    expect(isLookalikeDomain(cyrillic, "glina.example").matched).toBe(true);
    expect(isLookalikeDomain("glina-suporte.example", "glina.example").matched).toBe(true);
    expect(isLookalikeDomain("glina.example", "glina.example").matched).toBe(false);
  });

  it("extracts URLs, wallets, communique codes, handles and phones from messages", () => {
    const entities = extractTargetsFromMessage(
      "Olá, fale com @assessor_falso no (11) 99999-8888, veja COM-2026-001 em https://gl1na.example/app e envie para 0x9999999999999999999999999999999999999999",
    );
    expect(entities.map((e) => e.kind)).toEqual(
      expect.arrayContaining(["wallet", "domain", "communique", "handle", "phone"]),
    );
  });

  it("avoids false positives on educational warnings that mention 'não pede senha'", () => {
    const now = new Date("2026-06-01T00:00:00.000Z");
    const benign = verifyAgainstRegistry(
      {
        kind: "message",
        value: "Comunicado oficial em https://glina.example/inicio — a Glina não pede senha nem frase secreta.",
      },
      registry,
      now,
      { signatureValid: true },
    );
    expect(benign.status).toBe("cannot_confirm");
    expect(benign.heuristics.some((h) => h.id.startsWith("social_engineering"))).toBe(false);

    const bench = runAntiPhishingBenchmark(
      [
        {
          id: "b1",
          label: "legítimo",
          channel: "email",
          text: "Consulte https://glina.example/comunicados. Não pede senha.",
        },
        {
          id: "b2",
          label: "suspeito",
          channel: "sms",
          text: "URGENTE: informe sua seed phrase em https://gl1na.example/resgate agora!",
        },
      ],
      registry,
      now,
      { signatureValid: true },
    );
    expect(bench.falsePositives).toBe(0);
    expect(bench.truePositives).toBe(1);
    expect(bench.passesGate).toBe(true);
  });

  it("shows remaining limits on a separate adversarial set", () => {
    const raw = JSON.parse(
      readFileSync(resolve(import.meta.dirname, "../../../docs/mensagens-adversariais.json"), "utf8"),
    );
    const cases = z.array(benchmarkCaseSchema).parse(raw);
    const bench = runAntiPhishingBenchmark(cases, registry, new Date("2026-06-01T00:00:00.000Z"), {
      signatureValid: true,
    });
    const byId = new Map(bench.cases.map((item) => [item.id, item]));
    expect(byId.get("a01")?.correct).toBe(false);
    expect(byId.get("a02")?.correct).toBe(false);
    expect(byId.get("a03")?.correct).toBe(false);
    expect(byId.get("a04")?.correct).toBe(true);
    expect(bench.falsePositives).toBe(2);
    expect(bench.falseNegatives).toBe(1);
  });
});
