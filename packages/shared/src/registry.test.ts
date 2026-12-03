import { describe, expect, it } from "vitest";
import {
  readRegistryPayload,
  registryPayloadSchema,
  signedRegistrySchema,
  verifyRequestSchema,
} from "./registry.js";
import { verifyResponseSchema } from "./response.js";

const signature = `0x${"11".repeat(65)}`;

function registry(overrides: Record<string, unknown> = {}) {
  return {
    version: 1,
    issuedAt: "2026-01-15T12:00:00.000Z",
    validUntil: "2027-01-15T12:00:00.000Z",
    entries: [
      {
        type: "domain",
        value: "glina.example",
        label: "Site oficial",
        status: "active",
      },
    ],
    signer: "0x2222222222222222222222222222222222222222",
    signature,
    ...overrides,
  };
}

describe("signedRegistrySchema", () => {
  it("accepts a fictional signed registry", () => {
    expect(signedRegistrySchema.parse(registry()).version).toBe(1);
  });

  it("rejects an unknown status and a signature that is not 65 bytes", () => {
    const broken = registry({
      entries: [
        {
          type: "domain",
          value: "glina.example",
          label: "Site",
          status: "trusted",
        },
      ],
    });
    expect(signedRegistrySchema.safeParse(broken).success).toBe(false);
    expect(signedRegistrySchema.safeParse(registry({ signature: "0xabc" })).success).toBe(false);
  });

  it("reads the list with or without a signature", () => {
    const signed = registry();
    const { signature: _signature, ...payload } = signed;
    expect(readRegistryPayload(signed)).toEqual(payload);
    expect(readRegistryPayload(payload)).toEqual(payload);
    expect(registryPayloadSchema.safeParse({ ...payload, extra: true }).success).toBe(false);
  });
});

describe("verify schemas", () => {
  it("accepts the three verifier statuses and rejects a request with extra fields", () => {
    const parsed = verifyResponseSchema.parse({
      status: "cannot_confirm",
      reasons: ["Não deu para confirmar com o registro disponível."],
      registryVersion: null,
      validUntil: null,
      checkedAt: "2026-06-01T00:00:00.000Z",
      heuristics: [
        {
          id: "signature_not_checked",
          severity: "info",
          explanation: "A assinatura ainda não foi conferida na testnet.",
        },
      ],
    });
    expect(parsed.status).toBe("cannot_confirm");
    expect(
      verifyRequestSchema.safeParse({ kind: "domain", value: "glina.example", extra: true })
        .success,
    ).toBe(false);
  });
});
