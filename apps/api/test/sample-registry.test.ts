import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  assessCommitment,
  hashRegistry,
  signedRegistrySchema,
  validUntilUnix,
} from "@verity/shared";
import { getAddress } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { describe, expect, it } from "vitest";

const placeholderKey =
  "0x0000000000000000000000000000000000000000000000000000000000000001" as const;

describe("sample registry", () => {
  it("matches the closed protocol and the placeholder signer", async () => {
    const raw: unknown = JSON.parse(
      readFileSync(fileURLToPath(new URL("../data/sample-registry.json", import.meta.url)), "utf8"),
    );
    const registry = signedRegistrySchema.parse(raw);
    const verdict = await assessCommitment(
      registry,
      {
        version: registry.version,
        registryHash: hashRegistry(registry),
        validUntil: validUntilUnix(registry.validUntil),
        signer: getAddress(registry.signer),
        exists: true,
        revoked: false,
      },
      new Date("2026-06-01T00:00:00.000Z"),
    );

    expect(verdict).toBe("usable");
    expect(getAddress(registry.signer)).toBe(privateKeyToAccount(placeholderKey).address);
  });
});
