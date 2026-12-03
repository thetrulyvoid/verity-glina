import { keccak256, toBytes } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { describe, expect, it } from "vitest";
import { hashRegistry, type RegistryPayload } from "./canonical.js";
import {
  assessCommitment,
  entryMayBeOfficial,
  PUBLISHER_ROLE,
  SIGNER_ROLE,
  signRegistry,
  validUntilUnix,
} from "./protocol.js";
import type { SignedRegistry } from "./registry.js";

const privateKey = generatePrivateKey();
const signer = privateKeyToAccount(privateKey).address;

const payload: RegistryPayload = {
  version: 1,
  issuedAt: "2026-01-15T12:00:00.000Z",
  validUntil: "2027-01-15T12:00:00.000Z",
  entries: [
    { type: "domain", value: "glina.example", label: "Site", status: "active" },
    { type: "domain", value: "antigo.glina.example", label: "Antigo", status: "revoked" },
  ],
  signer,
};

async function signed(): Promise<SignedRegistry> {
  return { ...payload, signature: await signRegistry(payload, privateKey) };
}

function chainFor(registry: SignedRegistry) {
  return {
    version: registry.version,
    registryHash: hashRegistry(registry),
    validUntil: validUntilUnix(registry.validUntil),
    signer: registry.signer,
    exists: true,
    revoked: false,
  };
}

describe("protocol", () => {
  it("uses the same role ids as the contract", () => {
    expect(SIGNER_ROLE).toBe(keccak256(toBytes("SIGNER_ROLE")));
    expect(PUBLISHER_ROLE).toBe(keccak256(toBytes("PUBLISHER_ROLE")));
  });

  it("treats a matching signed snapshot as usable", async () => {
    const registry = await signed();
    const now = new Date("2026-06-01T00:00:00.000Z");
    await expect(assessCommitment(registry, chainFor(registry), now)).resolves.toBe("usable");
  });

  it("rejects a swapped signature, a different hash and a revoked version", async () => {
    const registry = await signed();
    const now = new Date("2026-06-01T00:00:00.000Z");
    const tampered = `0x${registry.signature.slice(4)}00` as SignedRegistry["signature"];
    await expect(
      assessCommitment({ ...registry, signature: tampered }, chainFor(registry), now),
    ).resolves.toBe("signature_invalid");

    const chain = chainFor(registry);
    chain.registryHash = hashRegistry({ ...payload, version: 2 });
    await expect(assessCommitment(registry, chain, now)).resolves.toBe("hash_mismatch");

    await expect(
      assessCommitment(registry, { ...chainFor(registry), revoked: true }, now),
    ).resolves.toBe("version_revoked");
  });

  it("lets an active entry stay official only while the version itself is usable", () => {
    expect(entryMayBeOfficial("usable", "active")).toBe(true);
    expect(entryMayBeOfficial("usable", "revoked")).toBe(false);
    expect(entryMayBeOfficial("usable", "absent")).toBe(false);
    expect(entryMayBeOfficial("version_revoked", "active")).toBe(false);
    expect(entryMayBeOfficial("expired", "active")).toBe(false);
  });
});
