import { keccak256, toBytes } from "viem";
import { describe, expect, it } from "vitest";
import { canonicalize, hashCanonical, hashRegistry } from "./canonical.js";
import type { SignedRegistry } from "./registry.js";

const registry: SignedRegistry = {
  version: 1,
  issuedAt: "2026-01-15T12:00:00.000Z",
  validUntil: "2027-01-15T12:00:00.000Z",
  entries: [
    {
      type: "domain",
      value: "glina.example",
      label: "Site",
      status: "active",
    },
  ],
  signer: "0x2222222222222222222222222222222222222222",
  signature: `0x${"ab".repeat(65)}`,
};

describe("canonicalize", () => {
  it("sorts object keys recursively and keeps array order", () => {
    const canonical = canonicalize({
      b: 1,
      a: { d: true, c: ["z", "a"] },
    });
    expect(canonical).toBe('{"a":{"c":["z","a"],"d":true},"b":1}');
  });

  it("rejects undefined and unsupported values", () => {
    expect(() => canonicalize({ a: undefined })).toThrow(/undefined/);
    expect(() => canonicalize(10n)).toThrow(/unsupported/);
  });
});

describe("hashRegistry", () => {
  it("is the keccak256 of the canonical signing payload", () => {
    const hash = hashRegistry(registry);
    const payload = canonicalize({
      entries: registry.entries,
      issuedAt: registry.issuedAt,
      signer: registry.signer,
      validUntil: registry.validUntil,
      version: registry.version,
    });
    expect(hash).toBe(keccak256(toBytes(payload)));
    expect(hashCanonical({ b: 1, a: 2 })).toBe(hashCanonical({ a: 2, b: 1 }));
  });

  it("ignores the signature and changes when an entry changes", () => {
    const otherSignature: SignedRegistry = {
      ...registry,
      signature: `0x${"cd".repeat(65)}`,
    };
    expect(hashRegistry(otherSignature)).toBe(hashRegistry(registry));

    const first = registry.entries[0];
    if (!first) {
      throw new Error("missing entry");
    }
    const renamed: SignedRegistry = {
      ...registry,
      entries: [{ ...first, label: "Outro" }],
    };
    expect(hashRegistry(renamed)).not.toBe(hashRegistry(registry));
  });
});
