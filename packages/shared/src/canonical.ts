import { keccak256, toBytes, type Hex } from "viem";
import type { RegistryPayload } from "./registry.js";

export type { RegistryPayload };

export function canonicalize(value: unknown): string {
  return JSON.stringify(normalize(value));
}

export function hashCanonical(value: unknown): Hex {
  return keccak256(toBytes(canonicalize(value)));
}

export function signingPayload(registry: RegistryPayload): RegistryPayload {
  return {
    version: registry.version,
    issuedAt: registry.issuedAt,
    validUntil: registry.validUntil,
    entries: registry.entries,
    signer: registry.signer,
  };
}

export function hashRegistry(registry: RegistryPayload): Hex {
  return hashCanonical(signingPayload(registry));
}

function normalize(value: unknown): unknown {
  if (value === null) {
    return null;
  }
  if (typeof value === "string" || typeof value === "boolean") {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("canonicalize_non_finite");
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => normalize(item));
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const normalized: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const inner = record[key];
      if (inner === undefined) {
        throw new TypeError("canonicalize_undefined");
      }
      normalized[key] = normalize(inner);
    }
    return normalized;
  }
  throw new TypeError("canonicalize_unsupported");
}
