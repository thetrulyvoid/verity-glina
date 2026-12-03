import {
  getAddress,
  keccak256,
  recoverMessageAddress,
  toBytes,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount, signMessage } from "viem/accounts";
import { hashRegistry, type RegistryPayload } from "./canonical.js";
import type { RegistryEntry, SignedRegistry } from "./registry.js";

export const PUBLISHER_ROLE = keccak256(toBytes("PUBLISHER_ROLE"));
export const SIGNER_ROLE = keccak256(toBytes("SIGNER_ROLE"));

export type CommitmentVerdict =
  | "usable"
  | "missing"
  | "version_mismatch"
  | "signature_invalid"
  | "signer_mismatch"
  | "hash_mismatch"
  | "validity_mismatch"
  | "version_revoked"
  | "not_yet_valid"
  | "expired";

export interface OnChainVersion {
  version: number;
  registryHash: Hex;
  validUntil: bigint;
  signer: Address;
  exists: boolean;
  revoked: boolean;
}

export function validUntilUnix(iso: string): bigint {
  const millis = Date.parse(iso);
  if (!Number.isFinite(millis) || millis < 0 || millis % 1000 !== 0) {
    throw new TypeError("valid_until_not_whole_seconds");
  }
  return BigInt(millis / 1000);
}

export async function signRegistry(payload: RegistryPayload, privateKey: Hex): Promise<Hex> {
  const account = privateKeyToAccount(privateKey);
  if (getAddress(account.address) !== getAddress(payload.signer)) {
    throw new Error("signer_key_mismatch");
  }
  return signMessage({
    message: { raw: hashRegistry(payload) },
    privateKey,
  });
}

export async function recoverRegistrySigner(registry: SignedRegistry): Promise<Address> {
  return recoverMessageAddress({
    message: { raw: hashRegistry(registry) },
    signature: registry.signature as Hex,
  });
}

export async function assessCommitment(
  registry: SignedRegistry,
  chain: OnChainVersion,
  now: Date,
): Promise<CommitmentVerdict> {
  if (!chain.exists) {
    return "missing";
  }
  if (chain.version !== registry.version) {
    return "version_mismatch";
  }
  let recovered: Address;
  try {
    recovered = await recoverRegistrySigner(registry);
  } catch {
    return "signature_invalid";
  }
  if (getAddress(recovered) !== getAddress(registry.signer)) {
    return "signature_invalid";
  }
  if (getAddress(chain.signer) !== getAddress(registry.signer)) {
    return "signer_mismatch";
  }
  if (chain.registryHash.toLowerCase() !== hashRegistry(registry).toLowerCase()) {
    return "hash_mismatch";
  }
  if (chain.validUntil !== validUntilUnix(registry.validUntil)) {
    return "validity_mismatch";
  }
  if (chain.revoked) {
    return "version_revoked";
  }
  const instant = now.getTime();
  if (instant < Date.parse(registry.issuedAt)) {
    return "not_yet_valid";
  }
  if (instant >= Date.parse(registry.validUntil)) {
    return "expired";
  }
  return "usable";
}

export function entryMayBeOfficial(
  commitment: CommitmentVerdict,
  status: RegistryEntry["status"] | "absent",
): boolean {
  return commitment === "usable" && status === "active";
}
