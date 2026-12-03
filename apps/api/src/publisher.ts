import type Database from "better-sqlite3";
import { getAddress, type Address, type Hex } from "viem";
import {
  hashRegistry,
  registryPayloadSchema,
  signRegistry,
  signedRegistrySchema,
  validUntilUnix,
  type RegistryPayload,
} from "@verity/shared";
import { findSnapshot, saveSnapshot, SnapshotConflict, type SaveResult } from "./snapshots.js";

export { SnapshotConflict };
export type { SaveResult };

export interface PublishInput {
  version: bigint;
  registryHash: Hex;
  validUntil: bigint;
  signer: Address;
}

export interface RegistryChain {
  publish(input: PublishInput): Promise<void>;
}

export interface CommitResult {
  version: number;
  registryHash: Hex;
  signer: Address;
  validUntil: string;
  signature: Hex;
  storage: SaveResult;
}

export async function commitRegistry(input: {
  payload: RegistryPayload;
  privateKey: Hex;
  db: Database.Database;
  chain: RegistryChain;
  now?: Date;
}): Promise<CommitResult> {
  const payload = registryPayloadSchema.parse(input.payload);
  const signature = await signRegistry(payload, input.privateKey);
  const signed = signedRegistrySchema.parse({ ...payload, signature });
  const registryHash = hashRegistry(signed);
  const existing = findSnapshot(input.db, signed.version);
  if (existing && existing.canonicalHash !== registryHash) {
    throw new SnapshotConflict(signed.version);
  }

  const signer = getAddress(signed.signer);
  // A fresh simulated contract has no versions, so an existing SQLite row must not skip this call.
  await input.chain.publish({
    version: BigInt(signed.version),
    registryHash,
    validUntil: validUntilUnix(signed.validUntil),
    signer,
  });

  const storage = saveSnapshot(input.db, {
    version: signed.version,
    canonicalHash: registryHash,
    validUntil: signed.validUntil,
    payload: JSON.stringify(signed),
    storedAt: (input.now ?? new Date()).toISOString(),
  });

  return {
    version: signed.version,
    registryHash,
    signer,
    validUntil: signed.validUntil,
    signature,
    storage,
  };
}
