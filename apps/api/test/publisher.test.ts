import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  assessCommitment,
  hashRegistry,
  readRegistryPayload,
  signedRegistrySchema,
  validUntilUnix,
} from "@verity/shared";
import { getAddress, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { describe, expect, it } from "vitest";
import { openDatabase } from "../src/db.js";
import { commitRegistry, SnapshotConflict, type PublishInput } from "../src/publisher.js";
import { findSnapshot, saveSnapshot } from "../src/snapshots.js";

const signerKey = "0x0000000000000000000000000000000000000000000000000000000000000001" as const;
const otherKey = "0x0000000000000000000000000000000000000000000000000000000000000002" as const;

function payloadFor(privateKey: Hex) {
  return {
    version: 1,
    issuedAt: "2026-01-15T12:00:00.000Z",
    validUntil: "2027-01-15T12:00:00.000Z",
    entries: [
      {
        type: "domain" as const,
        value: "glina.example",
        label: "Site oficial fictício",
        status: "active" as const,
      },
    ],
    signer: privateKeyToAccount(privateKey).address,
  };
}

function recordingChain() {
  const calls: PublishInput[] = [];
  return {
    calls,
    chain: {
      async publish(input: PublishInput) {
        calls.push(input);
      },
    },
  };
}

describe("commitRegistry", () => {
  it("signs the list, publishes the hash and stores the version", async () => {
    const db = openDatabase(":memory:");
    const recorded = recordingChain();
    const payload = payloadFor(signerKey);
    const now = new Date("2026-06-01T00:00:00.000Z");

    const committed = await commitRegistry({
      payload,
      privateKey: signerKey,
      db,
      chain: recorded.chain,
      now,
    });

    expect(committed.storage).toBe("stored");
    expect(committed.registryHash).toBe(hashRegistry(payload));
    expect(committed.signature).toMatch(/^0x[0-9a-fA-F]{130}$/);
    expect(recorded.calls).toEqual([
      {
        version: 1n,
        registryHash: committed.registryHash,
        validUntil: validUntilUnix(payload.validUntil),
        signer: getAddress(payload.signer),
      },
    ]);

    const stored = findSnapshot(db, 1);
    expect(stored?.canonicalHash).toBe(committed.registryHash);
    expect(stored?.storedAt).toBe(now.toISOString());
    expect(stored?.payload.includes(signerKey)).toBe(false);

    const document = signedRegistrySchema.parse(JSON.parse(stored?.payload ?? ""));
    const verdict = await assessCommitment(
      document,
      {
        version: document.version,
        registryHash: committed.registryHash,
        validUntil: validUntilUnix(document.validUntil),
        signer: committed.signer,
        exists: true,
        revoked: false,
      },
      now,
    );
    expect(verdict).toBe("usable");
    db.close();
  });

  it("publishes again when the same hash is already in sqlite", async () => {
    const db = openDatabase(":memory:");
    const recorded = recordingChain();
    const payload = payloadFor(signerKey);
    const input = { payload, privateKey: signerKey, db, chain: recorded.chain };

    const first = await commitRegistry(input);
    const second = await commitRegistry(input);

    expect(first.storage).toBe("stored");
    expect(second.storage).toBe("already_stored");
    expect(second.registryHash).toBe(first.registryHash);
    expect(recorded.calls).toHaveLength(2);
    db.close();
  });

  it("stops before the chain when the same version has another hash", async () => {
    const db = openDatabase(":memory:");
    const payload = payloadFor(signerKey);
    saveSnapshot(db, {
      version: payload.version,
      canonicalHash: `0x${"11".repeat(32)}`,
      validUntil: payload.validUntil,
      payload: "{}",
      storedAt: "2026-01-01T00:00:00.000Z",
    });
    const recorded = recordingChain();

    await expect(
      commitRegistry({
        payload,
        privateKey: signerKey,
        db,
        chain: recorded.chain,
      }),
    ).rejects.toBeInstanceOf(SnapshotConflict);
    expect(recorded.calls).toHaveLength(0);
    expect(findSnapshot(db, 1)?.canonicalHash).toBe(`0x${"11".repeat(32)}`);
    db.close();
  });

  it("does not publish when the key does not match the signer", async () => {
    const db = openDatabase(":memory:");
    const recorded = recordingChain();

    await expect(
      commitRegistry({
        payload: payloadFor(signerKey),
        privateKey: otherKey,
        db,
        chain: recorded.chain,
      }),
    ).rejects.toThrow("signer_key_mismatch");
    expect(recorded.calls).toHaveLength(0);
    expect(findSnapshot(db, 1)).toBeUndefined();
    db.close();
  });

  it("leaves sqlite empty when the chain rejects the publication", async () => {
    const db = openDatabase(":memory:");
    await expect(
      commitRegistry({
        payload: payloadFor(signerKey),
        privateKey: signerKey,
        db,
        chain: {
          async publish() {
            throw new Error("chain_unavailable");
          },
        },
      }),
    ).rejects.toThrow("chain_unavailable");
    expect(findSnapshot(db, 1)).toBeUndefined();
    db.close();
  });

  it("signs the example file with the placeholder key", async () => {
    const raw: unknown = JSON.parse(
      readFileSync(fileURLToPath(new URL("../data/sample-registry.json", import.meta.url)), "utf8"),
    );
    const db = openDatabase(":memory:");
    const recorded = recordingChain();
    const committed = await commitRegistry({
      payload: readRegistryPayload(raw),
      privateKey: signerKey,
      db,
      chain: recorded.chain,
    });

    expect(committed.signer).toBe(privateKeyToAccount(signerKey).address);
    expect(recorded.calls[0]?.registryHash).toBe(committed.registryHash);
    expect(committed.storage).toBe("stored");
    db.close();
  });
});
