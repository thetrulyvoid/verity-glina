import { commitRegistry } from "@verity/api/publisher";
import { openDatabase } from "@verity/api/db";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { network } from "hardhat";
import { getAddress, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";

const { viem } = await network.create();
const wallets = await viem.getWalletClients();
const adminWallet = wallets[0];
if (!adminWallet) {
  throw new Error("simulated network did not provide an account");
}
const admin = adminWallet;

const signerKey =
  "0x0000000000000000000000000000000000000000000000000000000000000002" as const satisfies Hex;
const signer = privateKeyToAccount(signerKey);

describe("operator publish", () => {
  it("stores the signed hash that latest() returns", async () => {
    const registry = await viem.deployContract("RegistroOficial", [admin.account.address]);
    const signerRole = await registry.read.SIGNER_ROLE();
    await registry.write.grantRole([signerRole, signer.address]);

    const payload = {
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
      signer: signer.address,
    };
    const db = openDatabase(":memory:");
    try {
      const committed = await commitRegistry({
        payload,
        privateKey: signerKey,
        db,
        chain: {
          async publish(input) {
            await registry.write.publish([
              input.version,
              input.registryHash,
              input.validUntil,
              input.signer,
            ]);
          },
        },
      });

      const latest = await registry.read.latest();
      assert.equal(latest.exists, true);
      assert.equal(latest.revoked, false);
      assert.equal(latest.version, BigInt(committed.version));
      assert.equal(latest.registryHash, committed.registryHash);
      assert.equal(latest.signer.toLowerCase(), getAddress(signer.address).toLowerCase());
      assert.equal(committed.storage, "stored");

      const row = db
        .prepare<[number], { canonical_hash: string }>(
          "SELECT canonical_hash FROM registry_snapshots WHERE version = ?",
        )
        .get(1);
      assert.equal(row?.canonical_hash, committed.registryHash);
    } finally {
      db.close();
    }
  });
});
