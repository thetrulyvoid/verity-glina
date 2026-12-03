import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { network } from "hardhat";
import { keccak256, toBytes, type Address } from "viem";

const { viem } = await network.create();
const wallets = await viem.getWalletClients();
const adminWallet = wallets[0];
const strangerWallet = wallets[1];
if (!adminWallet || !strangerWallet) {
  throw new Error("simulated network did not provide two accounts");
}
const admin = adminWallet;
const stranger = strangerWallet;

const hash = keccak256(toBytes("registro-ficticio-v1"));
const laterHash = keccak256(toBytes("registro-ficticio-v3"));
const validUntil = 1893456000n;

async function deploy() {
  return viem.deployContract("RegistroOficial", [admin.account.address]);
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

describe("RegistroOficial", () => {
  it("publishes a version and reads it back as the latest", async () => {
    const registry = await deploy();
    await registry.write.publish([1n, hash, validUntil, admin.account.address]);
    await registry.write.publish([3n, laterHash, validUntil, admin.account.address]);

    const latest = await registry.read.latest();
    assert.equal(latest.version, 3n);
    assert.equal(latest.registryHash, laterHash);
    assert.equal(latest.signer.toLowerCase(), admin.account.address.toLowerCase());
    assert.equal(latest.exists, true);
    assert.equal(latest.revoked, false);

    const first = await registry.read.get([1n]);
    assert.equal(first.version, 1n);
    assert.equal(first.registryHash, hash);
  });

  it("revokes a published version and keeps the reason", async () => {
    const registry = await deploy();
    await registry.write.publish([1n, hash, validUntil, admin.account.address]);
    await registry.write.revoke([1n, "canal ficticio substituido"]);

    const record = await registry.read.get([1n]);
    assert.equal(record.revoked, true);
    assert.equal(record.revokeReason, "canal ficticio substituido");
    assert.equal(record.registryHash, hash);
  });

  it("rejects publish and revoke from an account without the publisher role", async () => {
    const registry = await deploy();
    await assert.rejects(
      () =>
        registry.write.publish([1n, hash, validUntil, admin.account.address], {
          account: stranger.account,
        }),
      (error: unknown) => messageOf(error).includes("AccessControlUnauthorizedAccount"),
    );

    await registry.write.publish([1n, hash, validUntil, admin.account.address]);
    await assert.rejects(
      () => registry.write.revoke([1n, "nao autorizado"], { account: stranger.account }),
      (error: unknown) => messageOf(error).includes("AccessControlUnauthorizedAccount"),
    );
  });

  it("allows publish after the admin grants the publisher role", async () => {
    const registry = await deploy();
    const role = await registry.read.PUBLISHER_ROLE();
    await registry.write.grantRole([role, stranger.account.address as Address]);
    await registry.write.publish([4n, hash, validUntil, admin.account.address], {
      account: stranger.account,
    });

    const record = await registry.read.get([4n]);
    assert.equal(record.exists, true);
    assert.equal(record.registryHash, hash);
    assert.equal(record.signer.toLowerCase(), admin.account.address.toLowerCase());
  });

  it("rejects a signer that does not hold the signer role", async () => {
    const registry = await deploy();
    const role = await registry.read.SIGNER_ROLE();
    assert.equal(role, keccak256(toBytes("SIGNER_ROLE")));
    await assert.rejects(
      () => registry.write.publish([1n, hash, validUntil, stranger.account.address]),
      (error: unknown) => messageOf(error).includes("SignerNotAllowed"),
    );
  });

  it("rejects an empty hash, a repeated version and a second revoke", async () => {
    const registry = await deploy();
    await assert.rejects(() =>
      registry.write.publish([1n, `0x${"00".repeat(32)}`, validUntil, admin.account.address]),
    );
    await registry.write.publish([1n, hash, validUntil, admin.account.address]);
    await assert.rejects(() =>
      registry.write.publish([1n, laterHash, validUntil, admin.account.address]),
    );
    await registry.write.revoke([1n, "primeira revogacao"]);
    await assert.rejects(() => registry.write.revoke([1n, "de novo"]));
    await assert.rejects(() => registry.write.revoke([9n, "nao existe"]));
  });
});
