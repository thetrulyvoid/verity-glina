import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { network } from "hardhat";
import { maxUint256 } from "viem";

const { viem } = await network.create();
const wallets = await viem.getWalletClients();
const investor = wallets[1];
const attacker = wallets[2];

if (!investor || !attacker) {
  throw new Error("simulated network did not provide investor and attacker accounts");
}

describe("Wallet simulation mocks", () => {
  it("demonstrates limited vault deposit vs unlimited drainer approval locally", async () => {
    const token = await viem.deployContract("MockGlinaUSD", [investor.account.address]);
    const vault = await viem.deployContract("MockGlinaVault", [token.address]);
    const drainer = await viem.deployContract("MockDrainer", [
      token.address,
      attacker.account.address,
    ]);

    const initialBalance = await token.read.balanceOf([investor.account.address]);
    assert.equal(initialBalance, 10_000_000_000n);

    // Legitimate bounded approval + deposit
    await token.write.approve([vault.address, 250_000_000n], { account: investor.account });
    await vault.write.deposit([250_000_000n], { account: investor.account });
    assert.equal(await vault.read.deposits([investor.account.address]), 250_000_000n);

    // Simulated malicious unlimited approval lets drainer sweep remaining balance
    await token.write.approve([drainer.address, maxUint256], { account: investor.account });
    await drainer.write.claimReward([investor.account.address], { account: attacker.account });
    assert.equal(await token.read.balanceOf([investor.account.address]), 0n);
    assert.equal(await token.read.balanceOf([attacker.account.address]), 9_750_000_000n);
  });
});
