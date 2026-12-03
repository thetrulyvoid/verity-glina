import { hashRegistry, signedRegistrySchema, validUntilUnix } from "@verity/shared";
import { network } from "hardhat";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { getAddress } from "viem";

const connection = await network.create();
const { viem } = connection;
const wallets = await viem.getWalletClients();
const admin = wallets[0];
const investor = wallets[1];
const collector = wallets[2];

if (!admin || !investor || !collector) {
  throw new Error("A rede local precisa de pelo menos 3 contas.");
}

const samplePath = resolve(import.meta.dirname, "../../apps/api/data/sample-registry.json");
const registry = signedRegistrySchema.parse(JSON.parse(readFileSync(samplePath, "utf8")));
const registryHash = hashRegistry(registry);
const validUntil = validUntilUnix(registry.validUntil);
const signerAddress = getAddress(registry.signer);

const officialRegistry = await viem.deployContract("RegistroOficial", [admin.account.address]);
const signerRole = await officialRegistry.read.SIGNER_ROLE();
if (!(await officialRegistry.read.hasRole([signerRole, signerAddress]))) {
  await officialRegistry.write.grantRole([signerRole, signerAddress]);
}

await officialRegistry.write.publish([
  BigInt(registry.version),
  registryHash,
  validUntil,
  signerAddress,
]);

const token = await viem.deployContract("MockGlinaUSD", [investor.account.address]);
const vault = await viem.deployContract("MockGlinaVault", [token.address]);
const drainer = await viem.deployContract("MockDrainer", [
  token.address,
  collector.account.address,
]);

const deployment = {
  network: connection.networkName,
  chainId: 31337,
  registroOficial: officialRegistry.address,
  mockGlinaUSD: token.address,
  mockGlinaVault: vault.address,
  mockDrainer: drainer.address,
  publishedVersion: registry.version,
  publishedHash: registryHash,
  signer: signerAddress,
  investor: investor.account.address,
  updatedAt: new Date().toISOString(),
};

const outPath = resolve(import.meta.dirname, "../.local-deployment.json");
writeFileSync(outPath, `${JSON.stringify(deployment, null, 2)}\n`, "utf8");
console.log(JSON.stringify(deployment, null, 2));
