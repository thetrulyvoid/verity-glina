import dotenv from "dotenv";
import { network } from "hardhat";
import { resolve } from "node:path";

dotenv.config({ path: resolve(import.meta.dirname, "../../.env") });

const rpcUrl = process.env.SEPOLIA_RPC_URL;
const privateKey = process.env.SEPOLIA_PRIVATE_KEY;

if (!rpcUrl || !privateKey) {
  console.error("Defina SEPOLIA_RPC_URL e SEPOLIA_PRIVATE_KEY no .env da raiz.");
  process.exit(1);
}

let rpcHost = rpcUrl;
try {
  rpcHost = new URL(rpcUrl).host;
} catch {
  console.error("SEPOLIA_RPC_URL precisa ser uma URL.");
  process.exit(1);
}

const connection = await network.create();
if (connection.networkName !== "sepolia") {
  console.error("Este script só implanta na Sepolia. Use --network sepolia.");
  process.exit(1);
}

const { viem } = connection;
const wallets = await viem.getWalletClients();
const deployer = wallets[0];
if (!deployer) {
  throw new Error("nenhuma conta de deploy encontrada");
}

console.log(`Implantando RegistroOficial na Sepolia via ${rpcHost}.`);
console.log(`Conta de deploy: ${deployer.account.address}`);

const registry = await viem.deployContract("RegistroOficial", [deployer.account.address]);
console.log(`RegistroOficial implantado em ${registry.address}`);
