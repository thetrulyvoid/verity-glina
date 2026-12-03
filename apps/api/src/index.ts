import { existsSync } from "node:fs";
import { resolve } from "node:path";
import type { Hex } from "viem";
import { createApp } from "./app.js";
import { createLogger } from "./logger.js";

const envPath = resolve(import.meta.dirname, "../../../.env");
if (existsSync(envPath)) {
  process.loadEnvFile(envPath);
}

const logger = createLogger();
const port = Number(process.env.API_PORT ?? "3000");
const host = process.env.API_HOST ?? "127.0.0.1";
const databasePath = process.env.DATABASE_PATH ?? resolve("data", "verity.db");
const sampleRegistryPath = resolve("data", "sample-registry.json");
const siteOrigins = (process.env.SITE_ORIGINS ?? "http://127.0.0.1:4321,http://localhost:4321")
  .split(",")
  .map((origin) => origin.trim())
  .filter((origin) => origin.length > 0);
const adminToken = process.env.ADMIN_TOKEN?.trim() || undefined;
const adminOperatorUser = process.env.ADMIN_OPERATOR_USER?.trim() || undefined;
const adminOperatorPassword = process.env.ADMIN_OPERATOR_PASSWORD?.trim() || undefined;
const adminOperatorPasswordHash = process.env.ADMIN_OPERATOR_PASSWORD_HASH?.trim() || undefined;
const adminOperators =
  adminOperatorUser && (adminOperatorPassword || adminOperatorPasswordHash)
    ? [
        {
          username: adminOperatorUser,
          ...(adminOperatorPassword ? { password: adminOperatorPassword } : {}),
          ...(adminOperatorPasswordHash ? { passwordHash: adminOperatorPasswordHash } : {}),
          role: "PUBLISHER_ROLE" as const,
        },
      ]
    : undefined;
const chainRpcUrl = process.env.CHAIN_RPC_URL?.trim() || undefined;
const registryContractAddress = process.env.REGISTRY_CONTRACT_ADDRESS?.trim() || undefined;
const demoSignerKey = readSignerKey(
  process.env.DEMO_SIGNER_KEY?.trim() || process.env.SIGNER_PRIVATE_KEY?.trim(),
);
const linaLlmEnabled = process.env.LINA_LLM_ENABLED === "true";

if (!Number.isInteger(port) || port < 1 || port > 65535) {
  logger.log("error", "invalid_port");
  process.exit(1);
}

const { nestApp } = await createApp({
  databasePath,
  sampleRegistryPath,
  siteOrigins,
  ...(adminToken ? { adminToken } : {}),
  ...(adminOperators ? { adminOperators } : {}),
  ...(chainRpcUrl ? { chainRpcUrl } : {}),
  ...(registryContractAddress ? { registryContractAddress } : {}),
  ...(demoSignerKey ? { demoSignerKey } : {}),
  linaLlmEnabled,
  logger,
});

await nestApp.listen(port, host);
logger.log("info", "listening", {
  host,
  port,
  framework: "nestjs",
  operator: adminOperators ? "configured" : "disabled",
  chain: chainRpcUrl && registryContractAddress ? "rpc" : "local",
});

function readSignerKey(value: string | undefined): Hex | undefined {
  if (!value || !/^0x[0-9a-fA-F]{64}$/.test(value)) {
    return undefined;
  }
  return value as Hex;
}
