import { resolve } from "node:path";
import type { Hex } from "viem";
import { createApp } from "./app.js";
import { createLogger } from "./logger.js";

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
const chainRpcUrl = process.env.CHAIN_RPC_URL?.trim() || undefined;
const registryContractAddress = process.env.REGISTRY_CONTRACT_ADDRESS?.trim() || undefined;
const demoSignerKey = (process.env.DEMO_SIGNER_KEY?.trim() as Hex | undefined) || undefined;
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
  ...(chainRpcUrl ? { chainRpcUrl } : {}),
  ...(registryContractAddress ? { registryContractAddress } : {}),
  ...(demoSignerKey ? { demoSignerKey } : {}),
  linaLlmEnabled,
  logger,
});

await nestApp.listen(port, host);
logger.log("info", "listening", { host, port, framework: "nestjs" });
