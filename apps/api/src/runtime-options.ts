import { existsSync } from "node:fs";
import { resolve } from "node:path";
import type { Hex } from "viem";
import type { AppOptions } from "./config/tokens.js";
import type { Logger } from "./logger.js";

function firstExisting(candidates: string[], fallback: string): string {
  return candidates.find((candidate) => existsSync(candidate)) ?? fallback;
}

export function readSignerKey(value: string | undefined): Hex | undefined {
  if (!value || !/^0x[0-9a-fA-F]{64}$/.test(value)) {
    return undefined;
  }
  return value as Hex;
}

export function buildRuntimeOptions(
  env: Record<string, string | undefined>,
  logger: Logger,
): AppOptions {
  const isVercel = env.VERCEL === "1";
  const databasePath =
    env.DATABASE_PATH?.trim() ||
    (isVercel ? "/tmp/verity.db" : resolve(import.meta.dirname, "../data/verity.db"));

  const sampleRegistryPath = firstExisting(
    [
      resolve(import.meta.dirname, "../data/sample-registry.json"),
      resolve("data", "sample-registry.json"),
      resolve("apps/api/data/sample-registry.json"),
    ],
    resolve("data", "sample-registry.json"),
  );

  const benchmarkDatasetPath = firstExisting(
    [
      resolve(import.meta.dirname, "../../../docs/mensagens-sinteticas.json"),
      resolve(import.meta.dirname, "../data/mensagens-sinteticas.json"),
      resolve("data", "mensagens-sinteticas.json"),
      resolve("docs/mensagens-sinteticas.json"),
    ],
    resolve(import.meta.dirname, "../../../docs/mensagens-sinteticas.json"),
  );

  const labReportPath = firstExisting(
    [
      resolve(import.meta.dirname, "../data/lab-report.json"),
      resolve("data", "lab-report.json"),
      resolve("apps/api/data/lab-report.json"),
    ],
    resolve(import.meta.dirname, "../data/lab-report.json"),
  );

  const siteOrigins = (env.SITE_ORIGINS ?? "http://127.0.0.1:4321,http://localhost:4321")
    .split(",")
    .map((origin) => origin.trim().replace(/\/$/, ""))
    .filter((origin) => origin.length > 0);

  const adminToken = env.ADMIN_TOKEN?.trim() || undefined;
  const adminOperatorUser = env.ADMIN_OPERATOR_USER?.trim() || undefined;
  const adminOperatorPassword = env.ADMIN_OPERATOR_PASSWORD?.trim() || undefined;
  const adminOperatorPasswordHash = env.ADMIN_OPERATOR_PASSWORD_HASH?.trim() || undefined;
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

  const chainRpcUrl = env.CHAIN_RPC_URL?.trim() || undefined;
  const registryContractAddress = env.REGISTRY_CONTRACT_ADDRESS?.trim() || undefined;
  const demoSignerKey = readSignerKey(
    env.DEMO_SIGNER_KEY?.trim() || env.SIGNER_PRIVATE_KEY?.trim(),
  );
  const linaLlmEnabled = env.LINA_LLM_ENABLED === "true";
  const trustProxy = env.TRUST_PROXY === "true" || isVercel ? 1 : false;

  return {
    databasePath,
    sampleRegistryPath,
    benchmarkDatasetPath,
    labReportPath,
    siteOrigins,
    ...(adminToken ? { adminToken } : {}),
    ...(adminOperators ? { adminOperators } : {}),
    ...(chainRpcUrl ? { chainRpcUrl } : {}),
    ...(registryContractAddress ? { registryContractAddress } : {}),
    ...(demoSignerKey ? { demoSignerKey } : {}),
    trustProxy,
    linaLlmEnabled,
    logger,
  };
}
