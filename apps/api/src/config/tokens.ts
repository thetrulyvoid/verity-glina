import type { Hex } from "viem";
import type { Logger } from "../logger.js";

export const APP_OPTIONS = Symbol("APP_OPTIONS");
export const DATABASE_CONN = Symbol("DATABASE_CONN");
export const APP_LOGGER = Symbol("APP_LOGGER");

export type AdminRole = "PUBLISHER_ROLE" | "AUDITOR_ROLE";

export interface AdminOperatorSeed {
  username: string;
  password?: string;
  passwordHash?: string;
  role: AdminRole;
}

export interface AppOptions {
  databasePath: string;
  sampleRegistryPath: string;
  benchmarkDatasetPath?: string;
  labReportPath?: string;
  siteOrigins: string[];
  adminToken?: string;
  adminOperators?: AdminOperatorSeed[];
  chainRpcUrl?: string;
  registryContractAddress?: string;
  demoSignerKey?: Hex;
  rateLimit?: boolean;
  rateLimitMax?: number;
  trustProxy?: boolean | number;
  now?: () => Date;
  logger?: Logger;
  linaLlmEnabled?: boolean;
}
