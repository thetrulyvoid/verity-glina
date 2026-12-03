import type { Hex } from "viem";
import type { Logger } from "../logger.js";

export const APP_OPTIONS = Symbol("APP_OPTIONS");
export const DATABASE_CONN = Symbol("DATABASE_CONN");
export const APP_LOGGER = Symbol("APP_LOGGER");

export interface AppOptions {
  databasePath: string;
  sampleRegistryPath: string;
  benchmarkDatasetPath?: string;
  labReportPath?: string;
  siteOrigins: string[];
  adminToken?: string;
  chainRpcUrl?: string;
  registryContractAddress?: string;
  demoSignerKey?: Hex;
  rateLimit?: boolean;
  rateLimitMax?: number;
  now?: () => Date;
  logger?: Logger;
  linaLlmEnabled?: boolean;
}
