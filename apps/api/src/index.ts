import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { createApp } from "./app.js";
import { createLogger } from "./logger.js";
import { buildRuntimeOptions } from "./runtime-options.js";

const envPath = resolve(import.meta.dirname, "../../../.env");
if (existsSync(envPath)) {
  process.loadEnvFile(envPath);
}

const logger = createLogger();
const port = Number(process.env.API_PORT ?? process.env.PORT ?? "3000");
const host = process.env.API_HOST ?? "127.0.0.1";

if (!Number.isInteger(port) || port < 1 || port > 65535) {
  logger.log("error", "invalid_port");
  process.exit(1);
}

const options = buildRuntimeOptions(process.env, logger);
const { nestApp } = await createApp(options);

await nestApp.listen(port, host);
logger.log("info", "listening", {
  host,
  port,
  framework: "nestjs",
  operator: options.adminOperators ? "configured" : "disabled",
  chain: options.chainRpcUrl && options.registryContractAddress ? "rpc" : "local",
});
