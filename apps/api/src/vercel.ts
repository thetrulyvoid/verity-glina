import type { IncomingMessage, ServerResponse } from "node:http";
import { createApp, type AppHandle } from "./app.js";
import { createLogger } from "./logger.js";
import { buildRuntimeOptions } from "./runtime-options.js";

let cachedHandle: Promise<AppHandle> | null = null;

function getAppHandle(): Promise<AppHandle> {
  if (!cachedHandle) {
    const logger = createLogger();
    const options = buildRuntimeOptions(process.env, logger);
    cachedHandle = createApp(options).catch((err: unknown) => {
      cachedHandle = null;
      throw err;
    });
  }
  return cachedHandle;
}

export async function vercelHandler(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const handle = await getAppHandle();
  handle.app(req, res);
}

export function resetVercelCacheForTests(): void {
  cachedHandle = null;
}
