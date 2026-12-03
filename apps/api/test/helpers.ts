import { fileURLToPath } from "node:url";
import { createApp, type AppHandle, type AppOptions } from "../src/app.js";

export function testApp(
  now = "2026-06-01T00:00:00.000Z",
  overrides: Partial<AppOptions> = {},
): Promise<AppHandle> {
  return createApp({
    databasePath: ":memory:",
    sampleRegistryPath: fileURLToPath(new URL("../data/sample-registry.json", import.meta.url)),
    benchmarkDatasetPath: fileURLToPath(
      new URL("../../../docs/mensagens-sinteticas.json", import.meta.url),
    ),
    siteOrigins: ["http://127.0.0.1:4321"],
    rateLimit: false,
    now: () => new Date(now),
    ...overrides,
  });
}
