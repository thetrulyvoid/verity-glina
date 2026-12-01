import { fileURLToPath } from "node:url";
import { createApp, type AppHandle } from "../src/app.js";

export function testApp(now = "2026-06-01T00:00:00.000Z"): AppHandle {
  return createApp({
    databasePath: ":memory:",
    sampleRegistryPath: fileURLToPath(new URL("../data/sample-registry.json", import.meta.url)),
    siteOrigins: ["http://127.0.0.1:4321"],
    rateLimit: false,
    now: () => new Date(now),
  });
}
