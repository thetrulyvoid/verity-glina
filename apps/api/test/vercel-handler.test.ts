import { createServer, type Server } from "node:http";
import { rmSync } from "node:fs";
import request from "supertest";
import { afterEach, describe, expect, it } from "vitest";
import { buildRuntimeOptions } from "../src/runtime-options.js";
import { createLogger } from "../src/logger.js";
import { resetVercelCacheForTests, vercelHandler } from "../src/vercel.js";

describe("Vercel runtime & serverless adapter", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    resetVercelCacheForTests();
    for (const s of servers.splice(0)) {
      await new Promise<void>((resolve) => s.close(() => resolve()));
    }
    delete process.env.VERCEL;
    delete process.env.DATABASE_PATH;
    delete process.env.SITE_ORIGINS;
  });

  it("configures /tmp SQLite fallback, trustProxy, and normalized origins when VERCEL=1", () => {
    const opts = buildRuntimeOptions(
      {
        VERCEL: "1",
        SITE_ORIGINS: "https://verity-site.vercel.app/, http://127.0.0.1:4321/",
      },
      createLogger(),
    );

    expect(opts.databasePath).toBe("/tmp/verity.db");
    expect(opts.trustProxy).toBe(1);
    expect(opts.siteOrigins).toEqual(["https://verity-site.vercel.app", "http://127.0.0.1:4321"]);
  });

  it("serves GET /health, POST /verify, and 503 /admin via vercelHandler", async () => {
    const tmpDb = `/tmp/verity-vercel-test-${Date.now()}.db`;
    process.env.VERCEL = "1";
    process.env.DATABASE_PATH = tmpDb;
    process.env.SITE_ORIGINS = "https://verity-site.vercel.app";

    const server = createServer((req, res) => {
      void vercelHandler(req, res);
    });
    servers.push(server);

    const health = await request(server).get("/health");
    expect(health.status).toBe(200);
    expect(health.body).toEqual({ status: "ok", service: "verity-api" });

    const verify = await request(server)
      .post("/verify")
      .set("Origin", "https://verity-site.vercel.app")
      .send({ kind: "domain", value: "glina.example" });
    expect(verify.status).toBe(200);
    expect(verify.headers["access-control-allow-origin"]).toBe("https://verity-site.vercel.app");
    expect(verify.body.status).toBe("recognized");

    const admin = await request(server).get("/admin");
    expect(admin.status).toBe(503);

    rmSync(tmpDb, { force: true });
    rmSync(`${tmpDb}-wal`, { force: true });
    rmSync(`${tmpDb}-shm`, { force: true });
  });
});
