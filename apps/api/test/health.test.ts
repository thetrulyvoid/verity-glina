import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { AppHandle } from "../src/app.js";
import { testApp } from "./helpers.js";

let handle: AppHandle;

beforeAll(async () => {
  handle = await testApp();
});

afterAll(async () => {
  await handle.close();
});

describe("GET /health", () => {
  it("answers ok and sets a nosniff header", async () => {
    const response = await request(handle.app).get("/health");
    expect(response.status).toBe(200);
    expect(response.body).toEqual({ status: "ok", service: "verity-api" });
    expect(response.headers["x-content-type-options"]).toBe("nosniff");
    expect(response.headers["cross-origin-resource-policy"]).toBe("cross-origin");
  });

  it("returns 404 for an unknown path and keeps the admin route disabled without token", async () => {
    const missing = await request(handle.app).get("/nao-existe");
    expect(missing.status).toBe(404);
    expect(missing.body).toEqual({ error: "not_found" });

    const admin = await request(handle.app).get("/admin");
    expect(admin.status).toBe(503);
    expect(admin.body).toEqual({ error: "admin_disabled" });
  });
});
