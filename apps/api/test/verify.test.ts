import { verifyResponseSchema } from "@verity/shared";
import request from "supertest";
import { afterEach, describe, expect, it } from "vitest";
import type { AppHandle } from "../src/app.js";
import { testApp } from "./helpers.js";

describe("POST /verify", () => {
  const handles: AppHandle[] = [];

  afterEach(async () => {
    for (const handle of handles.splice(0)) {
      await handle.close();
    }
  });

  async function app(now?: string) {
    const handle = await testApp(now);
    handles.push(handle);
    return handle.app;
  }

  it("recognizes an official fictional domain and validates EIP-712 signature", async () => {
    const server = await app();
    const response = await request(server).post("/verify").send({
      kind: "domain",
      value: "https://glina.example/inicio",
    });
    expect(response.status).toBe(200);
    expect(response.body.status).toBe("recognized");
    const parsed = verifyResponseSchema.parse(response.body);
    expect(parsed.registryVersion).toBe(1);
    expect(parsed.signatureValid).toBe(true);
    expect(JSON.stringify(response.body)).not.toMatch(/golpe|seguro/i);
  });

  it("does not recognize an unknown domain and flags a lookalike", async () => {
    const server = await app();
    const unknown = await request(server).post("/verify").send({
      kind: "domain",
      value: "outro.example",
    });
    expect(unknown.body.status).toBe("not_recognized");

    const lookalike = await request(server).post("/verify").send({
      kind: "domain",
      value: "gl1na.example",
    });
    expect(lookalike.body.status).toBe("not_recognized");
    expect(lookalike.body.heuristics.map((item: { id: string }) => item.id)).toContain(
      "lookalike_domain",
    );
  });

  it("reports a revoked entry and refuses to confirm a plain message", async () => {
    const server = await app();
    const revoked = await request(server).post("/verify").send({
      kind: "domain",
      value: "antigo.glina.example",
    });
    expect(revoked.body.status).toBe("not_recognized");
    expect(revoked.body.heuristics.map((item: { id: string }) => item.id)).toContain(
      "revoked_match",
    );

    const message = await request(server).post("/verify").send({
      kind: "message",
      value: "Olá, podemos conversar amanhã?",
    });
    expect(message.body.status).toBe("cannot_confirm");
    expect(verifyResponseSchema.parse(message.body).status).toBe("cannot_confirm");
  });

  it("cannot confirm when the sample registry is expired and rejects invalid input", async () => {
    const server = await app("2028-01-01T00:00:00.000Z");
    const expired = await request(server).post("/verify").send({
      kind: "domain",
      value: "glina.example",
    });
    expect(expired.body.status).toBe("cannot_confirm");

    const invalid = await request(server)
      .post("/verify")
      .send({ kind: "domain", value: "glina.example", note: "nao" });
    expect(invalid.status).toBe(400);
    expect(invalid.body).toEqual({ error: "invalid_request" });
    expect(JSON.stringify(invalid.body)).not.toContain("glina.example");
  });

  it("allows the local site origin on a preflight", async () => {
    const server = await app();
    const response = await request(server)
      .options("/verify")
      .set("Origin", "http://127.0.0.1:4321")
      .set("Access-Control-Request-Method", "POST");
    expect(response.status).toBe(204);
    expect(response.headers["access-control-allow-origin"]).toBe("http://127.0.0.1:4321");
  });
});
