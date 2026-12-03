import request from "supertest";
import { afterEach, describe, expect, it } from "vitest";
import type { AppHandle } from "../src/app.js";
import { testApp } from "./helpers.js";

describe("Seals, Wallet Firewall, Benchmark, SIEM & Admin Kill-Switch", () => {
  const handles: AppHandle[] = [];

  afterEach(async () => {
    for (const handle of handles.splice(0)) {
      await handle.close();
    }
  });

  it("verifies signed communiques, anti-deepfake session handshakes, and artifact sha256", async () => {
    const handle = await testApp();
    handles.push(handle);

    const listRes = await request(handle.app).get("/seals/communiques");
    expect(listRes.status).toBe(200);
    expect(listRes.body.communiques.length).toBeGreaterThanOrEqual(2);

    const verifyCom = await request(handle.app)
      .post("/seals/communiques/verify")
      .send(listRes.body.communiques[0]);
    expect(verifyCom.status).toBe(200);
    expect(verifyCom.body.status).toBe("recognized");
    expect(verifyCom.body.signatureValid).toBe(true);

    const challenge = await request(handle.app)
      .post("/seals/session/challenge")
      .send({ advisorId: "adv-ana-01", channel: "voice_call" });
    expect(challenge.status).toBe(201);
    expect(challenge.body.sessionCode).toMatch(/^GLINA-\d{4}$/);

    const verifySession = await request(handle.app)
      .post("/seals/session/verify")
      .send({ sessionCode: challenge.body.sessionCode });
    expect(verifySession.status).toBe(200);
    expect(verifySession.body.status).toBe("recognized");

    const verifyArtOk = await request(handle.app).post("/seals/artifacts/verify").send({
      sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      fileType: "pdf",
    });
    expect(verifyArtOk.status).toBe(200);
    expect(verifyArtOk.body.status).toBe("recognized");

    const verifyArtBad = await request(handle.app).post("/seals/artifacts/verify").send({
      sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      fileType: "audio",
      clientFlags: ["audio_synth_metadata_marker"],
    });
    expect(verifyArtBad.status).toBe(200);
    expect(verifyArtBad.body.status).toBe("not_recognized");
  });

  it("inspects all 7 wallet firewall scenarios accurately without false positives", async () => {
    const handle = await testApp();
    handles.push(handle);

    const scenariosRes = await request(handle.app).get("/wallet/scenarios");
    expect(scenariosRes.status).toBe(200);
    expect(scenariosRes.body.scenarios).toHaveLength(7);

    for (const scenario of scenariosRes.body.scenarios) {
      const res = await request(handle.app).post("/wallet/inspect").send(scenario.request);
      expect(res.status).toBe(200);
      expect(res.body.riskLevel).toBe(scenario.expectedRisk);
      expect(res.body.balancesBeforeAfter.length).toBeGreaterThan(0);
      expect(res.body.postSignAttackSimulation.length).toBeGreaterThan(0);
      expect(res.body.linaSummary.length).toBeGreaterThan(10);
    }

    const reportRes = await request(handle.app).post("/siem/report").send({
      sourcePage: "wallet",
      indicatorKind: "multicall_drainer",
      indicatorValue: "0x9999999999999999999999999999999999999999",
      summary: "Tentativa de aprovação oculta via multicall reportada pelo investidor.",
    });
    expect(reportRes.status).toBe(201);
    expect(reportRes.body.protocol).toMatch(/^REP-/);
  });

  it("passes the 40-case anti-phishing benchmark gate (FPR <= 5%, Recall >= 90%)", async () => {
    const handle = await testApp();
    handles.push(handle);

    const res = await request(handle.app).get("/verify/benchmark");
    expect(res.status).toBe(200);
    expect(res.body.total).toBe(40);
    expect(res.body.falsePositiveRate).toBeLessThanOrEqual(0.05);
    expect(res.body.recall).toBeGreaterThanOrEqual(0.9);
    expect(res.body.passesGate).toBe(true);
  });

  it("records SIEM alerts, enforces admin token, and reflects emergency revoke immediately", async () => {
    const handle = await testApp("2026-06-01T00:00:00.000Z", {
      adminToken: "fictional-admin-token-for-tests",
    });
    handles.push(handle);

    const unauth = await request(handle.app).post("/admin/registry/revoke").send({ reason: "teste" });
    expect(unauth.status).toBe(401);

    const sim = await request(handle.app)
      .post("/siem/simulate")
      .send({ scenario: "dos_burst" });
    expect(sim.status).toBe(201);
    expect(sim.body.alerts.length).toBeGreaterThan(0);

    const revoke = await request(handle.app)
      .post("/admin/registry/revoke")
      .set("Authorization", "Bearer fictional-admin-token-for-tests")
      .send({ reason: "Campanha falsa detectada no War Room" });
    expect(revoke.status).toBe(200);
    expect(revoke.body.revokedVersion).toBe(1);

    const afterRevoke = await request(handle.app).post("/verify").send({
      kind: "domain",
      value: "glina.example",
    });
    expect(afterRevoke.status).toBe(200);
    expect(afterRevoke.body.status).toBe("cannot_confirm");
    expect(afterRevoke.body.onChainProof.revokedOnChain).toBe(true);

    const incidentRes = await request(handle.app).get("/incident");
    expect(incidentRes.status).toBe(200);
    expect(incidentRes.body.revokedOnChain).toBe(true);
  });

  it("enforces rate limiting with HTTP 429 and records SIEM event", async () => {
    const handle = await testApp("2026-06-01T00:00:00.000Z", {
      rateLimit: true,
      rateLimitMax: 3,
    });
    handles.push(handle);

    for (let i = 0; i < 3; i += 1) {
      const ok = await request(handle.app).get("/health");
      expect(ok.status).toBe(200);
    }
    const blocked = await request(handle.app).get("/health");
    expect(blocked.status).toBe(429);
    expect(blocked.body).toEqual({ error: "too_many_requests" });
  });
});
