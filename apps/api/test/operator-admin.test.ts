import { createServer, type Server } from "node:http";
import { FICTIONAL_DEMO_SIGNER_ADDRESS, FICTIONAL_DEMO_SIGNER_KEY } from "@verity/shared";
import request from "supertest";
import { encodeFunctionResult, parseAbi, type Hex } from "viem";
import { afterEach, describe, expect, it } from "vitest";
import type { AppHandle } from "../src/app.js";
import { testApp } from "./helpers.js";

const LATEST_ABI = parseAbi([
  "function latest() view returns ((uint64 version, bytes32 registryHash, uint64 validUntil, address signer, bool exists, bool revoked, string revokeReason))",
]);

function startMockLatestRpc(record: {
  version: bigint;
  registryHash: Hex;
  validUntil: bigint;
  signer: `0x${string}`;
  exists: boolean;
  revoked: boolean;
  revokeReason: string;
}): Promise<{ server: Server; url: string }> {
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => {
        body += String(chunk);
      });
      req.on("end", () => {
        const rpc = JSON.parse(body) as { id: number; method: string };
        let result: string = "0x";
        if (rpc.method === "eth_chainId") {
          result = "0x7a69"; // 31337
        } else if (rpc.method === "eth_call") {
          result = encodeFunctionResult({
            abi: LATEST_ABI,
            functionName: "latest",
            result: record,
          });
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result }));
      });
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as { port: number };
      resolve({ server, url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

describe("Operator Auth (Argon2id), Dynamic Publish, Audit & Contract latest()", () => {
  const handles: AppHandle[] = [];
  const servers: Server[] = [];

  afterEach(async () => {
    for (const h of handles.splice(0)) {
      await h.close();
    }
    for (const s of servers.splice(0)) {
      await new Promise<void>((resolve) => s.close(() => resolve()));
    }
  });

  it("authenticates operators with Argon2id, enforces PUBLISHER_ROLE, publishes v2, updates verify, and logs audit without secrets", async () => {
    const publisherSecret = "Publisher-Demo-Pass-2026!";
    const auditorSecret = "Auditor-Demo-Pass-2026!";
    const handle = await testApp("2026-06-01T00:00:00.000Z", {
      adminOperators: [
        { username: "operador.pub", password: publisherSecret, role: "PUBLISHER_ROLE" },
        { username: "auditor.read", password: auditorSecret, role: "AUDITOR_ROLE" },
      ],
    });
    handles.push(handle);

    // Bad password fails with 401
    const badLogin = await request(handle.app)
      .post("/admin/auth/login")
      .send({ username: "operador.pub", password: "wrong-password-123" });
    expect(badLogin.status).toBe(401);

    // Auditor can login and read audit, but cannot publish (403)
    const auditorLogin = await request(handle.app)
      .post("/admin/auth/login")
      .send({ username: "auditor.read", password: auditorSecret });
    expect(auditorLogin.status).toBe(200);
    expect(auditorLogin.body.role).toBe("AUDITOR_ROLE");

    const forbiddenPublish = await request(handle.app)
      .post("/admin/registry/publish")
      .set("Authorization", `Bearer ${auditorLogin.body.token}`)
      .send({
        version: 2,
        issuedAt: "2026-01-15T12:00:00.000Z",
        validUntil: "2027-01-15T12:00:00.000Z",
        entries: [
          { type: "domain", value: "glina.example", label: "Oficial", status: "active" },
        ],
        signer: FICTIONAL_DEMO_SIGNER_ADDRESS,
      });
    expect(forbiddenPublish.status).toBe(403);
    expect(forbiddenPublish.body).toEqual({ error: "forbidden_role" });

    // Publisher logs in via Argon2id and publishes v2 revoking aviso.glina.example
    const pubLogin = await request(handle.app)
      .post("/admin/auth/login")
      .send({ username: "operador.pub", password: publisherSecret });
    expect(pubLogin.status).toBe(200);
    expect(pubLogin.body.role).toBe("PUBLISHER_ROLE");

    const publishRes = await request(handle.app)
      .post("/admin/registry/publish")
      .set("Authorization", `Bearer ${pubLogin.body.token}`)
      .send({
        version: 2,
        issuedAt: "2026-01-15T12:00:00.000Z",
        validUntil: "2027-01-15T12:00:00.000Z",
        entries: [
          { type: "domain", value: "glina.example", label: "Site oficial", status: "active" },
          { type: "domain", value: "aviso.glina.example", label: "Canal revogado", status: "revoked" },
        ],
        signer: FICTIONAL_DEMO_SIGNER_ADDRESS,
      });
    expect(publishRes.status).toBe(201);
    expect(publishRes.body.version).toBe(2);
    expect(publishRes.body.storage).toBe("stored");

    // Verifier immediately switches to v2: glina.example is recognized (v2), aviso.glina.example is revoked!
    const okVerify = await request(handle.app)
      .post("/verify")
      .send({ kind: "domain", value: "glina.example" });
    expect(okVerify.status).toBe(200);
    expect(okVerify.body.status).toBe("recognized");
    expect(okVerify.body.registryVersion).toBe(2);

    const revokedVerify = await request(handle.app)
      .post("/verify")
      .send({ kind: "domain", value: "aviso.glina.example" });
    expect(revokedVerify.status).toBe(200);
    expect(revokedVerify.body.status).toBe("not_recognized");
    expect(revokedVerify.body.heuristics.map((h: { id: string }) => h.id)).toContain(
      "revoked_match",
    );

    // Conflict if publishing same version v2 with modified entries
    const conflictRes = await request(handle.app)
      .post("/admin/registry/publish")
      .set("Authorization", `Bearer ${pubLogin.body.token}`)
      .send({
        version: 2,
        issuedAt: "2026-01-15T12:00:00.000Z",
        validUntil: "2027-01-15T12:00:00.000Z",
        entries: [
          { type: "domain", value: "glina.example", label: "Outro label", status: "active" },
        ],
        signer: FICTIONAL_DEMO_SIGNER_ADDRESS,
      });
    expect(conflictRes.status).toBe(409);

    // Audit log contains actions and ZERO passwords, tokens, or private keys
    const auditRes = await request(handle.app)
      .get("/admin/audit")
      .set("Authorization", `Bearer ${auditorLogin.body.token}`);
    expect(auditRes.status).toBe(200);
    const serializedAudit = JSON.stringify(auditRes.body);
    expect(serializedAudit).toContain("registry_publish");
    expect(serializedAudit).toContain("operador.pub");
    expect(serializedAudit).not.toContain(publisherSecret);
    expect(serializedAudit).not.toContain(auditorSecret);
    expect(serializedAudit).not.toContain(pubLogin.body.token);
    expect(serializedAudit).not.toContain(FICTIONAL_DEMO_SIGNER_KEY);

    // Logout revokes session token immediately
    const logoutRes = await request(handle.app)
      .post("/admin/auth/logout")
      .set("Authorization", `Bearer ${pubLogin.body.token}`);
    expect(logoutRes.status).toBe(200);
    const afterLogout = await request(handle.app)
      .get("/admin")
      .set("Authorization", `Bearer ${pubLogin.body.token}`);
    expect(afterLogout.status).toBe(401);
  });

  it("refuses to confirm when contract latest() hash mismatches local snapshot", async () => {
    const rpc = await startMockLatestRpc({
      version: 1n,
      registryHash: `0x${"ab".repeat(32)}`,
      validUntil: BigInt(Date.parse("2027-01-15T12:00:00.000Z") / 1000),
      signer: FICTIONAL_DEMO_SIGNER_ADDRESS,
      exists: true,
      revoked: false,
      revokeReason: "",
    });
    servers.push(rpc.server);

    const handle = await testApp("2026-06-01T00:00:00.000Z", {
      chainRpcUrl: rpc.url,
      registryContractAddress: "0x5fbdb2315678afecb367f032d93f642f64180aa3",
    });
    handles.push(handle);

    const verify = await request(handle.app)
      .post("/verify")
      .send({ kind: "domain", value: "glina.example" });
    expect(verify.status).toBe(200);
    expect(verify.body.status).toBe("cannot_confirm");
    expect(verify.body.onChainProof.source).toBe("onchain");
    expect(verify.body.onChainProof.hashMatchesOnChain).toBe(false);
    expect(verify.body.heuristics.map((h: { id: string }) => h.id)).toContain(
      "onchain_hash_mismatch",
    );
  });
});
