import argon2 from "argon2";
import Database from "better-sqlite3";
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { assertLabHost, publishToRegistry } from "../registry-client.mjs";

const MAX_BODY_BYTES = 16 * 1024;
const RATE_WINDOW_MS = 10_000;
const RATE_LIMIT_MAX = 40;

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function isAllowedBinaryContent(filename, content) {
  const lower = String(filename).toLowerCase();
  if (lower.endsWith(".pdf") && String(content).startsWith("%PDF-")) {
    return true;
  }
  if (lower.endsWith(".png") && String(content).startsWith("\x89PNG")) {
    return true;
  }
  return false;
}

export async function startHardenedLabServer(options = {}) {
  const host = options.host ?? process.env.LAB_HOST ?? "127.0.0.1";
  assertLabHost(host);
  const port = Number(options.port ?? process.env.LAB_PORT ?? "4002");
  const rateLimitMax = Number(options.rateLimitMax ?? RATE_LIMIT_MAX);
  const sessionTtlMs = Number(options.sessionTtlMs ?? 15 * 60_000);
  const allowTestExpiry = options.allowTestExpiry === true;
  const uploadDir = join(tmpdir(), `verity-lab-hardened-${process.pid}-${Date.now()}`);
  mkdirSync(uploadDir, { recursive: true });

  const db = new Database(":memory:");
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, role TEXT);
    CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER, role TEXT, expires_at INTEGER);
    CREATE TABLE documents (id TEXT PRIMARY KEY, title TEXT, stored_name TEXT);
    CREATE TABLE chain_log (id INTEGER PRIMARY KEY AUTOINCREMENT, version INTEGER, hash TEXT, actor_id INTEGER, tx_hash TEXT);
    CREATE TABLE siem_events (id TEXT PRIMARY KEY, type TEXT, severity TEXT, detail TEXT, created_at TEXT);
  `);

  const adminHash = await argon2.hash("GlinaForte!2026#Admin", { type: argon2.argon2id });
  const viewerHash = await argon2.hash("GlinaForte!2026#Analista", { type: argon2.argon2id });
  db.prepare(`INSERT INTO users (id, username, password_hash, role) VALUES (1, 'admin', ?, 'admin')`).run(adminHash);
  db.prepare(`INSERT INTO users (id, username, password_hash, role) VALUES (2, 'analista', ?, 'viewer')`).run(viewerHash);

  const hitsByIp = new Map();

  function recordSiem(type, severity, detail) {
    db.prepare(
      `INSERT INTO siem_events (id, type, severity, detail, created_at) VALUES (?, ?, ?, ?, ?)`,
    ).run(randomUUID(), type, severity, detail, new Date().toISOString());
  }

  function sendJson(res, status, payload) {
    res.writeHead(status, {
      "content-type": "application/json",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
    });
    res.end(JSON.stringify(payload));
  }

  function checkRateLimit(req) {
    const ip = req.socket.remoteAddress ?? "127.0.0.1";
    const now = Date.now();
    const bucket = hitsByIp.get(ip);
    if (!bucket || now - bucket.start > RATE_WINDOW_MS) {
      hitsByIp.set(ip, { start: now, count: 1 });
      return true;
    }
    bucket.count += 1;
    if (bucket.count > rateLimitMax) {
      recordSiem("rate_limit_exceeded", "warning", "Rajada acima do limite bloqueada com HTTP 429.");
      return false;
    }
    return true;
  }

  function authenticate(req) {
    const auth = req.headers.authorization ?? "";
    const token = auth.startsWith("Bearer ") ? auth.slice("Bearer ".length).trim() : "";
    if (!token) return null;
    const tokenHash = createHash("sha256").update(token).digest("hex");
    const row = db
      .prepare(`SELECT token_hash AS tokenHash, user_id AS userId, role, expires_at AS expiresAt FROM sessions WHERE token_hash = ?`)
      .get(tokenHash);
    if (!row || row.expiresAt < Date.now()) return null;
    const a = Buffer.from(row.tokenHash, "hex");
    const b = Buffer.from(tokenHash, "hex");
    if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
    return row;
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", `http://${host}:${port}`);

    if (req.method === "GET" && url.pathname === "/siem") {
      const events = db
        .prepare(`SELECT id, type, severity, detail, created_at AS createdAt FROM siem_events ORDER BY created_at DESC LIMIT 50`)
        .all();
      sendJson(res, 200, {
        monitoringEnabled: true,
        events,
        alerts: events.length > 0 ? [{ severity: "high", count: events.length }] : [],
      });
      return;
    }

    if (!checkRateLimit(req)) {
      sendJson(res, 429, { error: "too_many_requests" });
      return;
    }

    if (req.method === "GET" && url.pathname === "/health") {
      sendJson(res, 200, { status: "ok", mode: "hardened" });
      return;
    }

    // Limite estrito de corpo (protege contra payload gigante / DoS)
    let totalBytes = 0;
    const chunks = [];
    for await (const chunk of req) {
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        recordSiem("payload_too_large", "warning", "Payload excedeu 16kb.");
        sendJson(res, 413, { error: "payload_too_large" });
        return;
      }
      chunks.push(Buffer.from(chunk));
    }
    const rawBody = Buffer.concat(chunks).toString("utf8");

    if (req.method === "POST" && url.pathname === "/login") {
      let parsed;
      try {
        parsed = JSON.parse(rawBody || "{}");
      } catch {
        sendJson(res, 400, { error: "invalid_json" });
        return;
      }
      const username = typeof parsed.username === "string" ? parsed.username.trim() : "";
      const password = typeof parsed.password === "string" ? parsed.password : "";

      if (!/^[a-z0-9._-]{3,32}$/i.test(username) || password.length < 8 || password.length > 128) {
        recordSiem("invalid_input", "warning", "Login recusado por formato inválido.");
        sendJson(res, 400, { error: "invalid_username" });
        return;
      }

      if (/('|--|;|\/\*|\bor\b\s+1=1)/i.test(username)) {
        recordSiem("sqli_blocked", "high", "Tentativa de SQL Injection bloqueada no login.");
      }

      // Correção #1: prepared statement parametrizado
      const user = db
        .prepare(`SELECT id, username, password_hash AS passwordHash, role FROM users WHERE username = ?`)
        .get(username);

      if (!user || !(await argon2.verify(user.passwordHash, password))) {
        recordSiem("auth_failed", "warning", "Credencial inválida rejeitada.");
        sendJson(res, 401, { error: "invalid_credentials" });
        return;
      }

      // Correção #3: token criptográfico aleatório armazenado via hash SHA-256
      const rawToken = randomBytes(32).toString("hex");
      const tokenHash = createHash("sha256").update(rawToken).digest("hex");
      db.prepare(`INSERT INTO sessions (token_hash, user_id, role, expires_at) VALUES (?, ?, ?, ?)`).run(
        tokenHash,
        user.id,
        user.role,
        Date.now() + sessionTtlMs,
      );

      sendJson(res, 200, { ok: true, role: user.role, token: rawToken });
      return;
    }

    if (req.method === "POST" && url.pathname === "/documents") {
      const session = authenticate(req);
      if (!session) {
        sendJson(res, 401, { error: "unauthorized" });
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(rawBody || "{}");
      } catch {
        sendJson(res, 400, { error: "invalid_json" });
        return;
      }
      const filename = String(parsed.filename ?? "");
      const title = String(parsed.title ?? "").trim();
      const content = String(parsed.content ?? "");

      // Correção #4: bloqueio de path traversal e whitelist de magic bytes
      if (filename.includes("..") || filename.includes("/") || filename.includes("\\")) {
        recordSiem("path_traversal_blocked", "high", "Tentativa de Path Traversal bloqueada no upload.");
        sendJson(res, 400, { error: "invalid_filename" });
        return;
      }
      if (!isAllowedBinaryContent(filename, content)) {
        recordSiem("malicious_upload_blocked", "high", "Arquivo fora de PDF/PNG válidos rejeitado.");
        sendJson(res, 400, { error: "unsupported_file_type" });
        return;
      }
      if (/<script/i.test(title)) {
        recordSiem("xss_payload_detected", "high", "Tentativa de XSS sanitizada/bloqueada no upload.");
      }

      const id = randomUUID();
      const storedName = `${id}.bin`;
      const destPath = resolve(uploadDir, storedName);
      writeFileSync(destPath, content, "utf8");
      db.prepare(`INSERT INTO documents (id, title, stored_name) VALUES (?, ?, ?)`).run(
        id,
        title.slice(0, 120),
        storedName,
      );
      sendJson(res, 201, { ok: true, id });
      return;
    }

    if (req.method === "GET" && url.pathname === "/panel") {
      const docs = db.prepare(`SELECT id, title, stored_name AS storedName FROM documents`).all();
      const items = docs.map((d) => `<li>${escapeHtml(d.title)}</li>`).join("");
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": "default-src 'none'",
        "x-content-type-options": "nosniff",
      });
      res.end(`<html><body><h1>Painel Blindado</h1><ul>${items}</ul></body></html>`);
      return;
    }

    if (req.method === "GET" && url.pathname === "/profile") {
      const session = authenticate(req);
      if (!session) {
        sendJson(res, 401, { error: "unauthorized" });
        return;
      }
      const id = Number(url.searchParams.get("id") ?? "");
      if (!Number.isInteger(id) || id < 1) {
        sendJson(res, 400, { error: "invalid_id" });
        return;
      }
      if (id !== session.userId) {
        recordSiem("idor_blocked", "high", "Leitura de perfil de outro usuário bloqueada.");
        sendJson(res, 403, { error: "forbidden_profile" });
        return;
      }
      const profile = db
        .prepare(`SELECT id, username, role FROM users WHERE id = ?`)
        .get(id);
      sendJson(res, 200, { ok: true, profile });
      return;
    }

    if (allowTestExpiry && req.method === "POST" && url.pathname === "/lab/expire-sessions") {
      db.prepare(`UPDATE sessions SET expires_at = 0`).run();
      sendJson(res, 200, { ok: true });
      return;
    }

    if (req.method === "POST" && url.pathname === "/publish") {
      const session = authenticate(req);
      if (!session) {
        recordSiem("unauthorized_publish", "high", "Tentativa de publicação sem sessão válida.");
        sendJson(res, 401, { ok: false, published: false, error: "unauthorized" });
        return;
      }
      if (session.role !== "admin") {
        recordSiem("forbidden_publish", "high", "Usuário sem papel admin barrado antes do contrato.");
        sendJson(res, 403, { ok: false, published: false, error: "forbidden_role" });
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(rawBody || "{}");
      } catch {
        sendJson(res, 400, { ok: false, published: false, error: "invalid_json" });
        return;
      }
      const outcome = await publishToRegistry(options.chain, parsed, { enforcePublisherRole: true });
      if (outcome.published) {
        db.prepare(
          `INSERT INTO chain_log (version, hash, actor_id, tx_hash) VALUES (?, ?, ?, ?)`,
        ).run(outcome.version, outcome.registryHash, session.userId, outcome.transactionHash);
        recordSiem("registry_published", "info", "Publicação confirmada pelo recibo local.");
        sendJson(res, 200, {
          ok: true,
          published: true,
          version: outcome.version,
          registryHash: outcome.registryHash,
          validUntil: outcome.validUntil,
          signer: outcome.signer,
          transactionHash: outcome.transactionHash,
          blockNumber: outcome.blockNumber,
        });
        return;
      }
      recordSiem("publish_rejected", "warning", "Publicação local recusada sem recibo de sucesso.");
      sendJson(res, outcome.httpStatus, { ok: false, published: false, error: outcome.error });
      return;
    }

    sendJson(res, 404, { error: "not_found" });
  });

  return new Promise((resolvePromise) => {
    server.listen(port, host, () => {
      const addr = server.address();
      const actualPort = typeof addr === "object" && addr ? addr.port : port;
      resolvePromise({
        url: `http://${host}:${actualPort}`,
        close: () =>
          new Promise((done) => {
            server.close(() => {
              db.close();
              done();
            });
          }),
      });
    });
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const started = await startHardenedLabServer();
  console.log(`[LAB-HARDENED] Listening on ${started.url}`);
}
