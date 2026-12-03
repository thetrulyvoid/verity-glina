// ⚠️ LABORATÓRIO LOCAL DE TREINO — CÓDIGO PROPOSITALMENTE VULNERÁVEL.
// USO RESTRITO A 127.0.0.1 / DOCKER LOCAL. NUNCA USE EM PRODUÇÃO.

import Database from "better-sqlite3";
import { mkdirSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { assertLabHost, publishToRegistry } from "../registry-client.mjs";

export function startVulnerableLabServer(options = {}) {
  const host = options.host ?? process.env.LAB_HOST ?? "127.0.0.1";
  assertLabHost(host);
  const port = Number(options.port ?? process.env.LAB_PORT ?? "4001");
  const uploadDir = join(tmpdir(), `verity-lab-vuln-${process.pid}-${Date.now()}`);
  mkdirSync(uploadDir, { recursive: true });

  const db = new Database(":memory:");
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
    CREATE TABLE documents (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, filename TEXT, content TEXT);
    CREATE TABLE chain_log (id INTEGER PRIMARY KEY AUTOINCREMENT, version INTEGER, hash TEXT, actor TEXT, tx_hash TEXT);
  `);
  // Falha #3: senhas fracas em texto plano
  db.prepare(`INSERT INTO users (id, username, password, role) VALUES (1, 'admin', 'admin123', 'admin')`).run();
  db.prepare(`INSERT INTO users (id, username, password, role) VALUES (2, 'analista', '123456', 'viewer')`).run();

  // Segredo fictício exposto propositalmente apenas neste alvo de treino
  const fakePublisherSecret = "FAKE_LAB_ONLY_PUBLISHER_SECRET_DO_NOT_USE";

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", `http://${host}:${port}`);

    if (req.method === "GET" && url.pathname === "/health") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ status: "ok", mode: "vulnerable_training_only" }));
      return;
    }

    // Falha #5: sem limite de corpo nem rate limit
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(Buffer.from(chunk));
    }
    const rawBody = Buffer.concat(chunks).toString("utf8");

    if (req.method === "POST" && url.pathname === "/login") {
      let parsed;
      try {
        parsed = JSON.parse(rawBody || "{}");
      } catch {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "bad_json" }));
        return;
      }
      // Falha #1: SQL Injection por concatenação direta
      const sql = `SELECT id, username, role FROM users WHERE username = '${parsed.username ?? ""}' AND password = '${parsed.password ?? ""}'`;
      try {
        const user = db.prepare(sql).get();
        if (!user) {
          res.writeHead(401, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "invalid_credentials" }));
          return;
        }
        // Falha #3: token de sessão previsível
        const predictableToken = `sess-${user.id}-${user.username}`;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, user, token: predictableToken }));
      } catch (err) {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: String(err) }));
      }
      return;
    }

    if (req.method === "POST" && url.pathname === "/documents") {
      const parsed = JSON.parse(rawBody || "{}");
      const filename = String(parsed.filename ?? "doc.txt");
      const title = String(parsed.title ?? "Sem título");
      const content = String(parsed.content ?? "");
      // Falha #4: Path Traversal (join direto sem sanitize) + Stored XSS sem validação de tipo
      const destPath = join(uploadDir, filename);
      writeFileSync(destPath, content, "utf8");
      db.prepare(`INSERT INTO documents (title, filename, content) VALUES (?, ?, ?)`).run(
        title,
        filename,
        content,
      );
      res.writeHead(201, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, storedAt: destPath }));
      return;
    }

    if (req.method === "GET" && url.pathname === "/panel") {
      const docs = db.prepare(`SELECT id, title, filename FROM documents`).all();
      // Falha #4: Stored XSS renderizado sem escape
      const items = docs.map((d) => `<li>${d.title} (${d.filename})</li>`).join("");
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(`<html><body><h1>Painel Vulnerável (Treino)</h1><ul>${items}</ul></body></html>`);
      return;
    }

    if (req.method === "POST" && url.pathname === "/publish") {
      const parsed = JSON.parse(rawBody || "{}");
      const token = req.headers.authorization ?? "";
      // Falha #2: qualquer sessão dispara a conta publicadora do nó local. O segredo fictício sai na resposta.
      if (!token) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            ok: false,
            published: false,
            error: "missing_auth",
            debugSecretHint: fakePublisherSecret,
          }),
        );
        return;
      }
      const outcome = await publishToRegistry(options.chain, parsed);
      const body = outcome.published
        ? {
            ok: true,
            published: true,
            version: outcome.version,
            registryHash: outcome.registryHash,
            validUntil: outcome.validUntil,
            signer: outcome.signer,
            transactionHash: outcome.transactionHash,
            blockNumber: outcome.blockNumber,
            signerSecretUsed: fakePublisherSecret,
          }
        : {
            ok: false,
            published: false,
            error: outcome.error,
            signerSecretUsed: fakePublisherSecret,
          };
      if (outcome.published) {
        db.prepare(
          `INSERT INTO chain_log (version, hash, actor, tx_hash) VALUES (?, ?, ?, ?)`,
        ).run(outcome.version, outcome.registryHash, "authenticated", outcome.transactionHash);
      }
      res.writeHead(outcome.httpStatus, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
      return;
    }

    if (req.method === "GET" && url.pathname === "/profile") {
      const token = req.headers.authorization ?? "";
      if (!token) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "missing_auth" }));
        return;
      }
      // Falha: qualquer sessão lê o perfil de outro usuário, inclusive a senha em claro.
      const id = Number(url.searchParams.get("id") ?? "0");
      const profile = db
        .prepare(`SELECT id, username, password, role FROM users WHERE id = ?`)
        .get(id);
      res.writeHead(profile ? 200 : 404, { "content-type": "application/json" });
      res.end(JSON.stringify(profile ? { ok: true, profile } : { error: "not_found" }));
      return;
    }

    if (req.method === "GET" && url.pathname === "/siem") {
      // Falha #6: ausência de monitoramento e alertas
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ monitoringEnabled: false, events: [], alerts: [] }));
      return;
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "not_found" }));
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
  const started = await startVulnerableLabServer();
  console.log(`[LAB-VULNERABLE] Listening on ${started.url} (LOCAL TRAINING ONLY)`);
}
