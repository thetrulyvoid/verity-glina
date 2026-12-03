import { Inject, Injectable, UnauthorizedException, type OnModuleInit } from "@nestjs/common";
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import type Database from "better-sqlite3";
import {
  APP_LOGGER,
  APP_OPTIONS,
  DATABASE_CONN,
  type AdminRole,
  type AppOptions,
} from "../config/tokens.js";
import type { Logger } from "../logger.js";
import { hashPassword, verifyPassword } from "../passwords.js";
import { SiemService } from "../siem/siem.service.js";

export interface AuthenticatedActor {
  actor: string;
  role: AdminRole;
}

export interface AuditLogEntry {
  id: string;
  actor: string;
  role: string;
  action: string;
  targetVersion: number | null;
  registryHash: string | null;
  onChainTx: string | null;
  summary: string;
  createdAt: string;
}

const SESSION_TTL_MS = 2 * 60 * 60 * 1000;

@Injectable()
export class AdminAuthService implements OnModuleInit {
  constructor(
    @Inject(APP_OPTIONS) private readonly options: AppOptions,
    @Inject(DATABASE_CONN) private readonly db: Database.Database,
    @Inject(APP_LOGGER) private readonly logger: Logger,
    @Inject(SiemService) private readonly siem: SiemService,
  ) {}

  async onModuleInit(): Promise<void> {
    if (!this.options.adminOperators || this.options.adminOperators.length === 0) {
      return;
    }
    const nowIso = (this.options.now ?? (() => new Date()))().toISOString();
    for (const op of this.options.adminOperators) {
      const existing = this.db
        .prepare(`SELECT id FROM admin_users WHERE username = ?`)
        .get(op.username) as { id: string } | undefined;
      if (existing) continue;

      const passwordHash =
        op.passwordHash ?? (op.password ? await hashPassword(op.password) : null);
      if (!passwordHash) continue;

      this.db
        .prepare(
          `INSERT INTO admin_users (id, username, password_hash, role, created_at)
           VALUES (?, ?, ?, ?, ?)`,
        )
        .run(randomUUID(), op.username, passwordHash, op.role, nowIso);
    }
  }

  hasAuthConfigured(): boolean {
    if (this.options.adminToken) return true;
    const row = this.db.prepare(`SELECT COUNT(*) AS total FROM admin_users`).get() as {
      total: number;
    };
    return row.total > 0;
  }

  async login(
    username: string,
    password: string,
  ): Promise<{ token: string; username: string; role: AdminRole; expiresAt: string }> {
    const user = this.db
      .prepare(
        `SELECT id, username, password_hash AS passwordHash, role
         FROM admin_users
         WHERE username = ?`,
      )
      .get(username) as
      | { id: string; username: string; passwordHash: string; role: AdminRole }
      | undefined;

    if (!user || !(await verifyPassword(user.passwordHash, password))) {
      this.siem.recordEvent({
        type: "auth_failed",
        severity: "high",
        source: "/admin/auth/login",
        summary: "Falha de autenticação de operador com usuário ou senha inválidos.",
      });
      this.logger.log("warn", "admin_login_failed", { username });
      throw new UnauthorizedException({ error: "invalid_credentials" });
    }

    const now = (this.options.now ?? (() => new Date()))();
    const expiresAt = new Date(now.getTime() + SESSION_TTL_MS).toISOString();
    const token = randomBytes(32).toString("hex");
    const tokenHash = hashToken(token);

    this.db
      .prepare(
        `INSERT INTO admin_sessions (token_hash, user_id, username, role, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(tokenHash, user.id, user.username, user.role, expiresAt, now.toISOString());

    this.recordAudit({
      actor: user.username,
      role: user.role,
      action: "operator_login",
      summary: "Sessão autenticada via Argon2id.",
    });
    this.logger.log("info", "admin_login", { actor: user.username, role: user.role });

    return {
      token,
      username: user.username,
      role: user.role,
      expiresAt,
    };
  }

  authenticateBearer(presented: string): AuthenticatedActor | null {
    if (!presented) return null;

    if (this.options.adminToken && safeEqual(presented, this.options.adminToken)) {
      return { actor: "admin-token-operator", role: "PUBLISHER_ROLE" };
    }

    const nowIso = (this.options.now ?? (() => new Date()))().toISOString();
    const row = this.db
      .prepare(
        `SELECT username, role, expires_at AS expiresAt
         FROM admin_sessions
         WHERE token_hash = ?`,
      )
      .get(hashToken(presented)) as
      | { username: string; role: AdminRole; expiresAt: string }
      | undefined;

    if (!row || row.expiresAt <= nowIso) {
      return null;
    }

    return { actor: row.username, role: row.role };
  }

  logout(presented: string): void {
    if (!presented) return;
    this.db.prepare(`DELETE FROM admin_sessions WHERE token_hash = ?`).run(hashToken(presented));
  }

  recordAudit(entry: {
    actor: string;
    role: string;
    action: string;
    targetVersion?: number | null;
    registryHash?: string | null;
    onChainTx?: string | null;
    summary: string;
  }): AuditLogEntry {
    const nowIso = (this.options.now ?? (() => new Date()))().toISOString();
    const created: AuditLogEntry = {
      id: randomUUID(),
      actor: entry.actor,
      role: entry.role,
      action: entry.action,
      targetVersion: entry.targetVersion ?? null,
      registryHash: entry.registryHash ?? null,
      onChainTx: entry.onChainTx ?? null,
      summary: entry.summary,
      createdAt: nowIso,
    };
    this.db
      .prepare(
        `INSERT INTO admin_audit_logs
           (id, actor, role, action, target_version, registry_hash, on_chain_tx, summary, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        created.id,
        created.actor,
        created.role,
        created.action,
        created.targetVersion,
        created.registryHash,
        created.onChainTx,
        created.summary,
        created.createdAt,
      );
    return created;
  }

  listAuditLogs(limit = 50): AuditLogEntry[] {
    return this.db
      .prepare(
        `SELECT
           id,
           actor,
           role,
           action,
           target_version AS targetVersion,
           registry_hash AS registryHash,
           on_chain_tx AS onChainTx,
           summary,
           created_at AS createdAt
         FROM admin_audit_logs
         ORDER BY created_at DESC
         LIMIT ?`,
      )
      .all(limit) as AuditLogEntry[];
  }
}

function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

function safeEqual(left: string, right: string): boolean {
  const leftHash = createHash("sha256").update(left).digest();
  const rightHash = createHash("sha256").update(right).digest();
  return timingSafeEqual(leftHash, rightHash);
}
