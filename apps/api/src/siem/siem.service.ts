import { Inject, Injectable } from "@nestjs/common";
import { randomUUID } from "node:crypto";
import type Database from "better-sqlite3";
import type { SiemAlert, SiemEvent, SiemSeverity } from "@verity/shared";
import { APP_LOGGER, APP_OPTIONS, DATABASE_CONN, type AppOptions } from "../config/tokens.js";
import type { Logger } from "../logger.js";

export interface RecordSiemEventInput {
  type: SiemEvent["type"];
  severity: SiemSeverity;
  source: string;
  summary: string;
}

@Injectable()
export class SiemService {
  constructor(
    @Inject(DATABASE_CONN) private readonly db: Database.Database,
    @Inject(APP_OPTIONS) private readonly options: AppOptions,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {}

  private nowIso(): string {
    return (this.options.now ?? (() => new Date()))().toISOString();
  }

  recordEvent(input: RecordSiemEventInput): SiemEvent {
    const event: SiemEvent = {
      id: randomUUID(),
      type: input.type,
      severity: input.severity,
      source: input.source.slice(0, 64),
      summary: input.summary.slice(0, 300),
      createdAt: this.nowIso(),
    };

    this.db
      .prepare(
        `INSERT INTO siem_events (id, type, severity, source, summary, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(event.id, event.type, event.severity, event.source, event.summary, event.createdAt);

    this.logger.log("warn", "siem_event", {
      eventType: event.type,
      severity: event.severity,
    });

    this.evaluateRules(event);
    return event;
  }

  listEvents(limit = 50): SiemEvent[] {
    const rows = this.db
      .prepare(
        `SELECT id, type, severity, source, summary, created_at AS createdAt
         FROM siem_events ORDER BY created_at DESC LIMIT ?`,
      )
      .all(limit) as SiemEvent[];
    return rows;
  }

  listAlerts(limit = 25): SiemAlert[] {
    const rows = this.db
      .prepare(
        `SELECT id, rule_id AS ruleId, severity, title, description, event_count AS eventCount,
                status, triggered_at AS triggeredAt
         FROM siem_alerts ORDER BY triggered_at DESC LIMIT ?`,
      )
      .all(limit) as SiemAlert[];
    return rows;
  }

  private evaluateRules(latest: SiemEvent): void {
    const countRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM siem_events WHERE type = ?`)
      .get(latest.type) as { cnt: number };
    const count = countRow.cnt;

    if (latest.type === "rate_limit_exceeded" && count >= 3) {
      this.upsertAlert(
        "rule_dos_burst",
        "high",
        "Rajada de requisições bloqueada (Rate Limit)",
        "Múltiplas tentativas acima do limite de taxa foram contidas com HTTP 429.",
        count,
      );
    } else if (latest.type === "auth_failed" && count >= 3) {
      this.upsertAlert(
        "rule_auth_bruteforce",
        "high",
        "Tentativas repetidas de acesso administrativo",
        "Falhas consecutivas de autenticação em /admin bloqueadas.",
        count,
      );
    } else if (latest.type === "suspicious_payload") {
      this.upsertAlert(
        "rule_injection_probe",
        "high",
        "Payload suspeito rejeitado na camada de validação",
        "Requisição anômala ou tentativa de injeção bloqueada antes de atingir lógica/banco.",
        count,
      );
    } else if (latest.type === "invalid_registry_signature") {
      this.upsertAlert(
        "rule_signature_tamper",
        "critical",
        "Assinatura EIP-712 do registro inválida",
        "Divergência criptográfica detectada; verificador entrou em modo conservador (cannot_confirm).",
        count,
      );
    } else if (latest.type === "phishing_cluster_detected" && count >= 2) {
      this.upsertAlert(
        "rule_phishing_campaign",
        "warning",
        "Cluster de consultas a domínio ou texto suspeito",
        "Múltiplas verificações apontaram imitação de marca ou engenharia social.",
        count,
      );
    } else if (latest.type === "emergency_revoke_triggered") {
      this.upsertAlert(
        "rule_kill_switch",
        "critical",
        "Kill-Switch acionado: versão revogada",
        "Operador revogou a versão vigente do registro para conter incidente.",
        count,
      );
    }
  }

  private upsertAlert(
    ruleId: string,
    severity: SiemSeverity,
    title: string,
    description: string,
    eventCount: number,
  ): void {
    const now = this.nowIso();
    const existing = this.db
      .prepare(`SELECT id FROM siem_alerts WHERE rule_id = ? AND status = 'open'`)
      .get(ruleId) as { id: string } | undefined;

    if (existing) {
      this.db
        .prepare(`UPDATE siem_alerts SET event_count = ?, triggered_at = ? WHERE id = ?`)
        .run(eventCount, now, existing.id);
      return;
    }

    this.db
      .prepare(
        `INSERT INTO siem_alerts (id, rule_id, severity, title, description, event_count, status, triggered_at)
         VALUES (?, ?, ?, ?, ?, ?, 'open', ?)`,
      )
      .run(randomUUID(), ruleId, severity, title, description, eventCount, now);
  }
}
