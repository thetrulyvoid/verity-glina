import { Inject, Injectable, NotFoundException } from "@nestjs/common";
import type { IncidentState, IncidentStep } from "@verity/shared";
import { APP_OPTIONS, type AppOptions } from "../config/tokens.js";
import { SiemService } from "../siem/siem.service.js";

@Injectable()
export class IncidentService {
  private state: IncidentState;

  constructor(
    @Inject(APP_OPTIONS) private readonly options: AppOptions,
    @Inject(SiemService) private readonly siem: SiemService,
  ) {
    this.state = this.createInitialState();
  }

  private nowIso(): string {
    return (this.options.now ?? (() => new Date()))().toISOString();
  }

  private createInitialState(): IncidentState {
    const steps: IncidentStep[] = [
      {
        id: "triage-ioc",
        window: "0-5m",
        title: "0–5 min: Confirmar IOCs e isolar canal afetado",
        description:
          "Identificar domínio falso, carteira maliciosa ou conta comprometida nos eventos do Mini-SIEM.",
        completed: false,
        completedAt: null,
      },
      {
        id: "kill-switch",
        window: "0-5m",
        title: "0–5 min: Acionar Kill-Switch e revogar versão no contrato",
        description:
          "Executar revoke(version, reason) no RegistroOficial e invalidar sessões suspeitas.",
        completed: false,
        completedAt: null,
      },
      {
        id: "signed-communique",
        window: "5-15m",
        title: "5–15 min: Publicar Comunicado Oficial assinado (EIP-712)",
        description:
          "Emitir alerta verificável em glina.example/comunicados orientando investidores a não assinar nem transferir.",
        completed: false,
        completedAt: null,
      },
      {
        id: "forensics-rotate",
        window: "15-25m",
        title: "15–25 min: Exportar trilha do SIEM e rotacionar chaves",
        description:
          "Auditar integridade do SQLite WAL vs hash on-chain e rotacionar credenciais administrativas.",
        completed: false,
        completedAt: null,
      },
      {
        id: "benchmark-regression",
        window: "25-30m",
        title: "25–30 min: Incorporar caso ao benchmark anti-phishing",
        description:
          "Adicionar novas assinaturas de golpe ao dataset sintético e validar FPR <= 5% no CI.",
        completed: false,
        completedAt: null,
      },
    ];

    return {
      incidentId: "INC-2026-DRILL-01",
      title: "Resposta a Campanha de Imitação e Tentativa de Invasão (Simulação)",
      status: "monitoring",
      startedAt: null,
      revokedOnChain: false,
      revokedVersion: null,
      revokeReason: null,
      steps,
    };
  }

  getState(): IncidentState {
    return this.state;
  }

  startDrill(): IncidentState {
    const now = this.nowIso();
    this.state = {
      ...this.state,
      status: "active_response",
      startedAt: this.state.startedAt ?? now,
    };
    this.siem.recordEvent({
      type: "phishing_cluster_detected",
      severity: "high",
      source: "war-room-drill",
      summary: "Simulação de incidente iniciada: campanha falsa imitando assessor Glina.",
    });
    return this.state;
  }

  toggleStep(stepId: string): IncidentState {
    const idx = this.state.steps.findIndex((step) => step.id === stepId);
    if (idx === -1) {
      throw new NotFoundException({ error: "step_not_found" });
    }
    const now = this.nowIso();
    const steps = this.state.steps.map((step) =>
      step.id === stepId
        ? {
            ...step,
            completed: !step.completed,
            completedAt: !step.completed ? now : null,
          }
        : step,
    );
    const allCompleted = steps.every((s) => s.completed);
    this.state = {
      ...this.state,
      status: allCompleted
        ? "contained"
        : steps.some((s) => s.completed) || this.state.startedAt
          ? "active_response"
          : "monitoring",
      startedAt: this.state.startedAt ?? now,
      steps,
    };
    return this.state;
  }

  markRevoked(version: number, reason: string): void {
    const now = this.nowIso();
    this.state = {
      ...this.state,
      status: "active_response",
      startedAt: this.state.startedAt ?? now,
      revokedOnChain: true,
      revokedVersion: version,
      revokeReason: reason,
      steps: this.state.steps.map((step) =>
        step.id === "kill-switch"
          ? { ...step, completed: true, completedAt: step.completedAt ?? now }
          : step,
      ),
    };
  }

  resetDrill(): IncidentState {
    this.state = this.createInitialState();
    return this.state;
  }
}
