import autocannon from "autocannon";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { startHardenedLabServer } from "./hardened-app/server.mjs";
import { startVulnerableLabServer } from "./vulnerable-app/server.mjs";

export async function runLabSuite(options = {}) {
  const writeReports = options.writeReports !== false;
  const vuln = await startVulnerableLabServer({ host: "127.0.0.1", port: 0 });
  const hardened = await startHardenedLabServer({ host: "127.0.0.1", port: 0, rateLimitMax: 25 });

  try {
    const findings = [];

    // 1. SQL Injection
    const vulnSqli = await fetch(`${vuln.url}/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: "admin' -- ", password: "x" }),
    });
    const vulnSqliBody = await vulnSqli.json();

    const hardSqli = await fetch(`${hardened.url}/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: "admin' -- ", password: "x" }),
    });
    findings.push({
      id: "F01",
      severity: "Crítica",
      title: "SQL Injection no login administrativo",
      impact: "Bypass de autenticação como admin sem conhecer a senha.",
      vulnerableResult: { exploited: vulnSqli.status === 200 && vulnSqliBody.ok === true, status: vulnSqli.status },
      hardenedResult: { blocked: hardSqli.status === 401, status: hardSqli.status },
      mitigation: "Prepared statements parametrizados (?) + validação estrita de entrada.",
      testRef: "lab/lab.test.mjs",
    });

    // 2. Quebra de Autorização + Segredo Exposto na Rotina On-Chain
    const vulnViewerLogin = await fetch(`${vuln.url}/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: "analista", password: "123456" }),
    });
    const vulnViewerBody = await vulnViewerLogin.json();
    const vulnPublish = await fetch(`${vuln.url}/publish`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${vulnViewerBody.token}` },
      body: JSON.stringify({ version: 99, hash: "0xdead" }),
    });
    const vulnPublishBody = await vulnPublish.json();

    const hardViewerLogin = await fetch(`${hardened.url}/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: "analista", password: "GlinaForte!2026#Analista" }),
    });
    const hardViewerBody = await hardViewerLogin.json();
    const hardPublish = await fetch(`${hardened.url}/publish`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${hardViewerBody.token}` },
      body: JSON.stringify({ version: 99, hash: `0x${"ab".repeat(32)}` }),
    });
    const hardPublishBody = await hardPublish.json();

    findings.push({
      id: "F02",
      severity: "Crítica",
      title: "Quebra de autorização + segredo exposto na rotina on-chain",
      impact: "Usuário comum publica hash falso e API retorna segredo de publicação na resposta.",
      vulnerableResult: {
        exploited: vulnPublish.status === 200 && Boolean(vulnPublishBody.signerSecretUsed),
        status: vulnPublish.status,
      },
      hardenedResult: {
        blocked: hardPublish.status === 403 && !JSON.stringify(hardPublishBody).includes("SECRET"),
        status: hardPublish.status,
      },
      mitigation: "RBAC estrito (role === 'admin'), segredos só em env e resposta sem vazar chaves.",
      testRef: "lab/lab.test.mjs",
    });

    // 3. Senhas fracas em texto claro & Sessão previsível
    const predictableWorked = String(vulnViewerBody.token ?? "").startsWith("sess-");
    const randomTokenLooksOpaque =
      typeof hardViewerBody.token === "string" && /^[a-f0-9]{64}$/.test(hardViewerBody.token);

    findings.push({
      id: "F03",
      severity: "Alta",
      title: "Senhas em texto claro e tokens de sessão previsíveis",
      impact: "Forjamento trivial de sessão e comprometimento imediato em vazamento de banco.",
      vulnerableResult: { exploited: predictableWorked, status: 200 },
      hardenedResult: { blocked: randomTokenLooksOpaque, status: 200 },
      mitigation: "Hash Argon2id nas senhas e tokens aleatórios de 256 bits comparados com timingSafeEqual.",
      testRef: "lab/lab.test.mjs",
    });

    // 4. Stored XSS + Upload Malicioso / Path Traversal
    const vulnUpload = await fetch(`${vuln.url}/documents`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        filename: "../evil.html",
        title: "<script>alert('xss')</script>",
        content: "<html><script>alert(1)</script></html>",
      }),
    });
    const vulnPanelHtml = await (await fetch(`${vuln.url}/panel`)).text();

    const hardAdminLogin = await fetch(`${hardened.url}/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: "admin", password: "GlinaForte!2026#Admin" }),
    });
    const hardAdminBody = await hardAdminLogin.json();
    const hardUploadTraversal = await fetch(`${hardened.url}/documents`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${hardAdminBody.token}` },
      body: JSON.stringify({
        filename: "../evil.html",
        title: "<script>alert('xss')</script>",
        content: "<html><script>alert(1)</script></html>",
      }),
    });
    const hardPanelRes = await fetch(`${hardened.url}/panel`);
    const hardPanelHtml = await hardPanelRes.text();

    findings.push({
      id: "F04",
      severity: "Alta",
      title: "Stored XSS e Path Traversal no envio de documentos",
      impact: "Escrita fora do diretório e execução de scripts no navegador do administrador.",
      vulnerableResult: {
        exploited: vulnUpload.status === 201 && vulnPanelHtml.includes("<script>alert('xss')</script>"),
        status: vulnUpload.status,
      },
      hardenedResult: {
        blocked:
          hardUploadTraversal.status === 400 &&
          !hardPanelHtml.includes("<script>") &&
          hardPanelRes.headers.get("content-security-policy") === "default-src 'none'",
        status: hardUploadTraversal.status,
      },
      mitigation: "Bloqueio de traversal, validação de magic bytes (PDF/PNG), escape HTML e CSP estrita.",
      testRef: "lab/lab.test.mjs",
    });

    // 5. Falta de Rate Limit + Payload Sem Limite (DoS)
    const oversizedPayload = JSON.stringify({ padding: "A".repeat(32 * 1024) });
    const vulnBig = await fetch(`${vuln.url}/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: oversizedPayload,
    });
    const hardBig = await fetch(`${hardened.url}/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: oversizedPayload,
    });

    const loadRes = await autocannon({
      url: `${hardened.url}/health`,
      connections: 20,
      duration: 2,
    });

    const got429 = (loadRes["4xx"] ?? 0) > 0;
    const survivedLoad = loadRes.errors === 0 && loadRes.timeouts === 0;
    const healthAfterLoad = await fetch(`${hardened.url}/health`);

    findings.push({
      id: "F05",
      severity: "Alta",
      title: "Falta de rate limit e limite de corpo (negação de serviço / DoS)",
      impact: "Flood derruba ou degrada a API e payloads gigantes esgotam memória.",
      vulnerableResult: { exploited: vulnBig.status !== 413, status: vulnBig.status },
      hardenedResult: {
        blocked: hardBig.status === 413 && got429 && survivedLoad && healthAfterLoad.status !== 500,
        status: hardBig.status,
      },
      mitigation: "Rate limiting (HTTP 429), limite de corpo (16kb -> HTTP 413) e estabilidade sob carga.",
      testRef: "lab/lab.test.mjs + lab/load.mjs",
    });

    // 6. Ausência de Monitoramento e Alerta SIEM
    const vulnSiem = await (await fetch(`${vuln.url}/siem`)).json();
    const hardSiem = await (await fetch(`${hardened.url}/siem`)).json();

    findings.push({
      id: "F06",
      severity: "Média",
      title: "Ausência de monitoramento e alerta de incidente",
      impact: "Ataques passam despercebidos e a empresa demora horas para reagir.",
      vulnerableResult: { exploited: vulnSiem.monitoringEnabled === false, status: 200 },
      hardenedResult: {
        blocked: hardSiem.monitoringEnabled === true && hardSiem.events.length > 0,
        status: 200,
      },
      mitigation: "Mini-SIEM registrando SQLi, traversal, falhas de auth e rajadas 429 com alertas.",
      testRef: "lab/lab.test.mjs",
    });

    const report = {
      executedAt: new Date().toISOString(),
      mode: "dual_container_verified",
      targetSystem: "Portal do Atualizador Glina (Fictício, 127.0.0.1)",
      findings,
      loadTest: {
        url: "http://127.0.0.1:<ephemeral>/health",
        connections: 20,
        durationSeconds: 2,
        requestsPerSecAvg: loadRes.requests.average,
        totalRequests: loadRes.requests.total,
        status4xxRateLimited: loadRes["4xx"] ?? 0,
        errors: loadRes.errors,
        timeouts: loadRes.timeouts,
        latencyAvgMs: loadRes.latency.average,
        serviceHealthyUnderLoad: survivedLoad && got429,
      },
      siemEventsCapturedOnHardened: hardSiem.events.length,
    };

    if (writeReports) {
      const jsonOut = resolve(import.meta.dirname, "../apps/api/data/lab-report.json");
      writeFileSync(jsonOut, `${JSON.stringify(report, null, 2)}\n`, "utf8");

      const mdLines = [
        "# Relatório do Laboratório de Segurança (Red Team vs Blue Team)",
        "",
        `Executado em: \`${report.executedAt}\` (exclusivamente em \`127.0.0.1\`).`,
        "",
        `- **Sistema testado:** ${report.targetSystem}`,
        `- **Escopo isolado:** \`lab/vulnerable-app\` (alvo intencionalmente frágil) vs \`lab/hardened-app\` (cópia blindada espelhada). A API principal (\`apps/api\`) permanece 100% blindada.`,
        "",
        "## Falhas encontradas, impacto e comprovação de correção",
        "",
        "| ID | Gravidade | Falha | Alvo Vulnerável | Alvo Blindado | Correção aplicada |",
        "| --- | --- | --- | --- | --- | --- |",
        ...findings.map(
          (f) =>
            `| ${f.id} | **${f.severity}** | ${f.title} | ${f.vulnerableResult.exploited ? "Explorado ❌" : "—"} (HTTP ${f.vulnerableResult.status}) | ${f.hardenedResult.blocked ? "Bloqueado ✅" : "Falhou ❌"} (HTTP ${f.hardenedResult.status}) | ${f.mitigation} |`,
        ),
        "",
        "## Teste de Sobrecarga (Negação de Serviço / DoS)",
        "",
        `- **Ferramenta:** \`autocannon\` (20 conexões simultâneas em \`127.0.0.1\`)`,
        `- **Total de requisições:** ${report.loadTest.totalRequests} (${report.loadTest.requestsPerSecAvg} req/s médios)`,
        `- **Bloqueios HTTP 429 (Rate Limit):** ${report.loadTest.status4xxRateLimited}`,
        `- **Erros de socket / Timeouts:** ${report.loadTest.errors} erros / ${report.loadTest.timeouts} timeouts`,
        `- **Eventos capturados pelo Mini-SIEM:** ${report.siemEventsCapturedOnHardened}`,
        "",
      ];
      const mdOut = resolve(import.meta.dirname, "../docs/relatorio-laboratorio.md");
      writeFileSync(mdOut, mdLines.join("\n"), "utf8");
    }

    return report;
  } finally {
    await vuln.close();
    await hardened.close();
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const report = await runLabSuite({ writeReports: true });
  const allExploited = report.findings.every((f) => f.vulnerableResult.exploited);
  const allMitigated = report.findings.every((f) => f.hardenedResult.blocked);
  console.log(
    JSON.stringify(
      {
        allExploited,
        allMitigated,
        loadHealthy: report.loadTest.serviceHealthyUnderLoad,
        siemEvents: report.siemEventsCapturedOnHardened,
      },
      null,
      2,
    ),
  );
  if (!allExploited || !allMitigated || !report.loadTest.serviceHealthyUnderLoad) {
    process.exit(1);
  }
}
