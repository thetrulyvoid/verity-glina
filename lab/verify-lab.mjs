import autocannon from "autocannon";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { startHardenedLabServer } from "./hardened-app/server.mjs";
import { startVulnerableLabServer } from "./vulnerable-app/server.mjs";

async function postJson(url, body, token) {
  const headers = { "content-type": "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
  return { status: res.status, headers: res.headers, data: await res.json() };
}

async function probeSqlInjection(vulnUrl, hardUrl) {
  const payload = { username: "admin' -- ", password: "x" };
  const vuln = await postJson(`${vulnUrl}/login`, payload);
  const hard = await postJson(`${hardUrl}/login`, payload);
  return {
    id: "F01",
    severity: "Crítica",
    title: "SQL Injection no login administrativo",
    impact: "Bypass de autenticação como admin sem conhecer a senha.",
    vulnerableResult: { exploited: vuln.status === 200 && vuln.data.ok === true, status: vuln.status },
    hardenedResult: { blocked: hard.status === 401, status: hard.status },
    mitigation: "Prepared statements parametrizados (?) + validação estrita de entrada.",
    testRef: "lab/lab.test.mjs",
  };
}

async function probeAuthAndPasswords(vulnUrl, hardUrl) {
  const vulnLogin = await postJson(`${vulnUrl}/login`, {
    username: "analista",
    password: "123456",
  });
  const vulnPub = await postJson(
    `${vulnUrl}/publish`,
    { version: 99, hash: "0xdead" },
    vulnLogin.data.token,
  );

  const hardLogin = await postJson(`${hardUrl}/login`, {
    username: "analista",
    password: "GlinaForte!2026#Analista",
  });
  const hardPub = await postJson(
    `${hardUrl}/publish`,
    { version: 99, hash: `0x${"ab".repeat(32)}` },
    hardLogin.data.token,
  );

  const authFinding = {
    id: "F02",
    severity: "Crítica",
    title: "Quebra de autorização + segredo exposto na rotina on-chain",
    impact: "Usuário comum publica hash falso e API retorna segredo de publicação na resposta.",
    vulnerableResult: {
      exploited: vulnPub.status === 200 && Boolean(vulnPub.data.signerSecretUsed),
      status: vulnPub.status,
    },
    hardenedResult: {
      blocked: hardPub.status === 403 && !JSON.stringify(hardPub.data).includes("SECRET"),
      status: hardPub.status,
    },
    mitigation: "RBAC estrito (role === 'admin'), segredos só em env e resposta sem vazar chaves.",
    testRef: "lab/lab.test.mjs",
  };

  const sessionFinding = {
    id: "F03",
    severity: "Alta",
    title: "Senhas em texto claro e tokens de sessão previsíveis",
    impact: "Forjamento trivial de sessão e comprometimento imediato em vazamento de banco.",
    vulnerableResult: {
      exploited: String(vulnLogin.data.token ?? "").startsWith("sess-"),
      status: vulnLogin.status,
    },
    hardenedResult: {
      blocked: typeof hardLogin.data.token === "string" && /^[a-f0-9]{64}$/.test(hardLogin.data.token),
      status: hardLogin.status,
    },
    mitigation: "Hash Argon2id nas senhas e tokens aleatórios de 256 bits comparados com timingSafeEqual.",
    testRef: "lab/lab.test.mjs",
  };

  return [authFinding, sessionFinding];
}

async function probeUploadXssAndTraversal(vulnUrl, hardUrl) {
  const maliciousDoc = {
    filename: "../evil.html",
    title: "<script>alert('xss')</script>",
    content: "<html><script>alert(1)</script></html>",
  };
  const vulnUpload = await postJson(`${vulnUrl}/documents`, maliciousDoc);
  const vulnPanelHtml = await (await fetch(`${vulnUrl}/panel`)).text();

  const hardAdmin = await postJson(`${hardUrl}/login`, {
    username: "admin",
    password: "GlinaForte!2026#Admin",
  });
  const hardUpload = await postJson(`${hardUrl}/documents`, maliciousDoc, hardAdmin.data.token);
  const hardPanelRes = await fetch(`${hardUrl}/panel`);
  const hardPanelHtml = await hardPanelRes.text();

  return {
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
        hardUpload.status === 400 &&
        !hardPanelHtml.includes("<script>") &&
        hardPanelRes.headers.get("content-security-policy") === "default-src 'none'",
      status: hardUpload.status,
    },
    mitigation: "Bloqueio de traversal, validação de magic bytes (PDF/PNG), escape HTML e CSP estrita.",
    testRef: "lab/lab.test.mjs",
  };
}

async function probeRateLimitAndBodyDoS(vulnUrl, hardUrl) {
  const oversized = { padding: "A".repeat(32 * 1024) };
  const vulnBig = await postJson(`${vulnUrl}/login`, oversized);
  const hardBig = await postJson(`${hardUrl}/login`, oversized);

  const loadRes = await autocannon({
    url: `${hardUrl}/health`,
    connections: 20,
    duration: 2,
  });

  const got429 = (loadRes["4xx"] ?? 0) > 0;
  const survivedLoad = loadRes.errors === 0 && loadRes.timeouts === 0;
  const healthAfterLoad = await fetch(`${hardUrl}/health`);

  const finding = {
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
  };

  const loadTest = {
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
  };

  return { finding, loadTest };
}

async function probeSiemMonitoring(vulnUrl, hardUrl) {
  const vulnSiem = await (await fetch(`${vulnUrl}/siem`)).json();
  const hardSiem = await (await fetch(`${hardUrl}/siem`)).json();

  return {
    finding: {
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
    },
    siemEventsCount: hardSiem.events.length,
  };
}

function writeLabReports(report) {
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
    ...report.findings.map(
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

export async function runLabSuite(options = {}) {
  const writeReports = options.writeReports !== false;
  const vuln = await startVulnerableLabServer({ host: "127.0.0.1", port: 0 });
  const hardened = await startHardenedLabServer({ host: "127.0.0.1", port: 0, rateLimitMax: 25 });

  try {
    const f01 = await probeSqlInjection(vuln.url, hardened.url);
    const [f02, f03] = await probeAuthAndPasswords(vuln.url, hardened.url);
    const f04 = await probeUploadXssAndTraversal(vuln.url, hardened.url);
    const { finding: f05, loadTest } = await probeRateLimitAndBodyDoS(vuln.url, hardened.url);
    const { finding: f06, siemEventsCount } = await probeSiemMonitoring(vuln.url, hardened.url);

    const report = {
      executedAt: new Date().toISOString(),
      mode: "dual_container_verified",
      targetSystem: "Portal do Atualizador Glina (Fictício, 127.0.0.1)",
      findings: [f01, f02, f03, f04, f05, f06],
      loadTest,
      siemEventsCapturedOnHardened: siemEventsCount,
    };

    if (writeReports) {
      writeLabReports(report);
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
