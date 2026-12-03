import autocannon from "autocannon";
import { execSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";
import { runChainPublishSuite } from "./chain-suite.mjs";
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
    hardenedResult: { blocked: hard.status === 400 || hard.status === 401, status: hard.status },
    cause:
      "O alvo frágil monta a SQL concatenando o usuário e a senha. Nesta prova a senha tem um caractere e o usuário contém aspas, então o alvo blindado responde 400 invalid_username na checagem de formato, antes da consulta. A consulta do blindado, quando o formato passa, usa o placeholder ?.",
    reproduction:
      "POST /login em 127.0.0.1 com username admin' -- e password de um caractere. O frágil responde 200. O blindado responde 400.",
    mitigation:
      "Recusa de formato antes da consulta e, para nome válido, SELECT com placeholder ?.",
    probe: "probeSqlInjection",
    testRef: "lab/verify-lab.mjs probeSqlInjection",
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
    title: "Publicação por usuário sem papel de admin",
    impact:
      "Uma conta de leitura atravessa a autorização. Sem nó, a resposta não alega publicação.",
    cause:
      "O alvo frágil não lê o papel e chama o cliente do contrato. Sem chain, a resposta é 503 chain_unavailable e published false. O blindado devolve 403 antes da chamada. A mudança de latest() é medida em lab/chain-suite.mjs, não neste probe.",
    reproduction:
      "POST /login com a conta de leitura e POST /publish sem nó. O frágil responde 503 com published false. O blindado responde 403. Este probe não prova escrita on-chain.",
    vulnerableResult: {
      exploited:
        vulnPub.status === 503 &&
        vulnPub.data.published === false &&
        vulnPub.data.error === "chain_unavailable",
      status: vulnPub.status,
    },
    hardenedResult: {
      blocked: hardPub.status === 403 && hardPub.data.published !== true,
      status: hardPub.status,
    },
    mitigation:
      "O blindado exige sessão admin e o papel PUBLISHER_ROLE da conta do nó local antes de enviar a transação.",
    probe: "probeAuthAndPasswords",
    testRef: "lab/verify-lab.mjs probeAuthAndPasswords",
  };

  const sessionFinding = {
    id: "F03",
    severity: "Alta",
    title: "Senhas em texto claro e tokens de sessão previsíveis",
    impact: "Forjamento trivial de sessão e comprometimento imediato em vazamento de banco.",
    cause:
      "A tabela users do alvo frágil guarda a senha em claro. O token devolvido é sess-, o id e o nome. O blindado guarda só o hash Argon2id e devolve 64 caracteres hexadecimais de randomBytes(32).",
    reproduction:
      "POST /login com a conta de leitura. O token do frágil começa com sess-. O token do blindado casa com 64 caracteres hexadecimais. Este relatório não copia senha nem token.",
    vulnerableResult: {
      exploited: String(vulnLogin.data.token ?? "").startsWith("sess-"),
      status: vulnLogin.status,
    },
    hardenedResult: {
      blocked: typeof hardLogin.data.token === "string" && /^[a-f0-9]{64}$/.test(hardLogin.data.token),
      status: hardLogin.status,
    },
    mitigation: "Argon2id na senha. O token aleatório é guardado só como SHA-256 e comparado com timingSafeEqual.",
    probe: "probeAuthAndPasswords",
    testRef: "lab/verify-lab.mjs probeAuthAndPasswords",
  };

  return [authFinding, sessionFinding];
}

async function probeStoredXss(vulnUrl, hardUrl) {
  const doc = {
    filename: "nota.pdf",
    title: "<script>alert('xss')</script>",
    content: "%PDF-1.1\n% lab synthetic\n",
  };
  const vulnUpload = await postJson(`${vulnUrl}/documents`, doc);
  const vulnPanelHtml = await (await fetch(`${vulnUrl}/panel`)).text();
  const hardAdmin = await postJson(`${hardUrl}/login`, {
    username: "admin",
    password: "GlinaForte!2026#Admin",
  });
  const hardUpload = await postJson(`${hardUrl}/documents`, doc, hardAdmin.data.token);
  const hardPanelRes = await fetch(`${hardUrl}/panel`);
  const hardPanelHtml = await hardPanelRes.text();
  return {
    id: "F04",
    severity: "Alta",
    title: "Stored XSS no título do documento",
    impact: "O navegador do operador executa o script gravado no painel.",
    cause:
      "GET /panel do alvo frágil interpola o título no HTML. O blindado grava o mesmo PDF sintético (HTTP 201), escapa o título para &lt;script&gt; e envia content-security-policy default-src 'none'. Esta prova não cobre o nome do arquivo.",
    reproduction: "POST /documents com título <script> e arquivo PDF sintético; abrir GET /panel.",
    vulnerableResult: {
      exploited: vulnUpload.status === 201 && vulnPanelHtml.includes("<script>alert('xss')</script>"),
      status: vulnUpload.status,
    },
    hardenedResult: {
      blocked:
        hardUpload.status === 201 &&
        !hardPanelHtml.includes("<script>") &&
        hardPanelHtml.includes("&lt;script&gt;") &&
        hardPanelRes.headers.get("content-security-policy") === "default-src 'none'",
      status: hardUpload.status,
    },
    mitigation: "Escape HTML do título e CSP default-src 'none'. O arquivo PDF sintético é aceito.",
    probe: "probeStoredXss",
    testRef: "lab/verify-lab.mjs probeStoredXss",
  };
}

async function probePathTraversal(vulnUrl, hardUrl) {
  const doc = {
    filename: "../fora.pdf",
    title: "nota interna",
    content: "%PDF-1.1\n% lab synthetic\n",
  };
  const vulnUpload = await postJson(`${vulnUrl}/documents`, doc);
  const storedAt = String(vulnUpload.data.storedAt ?? "");
  const hardAdmin = await postJson(`${hardUrl}/login`, {
    username: "admin",
    password: "GlinaForte!2026#Admin",
  });
  const hardUpload = await postJson(`${hardUrl}/documents`, doc, hardAdmin.data.token);
  return {
    id: "F05",
    severity: "Alta",
    title: "Path traversal no nome do arquivo",
    impact: "O arquivo é gravado fora da pasta de upload do laboratório.",
    cause:
      "O alvo frágil faz join(uploadDir, filename), e ../fora.pdf sai da pasta verity-lab-vuln-*. O blindado recusa .., / e \\ com 400 invalid_filename antes de gravar. O título desta prova é texto comum, sem script.",
    reproduction: "POST /documents com filename ../fora.pdf e corpo PDF sintético.",
    vulnerableResult: {
      exploited:
        vulnUpload.status === 201 && !basename(dirname(storedAt)).startsWith("verity-lab-vuln"),
      status: vulnUpload.status,
    },
    hardenedResult: {
      blocked: hardUpload.status === 400 && hardUpload.data.error === "invalid_filename",
      status: hardUpload.status,
    },
    mitigation: "Recusa nome com '..', '/' ou '\\' antes de gravar.",
    probe: "probePathTraversal",
    testRef: "lab/verify-lab.mjs probePathTraversal",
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
    id: "F06",
    severity: "Alta",
    title: "Falta de limite de corpo e de taxa no login",
    impact: "Um corpo grande segue para o processo e não há contagem de pedidos.",
    cause:
      "O alvo frágil concatena o corpo inteiro, sem teto e sem contador. O blindado responde 413 acima de 16 kb e limita a taxa. A rajada desta prova é autocannon dentro de probeRateLimitAndBodyDoS: 20 conexões, 2 segundos, só GET /health. lab/load.mjs é outro script e não é chamado aqui.",
    reproduction:
      "POST /login com JSON de cerca de 32 kb. Depois, autocannon em /health do blindado. O frágil responde diferente de 413. O blindado responde 413, gera HTTP 4xx na rajada e fica com zero erros e zero timeouts.",
    vulnerableResult: { exploited: vulnBig.status !== 413, status: vulnBig.status },
    hardenedResult: {
      blocked: hardBig.status === 413 && got429 && survivedLoad && healthAfterLoad.status !== 500,
      status: hardBig.status,
    },
    mitigation: "Teto de corpo de 16 kb (HTTP 413) e limite de taxa (HTTP 429). A rajada não mede indisponibilidade ampla.",
    probe: "probeRateLimitAndBodyDoS",
    testRef: "lab/verify-lab.mjs probeRateLimitAndBodyDoS",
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
    id: "F07",
    severity: "Média",
    title: "Ausência de monitoramento e alerta de incidente",
      impact: "Os probes anteriores não deixam rastro neste processo.",
      cause:
        "GET /siem do alvo frágil devolve monitoringEnabled false e events vazio, sem ter gravado os probes. O blindado grava eventos durante a suíte e devolve monitoringEnabled true com essa lista.",
      reproduction:
        "GET /siem nos dois processos, depois dos outros probes. O frágil responde 200 com monitoringEnabled false. O blindado responde 200 com monitoringEnabled true e events.length maior que zero.",
      vulnerableResult: { exploited: vulnSiem.monitoringEnabled === false, status: 200 },
      hardenedResult: {
        blocked: hardSiem.monitoringEnabled === true && hardSiem.events.length > 0,
        status: 200,
      },
      mitigation: "GET /siem do blindado lista os eventos gravados pelos probes.",
      probe: "probeSiemMonitoring",
      testRef: "lab/verify-lab.mjs probeSiemMonitoring",
    },
    siemEventsCount: hardSiem.events.length,
  };
}

async function probeSecretLeak(vulnUrl, hardUrl) {
  const vulnAdmin = await postJson(`${vulnUrl}/login`, { username: "admin", password: "admin123" });
  const vulnPub = await postJson(
    `${vulnUrl}/publish`,
    { version: 2, hash: "0xabc" },
    vulnAdmin.data.token,
  );
  const hardAdmin = await postJson(`${hardUrl}/login`, {
    username: "admin",
    password: "GlinaForte!2026#Admin",
  });
  const hardPub = await postJson(
    `${hardUrl}/publish`,
    { version: 2, hash: `0x${"cd".repeat(32)}` },
    hardAdmin.data.token,
  );
  const hardBody = JSON.stringify(hardPub.data);
  return {
    id: "F08",
    severity: "Crítica",
    title: "Segredo de publicação na resposta",
    impact: "Quem publica recebe a chave fictícia de treino no JSON.",
    cause:
      "O alvo frágil inclui signerSecretUsed mesmo quando published é false. O blindado não usa essa palavra. Sem nó, os dois respondem chain_unavailable. Este probe não prova publicação on-chain.",
    reproduction:
      "POST /login com a conta admin e POST /publish sem nó. A prova olha o tipo do campo no frágil e a ausência da palavra secret no JSON do blindado. O valor não entra neste relatório.",
    vulnerableResult: {
      exploited:
        vulnPub.status === 503 &&
        vulnPub.data.published === false &&
        typeof vulnPub.data.signerSecretUsed === "string",
      status: vulnPub.status,
    },
    hardenedResult: {
      blocked: hardPub.status === 503 && hardPub.data.published === false && !/secret/i.test(hardBody),
      status: hardPub.status,
    },
    mitigation: "A resposta do blindado traz o resultado da publicação, sem segredo.",
    probe: "probeSecretLeak",
    testRef: "lab/verify-lab.mjs probeSecretLeak",
  };
}

async function probeSessionExpiry(vulnUrl, hardUrl) {
  const vulnLogin = await postJson(`${vulnUrl}/login`, { username: "analista", password: "123456" });
  const hardLogin = await postJson(`${hardUrl}/login`, {
    username: "analista",
    password: "GlinaForte!2026#Analista",
  });
  await postJson(`${hardUrl}/lab/expire-sessions`, {});
  const vulnProfile = await fetch(`${vulnUrl}/profile?id=2`, {
    headers: { authorization: `Bearer ${vulnLogin.data.token}` },
  });
  const hardProfile = await fetch(`${hardUrl}/profile?id=2`, {
    headers: { authorization: `Bearer ${hardLogin.data.token}` },
  });
  return {
    id: "F09",
    severity: "Alta",
    title: "Sessão sem expiração",
    impact: "Um token roubado continua válido sem prazo.",
    cause:
      "O alvo frágil não guarda prazo de sessão. O blindado grava expires_at. A prova chama POST /lab/expire-sessions, que só existe quando o servidor de teste sobe com allowTestExpiry, zera expires_at e repete GET /profile. Esse gancho não faz parte do produto.",
    reproduction:
      "POST /login com a conta de leitura, POST /lab/expire-sessions só no blindado e GET /profile?id=2 com o token. O frágil segue 200. O blindado responde 401.",
    vulnerableResult: { exploited: vulnProfile.status === 200, status: vulnProfile.status },
    hardenedResult: { blocked: hardProfile.status === 401, status: hardProfile.status },
    mitigation: "Sessão com expires_at. O gancho que zera o prazo existe só no servidor de teste.",
    probe: "probeSessionExpiry",
    testRef: "lab/verify-lab.mjs probeSessionExpiry",
  };
}

async function probeInvalidInput(vulnUrl, hardUrl) {
  const vuln = await postJson(`${vulnUrl}/login`, { username: "a", password: "x" });
  const hard = await postJson(`${hardUrl}/login`, { username: "a", password: "x" });
  return {
    id: "F10",
    severity: "Média",
    title: "Entrada de login fora do formato",
    impact: "Nome curto ou com metacaractere segue para a consulta.",
    cause:
      "O alvo frágil interpola o usuário na SQL sem checar tamanho. O blindado exige 3 a 32 caracteres em [a-z0-9._-] e senha de 8 a 128 antes do SELECT.",
    reproduction:
      "POST /login com username de um caractere. O frágil não responde 400. O blindado responde 400 invalid_username.",
    vulnerableResult: { exploited: vuln.status !== 400, status: vuln.status },
    hardenedResult: {
      blocked: hard.status === 400 && hard.data.error === "invalid_username",
      status: hard.status,
    },
    mitigation: "Usuário de 3 a 32 caracteres [a-z0-9._-] e senha de 8 a 128, antes da consulta.",
    probe: "probeInvalidInput",
    testRef: "lab/verify-lab.mjs probeInvalidInput",
  };
}

async function probeIdor(vulnUrl, hardUrl) {
  const vulnLogin = await postJson(`${vulnUrl}/login`, { username: "analista", password: "123456" });
  const vulnProfile = await fetch(`${vulnUrl}/profile?id=1`, {
    headers: { authorization: `Bearer ${vulnLogin.data.token}` },
  });
  const vulnBody = await vulnProfile.json();
  const hardLogin = await postJson(`${hardUrl}/login`, {
    username: "analista",
    password: "GlinaForte!2026#Analista",
  });
  const hardProfile = await fetch(`${hardUrl}/profile?id=1`, {
    headers: { authorization: `Bearer ${hardLogin.data.token}` },
  });
  const hardBody = await hardProfile.json();
  return {
    id: "F11",
    severity: "Crítica",
    title: "Leitura do perfil de outro usuário",
    impact: "A conta de analista lê a senha em claro do administrador.",
    cause:
      "GET /profile do alvo frágil, com qualquer Authorization, lê o id pedido e devolve a coluna password. O blindado exige sessão, id inteiro e id igual a session.userId. Outro id recebe 403. O próprio perfil traz id, username e role.",
    reproduction:
      "POST /login com a conta de leitura e GET /profile?id=1. O frágil responde 200 e o JSON inclui password. O blindado responde 403 e não inclui profile.",
    vulnerableResult: {
      exploited: vulnProfile.status === 200 && typeof vulnBody.profile?.password === "string",
      status: vulnProfile.status,
    },
    hardenedResult: {
      blocked: hardProfile.status === 403 && hardBody.profile === undefined,
      status: hardProfile.status,
    },
    mitigation: "Só o próprio userId é lido, e a resposta não traz hash nem senha.",
    probe: "probeIdor",
    testRef: "lab/verify-lab.mjs probeIdor",
  };
}

const EXAMINED_FILES = [
  "lab/verify-lab.mjs",
  "lab/chain-suite.mjs",
  "lab/chain-publish.test.mjs",
  "lab/local-node.mjs",
  "lab/registry-client.mjs",
  "lab/vulnerable-app/server.mjs",
  "lab/hardened-app/server.mjs",
  "lab/lab.test.mjs",
];

const PUBLISH_SCOPE =
  "A tabela de falhas abaixo é a suíte sem EVM: não implanta RegistroOficial e não prova publicação on-chain. A prova on-chain está na seção seguinte, gerada por lab/chain-suite.mjs em 127.0.0.1. chain_log só guarda uma cópia depois do recibo de sucesso.";

function describeRevision(root) {
  let baseCommit;
  let workingTreeDirty;
  try {
    baseCommit = execSync("git rev-parse HEAD", { cwd: root }).toString().trim();
    const porcelain = execSync("git status --porcelain", { cwd: root }).toString();
    workingTreeDirty = porcelain.trim().length > 0;
  } catch {
    baseCommit = "desconhecida";
    workingTreeDirty = null;
  }
  const hash = createHash("sha256");
  for (const rel of EXAMINED_FILES) {
    hash.update(rel);
    hash.update("\0");
    hash.update(readFileSync(resolve(root, rel)));
    hash.update("\0");
  }
  return {
    baseCommit,
    workingTreeDirty,
    examinedFiles: EXAMINED_FILES,
    examinedFingerprint: hash.digest("hex"),
  };
}

function chainSection(chain) {
  if (!chain) {
    return [
      "## Publicação on-chain",
      "",
      "Esta execução não subiu o nó. A suíte sem EVM não prova escrita em `RegistroOficial`.",
      "",
    ];
  }
  return [
    "## Publicação on-chain",
    "",
    `Nó local: \`${chain.rpcUrl}\`. chainId: ${chain.chainId}. Encerrado ao fim: ${chain.nodeStopped ? "sim" : "não"}.`,
    `Contrato: \`${chain.contractAddress}\`.`,
    `Conta descartável do nó com PUBLISHER_ROLE e SIGNER_ROLE: \`${chain.publisherAccount}\`. O construtor concede os dois papéis. Nenhuma chave privada entra no repositório.`,
    "O sucesso exige o recibo da transação. `chain_log` só recebe uma cópia depois desse recibo.",
    `Resultado da suíte: ${chain.ok ? "todos os casos passaram" : "há caso com falha"}.`,
    "",
    "| Caso | HTTP | published | latest antes | latest depois | erro |",
    "| --- | --- | --- | --- | --- | --- |",
    ...chain.cases.map(
      (item) =>
        `| ${item.id} | ${item.httpStatus} | ${item.published ? "sim" : "não"} | ${item.versionBefore} | ${item.versionAfter} | ${item.error ?? "—"} |`,
    ),
    "",
    ...chain.cases.map(
      (item) =>
        `- ${item.id} — ${item.title}: ${item.pass ? "passou" : "falhou"}. Transação: ${item.transactionHash ?? "nenhuma"}.`,
    ),
    "",
    "A leitura de saldo e de permissão de ativos continua fora deste fluxo. Aqui só entram metadados fictícios do registro.",
    "",
  ];
}

function writeLabReports(report) {
  const jsonOut = resolve(import.meta.dirname, "../apps/api/data/lab-report.json");
  writeFileSync(jsonOut, `${JSON.stringify(report, null, 2)}\n`, "utf8");

  const dirtyLabel =
    report.revision.workingTreeDirty === true
      ? "suja"
      : report.revision.workingTreeDirty === false
        ? "limpa"
        : "desconhecida";
  const mdLines = [
    "# Relatório do Laboratório de Segurança",
    "",
    `Executado em: \`${report.executedAt}\`.`,
    `Commit-base (HEAD): \`${report.revision.baseCommit}\`. Árvore de trabalho: ${dirtyLabel}.`,
    `Impressão digital SHA-256 dos arquivos executados: \`${report.revision.examinedFingerprint}\`.`,
    `Arquivos: ${report.revision.examinedFiles.map((file) => `\`${file}\``).join(", ")}.`,
    "Com a árvore suja, o commit-base sozinho não identifica a versão que passou na suíte. A impressão digital resume o conteúdo desses arquivos no momento da execução.",
    "Somente em 127.0.0.1, com portas efêmeras. Dados e senhas são fictícios e exclusivos deste laboratório.",
    "",
    PUBLISH_SCOPE,
    "",
    "As falhas abaixo existem de propósito apenas em `lab/vulnerable-app/server.mjs`. A cópia `lab/hardened-app/server.mjs` aplica o controle. `apps/api` não contém esse código.",
    "",
    "## Suíte sem EVM",
    "",
    "Estes HTTP não escrevem em `RegistroOficial`. Publicação on-chain está na seção própria.",
    "",
    "## Resultado observado",
    "",
    "| ID | Gravidade | Falha | Vulnerável | Blindado |",
    "| --- | --- | --- | --- | --- |",
    ...report.findings.map(
      (f) =>
        `| ${f.id} | ${f.severity} | ${f.title} | ${f.vulnerableResult.exploited ? "explorado" : "não reproduzido"} HTTP ${f.vulnerableResult.status} | ${f.hardenedResult.blocked ? "bloqueado" : "falhou"} HTTP ${f.hardenedResult.status} |`,
    ),
    "",
    ...report.findings.flatMap((f) => [
      `### ${f.id} — ${f.title}`,
      "",
      `- Gravidade: ${f.severity}`,
      `- Sistema: Portal do Atualizador Glina, processos locais. Esta falha pertence à suíte sem EVM.`,
      `- Arquivos: \`lab/vulnerable-app/server.mjs\`, \`lab/hardened-app/server.mjs\`.`,
      `- Pré-requisito: função \`${f.probe}\` de \`lab/verify-lab.mjs\`, em 127.0.0.1. Não usar contra outro host.`,
      `- Reprodução: ${f.reproduction}`,
      `- Impacto: ${f.impact}`,
      `- Causa: ${f.cause}`,
      `- Correção: ${f.mitigation}`,
      `- Prova: \`${f.probe}\` em \`lab/verify-lab.mjs\`.`,
      "- Suíte: `lab/lab.test.mjs` só chama `runLabSuite` e exige que esta falha tenha sido explorada e bloqueada. O pedido HTTP está na função acima.",
      `- Observado nesta execução: vulnerável HTTP ${f.vulnerableResult.status} (${f.vulnerableResult.exploited ? "explorado" : "não explorado"}); blindado HTTP ${f.hardenedResult.status} (${f.hardenedResult.blocked ? "bloqueado" : "não bloqueado"}).`,
      "",
    ]),
    "## Carga controlada",
    "",
    `autocannon por ${report.loadTest.durationSeconds}s, ${report.loadTest.connections} conexões, só em \`/health\` do alvo blindado.`,
    `Pedidos: ${report.loadTest.totalRequests}. Média: ${report.loadTest.requestsPerSecAvg} req/s. HTTP 4xx: ${report.loadTest.status4xxRateLimited}. Erros: ${report.loadTest.errors}. Timeouts: ${report.loadTest.timeouts}.`,
    "Eventos no SIEM do alvo blindado nesta execução: " + report.siemEventsCapturedOnHardened + ".",
    "",
    "Isso mostra um limite de taxa numa rajada curta e local. Não é garantia contra negação de serviço.",
    "",
    ...chainSection(report.chainPublish),
  ];
  const mdOut = resolve(import.meta.dirname, "../docs/relatorio-laboratorio.md");
  writeFileSync(mdOut, mdLines.join("\n"), "utf8");
}

export async function runLabSuite(options = {}) {
  const writeReports = options.writeReports !== false;
  const vuln = await startVulnerableLabServer({ host: "127.0.0.1", port: 0 });
  const hardened = await startHardenedLabServer({
    host: "127.0.0.1",
    port: 0,
    rateLimitMax: 25,
    allowTestExpiry: true,
  });

  try {
    const f01 = await probeSqlInjection(vuln.url, hardened.url);
    const [f02, f03] = await probeAuthAndPasswords(vuln.url, hardened.url);
    const f04 = await probeStoredXss(vuln.url, hardened.url);
    const f05 = await probePathTraversal(vuln.url, hardened.url);
    const f08 = await probeSecretLeak(vuln.url, hardened.url);
    const f09 = await probeSessionExpiry(vuln.url, hardened.url);
    const f10 = await probeInvalidInput(vuln.url, hardened.url);
    const f11 = await probeIdor(vuln.url, hardened.url);
    const { finding: f06, loadTest } = await probeRateLimitAndBodyDoS(vuln.url, hardened.url);
    const { finding: f07, siemEventsCount } = await probeSiemMonitoring(vuln.url, hardened.url);

    const chainPublish = options.includeChainPublish ? await runChainPublishSuite() : null;
    const revision = describeRevision(resolve(import.meta.dirname, ".."));

    const report = {
      executedAt: new Date().toISOString(),
      revision,
      publishScope: PUBLISH_SCOPE,
      mode: options.includeChainPublish
        ? "local_ephemeral_127.0.0.1_plus_chain"
        : "local_ephemeral_127.0.0.1_without_evm",
      targetSystem: "Portal do Atualizador Glina, processos locais",
      findings: [f01, f02, f03, f04, f05, f06, f07, f08, f09, f10, f11],
      loadTest,
      siemEventsCapturedOnHardened: siemEventsCount,
      chainPublish,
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
  const report = await runLabSuite({ writeReports: true, includeChainPublish: true });
  const allExploited = report.findings.every((f) => f.vulnerableResult.exploited);
  const allMitigated = report.findings.every((f) => f.hardenedResult.blocked);
  const chainOk = report.chainPublish?.ok === true && report.chainPublish.nodeStopped === true;
  console.log(
    JSON.stringify(
      {
        allExploited,
        allMitigated,
        loadHealthy: report.loadTest.serviceHealthyUnderLoad,
        siemEvents: report.siemEventsCapturedOnHardened,
        chainOk,
        chainCases: report.chainPublish?.cases?.map((item) => ({
          id: item.id,
          pass: item.pass,
          httpStatus: item.httpStatus,
        })),
      },
      null,
      2,
    ),
  );
  if (!allExploited || !allMitigated || !report.loadTest.serviceHealthyUnderLoad || !chainOk) {
    process.exit(1);
  }
}
