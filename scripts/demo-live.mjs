import { spawn } from "node:child_process";
import { resolve } from "node:path";

const ROOT = resolve(import.meta.dirname, "..");
const SMOKE_ONLY = process.env.SMOKE_ONLY === "1";
const DEMO_ADMIN_TOKEN = "glina-demo-admin-2026";
const DEMO_OPERATOR_USER = "operador.glina";
const DEMO_OPERATOR_PASS = "glina-demo-operador-2026";
const children = [];

function spawnManaged(cmd, args, cwd, extraEnv = {}) {
  const child = spawn(cmd, args, {
    cwd,
    env: { ...process.env, ...extraEnv },
    stdio: SMOKE_ONLY ? "pipe" : "inherit",
    detached: true,
  });
  children.push(child);
  return child;
}

function runCommand(cmd, args, cwd) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(cmd, args, { cwd, env: process.env, stdio: "inherit" });
    child.on("exit", (code) => {
      if (code === 0) resolvePromise();
      else rejectPromise(new Error(`${cmd} ${args.join(" ")} exited with ${code}`));
    });
  });
}

async function waitForHttp(url, body, timeoutMs = 25_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(
        url,
        body
          ? {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify(body),
            }
          : undefined,
      );
      if (res.ok) return res;
    } catch {
      // retry until ready
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error(`Timeout waiting for ${url}`);
}

function cleanup() {
  for (const child of children) {
    if (child.pid) {
      try {
        process.kill(-child.pid, "SIGTERM");
      } catch {
        // already exited
      }
    }
  }
}

process.on("SIGINT", () => {
  cleanup();
  process.exit(0);
});
process.on("SIGTERM", () => {
  cleanup();
  process.exit(0);
});

try {
  console.log("1/5 Compilando workspaces...");
  await runCommand("npm", ["run", "build"], ROOT);

  console.log("2/5 Subindo nó EVM local Hardhat em 127.0.0.1:8545...");
  spawnManaged("npm", ["run", "node:local", "-w", "@verity/contracts"], ROOT);
  await waitForHttp("http://127.0.0.1:8545", {
    jsonrpc: "2.0",
    id: 1,
    method: "eth_chainId",
    params: [],
  });
  await new Promise((r) => setTimeout(r, 500));

  console.log("3/5 Implantando RegistroOficial + mocks e publicando v1 on-chain...");
  await runCommand("npm", ["run", "bootstrap:local", "-w", "@verity/contracts"], ROOT);

  console.log("4/5 Iniciando API NestJS (127.0.0.1:3000) e Site Astro (127.0.0.1:4321)...");
  spawnManaged("node", ["dist/index.js"], resolve(ROOT, "apps/api"), {
    API_HOST: "127.0.0.1",
    API_PORT: "3000",
    DATABASE_PATH: ":memory:",
    CHAIN_RPC_URL: "http://127.0.0.1:8545",
    ADMIN_TOKEN: DEMO_ADMIN_TOKEN,
    ADMIN_OPERATOR_USER: DEMO_OPERATOR_USER,
    ADMIN_OPERATOR_PASSWORD: DEMO_OPERATOR_PASS,
  });
  await waitForHttp("http://127.0.0.1:3000/health");

  spawnManaged(
    "npm",
    ["run", "preview", "-w", "@verity/site", "--", "--host", "127.0.0.1", "--port", "4321"],
    ROOT,
  );
  await waitForHttp("http://127.0.0.1:4321/");

  console.log("5/5 Executando Smoke Test ao vivo (EVM + NestJS + Astro)...");
  const regStatus = await (await fetch("http://127.0.0.1:3000/registry/status")).json();
  const verifyRes = await (
    await fetch("http://127.0.0.1:3000/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ kind: "domain", value: "glina.example" }),
    })
  ).json();

  const loginRes = await fetch("http://127.0.0.1:3000/admin/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: DEMO_OPERATOR_USER, password: DEMO_OPERATOR_PASS }),
  });
  const loginBody = await loginRes.json();
  if (!loginRes.ok || loginBody.role !== "PUBLISHER_ROLE") {
    throw new Error(`Operator login failed: ${JSON.stringify(loginBody)}`);
  }

  const auditRes = await fetch("http://127.0.0.1:3000/admin/audit", {
    headers: { authorization: `Bearer ${loginBody.token}` },
  });
  if (!auditRes.ok) {
    throw new Error(`Audit endpoint failed with HTTP ${auditRes.status}`);
  }

  if (
    regStatus.onChainProof?.source !== "onchain" ||
    regStatus.onChainProof?.hashMatchesOnChain !== true
  ) {
    throw new Error(`On-chain proof mismatch: ${JSON.stringify(regStatus.onChainProof)}`);
  }
  if (verifyRes.status !== "recognized") {
    throw new Error(`Expected recognized for glina.example, got ${verifyRes.status}`);
  }

  console.log(
    JSON.stringify(
      {
        smokeOk: true,
        onChainSource: regStatus.onChainProof.source,
        contractAddress: regStatus.onChainProof.contractAddress,
        hashMatchesOnChain: regStatus.onChainProof.hashMatchesOnChain,
        verifyStatus: verifyRes.status,
        operatorLoginRole: loginBody.role,
      },
      null,
      2,
    ),
  );

  if (SMOKE_ONLY) {
    cleanup();
    process.exit(0);
  }

  console.log("\n=== VERITY GLINA MODO APRESENTAÇÃO PRONTO ===");
  console.log("Site Astro:  http://127.0.0.1:4321");
  console.log("API NestJS:  http://127.0.0.1:3000 (Swagger: /docs)");
  console.log("EVM Local:   http://127.0.0.1:8545");
  console.log(`Admin Token (apenas demo local): ${DEMO_ADMIN_TOKEN}`);
  console.log(`Operador Argon2id (apenas demo local): ${DEMO_OPERATOR_USER} / ${DEMO_OPERATOR_PASS}`);
  console.log("Pressione Ctrl+C para encerrar todos os serviços.\n");

  await new Promise(() => {});
} catch (err) {
  console.error("Erro no modo apresentação:", err);
  cleanup();
  process.exit(1);
}
