import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { getAddress } from "viem";
import { z } from "zod";
import {
  benchmarkCaseSchema,
  hashRegistry,
  recoverRegistrySigner,
  runAntiPhishingBenchmark,
  signedRegistrySchema,
  verifyRegistryEip712,
} from "../packages/shared/dist/index.js";

const ROOT = resolve(import.meta.dirname, "..");

function writeSummary(markdown) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (summaryPath) {
    appendFileSync(summaryPath, `${markdown}\n`, "utf8");
  }
  console.log(markdown);
}

async function isRegistrySignatureValid(registry) {
  try {
    const recovered = await recoverRegistrySigner(registry);
    if (getAddress(recovered) === getAddress(registry.signer)) {
      return true;
    }
  } catch {
    // fallback EIP-712
  }
  const eip712 = await verifyRegistryEip712(registry);
  return eip712.valid;
}

async function runRegistryGate() {
  const regPath = resolve(ROOT, "apps/api/data/sample-registry.json");
  const raw = JSON.parse(readFileSync(regPath, "utf8"));
  const registry = signedRegistrySchema.parse(raw);
  const valid = await isRegistrySignatureValid(registry);
  const canonicalHash = hashRegistry(registry);

  if (!valid) {
    throw new Error("Cryptographic signature check failed for sample-registry.json");
  }

  writeSummary(
    [
      "### 🔐 Registro Oficial Assinado Gate",
      `- **Versão:** \`${registry.version}\``,
      `- **Assinante:** \`${registry.signer}\``,
      `- **Assinatura Criptográfica:** Válida ✅`,
      `- **Hash canônico (\`keccak256\`):** \`${canonicalHash}\``,
      `- **Entradas ativas/revogadas:** ${registry.entries.length}`,
      "",
    ].join("\n"),
  );
  return registry;
}

async function runBenchmarkGate(registryArg) {
  const registry =
    registryArg ??
    signedRegistrySchema.parse(
      JSON.parse(readFileSync(resolve(ROOT, "apps/api/data/sample-registry.json"), "utf8")),
    );
  const sigValid = await isRegistrySignatureValid(registry);
  const datasetPath = resolve(ROOT, "docs/mensagens-sinteticas.json");
  const cases = z.array(benchmarkCaseSchema).parse(JSON.parse(readFileSync(datasetPath, "utf8")));
  const report = runAntiPhishingBenchmark(cases, registry, new Date("2026-06-01T00:00:00.000Z"), {
    signatureValid: sigValid,
  });

  writeSummary(
    [
      "### 🎯 Benchmark Anti-Phishing Gate (40 casos sintéticos)",
      "",
      "| Métrica | Valor | Meta / Gate | Status |",
      "| --- | --- | --- | --- |",
      `| Taxa de Falsos Positivos (FPR) | ${(report.falsePositiveRate * 100).toFixed(1)}% | ≤ 5.0% | ${report.falsePositiveRate <= 0.05 ? "✅" : "❌"} |`,
      `| Recall (Detecção de Golpes) | ${(report.recall * 100).toFixed(1)}% | ≥ 90.0% | ${report.recall >= 0.9 ? "✅" : "❌"} |`,
      `| Precisão / F1-Score | ${(report.precision * 100).toFixed(1)}% / ${(report.f1Score * 100).toFixed(1)}% | — | — |`,
      `| Matriz (VP / VN / FP / FN) | ${report.truePositives} / ${report.trueNegatives} / ${report.falsePositives} / ${report.falseNegatives} | Gate geral | ${report.passesGate ? "✅ APROVADO" : "❌ REPROVADO"} |`,
      "",
    ].join("\n"),
  );

  if (!report.passesGate) {
    throw new Error(
      `Benchmark gate failed: FPR=${report.falsePositiveRate}, Recall=${report.recall}`,
    );
  }
}

function runInvariantsGate() {
  const pkgPaths = [
    "package.json",
    "apps/api/package.json",
    "apps/site/package.json",
    "packages/shared/package.json",
    "contracts/package.json",
    "lab/package.json",
  ];

  const unpinned = [];
  for (const rel of pkgPaths) {
    const pkg = JSON.parse(readFileSync(resolve(ROOT, rel), "utf8"));
    for (const section of ["dependencies", "devDependencies"]) {
      const deps = pkg[section] ?? {};
      for (const [name, version] of Object.entries(deps)) {
        if (typeof version === "string" && (/^[\^~]/.test(version) || version === "*")) {
          unpinned.push(`${rel}:${name}=${version}`);
        }
      }
    }
  }
  if (unpinned.length > 0) {
    throw new Error(`Unpinned npm dependencies found: ${unpinned.join(", ")}`);
  }

  const protectedFiles = [
    "apps/api/src/app.ts",
    "apps/api/src/db.ts",
    "apps/api/src/registry/registry.service.ts",
    "apps/api/src/admin/admin.guard.ts",
  ];
  for (const rel of protectedFiles) {
    const content = readFileSync(resolve(ROOT, rel), "utf8");
    if (content.includes("FAKE_LAB_ONLY") || content.includes("vulnerable_training_only")) {
      throw new Error(`Vulnerable lab marker leaked into protected file: ${rel}`);
    }
  }

  const loadScript = readFileSync(resolve(ROOT, "lab/load.mjs"), "utf8");
  if (!loadScript.includes("127.0.0.1") || !loadScript.includes("localhost")) {
    throw new Error("lab/load.mjs is missing strict localhost host guard");
  }

  writeSummary(
    [
      "### 🛡️ Security & Engineering Invariants Gate",
      "- Dependências npm exatas (sem `^`, `~` ou `*`): ✅",
      "- Isolamento do laboratório (`apps/api` livre de código vulnerável): ✅",
      "- Trava `localhost`/`127.0.0.1` no teste de carga (`lab/load.mjs`): ✅",
      "",
    ].join("\n"),
  );
}

function runLabSummary() {
  const reportPath = resolve(ROOT, "apps/api/data/lab-report.json");
  if (!existsSync(reportPath)) {
    throw new Error("Missing apps/api/data/lab-report.json. Run lab:verify first.");
  }
  const report = JSON.parse(readFileSync(reportPath, "utf8"));
  const rows = report.findings.map(
    (f) =>
      `| ${f.id} | ${f.severity} | ${f.title} | ${f.vulnerableResult.exploited ? "Explorado ❌" : "—"} | ${f.hardenedResult.blocked ? "Bloqueado ✅" : "Falhou ❌"} |`,
  );

  writeSummary(
    [
      "### ⚔️ Arena Red Team vs Blue Team + Teste DDoS (CI)",
      "",
      "| ID | Gravidade | Falha | Alvo Vulnerável | Alvo Blindado |",
      "| --- | --- | --- | --- | --- |",
      ...rows,
      "",
      `- **Sobrecarga (\`autocannon\`):** ${report.loadTest.totalRequests} req (${report.loadTest.requestsPerSecAvg} req/s), **${report.loadTest.status4xxRateLimited} bloqueios HTTP 429**, **${report.loadTest.errors} erros**, **${report.siemEventsCapturedOnHardened} eventos no Mini-SIEM**.`,
      "",
    ].join("\n"),
  );
}

const cmd = process.argv[2] ?? "all";
if (cmd === "registry") {
  await runRegistryGate();
} else if (cmd === "benchmark") {
  await runBenchmarkGate();
} else if (cmd === "invariants") {
  runInvariantsGate();
} else if (cmd === "lab-summary") {
  runLabSummary();
} else if (cmd === "all") {
  const reg = await runRegistryGate();
  await runBenchmarkGate(reg);
  runInvariantsGate();
} else {
  console.error(`Unknown gate command: ${cmd}`);
  process.exit(1);
}
