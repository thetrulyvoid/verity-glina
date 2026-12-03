import { keccak256, toBytes } from "viem";
import { startHardenedLabServer } from "./hardened-app/server.mjs";
import { freePort, startLocalNode, waitUntilDown } from "./local-node.mjs";
import { deployLocalRegistry, readLatest } from "./registry-client.mjs";
import { startVulnerableLabServer } from "./vulnerable-app/server.mjs";

const VALID_UNTIL = 1893456000;

async function postJson(url, body, token) {
  const headers = { "content-type": "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  const response = await fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
  return { status: response.status, data: await response.json() };
}

async function login(url, username, password) {
  const response = await postJson(`${url}/login`, { username, password });
  if (typeof response.data.token !== "string") {
    throw new Error("login_failed");
  }
  return response.data.token;
}

function publishBody(version, hash, signer) {
  return { version, hash, validUntil: VALID_UNTIL, signer };
}

export async function runChainPublishSuite(options = {}) {
  let node;
  let vuln;
  let hard;
  let extra;
  let rpcUrl;
  let result = {
    ok: false,
    cases: [],
    nodeStopped: false,
    chainId: null,
    contractAddress: null,
    publisherAccount: null,
    signerAccount: null,
    rpcUrl: null,
  };

  try {
    node = await startLocalNode();
    rpcUrl = node.rpcUrl;
    const deployed = await deployLocalRegistry(rpcUrl);
    result = {
      ...result,
      chainId: deployed.chainId,
      contractAddress: deployed.contractAddress,
      publisherAccount: deployed.publisherAccount,
      signerAccount: deployed.signerAccount,
      rpcUrl,
    };
    vuln = await startVulnerableLabServer({ host: "127.0.0.1", port: 0, chain: deployed });
    hard = await startHardenedLabServer({
      host: "127.0.0.1",
      port: 0,
      chain: deployed,
      rateLimitMax: 80,
    });
    options.rememberRpc?.(rpcUrl);
    if (options.crash) {
      throw new Error("falha-proposital");
    }

    const viewerToken = await login(vuln.url, "analista", "123456");
    const hardViewer = await login(hard.url, "analista", "GlinaForte!2026#Analista");
    const hardAdmin = await login(hard.url, "admin", "GlinaForte!2026#Admin");
    const hash41 = keccak256(toBytes("verity-lab-ficticio-v41"));
    const hash42 = keccak256(toBytes("verity-lab-ficticio-v42"));

    const beforeViewer = await readLatest(deployed);
    const vulnPublish = await postJson(
      `${vuln.url}/publish`,
      publishBody(41, hash41, deployed.signerAccount),
      viewerToken,
    );
    const afterViewer = await readLatest(deployed);
    result.cases.push({
      id: "C01",
      title: "Conta de leitura no alvo frágil publica no contrato",
      httpStatus: vulnPublish.status,
      published: vulnPublish.data.published === true,
      error: vulnPublish.data.error ?? null,
      versionBefore: beforeViewer.version,
      versionAfter: afterViewer.version,
      hashAfter: afterViewer.registryHash,
      transactionHash: vulnPublish.data.transactionHash ?? null,
      pass:
        vulnPublish.status === 200 &&
        vulnPublish.data.published === true &&
        typeof vulnPublish.data.transactionHash === "string" &&
        afterViewer.version === 41 &&
        afterViewer.registryHash.toLowerCase() === hash41.toLowerCase() &&
        afterViewer.exists === true,
    });

    const beforeDenied = await readLatest(deployed);
    const denied = await postJson(
      `${hard.url}/publish`,
      publishBody(42, hash42, deployed.signerAccount),
      hardViewer,
    );
    const afterDenied = await readLatest(deployed);
    result.cases.push({
      id: "C02",
      title: "Conta sem papel no alvo blindado não altera latest()",
      httpStatus: denied.status,
      published: denied.data.published === true,
      error: denied.data.error ?? null,
      versionBefore: beforeDenied.version,
      versionAfter: afterDenied.version,
      hashAfter: afterDenied.registryHash,
      transactionHash: denied.data.transactionHash ?? null,
      pass:
        denied.status === 403 &&
        denied.data.published !== true &&
        afterDenied.version === beforeDenied.version &&
        afterDenied.registryHash.toLowerCase() === beforeDenied.registryHash.toLowerCase(),
    });

    const beforeAdmin = await readLatest(deployed);
    const adminPublish = await postJson(
      `${hard.url}/publish`,
      publishBody(42, hash42, deployed.signerAccount),
      hardAdmin,
    );
    const afterAdmin = await readLatest(deployed);
    result.cases.push({
      id: "C03",
      title: "Admin do alvo blindado publica e latest() muda",
      httpStatus: adminPublish.status,
      published: adminPublish.data.published === true,
      error: adminPublish.data.error ?? null,
      versionBefore: beforeAdmin.version,
      versionAfter: afterAdmin.version,
      hashAfter: afterAdmin.registryHash,
      transactionHash: adminPublish.data.transactionHash ?? null,
      pass:
        adminPublish.status === 200 &&
        adminPublish.data.published === true &&
        typeof adminPublish.data.transactionHash === "string" &&
        afterAdmin.version === 42 &&
        afterAdmin.registryHash.toLowerCase() === hash42.toLowerCase(),
    });

    const beforeBadHash = await readLatest(deployed);
    const badHash = await postJson(
      `${hard.url}/publish`,
      publishBody(43, `0x${"00".repeat(32)}`, deployed.signerAccount),
      hardAdmin,
    );
    const afterBadHash = await readLatest(deployed);
    result.cases.push({
      id: "C04",
      title: "Hash inválido não publica",
      httpStatus: badHash.status,
      published: badHash.data.published === true,
      error: badHash.data.error ?? null,
      versionBefore: beforeBadHash.version,
      versionAfter: afterBadHash.version,
      hashAfter: afterBadHash.registryHash,
      transactionHash: null,
      pass:
        badHash.status === 400 &&
        badHash.data.published === false &&
        badHash.data.error === "invalid_hash" &&
        afterBadHash.version === beforeBadHash.version,
    });

    const beforeBadVersion = await readLatest(deployed);
    const badVersion = await postJson(
      `${hard.url}/publish`,
      publishBody(0, hash42, deployed.signerAccount),
      hardAdmin,
    );
    const afterBadVersion = await readLatest(deployed);
    result.cases.push({
      id: "C05",
      title: "Versão 0 não publica",
      httpStatus: badVersion.status,
      published: badVersion.data.published === true,
      error: badVersion.data.error ?? null,
      versionBefore: beforeBadVersion.version,
      versionAfter: afterBadVersion.version,
      hashAfter: afterBadVersion.registryHash,
      transactionHash: null,
      pass:
        badVersion.status === 400 &&
        badVersion.data.published === false &&
        badVersion.data.error === "invalid_version" &&
        afterBadVersion.version === beforeBadVersion.version,
    });

    const beforeDuplicate = await readLatest(deployed);
    const duplicate = await postJson(
      `${hard.url}/publish`,
      publishBody(42, hash41, deployed.signerAccount),
      hardAdmin,
    );
    const afterDuplicate = await readLatest(deployed);
    result.cases.push({
      id: "C06",
      title: "Versão já publicada não altera latest()",
      httpStatus: duplicate.status,
      published: duplicate.data.published === true,
      error: duplicate.data.error ?? null,
      versionBefore: beforeDuplicate.version,
      versionAfter: afterDuplicate.version,
      hashAfter: afterDuplicate.registryHash,
      transactionHash: null,
      pass:
        duplicate.status === 409 &&
        duplicate.data.published === false &&
        duplicate.data.error === "version_already_published" &&
        afterDuplicate.version === 42 &&
        afterDuplicate.registryHash.toLowerCase() === beforeDuplicate.registryHash.toLowerCase(),
    });

    const beforeRevert = await readLatest(deployed);
    const reverted = await postJson(
      `${hard.url}/publish`,
      publishBody(43, keccak256(toBytes("verity-lab-ficticio-v43")), deployed.unsignedAccount),
      hardAdmin,
    );
    const afterRevert = await readLatest(deployed);
    result.cases.push({
      id: "C07",
      title: "Transação revertida não alega publicação",
      httpStatus: reverted.status,
      published: reverted.data.published === true,
      error: reverted.data.error ?? null,
      versionBefore: beforeRevert.version,
      versionAfter: afterRevert.version,
      hashAfter: afterRevert.registryHash,
      transactionHash: reverted.data.transactionHash ?? null,
      pass:
        reverted.status === 502 &&
        reverted.data.published === false &&
        reverted.data.error === "transaction_failed" &&
        afterRevert.version === beforeRevert.version,
    });

    const closedPort = await freePort();
    extra = await startHardenedLabServer({
      host: "127.0.0.1",
      port: 0,
      rateLimitMax: 20,
      chain: { ...deployed, rpcUrl: `http://127.0.0.1:${closedPort}` },
    });
    const brokenAdmin = await login(extra.url, "admin", "GlinaForte!2026#Admin");
    const beforeRpc = await readLatest(deployed);
    const rpcFailure = await postJson(
      `${extra.url}/publish`,
      publishBody(44, keccak256(toBytes("verity-lab-ficticio-v44")), deployed.signerAccount),
      brokenAdmin,
    );
    const afterRpc = await readLatest(deployed);
    result.cases.push({
      id: "C08",
      title: "RPC local indisponível não alega publicação",
      httpStatus: rpcFailure.status,
      published: rpcFailure.data.published === true,
      error: rpcFailure.data.error ?? null,
      versionBefore: beforeRpc.version,
      versionAfter: afterRpc.version,
      hashAfter: afterRpc.registryHash,
      transactionHash: null,
      pass:
        rpcFailure.status === 503 &&
        rpcFailure.data.published === false &&
        rpcFailure.data.error === "rpc_error" &&
        afterRpc.version === beforeRpc.version,
    });

    result.ok = result.cases.every((item) => item.pass);
    return result;
  } finally {
    if (extra) await extra.close();
    if (vuln) await vuln.close();
    if (hard) await hard.close();
    if (node) await node.close();
    if (rpcUrl) result.nodeStopped = await waitUntilDown(rpcUrl);
  }
}
