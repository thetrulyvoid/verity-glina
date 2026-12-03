import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  createPublicClient,
  createWalletClient,
  defineChain,
  getAddress,
  http,
  isAddress,
  keccak256,
  toBytes,
} from "viem";

const ROOT = resolve(import.meta.dirname, "..");
const ARTIFACT_PATH = resolve(
  ROOT,
  "contracts/artifacts/contracts/RegistroOficial.sol/RegistroOficial.json",
);
const HARDHAT_BIN = resolve(ROOT, "node_modules/.bin/hardhat");
const ZERO_ADDRESS = `0x${"0".repeat(40)}`;
const ZERO_HASH = `0x${"0".repeat(64)}`;
const UINT64_MAX = 18446744073709551615n;

export function assertLabHost(host) {
  if (host !== "127.0.0.1" && host !== "localhost") {
    throw new Error("lab_host_rejected");
  }
}

export function assertLocalRpc(rpcUrl) {
  let url;
  try {
    url = new URL(rpcUrl);
  } catch {
    throw new Error("rpc_url_invalid");
  }
  if (url.protocol !== "http:" || (url.hostname !== "127.0.0.1" && url.hostname !== "localhost")) {
    throw new Error("rpc_host_rejected");
  }
}

function localChain(rpcUrl) {
  return defineChain({
    id: 31337,
    name: "verity-local",
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  });
}

function clients(rpcUrl) {
  assertLocalRpc(rpcUrl);
  const chain = localChain(rpcUrl);
  const transport = http(rpcUrl, { timeout: 2_000, retryCount: 0 });
  return {
    chain,
    publicClient: createPublicClient({ chain, transport }),
    walletClient: createWalletClient({ chain, transport }),
  };
}

function loadArtifact() {
  if (!existsSync(ARTIFACT_PATH)) {
    execFileSync(HARDHAT_BIN, ["compile"], {
      cwd: resolve(ROOT, "contracts"),
      stdio: "inherit",
    });
  }
  const artifact = JSON.parse(readFileSync(ARTIFACT_PATH, "utf8"));
  const bytecode =
    typeof artifact.bytecode === "string" ? artifact.bytecode : artifact.bytecode?.object;
  if (!bytecode || !artifact.abi) {
    throw new Error("artifact_bytecode_missing");
  }
  return { abi: artifact.abi, bytecode };
}

function asRecord(value) {
  if (Array.isArray(value)) {
    return {
      version: value[0],
      registryHash: value[1],
      validUntil: value[2],
      signer: value[3],
      exists: value[4],
      revoked: value[5],
    };
  }
  return value;
}

export function validatePublishInput(input) {
  let version;
  let validUntil;
  try {
    version = BigInt(input?.version);
    validUntil = BigInt(input?.validUntil);
  } catch {
    return { error: "invalid_version" };
  }
  if (version <= 0n || version > UINT64_MAX) return { error: "invalid_version" };
  if (validUntil <= 0n || validUntil > UINT64_MAX) return { error: "invalid_validity" };
  const hash = String(input?.hash ?? "");
  if (!/^0x[0-9a-fA-F]{64}$/.test(hash) || hash.toLowerCase() === ZERO_HASH) {
    return { error: "invalid_hash" };
  }
  const signerRaw = String(input?.signer ?? "");
  if (!isAddress(signerRaw) || signerRaw.toLowerCase() === ZERO_ADDRESS) {
    return { error: "invalid_signer" };
  }
  return {
    version,
    validUntil,
    hash,
    signer: getAddress(signerRaw),
  };
}

export async function readLatest(chain) {
  assertLocalRpc(chain.rpcUrl);
  const { abi } = loadArtifact();
  const { publicClient } = clients(chain.rpcUrl);
  const record = asRecord(
    await publicClient.readContract({
      address: chain.contractAddress,
      abi,
      functionName: "latest",
    }),
  );
  return {
    version: Number(record.version),
    registryHash: record.registryHash,
    exists: Boolean(record.exists),
    signer: record.signer,
    validUntil: Number(record.validUntil),
  };
}

export async function deployLocalRegistry(rpcUrl) {
  assertLocalRpc(rpcUrl);
  const { abi, bytecode } = loadArtifact();
  const { chain, publicClient, walletClient } = clients(rpcUrl);
  const chainId = await publicClient.getChainId();
  if (chainId !== 31337) throw new Error("chain_id_rejected");
  const accounts = await walletClient.getAddresses();
  const admin = accounts[0];
  const other = accounts[1];
  if (!admin || !other) throw new Error("local_accounts_missing");

  const deployHash = await walletClient.deployContract({
    abi,
    bytecode,
    account: admin,
    args: [getAddress(admin)],
    chain,
  });
  const receipt = await publicClient.waitForTransactionReceipt({ hash: deployHash });
  if (receipt.status !== "success" || !receipt.contractAddress) {
    throw new Error("deploy_failed");
  }

  const contractAddress = getAddress(receipt.contractAddress);
  const publisherRole = keccak256(toBytes("PUBLISHER_ROLE"));
  const signerRole = keccak256(toBytes("SIGNER_ROLE"));
  const [isPublisher, isSigner] = await Promise.all([
    publicClient.readContract({
      address: contractAddress,
      abi,
      functionName: "hasRole",
      args: [publisherRole, getAddress(admin)],
    }),
    publicClient.readContract({
      address: contractAddress,
      abi,
      functionName: "hasRole",
      args: [signerRole, getAddress(admin)],
    }),
  ]);
  if (!isPublisher || !isSigner) throw new Error("roles_missing");

  return {
    rpcUrl,
    contractAddress,
    publisherAccount: getAddress(admin),
    signerAccount: getAddress(admin),
    unsignedAccount: getAddress(other),
    chainId,
  };
}

function failureFromMessage(message) {
  if (
    /SignerNotAllowed|AccessControlUnauthorizedAccount|InvalidVersion|InvalidHash|InvalidValidity|VersionAlreadyPublished|revert/i.test(
      message,
    )
  ) {
    return { published: false, httpStatus: 502, error: "transaction_failed" };
  }
  return { published: false, httpStatus: 503, error: "rpc_error" };
}

export async function publishToRegistry(chain, input, options = {}) {
  if (!chain?.rpcUrl || !chain.contractAddress || !chain.publisherAccount) {
    return { published: false, httpStatus: 503, error: "chain_unavailable" };
  }
  try {
    assertLocalRpc(chain.rpcUrl);
  } catch {
    return { published: false, httpStatus: 503, error: "rpc_host_rejected" };
  }

  const validated = validatePublishInput(input);
  if (validated.error) {
    return { published: false, httpStatus: 400, error: validated.error };
  }

  try {
    const { abi } = loadArtifact();
    const { chain: chainDef, publicClient, walletClient } = clients(chain.rpcUrl);
    const chainId = await publicClient.getChainId();
    if (chainId !== 31337) {
      return { published: false, httpStatus: 503, error: "rpc_error" };
    }

    if (options.enforcePublisherRole) {
      const publisherRole = keccak256(toBytes("PUBLISHER_ROLE"));
      const allowed = await publicClient.readContract({
        address: chain.contractAddress,
        abi,
        functionName: "hasRole",
        args: [publisherRole, chain.publisherAccount],
      });
      if (!allowed) {
        return { published: false, httpStatus: 403, error: "publisher_role_missing" };
      }
    }

    const current = asRecord(
      await publicClient.readContract({
        address: chain.contractAddress,
        abi,
        functionName: "get",
        args: [validated.version],
      }),
    );
    if (current.exists) {
      return { published: false, httpStatus: 409, error: "version_already_published" };
    }

    const transactionHash = await walletClient.writeContract({
      address: chain.contractAddress,
      abi,
      account: chain.publisherAccount,
      chain: chainDef,
      functionName: "publish",
      args: [validated.version, validated.hash, validated.validUntil, validated.signer],
    });
    const receipt = await publicClient.waitForTransactionReceipt({ hash: transactionHash });
    if (receipt.status !== "success") {
      return {
        published: false,
        httpStatus: 502,
        error: "transaction_failed",
        transactionHash,
      };
    }
    return {
      published: true,
      httpStatus: 200,
      version: Number(validated.version),
      registryHash: validated.hash,
      validUntil: validated.validUntil.toString(),
      signer: validated.signer,
      transactionHash,
      blockNumber: Number(receipt.blockNumber),
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return failureFromMessage(message);
  }
}
