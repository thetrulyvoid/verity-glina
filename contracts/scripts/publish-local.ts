import { commitRegistry, SnapshotConflict } from "@verity/api/publisher";
import { openDatabase } from "@verity/api/db";
import { readRegistryPayload } from "@verity/shared";
import { network } from "hardhat";
import { readFileSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { getAddress, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";

const EXAMPLE_SIGNER_KEY =
  "0x0000000000000000000000000000000000000000000000000000000000000001" as const;

const repoRoot = resolve(import.meta.dirname, "../..");
const apiDir = resolve(repoRoot, "apps/api");

const requestedFlag = process.argv.indexOf("--network");
const requestedNetwork = requestedFlag === -1 ? undefined : process.argv[requestedFlag + 1];
if (requestedNetwork && requestedNetwork !== "hardhatMainnet") {
  console.error(
    "Este script só publica na rede simulada do Hardhat. A Sepolia entra quando houver URL e chave de teste no .env.",
  );
  process.exit(1);
}

const signerKey = readSignerKey();
const connection = await network.create("hardhatMainnet");
if (connection.networkConfig.type !== "edr-simulated") {
  console.error(
    "Este script só publica na rede simulada do Hardhat. A Sepolia entra quando houver URL e chave de teste no .env.",
  );
  await connection.close();
  process.exit(1);
}

let db: ReturnType<typeof openDatabase> | undefined;
let exitCode = 0;
try {
  db = openDatabase(databasePath());
  const { viem } = connection;
  const wallets = await viem.getWalletClients();
  const publisher = wallets[0];
  if (!publisher) {
    throw new Error("nenhuma conta de publicação na rede simulada");
  }

  const payload = readRegistryPayload(JSON.parse(readFileSync(registryPath(), "utf8")));
  const signerAddress = getAddress(payload.signer);
  const exampleSigner = getAddress(privateKeyToAccount(EXAMPLE_SIGNER_KEY).address);
  if (getAddress(privateKeyToAccount(signerKey).address) === exampleSigner) {
    console.log("Assinando com a chave fictícia 0x0000…0001. Ela não é uma carteira de verdade.");
  }

  const registry = await viem.deployContract("RegistroOficial", [publisher.account.address]);
  const signerRole = await registry.read.SIGNER_ROLE();
  const alreadySigner = await registry.read.hasRole([signerRole, signerAddress]);
  if (!alreadySigner) {
    await registry.write.grantRole([signerRole, signerAddress]);
  }

  const committed = await commitRegistry({
    payload,
    privateKey: signerKey,
    db,
    chain: {
      async publish(input) {
        await registry.write.publish([
          input.version,
          input.registryHash,
          input.validUntil,
          input.signer,
        ]);
      },
    },
  });

  const stored =
    committed.storage === "already_stored"
      ? "Hash publicado de novo. A versão já estava no banco com o mesmo hash."
      : "Hash publicado e versão gravada no banco.";
  console.log("Rede simulada do Hardhat. O contrato existe só enquanto este processo está aberto.");
  console.log(`Contrato: ${registry.address}`);
  console.log(`Versão: ${committed.version}`);
  console.log(`Hash: ${committed.registryHash}`);
  console.log(`Assinante: ${committed.signer}`);
  console.log(`Banco: ${db.name}`);
  console.log(stored);
} catch (error) {
  exitCode = 1;
  if (error instanceof SnapshotConflict) {
    console.error(
      `A versão ${error.version} já está no banco com outro hash. Use uma versão nova. Nada foi publicado.`,
    );
  } else if (error instanceof Error && error.message === "signer_key_mismatch") {
    console.error("A chave não corresponde ao campo signer da lista. Nada foi publicado.");
  } else if (error instanceof Error && error.name === "ZodError") {
    console.error("O arquivo do registro não segue o protocolo. Nada foi publicado.");
  } else {
    console.error(publicError(error, signerKey));
  }
} finally {
  db?.close();
  await connection.close();
}

if (exitCode !== 0) {
  process.exit(exitCode);
}

function readSignerKey(): Hex {
  const configured = process.env.SIGNER_PRIVATE_KEY?.trim();
  if (!configured) {
    return EXAMPLE_SIGNER_KEY;
  }
  if (!isSignerKey(configured)) {
    console.error("SIGNER_PRIVATE_KEY precisa ter 32 bytes em hexadecimal.");
    process.exit(1);
  }
  return configured;
}

function isSignerKey(value: string): value is Hex {
  return /^0x[0-9a-fA-F]{64}$/.test(value);
}

function databasePath(): string {
  const configured = process.env.DATABASE_PATH?.trim();
  if (!configured) {
    return resolve(apiDir, "data", "verity.db");
  }
  return isAbsolute(configured) ? configured : resolve(apiDir, configured);
}

function registryPath(): string {
  const configured = process.env.REGISTRY_FILE?.trim();
  if (!configured) {
    return resolve(apiDir, "data", "sample-registry.json");
  }
  return isAbsolute(configured) ? configured : resolve(repoRoot, configured);
}

function publicError(error: unknown, secret: string): string {
  const message = error instanceof Error ? error.message : "falha ao publicar";
  const body = secret.startsWith("0x") ? secret.slice(2) : secret;
  return message.replaceAll(secret, "[redacted]").replaceAll(body, "[redacted]");
}
