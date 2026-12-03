import { getAddress, verifyTypedData, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { hashRegistry } from "./canonical.js";
import type {
  SignedCommunique,
  SignedRegistry,
  SignedSessionHandshake,
} from "./registry.js";

/**
 * Chave placeholder fictícia do .env.example (0x0000...0001).
 * Usada exclusivamente para cenários fictícios locais e testes automatizados.
 * NUNCA use em produção nem com fundos reais.
 */
export const FICTIONAL_DEMO_SIGNER_KEY: Hex =
  "0x0000000000000000000000000000000000000000000000000000000000000001";
export const FICTIONAL_DEMO_SIGNER_ADDRESS: Address =
  "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";

export const DEFAULT_EIP712_CHAIN_ID = 31337;
export const DEFAULT_VERIFYING_CONTRACT: Address =
  "0x0000000000000000000000000000000000000001";

export interface VerityDomainConfig {
  chainId?: number;
  verifyingContract?: Address;
}

export function verityEip712Domain(config: VerityDomainConfig = {}) {
  return {
    name: "Verity Glina Oficial",
    version: "1",
    chainId: config.chainId ?? DEFAULT_EIP712_CHAIN_ID,
    verifyingContract: config.verifyingContract ?? DEFAULT_VERIFYING_CONTRACT,
  } as const;
}

export const REGISTRY_EIP712_TYPES = {
  OfficialRegistryAttestation: [
    { name: "version", type: "uint64" },
    { name: "registryHash", type: "bytes32" },
    { name: "issuedAt", type: "string" },
    { name: "validUntil", type: "string" },
    { name: "signer", type: "address" },
  ],
} as const;

export const COMMUNIQUE_EIP712_TYPES = {
  OfficialCommunique: [
    { name: "id", type: "string" },
    { name: "code", type: "string" },
    { name: "title", type: "string" },
    { name: "body", type: "string" },
    { name: "issuedAt", type: "string" },
    { name: "validUntil", type: "string" },
    { name: "registryVersion", type: "uint64" },
  ],
} as const;

export const HANDSHAKE_EIP712_TYPES = {
  AdvisorSessionHandshake: [
    { name: "sessionCode", type: "string" },
    { name: "advisorId", type: "string" },
    { name: "advisorName", type: "string" },
    { name: "channel", type: "string" },
    { name: "issuedAt", type: "string" },
    { name: "expiresAt", type: "string" },
    { name: "nonce", type: "string" },
  ],
} as const;

export async function signRegistryEip712(
  unsigned: Omit<SignedRegistry, "signature">,
  privateKey: Hex,
  config: VerityDomainConfig = {},
): Promise<SignedRegistry> {
  const account = privateKeyToAccount(privateKey);
  const withSigner: SignedRegistry = {
    ...unsigned,
    signer: account.address,
    signature: `0x${"00".repeat(65)}`,
  };
  const registryHash = hashRegistry(withSigner);
  const signature = await account.signTypedData({
    domain: verityEip712Domain(config),
    types: REGISTRY_EIP712_TYPES,
    primaryType: "OfficialRegistryAttestation",
    message: {
      version: BigInt(withSigner.version),
      registryHash,
      issuedAt: withSigner.issuedAt,
      validUntil: withSigner.validUntil,
      signer: getAddress(withSigner.signer),
    },
  });
  return {
    ...withSigner,
    signature,
  };
}

export async function verifyRegistryEip712(
  registry: SignedRegistry,
  config: VerityDomainConfig = {},
): Promise<{ valid: boolean; registryHash: Hex }> {
  const registryHash = hashRegistry(registry);
  try {
    const valid = await verifyTypedData({
      address: getAddress(registry.signer),
      domain: verityEip712Domain(config),
      types: REGISTRY_EIP712_TYPES,
      primaryType: "OfficialRegistryAttestation",
      message: {
        version: BigInt(registry.version),
        registryHash,
        issuedAt: registry.issuedAt,
        validUntil: registry.validUntil,
        signer: getAddress(registry.signer),
      },
      signature: registry.signature as Hex,
    });
    return { valid, registryHash };
  } catch {
    return { valid: false, registryHash };
  }
}

export async function signCommuniqueEip712(
  unsigned: Omit<SignedCommunique, "signature" | "signer">,
  privateKey: Hex,
  config: VerityDomainConfig = {},
): Promise<SignedCommunique> {
  const account = privateKeyToAccount(privateKey);
  const signature = await account.signTypedData({
    domain: verityEip712Domain(config),
    types: COMMUNIQUE_EIP712_TYPES,
    primaryType: "OfficialCommunique",
    message: {
      id: unsigned.id,
      code: unsigned.code,
      title: unsigned.title,
      body: unsigned.body,
      issuedAt: unsigned.issuedAt,
      validUntil: unsigned.validUntil,
      registryVersion: BigInt(unsigned.registryVersion),
    },
  });
  return {
    ...unsigned,
    signer: account.address,
    signature,
  };
}

export async function verifyCommuniqueEip712(
  communique: SignedCommunique,
  config: VerityDomainConfig = {},
): Promise<boolean> {
  try {
    return await verifyTypedData({
      address: getAddress(communique.signer),
      domain: verityEip712Domain(config),
      types: COMMUNIQUE_EIP712_TYPES,
      primaryType: "OfficialCommunique",
      message: {
        id: communique.id,
        code: communique.code,
        title: communique.title,
        body: communique.body,
        issuedAt: communique.issuedAt,
        validUntil: communique.validUntil,
        registryVersion: BigInt(communique.registryVersion),
      },
      signature: communique.signature as Hex,
    });
  } catch {
    return false;
  }
}

export async function signSessionHandshakeEip712(
  unsigned: Omit<SignedSessionHandshake, "signature" | "signer">,
  privateKey: Hex,
  config: VerityDomainConfig = {},
): Promise<SignedSessionHandshake> {
  const account = privateKeyToAccount(privateKey);
  const signature = await account.signTypedData({
    domain: verityEip712Domain(config),
    types: HANDSHAKE_EIP712_TYPES,
    primaryType: "AdvisorSessionHandshake",
    message: {
      sessionCode: unsigned.sessionCode,
      advisorId: unsigned.advisorId,
      advisorName: unsigned.advisorName,
      channel: unsigned.channel,
      issuedAt: unsigned.issuedAt,
      expiresAt: unsigned.expiresAt,
      nonce: unsigned.nonce,
    },
  });
  return {
    ...unsigned,
    signer: account.address,
    signature,
  };
}

export async function verifySessionHandshakeEip712(
  claim: SignedSessionHandshake,
  config: VerityDomainConfig = {},
): Promise<boolean> {
  try {
    return await verifyTypedData({
      address: getAddress(claim.signer),
      domain: verityEip712Domain(config),
      types: HANDSHAKE_EIP712_TYPES,
      primaryType: "AdvisorSessionHandshake",
      message: {
        sessionCode: claim.sessionCode,
        advisorId: claim.advisorId,
        advisorName: claim.advisorName,
        channel: claim.channel,
        issuedAt: claim.issuedAt,
        expiresAt: claim.expiresAt,
        nonce: claim.nonce,
      },
      signature: claim.signature as Hex,
    });
  } catch {
    return false;
  }
}
