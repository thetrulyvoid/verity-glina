import { describe, expect, it } from "vitest";
import {
  FICTIONAL_DEMO_SIGNER_ADDRESS,
  FICTIONAL_DEMO_SIGNER_KEY,
  signCommuniqueEip712,
  signRegistryEip712,
  signSessionHandshakeEip712,
  verifyCommuniqueEip712,
  verifyRegistryEip712,
  verifySessionHandshakeEip712,
} from "./crypto.js";

describe("EIP-712 crypto helpers", () => {
  it("signs and verifies a registry payload and detects tampering", async () => {
    const signed = await signRegistryEip712(
      {
        version: 1,
        issuedAt: "2026-01-15T12:00:00.000Z",
        validUntil: "2027-01-15T12:00:00.000Z",
        entries: [
          {
            type: "domain",
            value: "glina.example",
            label: "Site oficial",
            status: "active",
          },
        ],
        signer: FICTIONAL_DEMO_SIGNER_ADDRESS,
      },
      FICTIONAL_DEMO_SIGNER_KEY,
    );

    const ok = await verifyRegistryEip712(signed);
    expect(ok.valid).toBe(true);

    const tampered = {
      ...signed,
      entries: [
        {
          type: "domain" as const,
          value: "evil.example",
          label: "Falso",
          status: "active" as const,
        },
      ],
    };
    const bad = await verifyRegistryEip712(tampered);
    expect(bad.valid).toBe(false);
  });

  it("signs and verifies official communiques and advisor handshakes", async () => {
    const communique = await signCommuniqueEip712(
      {
        id: "c-1",
        code: "COM-2026-001",
        title: "Aviso de canal oficial",
        body: "Use apenas glina.example para conferência.",
        issuedAt: "2026-06-01T10:00:00.000Z",
        validUntil: "2026-12-01T10:00:00.000Z",
        registryVersion: 1,
      },
      FICTIONAL_DEMO_SIGNER_KEY,
    );
    expect(await verifyCommuniqueEip712(communique)).toBe(true);
    expect(await verifyCommuniqueEip712({ ...communique, title: "Alterado" })).toBe(false);

    const handshake = await signSessionHandshakeEip712(
      {
        sessionCode: "GLINA-9482",
        advisorId: "adv-ana-01",
        advisorName: "Ana Silva (Fictícia)",
        channel: "voice_call",
        issuedAt: "2026-06-01T10:00:00.000Z",
        expiresAt: "2026-06-01T10:02:00.000Z",
        nonce: "0x1234567890abcdef1234567890abcdef",
      },
      FICTIONAL_DEMO_SIGNER_KEY,
    );
    expect(await verifySessionHandshakeEip712(handshake)).toBe(true);
    expect(await verifySessionHandshakeEip712({ ...handshake, sessionCode: "FAKE-0000" })).toBe(
      false,
    );
  });
});
